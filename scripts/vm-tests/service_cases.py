"""Signed guest lifecycle cases that replace the App or its background service."""

import hashlib
import json
from pathlib import Path
import plistlib
import re
import shlex
import subprocess
import tempfile

from lifecycle_cases import (
    APP, APP_EXEC, HELPER, SSH_ERRORS, GuestCaseFailure, _await_file, _file_absent,
    _guest_result, _host, _https, _job_pid, _observe_detached_case, _open_panel, _require,
)


ISOLATED = frozenset(("UPD-03", "SVC-02", "SVC-07", "RUN-16", "RUN-09", "PRX-20", "ROUTE-01", "RCV-02"))
SERVICE_BINARY = "/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper"
EMBEDDED_HELPER = "Contents/Library/LaunchDaemons/AlwaysConnectHelper"
SWAP_LOG = "/Library/Logs/AlwaysConnect/service-update.log"
BUNDLE_INFO = "Contents/Info.plist"
LEGACY_TAG = "v0.6.12"


def _status(guest):
    return json.loads(guest.call(guest.cli, "--json", "status", capture_output=True, timeout=8).stdout)


def _version(guest):
    return guest.call("/usr/libexec/PlistBuddy", "-c", "Print :CFBundleShortVersionString",
                      f"{APP}/{BUNDLE_INFO}", capture_output=True, timeout=8).stdout.strip()


def _candidate(guest):
    return _host().WORK / "input" / Path(guest.inputs).name


def _pin(guest):
    return _candidate(guest).joinpath("app-signer").read_text().strip()


def _assert_archive(archive, digest):
    with archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    _require(re.fullmatch(r"[0-9a-f]{64}", digest) and actual == digest,
             "The release archive failed its SHA-256 check")


def _release(guest, tag):
    host = _host()
    _require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "Expected a stable release tag")
    directory = host.WORK / "input" / "release-fixtures" / tag
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    archive = directory / "AlwaysConnect.zip"
    checksum = directory / "AlwaysConnect.sha256"
    if not (archive.is_file() and checksum.is_file()):
        name = f"AlwaysConnect-{tag[1:]}-macos-arm64.zip"
        try:
            with tempfile.TemporaryDirectory(dir=directory) as download:
                host.command("gh", "release", "download", tag, "-R", "weiazm/always-connect",
                             "-p", name, "-p", f"{name}.sha256", "-D", download,
                             capture_output=True, timeout=90)
                source = Path(download) / name
                digest = source.with_suffix(".zip.sha256").read_text().split()[0]
                _assert_archive(source, digest)
                source.replace(archive)
                checksum.write_text(f"{digest}  AlwaysConnect.zip\n")
        except (subprocess.SubprocessError, OSError) as error:
            raise GuestCaseFailure(tag, {"status": "blocked",
                                         "notes": f"The signed release archive {tag} is unavailable"}) from error
    _assert_archive(archive, checksum.read_text().split()[0])
    return f"/Volumes/My Shared Files/input/release-fixtures/{tag}"


def _lower_release(version):
    tags = _host().command("git", "tag", "--list", "--sort=-version:refname", capture_output=True).stdout
    components = tuple(map(int, version.split(".")))
    for tag in tags.splitlines():
        if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) and tuple(map(int, tag[1:].split("."))) < components:
            return tag
    raise RuntimeError("A preceding stable version is required for the upgrade")


def _bundle_installer(guest, source, version, *, expected=0):
    """Use the real local-bundle installer as the graphical guest account."""
    install = shlex.join(("/bin/bash", f"{guest.inputs}/install.sh", "--from", "SOURCE/AlwaysConnect.app",
                          "--expected-version", version, "--yes", "--no-open"))
    script = r"""
        set -eu
        directory=$(/usr/bin/mktemp -d)
        trap '/bin/rm -rf "$directory"' EXIT
        /usr/bin/ditto -x -k "$1/AlwaysConnect.zip" "$directory"
        /usr/bin/codesign --verify --deep --strict -R="$2" "$directory/AlwaysConnect.app"
        """ + install.replace("SOURCE/AlwaysConnect.app", '"$directory/AlwaysConnect.app"')
    root_args = guest.root_args("/bin/launchctl", "asuser", guest.graphical_uid(),
                                "/usr/bin/sudo", "-u", "vmtest", "-H", "/bin/bash", "-c",
                                script, "bash", source, f'certificate leaf = H"{_pin(guest)}"')
    result = subprocess.run(root_args, input=_host().password() + "\n", capture_output=True, text=True, timeout=100)
    _require(result.returncode == expected, f"Local-bundle installer exited {result.returncode}, expected {expected}")
    return result.stdout + result.stderr


def _next_signed_bundle(guest, current):
    host = _host()
    candidate = _candidate(guest)
    major, minor, patch = map(int, current.split("."))
    version = f"{major}.{minor}.{patch + 1}"
    target = candidate / "service-update-fixture"
    target.mkdir(exist_ok=True)
    archive = target / "AlwaysConnect.zip"
    if not archive.is_file():
        with tempfile.TemporaryDirectory(dir=target) as directory:
            scratch = Path(directory)
            host.command("/usr/bin/ditto", "-x", "-k", candidate / "AlwaysConnect.zip", scratch)
            app = scratch / "AlwaysConnect.app"
            metadata = plistlib.loads((app / BUNDLE_INFO).read_bytes())
            metadata["CFBundleShortVersionString"] = version
            metadata["CFBundleVersion"] = str(int(metadata["CFBundleVersion"]) + 1)
            (app / BUNDLE_INFO).write_bytes(plistlib.dumps(metadata))
            # Give the otherwise identical helper a new signed code hash.
            # An empty entitlements dictionary grants no privileges.
            entitlements = scratch / "entitlements.plist"
            entitlements.write_bytes(plistlib.dumps({}))
            sign = ("/usr/bin/codesign", "--force", "--options", "runtime", "--timestamp=none", "--sign", _pin(guest))
            host.command(*sign, "--identifier", "com.alwaysconnect.app.helper",
                         "--entitlements", entitlements, app / EMBEDDED_HELPER, capture_output=True)
            host.command(*sign, app, capture_output=True)
            _require(host.verify_staged_app(app) == (_pin(guest), version), "Synthetic update changed the signer")
            made = scratch / archive.name
            host.command("/usr/bin/ditto", "-c", "-k", "--keepParent", app, made)
            made.replace(archive)
    return f"{guest.inputs}/{target.name}", version


def _open(guest):
    guest.graphical_call("/usr/bin/open", "-g", APP)


def _app_control_available(guest):
    try:
        guest.call(guest.cli, "version", capture_output=True, timeout=4)
    except SSH_ERRORS:
        return False
    return True


def _automatic_update(guest, version, output, *, previous_pid, approve_vault=False):
    host = _host()
    log = guest.root("/bin/sh", "-c", 'if test -f "$1"; then /bin/cat "$1"; fi', "sh", SWAP_LOG).stdout
    _open(guest)

    def mismatch():
        try:
            state = _status(guest)
        except subprocess.SubprocessError:
            return False
        return state["helper"]["installed"] and not state["helper"]["matches_bundle"]

    host.await_condition(12, "The upgrade never observed the old background service", mismatch)
    host.await_condition(35, "Opening the new App did not request automatic service authorization",
                         guest.approve_helper_prompt)

    def updated():
        try:
            state = _status(guest)
            if approve_vault and state["waiting"] == "keychain":
                guest.approve_fixture_vault()
            return state["helper"]["matches_bundle"] and state["waiting"] is None and _job_pid(guest, HELPER)
        except subprocess.SubprocessError:
            return False

    after = host.await_condition(65, "Automatic authorization did not start the matching service", updated)
    current_log = guest.root("/bin/cat", SWAP_LOG, timeout=8).stdout
    _require(current_log.count("swapping the service") > log.count("swapping the service"),
             "The background service did not log a new swap")
    _require(previous_pid and previous_pid != after, "The old background service PID remained active")
    verified = guest.call(*guest.runner, "verify", capture_output=True, timeout=12).stdout.strip()
    _require(verified == version, "The signed CLI did not verify the upgraded App and service")
    rows = _open_panel(guest)()
    panel_text = "".join(row["text"].replace(" ", "") for row in rows)
    _require("后台服务有新版本" not in panel_text, "The panel still offered a service update")
    result = {"version": version, "old_service_pid": previous_pid, "new_service_pid": after,
              "authorization_observed": True, "service_swap_logged": True,
              "matching_service": True, "panel_update_offer": False}
    host.batch.write_report(output / "service-observation.json", result)
    return result


def _fixture_password_fingerprint(guest):
    script = r"""set -eo pipefail
    /usr/bin/security find-generic-password -s com.alwaysconnect.app -a vm-upgrade-fixture -w |
        /usr/bin/shasum -a 256"""
    output = guest.graphical_call("/bin/bash", "-c", script).stdout
    return output.split()[0]


def case_upd_03(guest, output):
    host = _host()
    version = _candidate(guest).joinpath("app-version").read_text().strip()
    previous_tag = _lower_release(version)
    previous = _release(guest, previous_tag)
    _bundle_installer(guest, previous, previous_tag[1:])
    _open(guest)
    host.await_condition(25, "The preceding release did not open its signed control channel",
                         lambda: _app_control_available(guest))
    _require(host.install(guest, app_already_open=True) == previous_tag[1:],
             "The guest did not start with the preceding release")
    guest.call(guest.cli, "config", "set", "general.approval_card", "off", timeout=10)
    guest.call(guest.cli, "config", "set", "split.direct.rules", '["203.0.113.0/24"]', timeout=10)
    guest.graphical_call("/usr/bin/security", "add-generic-password", "-s", "com.alwaysconnect.app",
                         "-a", "vm-upgrade-fixture", "-w", "synthetic-vm-upgrade-password",
                         "-T", APP_EXEC, "-T", "/usr/bin/security")
    fingerprint = _fixture_password_fingerprint(guest)
    _require(re.fullmatch(r"[0-9a-f]{64}", fingerprint), "The guest test keychain item could not be read")
    previous_pid = _job_pid(guest, HELPER)
    _bundle_installer(guest, guest.inputs, version)
    observed = _automatic_update(guest, version, output, previous_pid=previous_pid)
    reason = _bundle_installer(guest, previous, previous_tag[1:], expected=1)
    _require("拒绝降级" in reason and _version(guest) == version, "The default downgrade refusal did not preserve the upgrade")

    def read_setting(name):
        answer = guest.call(guest.cli, "--json", "config", "get", name, capture_output=True, timeout=8)
        return json.loads(answer.stdout)["result"]["value"]

    _require(read_setting("general.approval_card") is False and read_setting("split.direct.rules") == ["203.0.113.0/24"],
             "The upgrade did not preserve the selected settings")
    _require(fingerprint == _fixture_password_fingerprint(guest), "The upgrade changed the test keychain item")
    _require(_status(guest)["helper"]["matches_bundle"], "The refused downgrade changed the matching service")
    observed.update(previous=previous_tag[1:], settings_preserved=True, keychain_preserved=True, downgrade_refused=True)
    host.batch.write_report(output / "service-observation.json", observed)
    return {**observed, "public_https_status": _https(guest)}


def case_svc_02(guest, output):
    source, version = _next_signed_bundle(guest, _version(guest))
    previous_pid = _job_pid(guest, HELPER)
    _bundle_installer(guest, source, version)
    return _automatic_update(guest, version, output, previous_pid=previous_pid)


def case_svc_07(guest, output):
    source, version = _next_signed_bundle(guest, _version(guest))
    with _observe_detached_case(guest, output, "SVC-07"):
        _host().wait_for_guest_case(guest, "SVC-07", output / "exit-code", ready=output / "ready")
        _await_file(output, "ready", 5)
        previous_pid = _job_pid(guest, HELPER)
        _bundle_installer(guest, source, version)
        update = _automatic_update(guest, version, output, previous_pid=previous_pid, approve_vault=True)
        (output / "updated").touch()
        _host().wait_for_guest_case(guest, "SVC-07", output / "exit-code", timeout=100)
        return {**update, **_guest_result(output, 5), "public_https_status": _https(guest)}


def case_run_16(guest, output):
    host = _host()
    source = _release(guest, LEGACY_TAG)
    # The outdated helper lacks the fallback RPC entirely. Use the released
    # executable, verified inside root-private storage before launchd uses it.
    def installed_digest():
        return guest.root("/usr/bin/shasum", "-a", "256", SERVICE_BINARY).stdout.split()[0]

    candidate_digest = installed_digest()
    command = r"""
        set -eu
        directory=$(/usr/bin/mktemp -d /private/var/root/alwaysconnect-legacy.XXXXXXXX)
        trap '/bin/rm -rf "$directory"' EXIT
        /usr/bin/ditto -x -k "$1/AlwaysConnect.zip" "$directory"
        app="$directory/AlwaysConnect.app"
        /usr/bin/codesign --verify --deep --strict -R="$2" "$app"
        test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/$3")" = "$4"
        /usr/bin/codesign --verify --strict -R="$2" "$app/$5"
        # Use the real legacy installer so its launchd plist, receipt and
        # binary describe the same release, including an absent CDHash receipt.
        /bin/bash "$app/Contents/Resources/dev-helper.sh" install "$app/$5"
        /usr/bin/codesign --verify --strict -R="$2" "$6"
        """
    guest.root("/bin/bash", "-c", command, "bash", source, f'certificate leaf = H"{_pin(guest)}"',
               BUNDLE_INFO, LEGACY_TAG[1:], EMBEDDED_HELPER, SERVICE_BINARY, timeout=60)
    # Leave the already-open App in place so its launch-time updater does
    # not replace the legacy fixture before exercising the strict command.
    legacy_digest = installed_digest()
    _require(legacy_digest != candidate_digest, "The released older service did not replace the staged one")
    launch = subprocess.run(guest.root_args("/bin/launchctl", "kickstart", HELPER), text=True,
                            input=host.password() + "\n", capture_output=True, timeout=12)

    def legacy_state():
        state = _status(guest)
        probe = {"old_release": LEGACY_TAG[1:], "installed": state["helper"]["installed"],
                 "matches_bundle": state["helper"]["matches_bundle"], "waiting": state["waiting"],
                 "kickstart_exit": launch.returncode, "old_binary_on_disk": installed_digest() == legacy_digest,
                 "service_running": _job_pid(guest, HELPER) is not None}
        host.batch.write_report(output / "service-observation.json", probe)
        return probe["old_binary_on_disk"] and probe["service_running"] and probe["installed"] and not probe["matches_bundle"]

    host.await_condition(12, "The actual legacy service did not become visible to the current App", legacy_state)
    marker = f"{host.OUTPUT}/RUN-16/ran-child"
    result = subprocess.run(guest.ssh_args(guest.cli, "run", "--require-host-network-restore", "--",
                                           "/usr/bin/touch", marker), capture_output=True, text=True, timeout=28)
    observed = {"old_release": LEGACY_TAG[1:], "old_service_still_installed": installed_digest() == legacy_digest,
                "run_exit": result.returncode, "child_ran": (output / "ran-child").exists(),
                "guard_armed": not _file_absent(guest, host.FALLBACK_FILE), "public_https_status": _https(guest)}
    if result.returncode != 7 or observed["child_ran"] or observed["guard_armed"] or not observed["old_service_still_installed"]:
        raise GuestCaseFailure("RUN-16", {"status": "fail", "stop_clone": True, "observed": observed,
                                          "notes": "The strict run did not refuse the old service with exit 7 before launching its child"})
    return observed
