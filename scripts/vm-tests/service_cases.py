"""Signed guest lifecycle cases that replace the App or its background service."""

from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import subprocess
import tempfile
import time

from lifecycle_cases import (
    APP, APP_EXEC, HELPER, SSH_ERRORS, GuestCaseFailure, _await_file, _file_absent,
    _guest_result, _host, _https, _job_pid, _launch, _observe_detached_case, _open_panel, _require,
)
from protection_cases import root_observer


ISOLATED = frozenset(("UPD-03", "MIG-05", "MIG-06", "MIG-07", "SVC-02", "SVC-07", "RUN-09", "PRX-20", "ROUTE-01", "RCV-02", "FLT-05"))
LEGACY_MIXED_RELEASE = "v0.7.33"
SERVICE_BINARY = "/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper"
EMBEDDED_HELPER = "Contents/Library/LaunchDaemons/AlwaysConnectHelper"
SWAP_LOG = "/Library/Logs/AlwaysConnect/service-update.log"
BUNDLE_INFO = "Contents/Info.plist"
# A published release that connects through Cisco Secure Client by default. The
# settings it leaves behind move to the own connection (DESIGN §124.3). From
# 0.7.24 on there is nothing to move, so this upgrade stays pinned.
CISCO_RELEASE = "v0.7.21"
OWN_CONNECTION_ONLY = (0, 7, 24)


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


def _components(version):
    return tuple(map(int, version.removeprefix("v").split(".")))


def _lower_release(version):
    """The newest published release below a version. A tag may have no release behind it."""
    try:
        listed = json.loads(_host().command(
            "gh", "release", "list", "-R", "weiazm/always-connect", "--limit", "100",
            "--json", "tagName,isDraft,isPrerelease", capture_output=True, timeout=30).stdout)
    except (subprocess.SubprocessError, OSError, ValueError) as error:
        raise GuestCaseFailure(version, {"status": "blocked",
                                         "notes": "The list of published releases is unavailable"}) from error
    lower = [row["tagName"] for row in listed if not row["isDraft"] and not row["isPrerelease"]
             and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", row["tagName"])
             and _components(row["tagName"]) < _components(version)]
    if not lower:
        raise GuestCaseFailure(version, {"status": "blocked", "notes": f"No release below {version} is published"})
    return max(lower, key=_components)


def _upgrade_sources(version):
    """The pinned release and, when it is another one, the newest below the candidate."""
    return list(dict.fromkeys((CISCO_RELEASE, _lower_release(version))))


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
    # A freshly booted clone can transiently fail its first sudo PAM check; retry once on that exact error.
    result = None
    for attempt in range(2):
        result = subprocess.run(root_args, input=_host().password() + "\n", capture_output=True, text=True, timeout=100)
        if result.returncode == expected or expected != 0:
            break
        if attempt == 0 and "sudo: 1 incorrect password attempt" in (result.stderr or ""):
            print("Retrying local-bundle installer after transient fresh-boot sudo PAM failure", flush=True)
            time.sleep(2.0)
            continue
        break
    said = (result.stderr or result.stdout).strip().splitlines()[-1:]
    _require(result.returncode == expected,
             f"Local-bundle installer exited {result.returncode}, expected {expected}: {' '.join(said)}")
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
    guest.open_app()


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


def _user_data(guest):
    """The settings and the keychain item an upgrade has to hand over."""
    data = {"keychain item": _fixture_password_fingerprint(guest)}
    for name in ("general.approval_card", "split.direct.rules", "local.direct_paused"):
        answer = guest.call(guest.cli, "--json", "config", "get", name, capture_output=True, timeout=8)
        data[name] = json.loads(answer.stdout)["result"]["value"]
    return data


def _upgrade_from(guest, output, tag, version):
    """Install a release, use it like its user, and put the candidate in its place."""
    host = _host()
    release = tag[1:]
    _bundle_installer(guest, _release(guest, tag), release)
    _open(guest)
    host.await_condition(25, f"Release {release} did not open its signed control channel",
                         lambda: _app_control_available(guest))
    _require(host.install(guest, app_already_open=True) == release, f"The guest did not start with release {release}")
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
    # The direct list never applied to the retired connection, so it arrives switched off.
    moved = _components(tag) < OWN_CONNECTION_ONLY
    expected = {"keychain item": fingerprint, "general.approval_card": False,
                "split.direct.rules": ["203.0.113.0/24"], "local.direct_paused": moved}
    actual = _user_data(guest)
    wrong = [name for name in expected if actual[name] != expected[name]]
    _require(not wrong, f"The upgrade from {release} did not hand over: {', '.join(wrong)}")
    return {**observed, "settings_preserved": True, "connection_moved": moved, "keychain_preserved": True}


def _run_upgrade_migration_flow(guest, output):
    host = _host()
    version = _candidate(guest).joinpath("app-version").read_text().strip()
    observed = {"version": version, "upgrades": {}}
    for tag in _upgrade_sources(version):
        if observed["upgrades"]:
            # The next release has to start with settings of its own.
            host.uninstall_app(guest, output)
        observed["upgrades"][tag[1:]] = _upgrade_from(guest, output, tag, version)
        host.batch.write_report(output / "service-observation.json", observed)
    before = _user_data(guest)
    reason = _bundle_installer(guest, _release(guest, tag), tag[1:], expected=1)
    _require("拒绝降级" in reason and _version(guest) == version, "The default downgrade refusal did not preserve the upgrade")
    _require(_user_data(guest) == before and _status(guest)["helper"]["matches_bundle"],
             "The refused downgrade changed the settings, the keychain item or the service")
    observed.update(downgrade_refused=True, public_https_status=_https(guest))
    host.batch.write_report(output / "service-observation.json", observed)
    return observed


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


def _dismiss_helper_prompt(guest):
    """Cancel the automatic service-update admin sheet so the old Helper stays active."""
    host = _host()
    connection, secret = guest.console()
    with connection:
        screen = host.Console(connection, secret)
        rows = screen.text(str(host.OCR))
        text = " ".join(row["text"] for row in rows).casefold()
        if "alwaysconnect" not in text or not (
            "enter your password to allow this" in text
            or host.admin_access_prompt(text)
            or "后台服务" in text
        ):
            return False
        cancel = next((row for row in rows
                       if row["text"].strip().casefold() in {"cancel", "取消"}
                       and 0.25 < row["x"] < 0.75 and 0.20 < row["y"] < 0.85), None)
        if cancel is not None:
            screen.click(round(cancel["x"] * screen.width), round(cancel["y"] * screen.height))
        else:
            screen.macro("<escape>")
        return True


def _swap_app_keeping_helper(guest, source, version):
    """Replace /Applications/AlwaysConnect.app while keeping the live old Helper running."""
    script = r"""
        set -eu
        directory=$(/usr/bin/mktemp -d)
        trap '/bin/rm -rf "$directory"' EXIT
        /usr/bin/ditto -x -k "$1/AlwaysConnect.zip" "$directory"
        /usr/bin/codesign --verify --deep --strict -R="$2" "$directory/AlwaysConnect.app"
        actual=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$directory/AlwaysConnect.app/Contents/Info.plist")
        test "$actual" = "$3"
        /usr/bin/pkill -9 -x AlwaysConnect || true
        /bin/rm -rf /Applications/AlwaysConnect.app
        /usr/bin/ditto "$directory/AlwaysConnect.app" /Applications/AlwaysConnect.app
    """
    guest.root("/bin/bash", "-c", script, "bash", source,
               f'certificate leaf = H"{_pin(guest)}"', version, timeout=100)


def _install_legacy_v0733(guest):
    host = _host()
    version = _candidate(guest).joinpath("app-version").read_text().strip()
    old_release = LEGACY_MIXED_RELEASE[1:]
    _bundle_installer(guest, _release(guest, LEGACY_MIXED_RELEASE), old_release)
    _open(guest)
    host.await_condition(25, f"Release {old_release} did not open its signed control channel",
                         lambda: _app_control_available(guest))
    _require(host.install(guest, app_already_open=True) == old_release,
             f"The guest did not start with release {old_release}")
    return old_release, version


def _capture_wait_snapshot(guest, output, prefix):
    """Capture a console screenshot, OCR text, CLI status, and SecurityAgent PIDs."""
    host = _host()
    ocr_lines = []
    with suppress(Exception):
        conn, secret = guest.console()
        with conn:
            conn.settimeout(6)
            screen = host.Console(conn, secret)
            img = screen.screenshot()
            (output / f"{prefix}.png").write_bytes(img)
            ocr_lines = [row["text"] for row in screen.text(str(host.OCR), image=img)]
        (output / f"{prefix}-ocr.json").write_text(json.dumps(ocr_lines, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    st = {}
    with suppress(Exception):
        st = _status(guest)
        (output / f"{prefix}-status.json").write_text(json.dumps(st, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    sa = []
    with suppress(Exception):
        res = subprocess.run(guest.ssh_args("/usr/bin/pgrep", "-la", "SecurityAgent"), capture_output=True, text=True, timeout=6)
        if res.returncode == 0:
            sa = [line for line in res.stdout.splitlines() if line.strip()]
    return {"screenshot": f"{prefix}.png", "ocr_lines": ocr_lines, "waiting": st.get("waiting"),
            "connection": st.get("connection"), "drop_protection": st.get("drop_protection"),
            "helper": st.get("helper"), "last_error": st.get("last_error"), "security_agent": sa}


def _collect_mig07_guest_logs(guest, output):
    """Copy guest App/Relay/Helper logs and final screenshot before guest shutdown."""
    logs_dir = output / "mig07-logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    for name, path in (
        ("relay.log", "/Users/vmtest/Library/Logs/AlwaysConnect/relay.log"),
        ("app.log", "/Users/vmtest/Library/Logs/AlwaysConnect/app.log"),
        ("update.log", "/Users/vmtest/Library/Logs/AlwaysConnect/update.log"),
    ):
        with suppress(Exception):
            res = guest.call("/bin/cat", path, capture_output=True, timeout=10)
            (logs_dir / name).write_text(res.stdout, encoding="utf-8", errors="replace")
    for name, path in (
        ("helper.log", "/Library/Logs/AlwaysConnect/helper.log"),
        ("service-update.log", "/Library/Logs/AlwaysConnect/service-update.log"),
    ):
        with suppress(Exception):
            res = guest.root("/bin/cat", path, timeout=12)
            (logs_dir / name).write_text(res.stdout, encoding="utf-8", errors="replace")
    _capture_wait_snapshot(guest, logs_dir, "mig07-final")
    mirror = os.environ.get("AC_MIG07_EVIDENCE_DIR")
    if mirror:
        with suppress(Exception):
            dst = Path(mirror)
            dst.mkdir(parents=True, exist_ok=True)
            for item in output.iterdir():
                if item.name == "cstp":
                    continue
                target = dst / item.name
                if item.is_dir():
                    if target.exists():
                        shutil.rmtree(target)
                    shutil.copytree(item, target)
                elif item.is_file():
                    shutil.copy2(item, target)


def _wait_settled_answering_prompts(guest, output, case_id, *, timeout=180, watch_admin=False,
                                    capture_every=None, dump_after=15.0, monotonic=None):
    """Wait for guest exit-code while answering keychain/local-network prompts with the same
    cadence as host.wait_for_guest_case, returning exact prompt counts (including incidental
    dismissals) and saving diagnostic screenshots/OCR if settling exceeds `dump_after`."""
    host = _host()
    now_fn = monotonic or time.monotonic
    counts = {"admin": 0, "vault": 0, "cstp_key": 0, "local_network": 0}
    started = now_fn()
    next_vault = 0.0
    next_snap = started if capture_every else None
    dumped_slow = False
    timeline_path = output / f"{case_id.lower()}-timeline.jsonl"

    def record_snap(prefix, elapsed):
        snap = _capture_wait_snapshot(guest, output, prefix)
        snap["elapsed_s"] = round(elapsed, 1)
        snap["prompt_counts"] = dict(counts)
        with timeline_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(snap, ensure_ascii=False) + "\n")

    def settled():
        nonlocal next_vault, next_snap, dumped_slow
        now = now_fn()
        elapsed = now - started
        if next_snap is not None and now >= next_snap:
            record_snap(f"{case_id.lower()}-t-{int(round(elapsed)):03d}s", elapsed)
            next_snap = now + capture_every
        if not dumped_slow and dump_after is not None and elapsed >= dump_after and not (output / "exit-code").is_file():
            dumped_slow = True
            record_snap("wait-15s", elapsed)
        if (output / "exit-code").is_file():
            return True
        if watch_admin and guest.approve_helper_prompt():
            counts["admin"] += 1
            print(f"{case_id}: approved extra administrator prompt", flush=True)
            return False
        if guest.approve_cstp_key(incidental=counts):
            counts["cstp_key"] += 1
            print(f"{case_id}: approved disposable guest CSTP signing key", flush=True)
            return False
        if now >= next_vault:
            if guest.approve_fixture_vault(incidental=counts):
                counts["vault"] += 1
                print(f"{case_id}: approved disposable guest fixture vault", flush=True)
            next_vault = now + 2.0
        if guest.approve_local_network_prompt():
            counts["local_network"] += 1
            print(f"{case_id}: dismissed local-network prompt", flush=True)
        return False

    host.await_condition(timeout, f"{case_id} did not finish after Helper update", settled)
    return counts


def case_mig_05(guest, output):
    """R2-10A/B/C: upgrade from v0.7.33 while connected (no client cert) with drop + egress
    protection on, exercise drop / disconnect / recover while still on the v0.7.33 Helper,
    then update the Helper and confirm automatic reconnection (DESIGN §155)."""
    host = _host()
    old_release, version = _install_legacy_v0733(guest)

    with host.own_tunnel_fixture(guest, output, "MIG-05"), root_observer(guest, output, "MIG-05"):
        _launch(guest, output, "MIG-05")
        host.wait_for_guest_case(guest, "MIG-05", output / "exit-code", ready=output / "connected-old", timeout=150)
        _require((output / "connected-old").is_file(), "v0.7.33 did not reach connected with drop + egress protection")
        previous_pid = _job_pid(guest, HELPER)
        _require(previous_pid is not None, "Expected running v0.7.33 background service PID")

        # Swap App bundle to candidate while keeping v0.7.33 Helper alive and connected.
        _swap_app_keeping_helper(guest, guest.inputs, version)
        _open(guest)
        host.await_condition(25, "Candidate App did not attach to the v0.7.33 background service",
                             lambda: _app_control_available(guest)
                             and _status(guest)["helper"]["installed"]
                             and not _status(guest)["helper"]["matches_bundle"])
        # Dismiss the initial automatic service-update prompt so the old Helper stays active
        # during the drop / disconnect / recover checks.
        try:
            host.await_condition(18, "Automatic service update prompt did not appear",
                                 lambda: _dismiss_helper_prompt(guest))
        except RuntimeError:
            pass
        _require(_job_pid(guest, HELPER) == previous_pid,
                 "v0.7.33 background service PID changed before mixed-version checks")
        (output / "swapped-app").touch()

        # Approve the admin prompt when the guest runs `recover` against the v0.7.33 Helper.
        host.wait_for_guest_case(guest, "MIG-05", output / "exit-code", ready=output / "recover-started", timeout=180)
        _require((output / "recover-started").is_file(), "Guest did not reach the mixed-version recover step")
        host.await_condition(35, "Recover network did not ask for an administrator", guest.approve_helper_prompt)

        # Now update the background service and verify the new App automatically reconnects.
        host.wait_for_guest_case(guest, "MIG-05", output / "exit-code", ready=output / "update-ready", timeout=120)
        _require((output / "update-ready").is_file(), "Guest did not finish mixed-version checks before Helper update")
        guest.call(*guest.runner, "reopen", timeout=55)
        host.await_condition(45, "Reopening candidate App did not ask to update the v0.7.33 service",
                             guest.approve_helper_prompt)
        after_pid = host.await_condition(
            65, "Candidate background service did not replace the v0.7.33 service",
            lambda: (_app_control_available(guest)
                     and _status(guest)["helper"]["matches_bundle"]
                     and _job_pid(guest, HELPER) not in (None, previous_pid)
                     and _job_pid(guest, HELPER)),
        )
        (output / "helper-updated").touch()

        _wait_settled_answering_prompts(guest, output, "MIG-05", timeout=180)
        host.wait_for_guest_case(guest, "MIG-05", output / "exit-code", timeout=20)
        observed = {
            "from_version": old_release,
            "to_version": version,
            "old_service_pid": previous_pid,
            "new_service_pid": after_pid,
            "helper_replaced": after_pid != previous_pid,
            **_guest_result(output, 5),
            "public_https_status": _https(guest),
        }
        host.batch.write_report(output / "service-observation.json", observed)
        return observed


def case_mig_06(guest, output):
    """Normal cert-relay upgrade: v0.7.33 connected with client certificate, drop protection,
    and egress protection -> real install.sh flow -> approve one Helper update -> confirm
    automatic reconnect without extra password prompts, both protections active, and a full
    per-phase network timeline (DESIGN §155)."""
    host = _host()
    old_release, version = _install_legacy_v0733(guest)

    with host.own_tunnel_fixture(guest, output, "MIG-06"), root_observer(guest, output, "MIG-06"):
        _launch(guest, output, "MIG-06")
        host.wait_for_guest_case(guest, "MIG-06", output / "exit-code", ready=output / "connected-old", timeout=180)
        _require((output / "connected-old").is_file(), "MIG-06 did not reach connected-old on v0.7.33")
        previous_pid = _job_pid(guest, HELPER)
        _require(previous_pid is not None, "Expected running v0.7.33 background service PID")

        # Run the exact install.sh upgrade flow used by one-click Update (normal quit -> swap -> open).
        _bundle_installer(guest, guest.inputs, version)
        _open(guest)
        host.await_condition(45, "Candidate App did not request automatic service update after install.sh",
                             guest.approve_helper_prompt)
        admin_prompts = 1
        after_pid = host.await_condition(
            65, "Candidate background service did not replace v0.7.33 service",
            lambda: (_app_control_available(guest)
                     and _status(guest)["helper"]["matches_bundle"]
                     and _job_pid(guest, HELPER) not in (None, previous_pid)
                     and _job_pid(guest, HELPER)),
        )
        (output / "helper-updated").touch()

        prompts = _wait_settled_answering_prompts(guest, output, "MIG-06", timeout=180, watch_admin=True)
        host.wait_for_guest_case(guest, "MIG-06", output / "exit-code", timeout=20)
        _require(prompts["admin"] == 0,
                 f"Upgrade asked for an extra administrator password ({admin_prompts + prompts['admin']} total)")
        _require(prompts["vault"] <= 1,
                 f"Upgrade asked for the keychain password repeatedly ({prompts['vault']} times)")
        observed = {
            "from_version": old_release,
            "to_version": version,
            "old_service_pid": previous_pid,
            "new_service_pid": after_pid,
            "helper_replaced": after_pid != previous_pid,
            "admin_prompts": admin_prompts + prompts["admin"],
            "vault_prompts_after_upgrade": prompts["vault"],
            "cstp_key_prompts_after_upgrade": prompts["cstp_key"],
            **_guest_result(output, 5),
            "public_https_status": _https(guest),
        }
        host.batch.write_report(output / "service-observation.json", observed)
        return observed


def case_mig_07(guest, output):
    """Abnormal cert-relay upgrade: v0.7.33 connected with client certificate, drop + egress
    protection on -> App replaced directly while old Helper stays running -> verify network
    remains blocked, panel and CLI truthfully report holding + outdated Helper update prompt,
    disconnect & recover both work, then updating Helper automatically reconnects (DESIGN §155)."""
    host = _host()
    old_release, version = _install_legacy_v0733(guest)

    with host.own_tunnel_fixture(guest, output, "MIG-07"), root_observer(guest, output, "MIG-07"):
        _launch(guest, output, "MIG-07")
        host.wait_for_guest_case(guest, "MIG-07", output / "exit-code", ready=output / "connected-old", timeout=180)
        _require((output / "connected-old").is_file(), "MIG-07 did not reach connected-old on v0.7.33")
        previous_pid = _job_pid(guest, HELPER)
        _require(previous_pid is not None, "Expected running v0.7.33 background service PID")

        # Direct abnormal App replacement: old App's CertificateRelay dies while v0.7.33 Helper stays.
        _swap_app_keeping_helper(guest, guest.inputs, version)
        _open(guest)
        host.await_condition(30, "Candidate App did not attach to v0.7.33 Helper in held reconnecting state",
                             lambda: _app_control_available(guest)
                             and _status(guest)["helper"]["installed"]
                             and not _status(guest)["helper"]["matches_bundle"]
                             and _status(guest)["drop_protection"]["holding"] is True)
        _require(_job_pid(guest, HELPER) == previous_pid,
                 "v0.7.33 background service PID changed before abnormal mixed-version checks")

        # Verify panel truthfully shows held network, outdated Helper prompt, and recovery/disconnect buttons.
        rows = _open_panel(guest)()
        panel_text = "".join(row["text"].replace(" ", "") for row in rows)
        _require("网络已拦截" in panel_text or "网络仍处拦截" in panel_text,
                 f"Panel did not show held-network state during abnormal upgrade: {panel_text}")
        _require("后台服务有新版本" in panel_text or "更新后台服务" in panel_text,
                 f"Panel did not prompt to update outdated Helper: {panel_text}")
        _require("恢复网络" in panel_text, f"Panel hid 恢复网络 during abnormal upgrade: {panel_text}")
        _require("断开" in panel_text, f"Panel hid 断开 during abnormal upgrade: {panel_text}")
        _require("网络拦截尚未确认" not in panel_text,
                 f"Panel showed contradictory unconfirmed-hold notice while blocked: {panel_text}")
        (output / "swapped-app").touch()

        # Approve the admin prompt when guest verifies `recover` against v0.7.33 Helper.
        host.wait_for_guest_case(guest, "MIG-07", output / "exit-code", ready=output / "recover-started", timeout=180)
        _require((output / "recover-started").is_file(), "Guest did not reach abnormal-upgrade recover step")
        host.await_condition(35, "Recover network did not ask for an administrator", guest.approve_helper_prompt)

        # Update Helper and verify candidate App automatically reconnects with client certificate.
        host.wait_for_guest_case(guest, "MIG-07", output / "exit-code", ready=output / "update-ready", timeout=120)
        _require((output / "update-ready").is_file(), "Guest did not finish mixed-version checks before Helper update")
        guest.call(*guest.runner, "reopen", timeout=55)
        host.await_condition(45, "Reopening candidate App did not ask to update the v0.7.33 service",
                             guest.approve_helper_prompt)
        after_pid = host.await_condition(
            65, "Candidate background service did not replace the v0.7.33 service",
            lambda: (_app_control_available(guest)
                     and _status(guest)["helper"]["matches_bundle"]
                     and _job_pid(guest, HELPER) not in (None, previous_pid)
                     and _job_pid(guest, HELPER)),
        )
        (output / "helper-updated").touch()

        try:
            prompts = _wait_settled_answering_prompts(
                guest, output, "MIG-07", timeout=180, capture_every=5.0, dump_after=15.0
            )
            host.wait_for_guest_case(guest, "MIG-07", output / "exit-code", timeout=20)
            observed = {
                "from_version": old_release,
                "to_version": version,
                "old_service_pid": previous_pid,
                "new_service_pid": after_pid,
                "helper_replaced": after_pid != previous_pid,
                "panel_verified": True,
                "panel_text_excerpt": panel_text[:240],
                "vault_prompts_after_upgrade": prompts["vault"],
                "cstp_key_prompts_after_upgrade": prompts["cstp_key"],
                "local_network_prompts_after_upgrade": prompts["local_network"],
                **_guest_result(output, 5),
                "public_https_status": _https(guest),
            }
            host.batch.write_report(output / "service-observation.json", observed)
            return observed
        finally:
            _collect_mig07_guest_logs(guest, output)
