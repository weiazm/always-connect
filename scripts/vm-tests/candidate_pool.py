"""Prepare one disposable signed candidate inside a VM batch worker."""

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

import batch
import lifecycle_cases


CANDIDATE_NAME = re.compile(r"alwaysconnect-cand-([0-9a-f]{8})-[0-9a-f]{10}")
STAGED_NAME = re.compile(r"[0-9a-f]{40}-[0-9a-f]{10}")
APP = "/Applications/AlwaysConnect.app"
PROXY_ANCHOR = "com.apple/301.AlwaysConnectProxy"
HELPER_JOB = "system/com.alwaysconnect.app.helper"
FAULT_WORKER = "/private/var/root/alwaysconnect-vm-tests/faults.rb"


def _journal_dir(host):
    directory = host.WORK / "candidate-pool"
    if directory.is_symlink():
        raise RuntimeError("Candidate ownership directory must be private")
    if directory.exists():
        info = directory.stat()
        if not directory.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError("Candidate ownership directory must be private")
    return directory


def _manifest(path):
    name = CANDIDATE_NAME.fullmatch(path.stem)
    if not name or path.is_symlink() or not path.is_file():
        raise ValueError("Invalid candidate journal path")
    entry = json.loads(path.read_text())
    if not isinstance(entry, dict) or entry.get("name") != path.stem:
        raise ValueError("Invalid candidate ownership record")
    staged = entry.get("staged")
    if (not isinstance(staged, str) or not STAGED_NAME.fullmatch(staged) or not staged.startswith(name[1])
            or type(entry.get("ready")) is not bool):
        raise ValueError("Invalid candidate ownership record")
    return entry


def _stage_identity(host):
    staged = (host.WORK / "current-candidate").read_text().strip()
    sha = host.source_sha()
    if not STAGED_NAME.fullmatch(staged) or staged.split("-", 1)[0] != sha:
        raise RuntimeError("Stage a signed candidate from the current HEAD first")
    directory = host.WORK / "input" / staged
    checksum = (directory / "AlwaysConnect.sha256").read_text().split()
    version = (directory / "app-version").read_text().strip()
    if (len(checksum) != 2 or checksum[1] != "AlwaysConnect.zip"
            or not re.fullmatch(r"[0-9a-f]{64}", checksum[0]) or not version):
        raise RuntimeError("The staged candidate has invalid version or SHA-256 metadata")
    return {"staged": staged, "version": version, "archive_sha256": checksum[0]}


def _local_images(host):
    return {item["Name"]: item for item in batch.store_inventory(host) if item.get("Source") == "local"}


def _hex_field(entry, key, length):
    value = entry.get(key)
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None


def candidate_for_clone(host, name):
    """Read the ready, stopped candidate for the currently staged build."""
    batch.require_batch_parent()
    if not isinstance(name, str) or not CANDIDATE_NAME.fullmatch(name):
        raise ValueError("Expected an owned candidate VM name")
    entry = _manifest(_journal_dir(host) / f"{name}.json")
    stage = _stage_identity(host)
    if (not entry["ready"] or any(entry.get(key) != value for key, value in stage.items())
            or not _hex_field(entry, "app_cdhash", 40) or not _hex_field(entry, "worker_sha256", 64)
            or not (entry.get("fixture_cert_sha256") is None or _hex_field(entry, "fixture_cert_sha256", 64))):
        raise RuntimeError("The prepared VM does not match the current staged candidate")
    if _local_images(host).get(name, {}).get("Running") is not False:
        raise RuntimeError("The prepared candidate VM must be stopped")
    return entry


def _app_cdhash(guest):
    guest.call("/usr/bin/codesign", "--verify", "--deep", "--strict", APP, capture_output=True, timeout=12)
    result = guest.call("/usr/bin/codesign", "-dv", "--verbose=4", APP, capture_output=True, timeout=10)
    match = re.search(r"^CDHash=([0-9a-f]{40})$", result.stderr, re.M)
    if not match:
        raise RuntimeError("The guest App has no readable code signature")
    return match[1]


def _verify_worker(guest, expected):
    fields = guest.root("/usr/bin/shasum", "-a", "256", FAULT_WORKER).stdout.split()
    if not fields or fields[0] != expected:
        raise RuntimeError("The prepared guest's privileged fault worker differs from the staged script")


def verify_prepared_image(guest, entry):
    """Read-only checks of a prepared clone that need SSH but not the console login."""
    if Path(guest.inputs).name != entry["staged"] or _app_cdhash(guest) != entry["app_cdhash"]:
        raise RuntimeError("The prepared guest has a different signed App")
    _verify_worker(guest, entry["worker_sha256"])


def verify_prepared_guest(host, guest, entry, image_checks=None):
    """Start the preinstalled App and verify its signed connection to the service.

    image_checks is the already started verify_prepared_image of this clone.
    """
    if image_checks is None:
        verify_prepared_image(guest, entry)
    else:
        image_checks.result()
    expected = entry.get("fixture_cert_sha256")
    # Without a match the clone trusts the certificate itself, as before.
    guest.fixture_trusted = expected if expected and host.fixture_trusted(guest) == expected else None
    guest.keep_awake()
    guest.graphical_call("/usr/bin/open", "-g", APP)

    def ready():
        try:
            version = guest.call(*guest.runner, "verify", capture_output=True, timeout=12).stdout.strip()
            job = guest.root("/bin/launchctl", "print", HELPER_JOB).stdout
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False
        if version != entry["version"]:
            raise RuntimeError("The prepared guest App version changed")
        return version if re.search(r"^\s+state = running$", job, re.M) else False

    return host.await_condition(35, "The prepared App and matching background service did not become ready", ready)


def _quit_and_shutdown(host, guest, process):
    state = json.loads(guest.call(guest.cli, "status", "--json", capture_output=True, timeout=10).stdout)
    if (state["connection"]["state"] != "disconnected" or state["connection"]["server"] is not None
            or state["waiting"] is not None or state["split"]["proxy_running"] is not False
            or state["egress"]["active"] is not False or state["drop_protection"]["holding"] is not False):
        raise RuntimeError("The candidate App was not idle with an empty connection profile")
    guest.call(guest.cli, "app", "quit", capture_output=True, timeout=10)
    host.await_condition(20, "The candidate App did not quit", lambda: lifecycle_cases._app_pid(guest) is None)

    # The product quit path settles network state before the image is sealed.
    # The fault worker is installed but none of its mutations are used here.
    guest.call("/bin/sh", "-c", """
        dir="$HOME/Library/Application Support/AlwaysConnect/control"
        test ! -e "$dir/control.sock" && test ! -L "$dir/control.sock" || exit 1
        for snapshot in "$dir"/alwaysconnect-run-*; do
            if test -e "$snapshot" || test -L "$snapshot"; then exit 1; fi
        done
    """, capture_output=True, timeout=8)
    host.await_condition(12, "The candidate guest has an active recovery lease",
                         lambda: lifecycle_cases._fallback_clean(guest))
    network_record = str(Path(host.FALLBACK_FILE).parents[1] / "host-network.json")
    if not lifecycle_cases._file_absent(guest, network_record):
        raise RuntimeError("The candidate guest has a pending network restoration record")
    for anchor in (host.PROTECTION_ANCHOR, PROXY_ANCHOR):
        for ruleset in ("rules", "nat"):
            if guest.root("/sbin/pfctl", "-a", anchor, "-s", ruleset).stdout.strip():
                raise RuntimeError("The candidate guest has active project firewall rules")
    try:
        guest.root("/sbin/shutdown", "-h", "now", timeout=15)
    except subprocess.CalledProcessError as error:
        if error.returncode != 255:  # SSH can close while the guest halts.
            raise
    if process.wait(timeout=90) != 0:
        raise RuntimeError("The candidate VM did not shut down cleanly")


def _slot_locks(host, beside_smoke):
    if beside_smoke:
        # Slot 1 runs smoke from the base image; it never clones the candidate.
        return batch.lock(host.WORK / "automation.slot-2.lock", wait=True), nullcontext()
    return batch.lock(host.WORK / "automation.slot-1.lock"), batch.lock(host.WORK / "automation.slot-2.lock")


def prepare_candidate(host, *, record_boot=None, beside_smoke=False):
    """Bake one candidate inside the batch worker and return its stopped VM name.

    Call under the supervisor's automation lock, before either worker slot
    starts. With beside_smoke, call on slot 2 while slot 1 runs the smoke
    group from the base image: only slot 2 is held, and the one running VM
    allowed is a test clone. No caller may clone the candidate until this
    returns (the batch worker waits for it).
    """
    batch.require_batch_parent()
    first, second = _slot_locks(host, beside_smoke)
    with first, second:
        stage = _stage_identity(host)
        directory = host.WORK / "input" / stage["staged"]
        with (directory / "AlwaysConnect.zip").open("rb") as archive:
            if hashlib.file_digest(archive, "sha256").hexdigest() != stage["archive_sha256"]:
                raise RuntimeError("The staged archive does not match its SHA-256")
        worker_sha = hashlib.sha256((directory / "scripts/vm-tests/faults.rb").read_bytes()).hexdigest()
        name = f"alwaysconnect-cand-{stage['staged'][:8]}-{uuid.uuid4().hex[:10]}"
        images = _local_images(host)
        running = [vm for vm in images.values() if vm["Running"]]
        allowed = 1 if beside_smoke else 0
        if (name in images or len(running) > allowed
                or any(not batch.TEST_CLONE.fullmatch(vm["Name"]) for vm in running)):
            raise RuntimeError("Candidate preparation requires an unused name and an idle local VM store")
        if images.get(host.BASE, {}).get("Running") is not False:
            raise RuntimeError("The stopped base image is unavailable")

        journal = _journal_dir(host)
        journal.mkdir(mode=0o700, exist_ok=True)
        path = journal / f"{name}.json"
        if path.exists() or path.is_symlink():
            raise RuntimeError("The candidate VM name already has an ownership record")
        entry = {"name": name, **stage, "ready": False}
        # Record ownership before cloning so the supervisor can reclaim an
        # interrupted bake even if the worker never reaches its finally block.
        batch.write_report(path, entry)
        try:
            with host._clone_lifecycle(host.BASE, name, keep_stopped=True, record_boot=record_boot) as (guest, _, process):
                if Path(guest.inputs).name != stage["staged"] or guest.installed_version != stage["version"]:
                    raise RuntimeError("The candidate guest installed a different staged build")
                guest.mark_phase("bake the candidate image")
                host.provision_fault_worker(guest)
                _verify_worker(guest, worker_sha)
                # Every clone of this image starts with the staged test certificate trusted.
                host.trust_fixture_certificate(guest)
                fixture_sha = host.fixture_trusted(guest)
                cdhash = _app_cdhash(guest)
                _quit_and_shutdown(host, guest, process)
                if _local_images(host).get(name, {}).get("Running") is not False:
                    raise RuntimeError("The candidate image was not confirmed stopped")
                if _stage_identity(host) != stage:
                    raise RuntimeError("The staged build changed during candidate preparation")
                batch.write_report(path, {**entry, "ready": True, "app_cdhash": cdhash, "worker_sha256": worker_sha,
                                          "fixture_cert_sha256": fixture_sha})
        except BaseException as error:
            try:
                cleanup = _cleanup(host, [path])
                if name in cleanup["remaining"]:
                    error.add_note(f"Candidate cleanup is still pending for {name}")
            except (OSError, ValueError, subprocess.SubprocessError, RuntimeError) as cleanup_error:
                error.add_note(f"Candidate cleanup failed ({type(cleanup_error).__name__})")
            raise
        return name


def cleanup_stopped_candidates(host):
    """Reclaim journal-owned stopped images while the automation lock is held.

    The parent can call this after the batch worker exited, including after
    interruption. It never starts or stops a guest and never deletes by prefix.
    """
    return _cleanup(host, sorted(_journal_dir(host).glob("*.json")))


def _cleanup(host, paths):
    result = {"removed": [], "remaining": [], "delete_failed": [], "running": []}
    if not paths:
        return result
    images = _local_images(host)
    for path in paths:
        name = path.stem
        if not CANDIDATE_NAME.fullmatch(name):
            continue
        try:
            _manifest(path)
            if name in images:
                if images[name].get("Running") is not False:
                    result["remaining"].append(name)
                    result["running"].append(name)
                    continue
                host.tart("delete", name, capture_output=True, timeout=60)
                if name in _local_images(host):
                    raise RuntimeError("The stopped candidate is still present after deletion")
                result["removed"].append(name)
            path.unlink()
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            result["remaining"].append(name)
            result["delete_failed"].append(name)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare",))
    parser.parse_args()
    import host

    # Reject a CLI outside the batch entry before touching the disk or the Tart store.
    batch.require_batch_parent()
    os.umask(0o077)
    with batch.lock(host.WORK / "automation.lock"):
        print(prepare_candidate(host), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
