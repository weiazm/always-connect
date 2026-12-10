"""Security assertions against disposable guests and the genuine signed App."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
import json
from pathlib import Path
import re
import secrets
import subprocess

from lifecycle_cases import (GuestCaseFailure, _await_file, _guest_result, _host, _observe_detached_case,
                             _open_panel, _require)


APP_BINARY = "/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect"
HELPER = "/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper"
PROXY_ROUTE = "02E935D0-AEEE-4915-A62C-D39C76132637"
PROXY_USER = "vm-redaction-fixture-user"
PROXY_PASSWORD = "vm-redaction-fixture-proxy-password"
OPENCONNECT_LIB = "/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/lib"


def case_own_02(guest, output):
    return _guest_step("OWN-02", "isolated gateway setup or console observation", _own_component_case, guest, output)


def _own_component_case(guest, output):
    host = _host()
    case_id = "OWN-02"
    # Exercise the installed verifier with an empty data fixture. The signed
    # application and its executable dependencies stay intact.
    with host.own_tunnel_fixture(guest, output, case_id):
        marker = _guest_step(case_id, "create inert signature fixture", guest.root,
                             "/usr/bin/mktemp", f"{OPENCONNECT_LIB}/vm-signature-check.XXXXXXXX").stdout.strip()
        _require(re.fullmatch(rf"{re.escape(OPENCONNECT_LIB)}/vm-signature-check\.[A-Za-z0-9]{{8}}", marker),
                 "Unexpected guest signature fixture path")
        try:
            metadata = guest.root("/usr/bin/stat", "-f", "%u %Lp %z", marker).stdout.strip()
            _require(metadata == "0 600 0", "The signature fixture was not an empty, non-executable root file")
            done = output / "exit-code"
            with _observe_detached_case(guest, output, case_id):
                host.wait_for_guest_case(guest, case_id, done, ready=output / "component-rejected", timeout=75)
                _await_file(output, "component-rejected", 1)
                read_panel = _open_panel(guest)
                try:
                    host.await_condition(8, "The guest panel did not display the reinstall instruction",
                                         lambda: "请重新安装后台服务" in "".join(
                                             row["text"].replace(" ", "") for row in read_panel()))
                    shown = True
                except RuntimeError:
                    shown = False
                    connection, secret = guest.console()
                    with connection:
                        connection.settimeout(4)
                        (output / "component-panel.png").write_bytes(host.Console(connection, secret).screenshot())
                (output / "rejection-observed").touch()
                _await_file(output, "direct-network", 20)
                guest.approve_app_authorization("helper", "install")
                guest.root("/bin/test", "!", "-e", marker)
                (output / "component-reinstalled").touch()
                host.wait_for_guest_case(guest, case_id, done, timeout=110)
                evidence = {**_guest_result(output, 1), "reinstall_message_visible": shown,
                            "inert_fixture_removed_by_installer": True}
                if not shown:
                    raise GuestCaseFailure(case_id, {"status": "fail", "observed": evidence,
                                                    "notes": "The guest panel did not display the reinstall instruction"})
                return evidence
        finally:
            with suppress(subprocess.SubprocessError):
                guest.root("/bin/rm", "-f", marker)


def _guest_step(case_id, stage, command, *args, **kwargs):
    try:
        return command(*args, **kwargs)
    except subprocess.SubprocessError as error:
        evidence = {"stage": stage, "error_type": type(error).__name__}
        if isinstance(error, subprocess.CalledProcessError):
            evidence["exit"] = error.returncode
        raise GuestCaseFailure(case_id, {"status": "blocked", "observed": evidence,
                                         "notes": f"Guest command did not complete during {stage}"}) from error


@contextmanager
def _standard_account_client(guest):
    # The private candidate installation can have a vmtest-only bundle
    # mode. Copy its signed CLI to a readable, root-owned guest directory so
    # the invocation reaches the runtime permission checks.
    case = "SEC-03"
    staging = _guest_step(case, "stage signed CLI", guest.root, "/usr/bin/mktemp", "-d",
                          "/private/tmp/alwaysconnect-peer.XXXXXXXX").stdout.strip()
    _require(re.fullmatch(r"/private/tmp/alwaysconnect-peer\.[A-Za-z0-9]{8}", staging),
             "Guest private temporary directory was not created")
    app = f"{staging}/AlwaysConnect.app"
    try:
        guest.root("/usr/bin/ditto", "/Applications/AlwaysConnect.app", app, timeout=25)
        guest.root("/bin/chmod", "-R", "go+rX", staging)
        guest.root("/usr/bin/codesign", "--verify", "--strict", "--deep", app)
        yield f"{app}/Contents/MacOS/AlwaysConnect"
    finally:
        guest.root("/bin/rm", "-rf", staging)



def case_sec_03(guest, _output):
    user = "actest2"
    primary = json.loads(guest.call(guest.cli, "--json", "status", capture_output=True, timeout=8).stdout)
    directory = "/Users/vmtest/Library/Application Support/AlwaysConnect/control"
    _guest_step("SEC-03", "primary control socket", guest.call,
                "/bin/test", "-S", f"{directory}/control.sock", timeout=8)
    _guest_step("SEC-03", "add standard account", guest.root,
                "/usr/sbin/sysadminctl", "-addUser", user, "-fullName", "VM secondary test account",
                "-password", secrets.token_hex(20), timeout=30)
    try:
        uid = int(_guest_step("SEC-03", "lookup standard account", guest.root,
                              "/usr/bin/id", "-u", user).stdout.strip())
        groups = _guest_step("SEC-03", "read standard account groups", guest.root,
                             "/usr/bin/id", "-Gn", user).stdout.split()
        _require(uid > 500 and "admin" not in groups, "Expected a distinct standard account")
        as_second = ("/usr/bin/sudo", "-H", "-u", user)

        def denied(*args):
            try:
                guest.root(*as_second, *args, timeout=8)
            except subprocess.CalledProcessError as error:
                return error
            raise RuntimeError("The second account was allowed a protected operation")

        with _standard_account_client(guest) as client:
            status = denied(client, "ctl", "--json", "status")
        try:
            reply = json.loads(status.stdout)
        except ValueError as error:
            raise GuestCaseFailure("SEC-03", {"status": "blocked", "observed": {"exit": status.returncode},
                                             "notes": "The secondary account did not receive a JSON status response"}) from error
        _require((status.returncode, reply.get("error", {}).get("code")) in {(3, "unavailable"), (4, "rejected")}
                 and "result" not in reply, "The second account received a status response")
        listing = denied("/bin/ls", "-a", directory)
        _require(listing.returncode == 1 and "permission denied" in listing.stderr.lower(),
                 "The control directory did not return a filesystem permission denial")
        connect = denied("/usr/bin/ruby", "-rsocket", "-e", """
begin
  UNIXSocket.open(ARGV.fetch(0), &:close)
rescue Errno::EACCES, Errno::EPERM
  exit 23
end
""", f"{directory}/control.sock")
        _require(connect.returncode == 23, "The peer socket was not denied by the filesystem")
        after = json.loads(guest.call(guest.cli, "--json", "status", capture_output=True, timeout=8).stdout)
        _require(primary["connection"]["state"] == after["connection"]["state"],
                 "The primary account could no longer read its original connection state")
        return {"standard_account": True, "status_denied": True, "socket_denied": True,
                "primary_state_readable": True}
    finally:
        _guest_step("SEC-03", "delete standard account", guest.root,
                    "/usr/sbin/sysadminctl", "-deleteUser", user, timeout=45)


_SCRIPT_OBSERVER = r'''
require 'json'
require 'open3'
ready, done, pin = ARGV
abort unless pin.match?(/\A[a-f0-9]{40}\z/)
requirement = %Q{identifier "com.alwaysconnect.app" and certificate leaf = H"#{pin}"}
seen = {}
verified_stages = {}
observed_scripts = {}
deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 280
File.write(ready, '{}')
until File.exist?(done) || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
  listing, result = Open3.capture2('/bin/ps', '-axww', '-o', 'uid=,command=')
  abort unless result.success?
  listing.each_line do |line|
    match = line.match(%r{^\s*0\s+(?:/bin/bash\s+)?(/[^\s]*?/Contents/Resources/(dev-helper|reset-network|uninstall)\.sh)(?:\s|$)})
    next unless match
    script, kind = match.captures
    # The bootstrap command line may refer to the source App, but only
    # the interpreter of the real script has a script path as its argument.
    stage = script[%r{\A/private/tmp/alwaysconnect-root\.[A-Za-z0-9]{8}(?=/AlwaysConnect\.app/)}]
    unless stage
      seen['unexpected_script_path'] = true
      next
    end
    action = kind == 'dev-helper' ? 'install' : kind
    observed_scripts[action] = true
    begin
      dir = File.lstat(stage)
      resource = File.lstat(script)
      next unless dir.directory? && dir.uid.zero? && (dir.mode & 0o777) == 0o700 &&
                  resource.file? && resource.uid.zero? && (resource.mode & 0o022).zero?
      verified_stages[stage] ||= system('/usr/bin/codesign', '--verify', '--strict', '--deep', "-R=#{requirement}",
                                        "#{stage}/AlwaysConnect.app", out: File::NULL, err: File::NULL)
      seen[action] = true if verified_stages[stage]
    rescue Errno::ENOENT
      # The script exited between ps and stat. Wait for another observation.
    end
  end
  sleep 0.04
end
puts JSON.generate(verified: seen, observed_scripts: observed_scripts.keys.sort)
'''


def case_sec_05(guest, output):
    host = _host()
    marker = f"{host.OUTPUT}/SEC-05"
    pin = (host.WORK / "input" / Path(guest.inputs).name / "app-signer").read_text().strip()
    _require(re.fullmatch(r"[a-f0-9]{40}", pin), "The candidate signer could not be read")
    _require(host.case_svc_04(guest, output)["installed_cdhash_matches_receipt"],
             "Initial helper signature did not match its recorded CDHash")
    with ThreadPoolExecutor(max_workers=1) as executor:
        sampler = executor.submit(guest.root, "/usr/bin/ruby", "-e", _SCRIPT_OBSERVER,
                                  f"{marker}/sampling", f"{marker}/stop-sampling", pin, timeout=290)
        try:
            _await_file(output, "sampling", 12)
            guest.approve_app_authorization("recover")
            guest.approve_app_authorization("helper", "install")
            secure = host.case_svc_04(guest, output)
            guest.root("/usr/bin/codesign", "--verify", "--strict", HELPER)
            host.case_uni_01(guest, output)
        finally:
            (output / "stop-sampling").touch()
        evidence = json.loads(sampler.result(timeout=12).stdout)
    if evidence["verified"] != {"reset-network": True, "install": True, "uninstall": True}:
        raise GuestCaseFailure("SEC-05", {
            "status": "fail", "observed": evidence,
            "notes": "Root process sampling did not confirm every script used a verified private copy",
        })
    return {**secure, "private_scripts_observed": sorted(evidence["verified"])}


def case_sec_06(guest, output):
    host = _host()
    guest.call(*guest.runner, "reopen-ui", timeout=55)
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, "SEC-06"):
        host.launch_detached(guest, "case", "SEC-06/result.json", "SEC-06", graphical=True)
        host.wait_for_guest_case(guest, "SEC-06", output / "exit-code")
        evidence = _guest_result(output, 1)

        sources = {
            "app": "/Users/vmtest/Library/Logs/AlwaysConnect/app.log",
            "relay": "/Users/vmtest/Library/Logs/AlwaysConnect/relay.log",
            "service": "/Library/Logs/AlwaysConnect/helper.log",
        }
        canaries = (host.CSTP_FIXTURE_PASSWORD, PROXY_USER, PROXY_PASSWORD)
        for label, path in sources.items():
            contents = guest.root("/bin/cat", path, timeout=8).stdout
            _require(bool(contents.strip()), f"The {label} log source was empty")
            _require(not any(secret in contents for secret in canaries),
                     f"The {label} log exposed a fixture credential")
        system = guest.root("/usr/bin/log", "show", "--style", "compact", "--last", "10m",
                            "--predicate", 'process == "AlwaysConnect" OR process == "com.alwaysconnect.app.helper"',
                            timeout=25).stdout
        _require(not any(secret in system for secret in canaries), "The unified log exposed a fixture credential")
    return {**evidence, "raw_log_sources_scanned": [*sources, "unified"], "plaintext_hits": 0}
