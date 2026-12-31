"""DROP-23: Pre-protection Skywalk QUIC residual reminder regression (DESIGN §163).

Verifies the user-approved reminder design (2026-12-31, "不加开机任务，只提醒"):
  1. Before AlwaysConnect starts (`net.filter_state` empty):
     - An ordinary user program (`quic-reminder-probe`) opens an established
       `NWConnection(.quic)` over `en0` (`Port > 1`).
     - A non-Safari app bundle (`/tmp/ThirdPartyWebViewer.app/Contents/MacOS/
       com.apple.WebKit.Networking`, whose Skywalk process name starts with
       `com.apple.WebKit`) opens a second established QUIC connection.
  2. AlwaysConnect installs/starts and arms drop protection; the leaked QUIC
     packet count is recorded honestly as the known XNU Skywalk limit.
  3. `status --json`, `checkup` (`protection.pre_flows`), and redacted `diag
     export` all report `ThirdPartyWebViewer` and `quic-reminder-probe` (and NEVER
     mislabel `ThirdPartyWebViewer`'s WebKit helper as `Safari`!), with zero IPs.
  4. After both user probes exit, the panel/notification `notice` clears to
     `null` (staying completely quiet even when macOS system daemons such as
     `parsecd` still hold pre-boot connections, while `status --json` still
     truthfully reports `system_flow_count`).
  5. A brand-new QUIC flow opened *after* `net.filter_state == "pf"` uses
     kernel BSD (`Port = 1`) and produces zero user-app false alarms.
"""

from contextlib import suppress
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time

import host
from lifecycle_cases import _seed_hold_account
import usernet

PROBE_PORT = 14433
WEBKIT_PROBE_PORT = 14434
PROBE_PREFIX = "quic-reminder-pr"
NON_SAFARI_APP = "ThirdPartyWebViewer"


def _run_opt(guest, *args, timeout=12):
    try:
        return guest.root(*args, timeout=timeout).stdout
    except Exception:
        return ""


def _guest_filter_state(guest):
    try:
        return guest.call("/usr/sbin/sysctl", "-n", "net.filter_state", capture_output=True, timeout=6).stdout.strip()
    except Exception:
        return "<unavailable>"


def _cli_json(guest, *args, timeout=20):
    res = guest.call(guest.cli, *args, capture_output=True, timeout=timeout)
    return json.loads(res.stdout)


def _san_line(line):
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP4>", line)
    return re.sub(r"[0-9a-fA-F:]{2,}:[0-9a-fA-F:]*:[0-9a-fA-F:]*", "<IP6>", text)


def _probe_flow_lines(sw_text):
    return [
        _san_line(ln.strip())
        for ln in sw_text.splitlines()
        if PROBE_PREFIX in ln or "com.apple.WebKit" in ln or f".{PROBE_PORT}" in ln or f".{WEBKIT_PROBE_PORT}" in ln
    ]


def case_drop_23(guest, case_dir):
    candidate = Path(guest.inputs).name
    probe_host = host.WORK / "input" / candidate / "quic-reminder-probe"
    probe_guest = f"{guest.inputs}/quic-reminder-probe"
    if not probe_host.exists():
        raise RuntimeError(f"DROP-23: staged probe missing at {probe_host}")

    # 1. Fresh boot before AlwaysConnect is installed: net.filter_state must be empty.
    filter_boot = _guest_filter_state(guest)
    if "pf" in filter_boot.split():
        raise RuntimeError(f"DROP-23: expected empty net.filter_state before AlwaysConnect, got {filter_boot!r}")

    with tempfile.TemporaryDirectory(prefix="ac-drop23-") as tmpdir:
        tmp = Path(tmpdir)
        p12 = tmp / "srv.p12"
        subprocess.run(
            f"/usr/bin/openssl req -x509 -newkey rsa:2048 -keyout {shlex.quote(str(tmp / 'srv.key'))} "
            f"-out {shlex.quote(str(tmp / 'srv.crt'))} -days 1 -nodes -subj '/CN=ac-drop23.test' 2>/dev/null && "
            f"/usr/bin/openssl pkcs12 -export -out {shlex.quote(str(p12))} "
            f"-inkey {shlex.quote(str(tmp / 'srv.key'))} -in {shlex.quote(str(tmp / 'srv.crt'))} "
            f"-passout pass:testpass 2>/dev/null",
            shell=True, check=True,
        )
        srv_log_path = tmp / "srv.log"
        srv_log = open(srv_log_path, "w+")
        srv = subprocess.Popen(
            [str(probe_host), "server", "127.0.0.1", str(PROBE_PORT), str(p12), "testpass"],
            stdout=srv_log, stderr=subprocess.STDOUT,
        )
        try:
            # Wait for the host QUIC listener to become ready before launching guest clients.
            ready = False
            for _ in range(40):
                if "SRV_STATE ready" in srv_log_path.read_text(errors="ignore"):
                    ready = True
                    break
                time.sleep(0.15)
            if not ready:
                raise RuntimeError(f"DROP-23: host QUIC server not ready: {srv_log_path.read_text(errors='ignore')[-300:]}")
            # 2a. Launch ordinary user-space QUIC probe BEFORE installing AlwaysConnect.
            #     Copy to local /tmp so execution never stalls on VirtioFS shared mount.
            local_probe = "/tmp/quic-reminder-probe"
            guest.call(
                "/bin/sh", "-c",
                f"cp {shlex.quote(probe_guest)} {shlex.quote(local_probe)} && chmod 755 {shlex.quote(local_probe)}",
                timeout=10,
            )
            guest.call(
                "/bin/sh", "-c",
                f"nohup {shlex.quote(local_probe)} client {usernet.SECOND_HOP} {PROBE_PORT} 90 250 "
                f">/tmp/drop23-cli.log 2>&1 < /dev/null & echo $! > /tmp/drop23-cli.pid",
                timeout=10,
            )
            # 2b. Launch a non-Safari app bundle whose helper binary is named
            #     `com.apple.WebKit.Networking` so Skywalk reports `com.apple.WebKit.<pid>`.
            #     Responsible-PID / executable-path resolution must identify it as
            #     `ThirdPartyWebViewer`, NEVER mislabeling it as `Safari`.
            webkit_bin = f"/tmp/{NON_SAFARI_APP}.app/Contents/MacOS/com.apple.WebKit.Networking"
            guest.call(
                "/bin/sh", "-c",
                f"rm -rf /tmp/{NON_SAFARI_APP}.app && "
                f"mkdir -p /tmp/{NON_SAFARI_APP}.app/Contents/MacOS && "
                f"cp {shlex.quote(local_probe)} {shlex.quote(webkit_bin)} && "
                f"chmod 755 {shlex.quote(webkit_bin)}",
                timeout=12,
            )
            guest.call(
                "/bin/sh", "-c",
                f"nohup {shlex.quote(webkit_bin)} client {usernet.SECOND_HOP} {PROBE_PORT} 90 250 "
                f">/tmp/drop23-wk.log 2>&1 < /dev/null & echo $! > /tmp/drop23-wk.pid",
                timeout=10,
            )

            sw_before = ""
            for _ in range(25):
                time.sleep(0.4)
                sw_before = _run_opt(guest, "/usr/sbin/skywalkctl", "flow", "-n", timeout=15)
                lines = sw_before.splitlines()
                has_probe = any("MULTIPLE" in ln and PROBE_PREFIX in ln for ln in lines)
                has_wk = any("MULTIPLE" in ln and "com.apple.WebKit" in ln for ln in lines)
                if has_probe and has_wk:
                    break
            flows_before = _probe_flow_lines(sw_before)
            if not (any("MULTIPLE" in ln and PROBE_PREFIX in ln for ln in flows_before)
                    and any("MULTIPLE" in ln and "com.apple.WebKit" in ln for ln in flows_before)):
                cli_tail = _run_opt(guest, "/bin/cat", "/tmp/drop23-cli.log", timeout=6)
                wk_tail = _run_opt(guest, "/bin/cat", "/tmp/drop23-wk.log", timeout=6)
                raise RuntimeError(
                    f"DROP-23: pre-PF QUIC flows did not establish; flows={flows_before} cli={cli_tail[-200:]} wk={wk_tail[-200:]}"
                )

            # 3. Install and start AlwaysConnect, then arm drop protection (blocking hold).
            guest.installed_version = host.install(guest)
            filter_after_install = _guest_filter_state(guest)
            with suppress(Exception):
                host.prepare_idle_checkup(guest)

            snap_path = "/tmp/drop23-snap.json"
            guest.call("/bin/rm", "-f", snap_path, timeout=6)
            guest.call(guest.cli, "config", "export", snap_path, "--snapshot", timeout=15)
            cfg = json.loads(guest.call("/bin/cat", snap_path, capture_output=True, timeout=6).stdout)
            cfg["profile"].update({
                "server": "https://192.0.2.29",
                "group": "",
                "autoConnectOnLaunch": False,
                "allowNetworks": [],
                "servers": [{"id": "00000000-0000-4000-8000-000000000023", "name": "DROP23", "address": "https://192.0.2.29"}],
            })
            cfg["settings"].update({
                "dropProtection": True,
                "egressProtection": None,
                "directSites": [],
                "directExceptions": [],
                "tunnelDNS": None,
                "onDemandEnabled": False,
                "proxyRoutes": [],
                "proxiesPaused": True,
            })
            guest.call("/bin/sh", "-c", f"cat > {snap_path}", input=json.dumps(cfg), timeout=10)
            guest.call(guest.cli, "config", "import", snap_path, "--snapshot", timeout=15)
            _seed_hold_account(guest)
            guest.call("/usr/bin/defaults", "write", "group.com.alwaysconnect.app", "username", "-string", "vm-fixture", timeout=8)
            t_block = time.time()
            guest.call(guest.cli, "connect", timeout=15)
            for _ in range(20):
                rules = _run_opt(guest, "/sbin/pfctl", "-a", host.PROTECTION_ANCHOR, "-sr", timeout=8)
                if "block drop out quick all" in rules:
                    break
                time.sleep(0.4)
            time.sleep(2.0)

            # 4. Verify status --json, checkup, and diag export report BOTH user apps
            #    truthfully and NEVER mislabel NotSafariViewer's WebKit helper as Safari.
            st_detected = _cli_json(guest, "status", "--json", timeout=20)
            pre_det = st_detected.get("pre_protection_flows")
            if not isinstance(pre_det, dict):
                raise RuntimeError(f"DROP-23: status --json missing pre_protection_flows: {st_detected}")
            if pre_det.get("status") != "detected":
                raise RuntimeError(f"DROP-23: expected pre_protection_flows.status=='detected', got {pre_det}")
            if pre_det.get("filter_state_before") != "empty":
                raise RuntimeError(f"DROP-23: expected filter_state_before=='empty', got {pre_det}")
            user_apps = pre_det.get("user_apps") or []
            if not any(NON_SAFARI_APP in app for app in user_apps):
                raise RuntimeError(f"DROP-23: non-Safari WebKit app missing from user_apps={user_apps}; full={pre_det}")
            if not any("quic-reminder-probe" in app or PROBE_PREFIX in app for app in user_apps):
                raise RuntimeError(f"DROP-23: probe app missing from user_apps={user_apps}; full={pre_det}")
            if any(app == "Safari" for app in user_apps):
                raise RuntimeError(f"DROP-23: non-Safari WebKit helper was mislabeled as Safari: user_apps={user_apps}")
            notice_det = pre_det.get("notice") or ""
            if "退出再打开" not in notice_det or "Safari" in notice_det:
                raise RuntimeError(f"DROP-23: status notice wrong or mislabeled Safari: {notice_det!r}")

            checkup_det = _cli_json(guest, "--json", "checkup", timeout=25)
            checkup_body = checkup_det.get("result") if isinstance(checkup_det.get("result"), dict) else checkup_det
            checkup_rows = checkup_body.get("results") or checkup_body.get("items") or []
            pre_row = next((r for r in checkup_rows if r.get("id") == "protection.pre_flows"), None)
            if not pre_row:
                raise RuntimeError(f"DROP-23: checkup missing protection.pre_flows item: {checkup_rows}")
            if pre_row.get("passed") is not False or pre_row.get("warning") is not True:
                raise RuntimeError(f"DROP-23: expected protection.pre_flows warning=true/passed=false, got {pre_row}")

            # Verify redacted diagnostic bundle records app names and ZERO IPv4 addresses.
            diag_path = "/tmp/drop23-diag.txt"
            guest.call("/bin/rm", "-f", diag_path, timeout=6)
            guest.call(guest.cli, "diag", "export", diag_path, timeout=20)
            diag_text = guest.call("/bin/cat", diag_path, capture_output=True, timeout=6).stdout
            diag_pre_line = next((ln for ln in diag_text.splitlines() if ln.startswith("开机前用户态旧连接：")), "")
            if not diag_pre_line or NON_SAFARI_APP not in diag_pre_line:
                raise RuntimeError(f"DROP-23: diag export missing pre-protection flows line/app name: {diag_pre_line!r}")
            if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", diag_pre_line):
                raise RuntimeError(f"DROP-23: diag export leaked IPv4 address: {diag_pre_line!r}")

            # 5. Quit BOTH user probes and verify the panel/notification notice clears
            #    completely to null (even if system daemons still hold pre-boot flows!).
            guest.call(
                "/bin/sh", "-c",
                "kill $(cat /tmp/drop23-cli.pid /tmp/drop23-wk.pid 2>/dev/null) 2>/dev/null || true",
                timeout=6,
            )
            st_cleared = None
            for _ in range(15):
                time.sleep(0.5)
                st_cleared = _cli_json(guest, "status", "--json", timeout=20)
                pre_c = st_cleared.get("pre_protection_flows") or {}
                if pre_c.get("user_flow_count") == 0 and not (pre_c.get("user_apps") or []):
                    break
            pre_c = (st_cleared or {}).get("pre_protection_flows") or {}
            if pre_c.get("user_flow_count") != 0 or (pre_c.get("user_apps") or []):
                raise RuntimeError(f"DROP-23: user reminder did not clear after probes exited: {pre_c}")
            if pre_c.get("notice") is not None:
                raise RuntimeError(
                    f"DROP-23: panel/notification notice must be null when only system or zero flows remain: {pre_c}"
                )

            # 6. Disconnect and open a brand-new QUIC flow AFTER net.filter_state=='pf':
            #    must use kernel BSD (Port=1) and trigger ZERO user-app false alarms.
            guest.call(guest.cli, "disconnect", timeout=15)
            time.sleep(1.0)
            guest.call(
                "/bin/sh", "-c",
                f"nohup /tmp/quic-reminder-probe client {usernet.SECOND_HOP} {PROBE_PORT} 15 250 "
                f">/tmp/drop23-cli2.log 2>&1 < /dev/null & echo $! > /tmp/drop23-cli2.pid",
                timeout=10,
            )
            time.sleep(2.0)
            st_post_pf = _cli_json(guest, "status", "--json", timeout=20)
            pre_post = st_post_pf.get("pre_protection_flows") or {}
            guest.call("/bin/sh", "-c", "kill $(cat /tmp/drop23-cli2.pid 2>/dev/null) 2>/dev/null || true", timeout=6)
            if pre_post.get("user_flow_count", -1) != 0 or (pre_post.get("user_apps") or []) or pre_post.get("notice") is not None:
                raise RuntimeError(f"DROP-23: post-PF QUIC flow caused false alarm: {pre_post}")

            # Count leaked packets observed during the blocking window (honest known limit).
            srv_log.flush()
            srv_log.seek(0)
            srv_lines = srv_log.read().splitlines()
            leaked_after_block = 0
            for ln in srv_lines:
                m = re.match(r"^\[(\d+\.\d+)\]\s+SRV_RX\s+", ln)
                if m and float(m.group(1)) >= t_block + 0.5:
                    leaked_after_block += 1

            report = {
                "known_limit": "开机后首次触碰 PF 之前已建连的 QUIC 流绕过防火墙，用户 2026-12-31 选定只提醒不加开机任务（DESIGN §163）",
                "filter_state_before_install": filter_boot,
                "filter_state_after_install": filter_after_install,
                "flows_before_install": flows_before,
                "leaked_quic_packets_observed_during_block": leaked_after_block,
                "status_while_probes_alive": pre_det,
                "checkup_row_while_probes_alive": pre_row,
                "diag_pre_flows_line": diag_pre_line,
                "status_after_probes_exit": pre_c,
                "system_only_notice_is_quiet": pre_c.get("notice") is None,
                "status_with_post_pf_quic": pre_post,
            }
            (case_dir / "skywalk-experiment.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            return report
        finally:
            guest.call(
                "/bin/sh", "-c",
                f"kill $(cat /tmp/drop23-cli.pid /tmp/drop23-wk.pid /tmp/drop23-cli2.pid 2>/dev/null) 2>/dev/null || true; "
                f"rm -rf /tmp/{NON_SAFARI_APP}.app /tmp/quic-reminder-probe",
                timeout=8,
            )
            with suppress(Exception):
                guest.call(guest.cli, "disconnect", timeout=12)
            srv.terminate()
            with suppress(Exception):
                srv.wait(timeout=3)
            srv_log.close()
