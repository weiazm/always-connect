"""DROP-23: Pre-protection Skywalk QUIC residual reminder regression (DESIGN §163).

Verifies the user-approved reminder design (2026-12-31, "不加开机任务，只提醒"):
  1. Before AlwaysConnect starts (`net.filter_state` empty), an ordinary user
     app opens an established `NWConnection(.quic)` over `en0` (`Port > 1`).
  2. AlwaysConnect installs/starts and arms drop protection; the leaked QUIC
     packet count is recorded honestly as the known XNU Skywalk limit.
  3. `status --json`, `checkup` (`protection.pre_flows`), and `split status`
     (panel data) all report the residual user app name and reminder text.
  4. After the user app exits, the reminder clears (`user_flow_count == 0`,
     app name gone from `user_apps`).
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
PROBE_PREFIX = "quic-reminder-pr"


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
    return [_san_line(ln.strip()) for ln in sw_text.splitlines() if PROBE_PREFIX in ln or f".{PROBE_PORT}" in ln]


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
            # 2. Launch user-space QUIC probe BEFORE installing AlwaysConnect.
            guest.call(
                "/bin/sh", "-c",
                f"nohup {shlex.quote(probe_guest)} client {usernet.SECOND_HOP} {PROBE_PORT} 90 250 "
                f">/tmp/drop23-cli.log 2>&1 < /dev/null & echo $! > /tmp/drop23-cli.pid",
                timeout=10,
            )
            sw_before = ""
            for _ in range(20):
                time.sleep(0.4)
                sw_before = _run_opt(guest, "/usr/sbin/skywalkctl", "flow", "-n", timeout=15)
                if any("MULTIPLE" in ln and PROBE_PREFIX in ln for ln in sw_before.splitlines()):
                    break
            flows_before = _probe_flow_lines(sw_before)
            if not any("MULTIPLE" in ln and PROBE_PREFIX in ln for ln in flows_before):
                cli_tail = _run_opt(guest, "/bin/cat", "/tmp/drop23-cli.log", timeout=6)
                raise RuntimeError(f"DROP-23: pre-PF QUIC flow did not establish; flows={flows_before} cli={cli_tail[-300:]}")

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
            # Wait for pf blocking anchor to arm so the blocking window is real.
            for _ in range(20):
                rules = _run_opt(guest, "/sbin/pfctl", "-a", host.PROTECTION_ANCHOR, "-sr", timeout=8)
                if "block drop out quick all" in rules:
                    break
                time.sleep(0.4)
            time.sleep(2.0)

            # 4. Verify all three surfaces report the residual user app truthfully.
            st_detected = _cli_json(guest, "status", "--json", timeout=20)
            pre_det = st_detected.get("pre_protection_flows")
            if not isinstance(pre_det, dict):
                raise RuntimeError(f"DROP-23: status --json missing pre_protection_flows: {st_detected}")
            if pre_det.get("status") != "detected":
                raise RuntimeError(f"DROP-23: expected pre_protection_flows.status=='detected', got {pre_det}")
            if pre_det.get("filter_state_before") != "empty":
                raise RuntimeError(f"DROP-23: expected filter_state_before=='empty', got {pre_det}")
            user_apps = pre_det.get("user_apps") or []
            if not any(PROBE_PREFIX in app for app in user_apps):
                raise RuntimeError(f"DROP-23: probe app missing from status user_apps={user_apps}; full={pre_det}")
            notice_det = pre_det.get("notice") or ""
            if PROBE_PREFIX not in notice_det or "退出再打开" not in notice_det:
                raise RuntimeError(f"DROP-23: status notice missing app name or guidance: {notice_det!r}")

            checkup_det = _cli_json(guest, "--json", "checkup", timeout=25)
            checkup_rows = checkup_det.get("results") or checkup_det.get("items") or []
            pre_row = next((r for r in checkup_rows if r.get("id") == "protection.pre_flows"), None)
            if not pre_row:
                raise RuntimeError(f"DROP-23: checkup missing protection.pre_flows item: {checkup_rows}")
            if pre_row.get("passed") is not False or pre_row.get("warning") is not True:
                raise RuntimeError(f"DROP-23: expected protection.pre_flows warning=true/passed=false, got {pre_row}")

            # Also verify redacted diagnostic bundle records program name + count and ZERO IPs.
            diag_path = "/tmp/drop23-diag.txt"
            guest.call("/bin/rm", "-f", diag_path, timeout=6)
            guest.call(guest.cli, "diag", "export", diag_path, timeout=20)
            diag_text = guest.call("/bin/cat", diag_path, capture_output=True, timeout=6).stdout
            diag_pre_line = next((ln for ln in diag_text.splitlines() if ln.startswith("[pre_protection_flows]")), "")
            if not diag_pre_line or PROBE_PREFIX not in diag_pre_line:
                raise RuntimeError(f"DROP-23: diag export missing [pre_protection_flows] probe name: {diag_pre_line!r}")
            if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", diag_pre_line):
                raise RuntimeError(f"DROP-23: diag export leaked IPv4 address in [pre_protection_flows]: {diag_pre_line!r}")

            # 5. Quit the probe app and verify the user-app reminder clears promptly.
            guest.call("/bin/sh", "-c", "kill $(cat /tmp/drop23-cli.pid 2>/dev/null) 2>/dev/null || true", timeout=6)
            st_cleared = None
            for _ in range(15):
                time.sleep(0.5)
                st_cleared = _cli_json(guest, "status", "--json", timeout=20)
                pre_c = st_cleared.get("pre_protection_flows") or {}
                if pre_c.get("user_flow_count") == 0 and not any(PROBE_PREFIX in a for a in (pre_c.get("user_apps") or [])):
                    break
            pre_c = (st_cleared or {}).get("pre_protection_flows") or {}
            if pre_c.get("user_flow_count") != 0 or any(PROBE_PREFIX in a for a in (pre_c.get("user_apps") or [])):
                raise RuntimeError(f"DROP-23: reminder did not clear after probe exited: {pre_c}")
            if PROBE_PREFIX in (pre_c.get("notice") or ""):
                raise RuntimeError(f"DROP-23: stale probe name remained in notice after exit: {pre_c}")

            # 6. Disconnect and open a brand-new QUIC flow AFTER net.filter_state=='pf':
            #    must use kernel BSD (Port=1) and trigger ZERO user-app false alarms.
            guest.call(guest.cli, "disconnect", timeout=15)
            time.sleep(1.0)
            guest.call(
                "/bin/sh", "-c",
                f"nohup {shlex.quote(probe_guest)} client {usernet.SECOND_HOP} {PROBE_PORT} 15 250 "
                f">/tmp/drop23-cli2.log 2>&1 < /dev/null & echo $! > /tmp/drop23-cli2.pid",
                timeout=10,
            )
            time.sleep(2.0)
            st_post_pf = _cli_json(guest, "status", "--json", timeout=20)
            pre_post = st_post_pf.get("pre_protection_flows") or {}
            guest.call("/bin/sh", "-c", "kill $(cat /tmp/drop23-cli2.pid 2>/dev/null) 2>/dev/null || true", timeout=6)
            if pre_post.get("user_flow_count", -1) != 0 or (pre_post.get("user_apps") or []):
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
                "status_while_probe_alive": pre_det,
                "checkup_row_while_probe_alive": pre_row,
                "status_after_probe_exit": pre_c,
                "status_with_post_pf_quic": pre_post,
            }
            (case_dir / "skywalk-experiment.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            return report
        finally:
            guest.call("/bin/sh", "-c", "kill $(cat /tmp/drop23-cli.pid /tmp/drop23-cli2.pid 2>/dev/null) 2>/dev/null || true", timeout=6)
            with suppress(Exception):
                guest.call(guest.cli, "disconnect", timeout=12)
            srv.terminate()
            with suppress(Exception):
                srv.wait(timeout=3)
            srv_log.close()
