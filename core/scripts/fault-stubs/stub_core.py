#!/usr/bin/env python3
"""Unified controllable command stub engine + stateful fake IPv4 route table.

Shared across AlwaysConnect test batches (spec/test-coverage.md §四.1, DESIGN §145).
Invoked via thin per-tool wrappers inside an isolated ALWAYSCONNECT_TEST_ROOT:
  pfctl, route, netstat, scutil, ifconfig, openconnect, managed-proxy, route-helper

Every invocation:
  1. Acquires a lock, assigns a monotonic global `seq` and per-tool `tool_seq`,
     and appends a structured JSONL record to `<root>/stub-trace.jsonl`.
  2. Evaluates `<root>/fault-rules.json` for matching fault injections:
       - slow:         record entry in `stub-entered.log`, sleep `delay_sec`, then run
       - fail:         do not mutate state, print `stderr`, exit `exit_code` (default 1)
       - hang:         record entry in `stub-entered.log`, sleep `delay_sec` (default 30)
       - fake_success: print valid success stdout and exit 0 WITHOUT mutating fake state
       - kill_before:  SIGKILL target helper PID before executing the command
       - kill_after:   execute command and flush state, then SIGKILL target helper PID
  3. Runs the stateful fake backend (PF, IPv4 route table, scutil, ifconfig,
     openconnect, managed-proxy, or route-helper).
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _now_ms() -> int:
    return int(time.time() * 1000)


class FileLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a+")
        fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fh is not None:
            try:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            finally:
                self._fh.close()
                self._fh = None


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _append_line(path: Path, line: str) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()


def classify_op(tool: str, args: list[str], stdin_text: str = "") -> str:
    joined = " ".join(args)
    if tool == "pfctl":
        if joined == "-E":
            return "enable"
        if args and args[0] == "-X":
            return "release_token"
        if " -f " in f" {joined} ":
            return "load"
        if "-F rules" in joined:
            return "flush_rules"
        if "-F Tables" in joined:
            return "flush_tables"
        if "-F all" in joined:
            return "flush_all"
        if "-T add" in joined:
            return "table_add"
        if "-T delete" in joined:
            return "table_delete"
        if "-T flush" in joined:
            return "table_flush"
        if "-T show" in joined:
            return "table_show"
        if joined == "-s info":
            return "query_info"
        if joined == "-s rules":
            return "query_rules"
        if "-s rules" in joined:
            return "query_anchor"
        if "-s states" in joined:
            return "query_states"
        return "other"
    if tool == "route":
        for verb in ("add", "change", "delete", "get"):
            if verb in args:
                return verb
        return "other"
    if tool == "netstat":
        return "read_routes" if "-r" in args or "-rn" in args else "other"
    if tool == "scutil":
        if "--dns" in args:
            return "dns_read"
        if "remove " in stdin_text:
            return "remove"
        if "set " in stdin_text:
            return "set"
        return "script"
    if tool == "ifconfig":
        if "destroy" in args:
            return "destroy"
        if "down" in args:
            return "down"
        if "inet" in args:
            return "config_inet"
        return "query"
    if tool == "openconnect":
        return "spawn"
    if tool == "managed-proxy":
        return "spawn"
    if tool == "route-helper":
        if len(args) >= 2 and args[0] == "routes":
            return f"routes_{args[1]}"
        return "other"
    if tool == "launchctl":
        return args[0] if args else "other"
    if tool == "ipconfig":
        return args[0] if args else "other"
    if tool in ("dscacheutil", "killall", "pkill", "pgrep", "curl", "osascript", "plutil"):
        return args[0].lstrip("-") if args else "run"
    return "other"


def _record_and_match_fault(
    root: Path, tool: str, op: str, args: list[str]
) -> tuple[int, int, dict[str, Any] | None]:
    lock_path = root / "stub-core.lock"
    seq_path = root / "stub-seq.json"
    fired_path = root / "fault-fired.json"
    rules_path = root / "fault-rules.json"
    trace_path = root / "stub-trace.jsonl"

    with FileLock(lock_path):
        counters = _read_json(seq_path, {"global": 0, "tools": {}})
        seq = int(counters.get("global", 0)) + 1
        tools_map = dict(counters.get("tools", {}))
        tool_seq = int(tools_map.get(tool, 0)) + 1
        tools_map[tool] = tool_seq
        _write_json(seq_path, {"global": seq, "tools": tools_map})

        matched: dict[str, Any] | None = None
        rules = _read_json(rules_path, [])
        fired = set(_read_json(fired_path, []))
        joined = " ".join(args)
        for idx, rule in enumerate(rules):
            rule_id = str(rule.get("id", f"rule-{idx}"))
            if rule.get("once", True) and rule_id in fired:
                continue
            if "seq" in rule and int(rule["seq"]) != seq:
                continue
            if "tool" in rule and rule["tool"] != tool:
                continue
            if "tool_seq" in rule and int(rule["tool_seq"]) != tool_seq:
                continue
            if "op" in rule and rule["op"] != op:
                continue
            if "args_regex" in rule and not re.search(rule["args_regex"], joined):
                continue
            matched = dict(rule)
            matched["_matched_id"] = rule_id
            if rule.get("once", True):
                fired.add(rule_id)
                _write_json(fired_path, sorted(fired))
            break

        rec = {
            "seq": seq,
            "tool": tool,
            "tool_seq": tool_seq,
            "op": op,
            "args": args,
            "ts_ms": _now_ms(),
            "fault": matched.get("mode") if matched else None,
        }
        _append_line(trace_path, json.dumps(rec, ensure_ascii=False))
        return seq, tool_seq, matched


def _kill_target_helper(root: Path, rule: dict[str, Any]) -> None:
    pid_val = rule.get("target_pid") or os.environ.get("ALWAYSCONNECT_HELPER_PID")
    if not pid_val:
        pid_file = root / "helper.pid"
        if pid_file.is_file():
            pid_val = pid_file.read_text(encoding="utf-8").strip()
    if not pid_val:
        return
    try:
        pid = int(pid_val)
    except ValueError:
        return
    if pid <= 1 or pid == os.getpid():
        return
    sig_name = str(rule.get("signal", "SIGKILL")).upper()
    sig = getattr(signal, sig_name, signal.SIGKILL)
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass


def _mark_entered(root: Path, tool: str, op: str, seq: int, mode: str) -> None:
    _append_line(root / "stub-entered.log", f"{seq} {tool} {op} {mode}")


# ---------------------------------------------------------------------------
# Fake PF backend (100% compatible with fake-pfctl.sh + timeline & table)
# ---------------------------------------------------------------------------

def _handle_pfctl(root: Path, args: list[str], stdin_text: str, fake_success: bool) -> int:
    _append_line(root / "pfctl.log", " ".join(args))
    norm = list(args)
    if len(norm) >= 4 and norm[0] == "-a" and norm[2] == "-o" and norm[3] == "none":
        norm = [norm[0], norm[1]] + norm[4:]

    lock_path = root / "pf-state.lock"
    state_path = root / "pf-state.json"
    rules_file = root / "current.rules"
    rules_log = root / "pf-rules.log"
    timeline_path = root / "pf-timeline.jsonl"

    def default_pf() -> dict[str, Any]:
        return {"enabled": True, "next_token": 0, "tokens": [], "direct_table": []}

    with FileLock(lock_path):
        st = _read_json(state_path, default_pf())
        joined = " ".join(norm)
        if len(norm) >= 4 and norm[2] == "-f":
            if norm[3] != "-":
                return 1
            if not fake_success:
                rules_file.write_text(stdin_text, encoding="utf-8")
                with open(rules_log, "a", encoding="utf-8") as fh:
                    fh.write("=== load\n")
                    fh.write(stdin_text)
                    if stdin_text and not stdin_text.endswith("\n"):
                        fh.write("\n")
                has_block = "block drop out quick all" in stdin_text
                _append_line(
                    timeline_path,
                    json.dumps({"ts_ms": _now_ms(), "op": "load", "blocking": has_block, "bytes": len(stdin_text)}),
                )
            return 0

        if joined == "-E":
            next_tok = int(st.get("next_token", 0)) + 1
            tok = f"1000{next_tok}"
            if not fake_success:
                st["next_token"] = next_tok
                st["enabled"] = True
                st.setdefault("tokens", []).append(tok)
                (root / "token").write_text(f"{next_tok}\n", encoding="utf-8")
                _write_json(state_path, st)
            sys.stderr.write(f"Token : {tok}\n")
            sys.stderr.flush()
            return 0

        if len(norm) == 2 and norm[0] == "-X":
            tok = norm[1]
            if not fake_success:
                toks = st.setdefault("tokens", [])
                if tok in toks:
                    toks.remove(tok)
                _write_json(state_path, st)
            return 0

        if joined == "-s info":
            status = "Enabled" if st.get("enabled", True) else "Disabled"
            sys.stdout.write(f"Status: {status}\n")
            return 0

        if joined == "-s rules":
            sys.stdout.write('anchor "com.apple/300.AlwaysConnect" all\n')
            return 0

        if joined == "-a com.apple/300.AlwaysConnect -s rules":
            if rules_file.is_file():
                sys.stdout.write(rules_file.read_text(encoding="utf-8"))
            return 0

        if joined == "-a com.apple/300.AlwaysConnect -F rules":
            if not fake_success:
                rules_file.write_text("", encoding="utf-8")
                _append_line(timeline_path, json.dumps({"ts_ms": _now_ms(), "op": "flush_rules", "blocking": False}))
            return 0

        if joined in ("-a com.apple/300.AlwaysConnect -F Tables", "-a com.apple/300.AlwaysConnect -F all"):
            if not fake_success:
                st["direct_table"] = []
                if joined.endswith("-F all"):
                    rules_file.write_text("", encoding="utf-8")
                    _append_line(timeline_path, json.dumps({"ts_ms": _now_ms(), "op": "flush_all", "blocking": False}))
                _write_json(state_path, st)
            return 0

        if len(norm) >= 6 and norm[0] == "-a" and norm[2] == "-t" and norm[4] == "-T":
            action = norm[5]
            items = norm[6:]
            table = list(st.get("direct_table", []))
            if action == "add":
                if not fake_success:
                    for item in items:
                        if item not in table:
                            table.append(item)
                    st["direct_table"] = table
                    _write_json(state_path, st)
            elif action == "delete":
                if not fake_success:
                    st["direct_table"] = [x for x in table if x not in items]
                    _write_json(state_path, st)
            elif action == "flush":
                if not fake_success:
                    st["direct_table"] = []
                    _write_json(state_path, st)
            elif action == "show":
                for item in table:
                    sys.stdout.write(f"   {item}\n")
            return 0

        return 0


# ---------------------------------------------------------------------------
# Stateful Fake IPv4 Route Table (`route` + `netstat`)
# ---------------------------------------------------------------------------

def default_route_table() -> dict[str, Any]:
    return {
        "routes": [
            {"dst": "default", "gateway": "192.0.2.1", "flags": "UGScg", "netif": "en0"},
            {"dst": "192.0.2/24", "gateway": "link#4", "flags": "UCS", "netif": "en0"},
            {"dst": "127.0.0.1", "gateway": "127.0.0.1", "flags": "UH", "netif": "lo0"},
        ],
        "interfaces": {
            "en0": {"network": "192.0.2.0/24", "ip": "192.0.2.10", "link": "link#4"},
            "lo0": {"network": "127.0.0.0/8", "ip": "127.0.0.1", "link": "link#1"},
        },
    }


def _canonical_dst(kind: str, dst: str) -> str:
    if dst == "default":
        return "default"
    if kind == "host":
        return str(ipaddress.IPv4Address(dst))
    if "/" in dst:
        net = ipaddress.IPv4Network(dst, strict=False)
        if net.prefixlen == 0:
            return "default"
        if net.prefixlen == 32:
            return str(net.network_address)
        return f"{net.network_address}/{net.prefixlen}"
    return str(ipaddress.IPv4Address(dst))


def _parse_dst_net(dst: str) -> ipaddress.IPv4Network:
    if dst == "default":
        return ipaddress.IPv4Network("0.0.0.0/0")
    if "/" in dst:
        ip_part, mask = dst.split("/", 1)
        octets = ip_part.split(".")
        while len(octets) < 4:
            octets.append("0")
        return ipaddress.IPv4Network(f"{'.'.join(octets)}/{mask}", strict=False)
    return ipaddress.IPv4Network(f"{dst}/32", strict=False)


def _infer_netif(table: dict[str, Any], gw: str) -> str:
    try:
        gw_ip = ipaddress.IPv4Address(gw)
    except ValueError:
        return gw
    for name, info in table.get("interfaces", {}).items():
        net_str = info.get("network")
        if net_str:
            try:
                if gw_ip in ipaddress.IPv4Network(net_str, strict=False):
                    return name
            except ValueError:
                pass
    for r in table.get("routes", []):
        if r.get("dst") == "default":
            return str(r.get("netif", "en0"))
    return "en0"


def _find_route_index(routes: list[dict[str, Any]], key_net: ipaddress.IPv4Network) -> int | None:
    for idx, r in enumerate(routes):
        try:
            if _parse_dst_net(r["dst"]) == key_net:
                return idx
        except ValueError:
            continue
    return None


def _handle_route(root: Path, args: list[str], fake_success: bool) -> int:
    _append_line(root / "route.log", " ".join(args))
    lock_path = root / "fake-routes.lock"
    table_path = root / "fake-routes.json"

    with FileLock(lock_path):
        table = _read_json(table_path, default_route_table())
        routes = list(table.get("routes", []))

        # Strip leading -n / -q flags.
        rest = [a for a in args if a not in ("-n", "-q")]
        if not rest:
            return 1
        verb = rest[0]
        tail = rest[1:]

        if verb == "get":
            ifscope = None
            if len(tail) >= 3 and tail[0] == "-ifscope":
                ifscope = tail[1]
                target = tail[2]
            elif tail:
                target = tail[0]
            else:
                return 1
            best = None
            best_prefix = -1
            if target == "default":
                for r in routes:
                    if r["dst"] == "default" and (ifscope is None or r["netif"] == ifscope):
                        best = r
                        break
            else:
                try:
                    t_ip = ipaddress.IPv4Address(target)
                except ValueError:
                    return 1
                for r in routes:
                    if ifscope is not None and r["netif"] != ifscope:
                        continue
                    try:
                        net = _parse_dst_net(r["dst"])
                    except ValueError:
                        continue
                    if t_ip in net and net.prefixlen > best_prefix:
                        best_prefix = net.prefixlen
                        best = r
            if best is None:
                sys.stderr.write(f"route: writing to routing socket: not in table\n")
                return 1
            sys.stdout.write(
                f"   route to: {target}\n"
                f"destination: {best['dst']}\n"
                f"    gateway: {best['gateway']}\n"
                f"  interface: {best['netif']}\n"
                f"      flags: <{best['flags']}>\n"
            )
            return 0

        if verb not in ("add", "change", "delete"):
            return 1

        # Parse kind & dest (matches direct_routes.rs::acknowledged).
        if tail and tail[0] in ("-host", "-net"):
            kind = tail[0][1:]
            if len(tail) < 2:
                return 1
            raw_dest = tail[1]
            gw_tokens = tail[2:]
        elif tail and tail[0] == "default":
            kind = "net"
            raw_dest = "default"
            gw_tokens = tail[1:]
        else:
            return 1

        try:
            canon_dst = _canonical_dst(kind, raw_dest)
            key_net = _parse_dst_net(canon_dst)
        except ValueError:
            sys.stderr.write(f"route: bad address: {raw_dest}\n")
            return 1

        idx = _find_route_index(routes, key_net)

        if verb == "delete":
            if idx is None:
                sys.stderr.write("route: writing to routing socket: not in table\n")
                return 1
            if not fake_success:
                routes.pop(idx)
                table["routes"] = routes
                _write_json(table_path, table)
            sys.stdout.write(f"delete {kind} {raw_dest}\n")
            return 0

        # add / change
        is_iface = False
        flags_extra: list[str] = []
        if len(gw_tokens) == 1:
            via = gw_tokens[0]
            netif = _infer_netif(table, via)
            gw_field = via
        elif len(gw_tokens) >= 2 and gw_tokens[0] == "-interface":
            is_iface = True
            via = gw_tokens[1]
            netif = via
            flags_extra = gw_tokens[2:]
            gw_field = f"link#{abs(hash(via)) % 80 + 10}"
        else:
            return 1

        flag_str = "U"
        if not is_iface:
            flag_str += "G"
        if kind == "host":
            flag_str += "H"
        flag_str += "S"
        if "-reject" in flags_extra:
            flag_str += "R"
        if "-proto1" in flags_extra:
            flag_str += "1"
        if "-proto2" in flags_extra:
            flag_str += "2"

        entry = {"dst": canon_dst, "gateway": gw_field, "flags": flag_str, "netif": netif}
        if verb == "add":
            if idx is not None:
                sys.stderr.write("route: writing to routing socket: File exists\n")
                return 1
            if not fake_success:
                routes.append(entry)
                table["routes"] = routes
                _write_json(table_path, table)
            sys.stdout.write(f"add {kind} {raw_dest}: gateway {via}\n")
            return 0

        # change
        if idx is None:
            sys.stderr.write("route: writing to routing socket: not in table\n")
            return 1
        if not fake_success:
            routes[idx] = entry
            table["routes"] = routes
            _write_json(table_path, table)
        sys.stdout.write(f"change {kind} {raw_dest}: gateway {via}\n")
        return 0


def _handle_netstat(root: Path, args: list[str], fake_success: bool) -> int:
    lock_path = root / "fake-routes.lock"
    table_path = root / "fake-routes.json"
    with FileLock(lock_path):
        table = _read_json(table_path, default_route_table())
    sys.stdout.write("Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n")
    if fake_success:
        return 0
    for r in table.get("routes", []):
        sys.stdout.write(f"{r['dst']:<18} {r['gateway']:<18} {r['flags']:<19} {r['netif']}\n")
    return 0


# ---------------------------------------------------------------------------
# Fake scutil backend
# ---------------------------------------------------------------------------

def _handle_scutil(root: Path, args: list[str], stdin_text: str, fake_success: bool) -> int:
    _append_line(root / "scutil.log", " ".join(args) if args else stdin_text.replace("\n", "; "))
    lock_path = root / "fake-scutil.lock"
    store_path = root / "fake-scutil.json"

    with FileLock(lock_path):
        store = _read_json(store_path, {"keys": {}})
        keys = dict(store.get("keys", {}))

        if "--dns" in args:
            sys.stdout.write("DNS configuration\n\n")
            idx = 1
            for k, val in sorted(keys.items()):
                if not k.endswith("/DNS"):
                    continue
                sys.stdout.write(f"resolver #{idx}\n")
                for ns in val.get("ServerAddresses", []):
                    sys.stdout.write(f"  nameserver[0] : {ns}\n")
                if "DomainName" in val:
                    sys.stdout.write(f"  domain : {val['DomainName']}\n")
                idx += 1
            if idx == 1:
                sys.stdout.write("resolver #1\n  nameserver[0] : 192.0.2.53\n")
            return 0

        if fake_success:
            return 0

        cur: dict[str, Any] = {}
        for raw in stdin_text.splitlines():
            line = raw.strip()
            if not line or line in ("open", "close", "quit"):
                continue
            if line.startswith("list "):
                pat = line[5:].strip()
                rx = re.compile(pat)
                idx = 0
                for k in sorted(keys.keys()):
                    if rx.search(k):
                        sys.stdout.write(f"  subKey [{idx}] = {k}\n")
                        idx += 1
            elif line.startswith("show "):
                target = line[5:].strip()
                val = keys.get(target)
                if val:
                    sys.stdout.write("<dictionary> {\n")
                    for fk, fv in val.items():
                        sys.stdout.write(f"  {fk} : {fv}\n")
                    sys.stdout.write("}\n")
            elif line == "d.init":
                cur = {}
            elif line.startswith("get "):
                target = line[4:].strip()
                cur = dict(keys.get(target, {}))
            elif line.startswith("d.add "):
                parts = line[6:].split()
                if len(parts) >= 2:
                    field = parts[0]
                    if parts[1] == "*":
                        cur[field] = parts[2:]
                    elif parts[1] == "#" and len(parts) >= 3:
                        cur[field] = parts[2]
                    else:
                        cur[field] = " ".join(parts[1:])
            elif line.startswith("set "):
                target = line[4:].strip()
                keys[target] = dict(cur)
            elif line.startswith("remove "):
                target = line[7:].strip()
                keys.pop(target, None)

        store["keys"] = keys
        _write_json(store_path, store)
        return 0


# ---------------------------------------------------------------------------
# Fake ifconfig backend
# ---------------------------------------------------------------------------

def _handle_ifconfig(root: Path, args: list[str], fake_success: bool) -> int:
    _append_line(root / "ifconfig.log", " ".join(args))
    lock_path = root / "fake-ifconfig.lock"
    store_path = root / "fake-ifconfig.json"

    with FileLock(lock_path):
        ifaces = _read_json(
            store_path,
            {"en0": {"ip": "192.0.2.10", "mtu": 1500, "up": True}, "lo0": {"ip": "127.0.0.1", "mtu": 16384, "up": True}},
        )
        if not args:
            for name, info in sorted(ifaces.items()):
                sys.stdout.write(f"{name}: flags=8051<UP,RUNNING> mtu {info.get('mtu', 1500)}\n\tinet {info.get('ip', '0.0.0.0')}\n")
            return 0
        if args == ["-l"]:
            sys.stdout.write(" ".join(sorted(ifaces.keys())) + "\n")
            return 0
        iface = args[0]
        rest = args[1:]
        if not rest:
            info = ifaces.get(iface)
            if info is None:
                sys.stderr.write(f"ifconfig: interface {iface} does not exist\n")
                return 1
            flags = "UP,POINTOPOINT,RUNNING,MULTICAST" if info.get("up", True) else "POINTOPOINT"
            sys.stdout.write(f"{iface}: flags=8051<{flags}> mtu {info.get('mtu', 1300)}\n\tinet {info.get('ip', '0.0.0.0')}\n")
            return 0
        if fake_success:
            return 0
        if "destroy" in rest:
            ifaces.pop(iface, None)
        elif "down" in rest:
            if iface in ifaces:
                ifaces[iface]["up"] = False
        elif "inet" in rest:
            idx = rest.index("inet")
            ip = rest[idx + 1] if idx + 1 < len(rest) else "10.9.0.2"
            mtu = 1300
            if "mtu" in rest:
                mi = rest.index("mtu")
                if mi + 1 < len(rest):
                    try:
                        mtu = int(rest[mi + 1])
                    except ValueError:
                        pass
            ifaces[iface] = {"ip": ip, "mtu": mtu, "up": "down" not in rest}
        _write_json(store_path, ifaces)
        return 0


# ---------------------------------------------------------------------------
# Fake route-helper backend (invoked by VpncScript in ALWAYSCONNECT_FAKE_ROUTES=1)
# ---------------------------------------------------------------------------

def _handle_route_helper(root: Path, args: list[str], fake_success: bool) -> int:
    _append_line(root / "route-helper.log", " ".join(args))
    if len(args) < 2 or args[0] != "routes":
        return 2
    action = args[1]
    route_bin = str(root / "route")
    scutil_bin = str(root / "scutil")
    # Keep route-helper's fake state separate from Rust route_owner's `support/route-ledger`
    # so `restoreLocalNetworkWithoutEngine` does not unlink our JSON ledger as a foreign boot file.
    ledger = root / "fake-route-ledger.json"
    if fake_success:
        if action in ("connect", "follow"):
            sys.stdout.write("en0 192.0.2.1\n")
        return 0

    def run_cmd(cmd: list[str], stdin_data: str | None = None) -> int:
        res = subprocess.run(cmd, input=stdin_data, text=True, capture_output=True)
        return res.returncode

    if action == "connect":
        if len(args) < 5:
            return 2
        gw, tun, ip = args[2], args[3], args[4]
        # Persist intent before mutating routes so crash-restart restore always finds it.
        _write_json(ledger, {"gateway": gw, "tunnel": tun, "ip": ip, "phys": "en0", "physgw": "192.0.2.1"})
        if run_cmd([route_bin, "-n", "add", "-host", gw, "192.0.2.1"]) != 0:
            # Already exists on reconnect: change instead.
            if run_cmd([route_bin, "-n", "change", "-host", gw, "192.0.2.1"]) != 0:
                return 1
        if run_cmd([route_bin, "-n", "change", "default", "-interface", tun]) != 0:
            return 1
        sys.stdout.write("en0 192.0.2.1\n")
        return 0

    if action == "follow":
        saved = _read_json(ledger, None)
        if saved and saved.get("gateway"):
            run_cmd([route_bin, "-n", "change", "-host", saved["gateway"], "192.0.2.1"])
        sys.stdout.write("en0 192.0.2.1\n")
        return 0

    if action == "restore":
        saved = _read_json(ledger, None)
        ok = True
        tun = (saved or {}).get("tunnel", "utun99")
        physgw = (saved or {}).get("physgw", "192.0.2.1")
        if saved:
            if run_cmd([route_bin, "-n", "change", "default", physgw]) != 0:
                ok = False
            # Read back the default route like real route_owner.rs (DESIGN §78)
            # so a `fake_success` from `route change` never unlinks the ledger
            # while default still points into the tunnel.
            rt_state = _read_json(root / "fake-routes.json", {})
            default_row = next(
                (r for r in rt_state.get("routes", []) if r.get("dst") == "default" and not r.get("ifscope")),
                None,
            )
            if not default_row or default_row.get("netif") == tun or default_row.get("gateway") != physgw:
                ok = False
            if saved.get("gateway"):
                run_cmd([route_bin, "-n", "delete", "-host", saved["gateway"]])
        sc_rc = run_cmd([scutil_bin], f"open\nremove State:/Network/Service/{tun}/IPv4\nremove State:/Network/Service/{tun}/DNS\nclose\n")
        if sc_rc != 0:
            ok = False
        if ok and ledger.exists():
            ledger.unlink()
        return 0 if ok else 1

    return 2


# ---------------------------------------------------------------------------
# Fake openconnect backend (fault-injectable drop-in for fake-openconnect.sh)
# ---------------------------------------------------------------------------

def _handle_openconnect(root: Path, args: list[str], fake_success: bool, rule: dict[str, Any] | None) -> int:
    _append_line(root / "openconnect.log", " ".join(args))
    script = ""
    group = ""
    using_cookie = 0
    for a in args:
        if a.startswith("--script="):
            script = a[len("--script=") :]
        elif a.startswith("--authgroup="):
            group = a[len("--authgroup=") :]
        elif a == "--cookie-on-stdin":
            using_cookie = 1

    cred = sys.stdin.readline().rstrip("\r\n")
    cred_log = os.environ.get("FAKE_CREDENTIAL_LOG")
    if cred_log:
        _append_line(Path(cred_log), f"{using_cookie}|{group}|{cred}")

    if fake_success:
        # Claims cookie succeeded, exits 0 without ever running connect hook.
        sys.stdout.write("Cookie: webvpn=fakecookie42; webvpncontext=x\n")
        sys.stdout.flush()
        return 0

    if rule and rule.get("mode") == "hang":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(float(rule.get("delay_sec", 30.0)))
        return 1

    fake_challenge = os.environ.get("FAKE_CHALLENGE", "")
    if fake_challenge:
        if using_cookie == "1":
            sys.stderr.write("Cookie was rejected by server; exiting.\n")
            sys.stderr.flush()
            return 2
        sys.stdout.write(
            f'> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>{cred}</password></auth></config-auth>\n'
            "Got HTTP response: HTTP/1.1 200 OK\n"
            '< <?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request" aggregate-auth-version="2">'
            '<auth id="challenge"><message id="2" param1="Open token app -&#x3E; enter 6-digit code.">%s</message>'
            '<form><input type="password" name="answer" label="Response:"></input></form></auth></config-auth>\n'
        )
        sys.stdout.flush()
        sys.stderr.write("Response:")
        sys.stderr.flush()
        ans_line = sys.stdin.readline()
        if not ans_line:
            sys.stderr.write("\nfgets (stdin): Inappropriate ioctl for device\n")
            return 1
        answer = ans_line.rstrip("\r\n")
        sys.stdout.write(
            f'> <config-auth client="vpn" type="auth-reply"><auth><password>{answer}</password></auth></config-auth>\n'
            "Got HTTP response: HTTP/1.1 200 OK\n"
        )
        if answer != fake_challenge:
            sys.stdout.write('< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="main"><error>Login failed.</error></auth></config-auth>\n')
            sys.stdout.flush()
            sys.stderr.write("Login failed.\n")
            return 1
        sys.stdout.write('< <config-auth client="vpn" type="complete" aggregate-auth-version="2"></config-auth>\n')
        sys.stdout.flush()

    delay = float(os.environ.get("FAKE_CONNECT_DELAY", "0") or 0)
    if delay > 0:
        time.sleep(delay)

    sys.stdout.write("Cookie: webvpn=fakecookie42; webvpncontext=x\n")
    sys.stdout.flush()

    env = dict(os.environ)
    env.setdefault("TUNDEV", "utun99")
    env.setdefault("VPNGATEWAY", "198.51.100.7")
    env.setdefault("INTERNAL_IP4_ADDRESS", "10.9.0.2")
    env.setdefault("INTERNAL_IP4_DNS", "10.9.0.53")

    if os.environ.get("FAKE_CONNECT_HOOK"):
        sys.stdout.write(f"AC_HOOK {os.environ['FAKE_CONNECT_HOOK']}\n")
        sys.stdout.flush()
    elif script:
        env["reason"] = "connect"
        rc = subprocess.run(["/bin/sh", "-c", script], env=env).returncode
        if rc != 0:
            return 1

    sig_log = os.environ.get("FAKE_SIGNAL_LOG")
    stop_delay = float(os.environ.get("FAKE_STOP_DELAY", "0") or 0)
    got_sig = {"code": 0}

    def on_term(_signum, _frame):
        if sig_log:
            _append_line(Path(sig_log), "TERM")
        if stop_delay > 0:
            time.sleep(stop_delay)
        got_sig["code"] = 143
        raise SystemExit(143)

    def on_hup(_signum, _frame):
        if sig_log:
            _append_line(Path(sig_log), "HUP")
        got_sig["code"] = 129
        raise SystemExit(129)

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGHUP, on_hup)

    up_seconds = float(os.environ.get("FAKE_UP_SECONDS", "1") or 1)
    try:
        time.sleep(up_seconds)
        if os.environ.get("FAKE_INTERNAL_RECONNECT"):
            cause = os.environ.get("FAKE_RECONNECT_CAUSE", "")
            if cause:
                sys.stderr.write(f"{cause}\n{cause}\n")
                sys.stderr.flush()
            if script:
                env["reason"] = "attempt-reconnect"
                subprocess.run(["/bin/sh", "-c", script], env=env)
                time.sleep(0.25)
                env["reason"] = "reconnect"
                subprocess.run(["/bin/sh", "-c", script], env=env)
                post = float(os.environ.get("FAKE_POST_RECONNECT_SECONDS", "0.35") or 0.35)
                time.sleep(post)
    except SystemExit as exc:
        return int(exc.code or 0)

    if script:
        env["reason"] = "disconnect"
        subprocess.run(["/bin/sh", "-c", script], env=env)
    return 1


# ---------------------------------------------------------------------------
# Fake managed-proxy (sing-box stand-in) backend
# ---------------------------------------------------------------------------

def _handle_managed_proxy(root: Path, args: list[str], stdin_text: str, fake_success: bool, rule: dict[str, Any] | None) -> int:
    digest = hashlib.sha256(stdin_text.encode("utf-8")).hexdigest()[:12]
    _append_line(root / "managed-proxy.log", f"start digest={digest} args={' '.join(args)}")

    listen_port: int | None = None
    try:
        cfg = json.loads(stdin_text) if stdin_text.strip() else {}
        for inbound in cfg.get("inbounds", []):
            port = inbound.get("listen_port")
            if isinstance(port, int) and port > 0:
                listen_port = port
                break
    except json.JSONDecodeError:
        pass

    if rule and rule.get("mode") == "hang":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(float(rule.get("delay_sec", 30.0)))
        return 1

    sock = None
    if listen_port is not None and not fake_success:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", listen_port))
            sock.listen(8)
        except OSError as exc:
            sys.stderr.write(f"bind 127.0.0.1:{listen_port} failed: {exc}\n")
            return 1

    stop_flag = {"stop": False}

    def on_stop(_signum, _frame):
        stop_flag["stop"] = True

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)

    hold_sec = float(os.environ.get("FAKE_PROXY_SECONDS", "600") or 600)
    deadline = time.monotonic() + hold_sec
    try:
        while not stop_flag["stop"] and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        if sock is not None:
            sock.close()
        _append_line(root / "managed-proxy.log", f"stop digest={digest}")
    return 0


def _handle_emergency_tool(root: Path, tool: str, args: list[str], fake_success: bool) -> int:
    _append_line(root / f"{tool}.log", " ".join(args))
    if fake_success:
        return 0
    if tool == "ipconfig":
        if len(args) >= 3 and args[0] == "getoption" and args[2] == "router":
            sys.stdout.write("192.0.2.1\n")
        return 0
    if tool == "pgrep":
        # No stray processes running in sandboxed emergency tests.
        return 1
    if tool == "plutil":
        # Delegate to real /usr/bin/plutil so JSON/plist reads work in sandbox.
        res = subprocess.run(["/usr/bin/plutil", *args], text=True, capture_output=True)
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        return res.returncode
    if tool == "launchctl":
        # `launchctl print` exits non-zero when the daemon is not loaded.
        if args and args[0] == "print":
            return 1
        return 0
    if tool == "curl":
        if "-w" in args:
            sys.stdout.write("200")
        return 0
    if tool in ("dscacheutil", "killall", "pkill", "osascript"):
        return 0
    return 2


def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write("usage: stub_core.py <root> <tool> [args...]\n")
        return 2
    root = Path(sys.argv[1])
    tool = sys.argv[2]
    args = sys.argv[3:]

    needs_stdin = tool in ("scutil", "managed-proxy") or (
        tool == "pfctl" and "-f" in args and "-" in args
    )
    stdin_text = sys.stdin.read() if needs_stdin else ""
    op = classify_op(tool, args, stdin_text)

    seq, _tool_seq, rule = _record_and_match_fault(root, tool, op, args)
    mode = rule.get("mode") if rule else None

    if mode == "kill_before":
        _mark_entered(root, tool, op, seq, "kill_before")
        _kill_target_helper(root, rule)
        return 137

    if mode == "fail":
        _mark_entered(root, tool, op, seq, "fail")
        msg = rule.get("stderr")
        if msg:
            sys.stderr.write(str(msg) + "\n")
            sys.stderr.flush()
        return int(rule.get("exit_code", 1))

    if mode == "hang" and tool not in ("openconnect", "managed-proxy"):
        _mark_entered(root, tool, op, seq, "hang")
        time.sleep(float(rule.get("delay_sec", 30.0)))
        return 124

    if mode == "slow":
        _mark_entered(root, tool, op, seq, "slow")
        time.sleep(float(rule.get("delay_sec", 0.5)))

    fake_success = mode == "fake_success"
    if fake_success:
        _mark_entered(root, tool, op, seq, "fake_success")

    if tool == "pfctl":
        rc = _handle_pfctl(root, args, stdin_text, fake_success)
    elif tool == "route":
        rc = _handle_route(root, args, fake_success)
    elif tool == "netstat":
        rc = _handle_netstat(root, args, fake_success)
    elif tool == "scutil":
        rc = _handle_scutil(root, args, stdin_text, fake_success)
    elif tool == "ifconfig":
        rc = _handle_ifconfig(root, args, fake_success)
    elif tool == "route-helper":
        rc = _handle_route_helper(root, args, fake_success)
    elif tool == "openconnect":
        rc = _handle_openconnect(root, args, fake_success, rule)
    elif tool == "managed-proxy":
        rc = _handle_managed_proxy(root, args, stdin_text, fake_success, rule)
    elif tool in ("launchctl", "ipconfig", "dscacheutil", "killall", "pkill", "pgrep", "curl", "osascript", "plutil"):
        rc = _handle_emergency_tool(root, tool, args, fake_success)
    else:
        sys.stderr.write(f"unknown stub tool: {tool}\n")
        return 2

    if mode == "kill_after":
        _mark_entered(root, tool, op, seq, "kill_after")
        _kill_target_helper(root, rule)

    return rc


if __name__ == "__main__":
    raise SystemExit(main())
