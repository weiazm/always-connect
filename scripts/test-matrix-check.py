#!/usr/bin/env python3
"""Check spec/test-matrix.toml (and spec/test-matrix-c04.toml when present)
against source code and spec/vm-tests/cases.toml.

Automatically extracts six categories from production code (excluding comments,
test files and #[cfg(test)] modules):
  1. xpc_methods           (@objc protocols in Sources/Shared/HelperXPC.swift)
  2. engine_events         (enum Event variants in core/src/oc_engine.rs)
  3. external_commands     (Command::new / Process / posix_spawn invocations)
  4. persisted_files       (persisted state, ledger, cache, log and socket files)
  5. system_notifications  (NSWorkspace / NotificationCenter / SCDynamicStore /
                            NWPathMonitor / IOKit / PF_SYSTEM / signal handlers)
  6. cli_actions           (docs/cli-actions.txt)

And when `state_event_matrix_file` (default: spec/test-matrix-c04.toml) exists,
validates the single shared state x event matrix (12 states x [[entry]] rows,
including every production oc_engine::Event variant).

Every entry in spec/test-matrix.toml must be one of:
  - A non-empty list of distinct case IDs present in spec/vm-tests/cases.toml
    (the case MUST actually execute that entry point and assert >= 1 of V1-V8)
  - "不适用：<concrete reason>" (non-empty, >= 8 meaningful chars, no vague/lazy excuse)
  - "待补：<batch>..." (must name 甲/乙/丙/丁; rejected when allow_todo = false or --strict)
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
MATRIX_PATH = "spec/test-matrix.toml"
DEFAULT_STATE_MATRIX_PATH = "spec/test-matrix-c04.toml"
CASES_PATH = "spec/vm-tests/cases.toml"
CLI_ACTIONS_PATH = "docs/cli-actions.txt"
XPC_PATH = "Sources/Shared/HelperXPC.swift"
ENGINE_PATH = "core/src/oc_engine.rs"

SECTIONS = (
    "xpc_methods",
    "engine_events",
    "external_commands",
    "persisted_files",
    "system_notifications",
    "cli_actions",
)

REQUIRED_C04_STATES = (
    "disconnected",
    "login_preparing",
    "logging_in",
    "awaiting_phone",
    "awaiting_code",
    "connected",
    "reconnecting_held",
    "paused_no_network",
    "stopped_rejected",
    "stopped_kicked",
    "proxy_only",
    "updating_helper",
)

CASE_ID_RE = re.compile(r"^(?:[A-Z]+-)+[0-9]{2}$")
BATCH_RE = re.compile(r"[甲乙丙丁]")
MEANINGFUL_CHAR_RE = re.compile(r"[A-Za-z0-9\u4e00-\u9fff]")
RUST_TEST_RE = re.compile(
    r"#\[test\]\s*(?:#\[[^\]]+\]\s*)*(?:pub(?:\([^)]*\))?\s+)?fn\s+([a-zA-Z0-9_]+)\s*\("
)
SWIFT_CASE_RE = re.compile(r'case\s+"([a-zA-Z0-9_.-]+)"\s*:')

GENERIC_REASONS = {
    "不需要", "不用测", "不用测试", "不适用", "无法测试", "测不了", "没法测",
    "内部实现", "内部细节", "内部机制", "内部使用", "仅内部使用", "略", "暂无",
    "无关", "不涉及", "无", "忽略", "跳过", "太难", "太难测", "暂不测", "不测",
    "其他测试覆盖", "已间接覆盖", "间接覆盖", "已覆盖", "正常逻辑", "工具函数",
    "n/a", "na", "none", "skip", "skipped", "internal", "notapplicable",
    "toohard", "untestable", "unused", "trivial", "other", "misc", "todo", "tbd",
}

FORBIDDEN_EXCUSE_SUBSTRINGS = (
    "很少见", "不常见", "罕见", "几乎不会", "一般不会", "概率很低", "不太可能",
)

RUST_DYNAMIC_COMMANDS = {
    ("core/src/network_guard.rs", "self.path"): "pfctl",
    ("core/src/network_guard.rs", "path"): "pfctl",
    ("core/src/network_guard/pfctl.rs", "self.path"): "pfctl",
    ("core/src/network_guard/pfctl.rs", "path"): "pfctl",
    ("core/src/oc_engine/lifecycle/process.rs", "&executable"): "openconnect",
    ("core/src/split_proxy/managed/process.rs", "bin"): "alwaysconnect-proxy",
    ("core/src/bin/alwaysconnect-gate.rs", "path"): "vpnc-script",
    ("core/src/control/run.rs", "&command[0]"): "user-command",
    ("core/src/leak_probe.rs", "&exe"): "self-exec",
    ("core/src/network_check.rs", "path"): None,
    ("core/src/network_fallback.rs", "program"): None,
}

SWIFT_DYNAMIC_COMMANDS = {
    ("Sources/App/AdminScript.swift", "executable"): "self-exec",
    ("Sources/App/SettingsProcess.swift", "executable"): "self-exec",
}

NON_PERSISTED_LITERALS = {
    "AlwaysConnect", "GeoData", "relay", "support", "lib", "fd", "pending",
    "Library/Application Support/AlwaysConnect/GeoData",
    "k.pem", "c.pem", "i.p12", "p.der", ".geosite.txt.tmp", ".version.tmp",
    "alwaysconnect-run-XXXXXX", ".alwaysconnect-export.XXXXXX",
    "reset-network.sh", "dev-helper.sh", "uninstall.sh", "dlc.dat", ".anyconnect",
    "Contents/Library/LaunchDaemons/AlwaysConnectHelper",
    "../docs/cli-actions.txt",
}

PERSISTED_NORMALIZE = {
    "/Library/Logs/AlwaysConnect/helper.log": "helper.log",
    "Library/Logs/AlwaysConnect/relay.log": "relay.log",
    "Library/Logs/AlwaysConnect/app.log": "app.log",
    "Library/Logs/AlwaysConnect/update.log": "update.log",
    "/Library/Logs/AlwaysConnect/service-update.log": "service-update.log",
    "/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist": "com.alwaysconnect.app.helper.plist",
    "Library/Application Support/AlwaysConnect/control/control.sock": "control.sock",
    "AlwaysConnect/session.json": "session.json",
    "client.pem": "relay/client.pem",
    "client.key": "relay/client.key",
    "incidents": "incidents/",
    "version": "geodata/version",
    "snapshot.json": "run/snapshot.json",
}

CODE_LITERAL = re.compile(
    r'//[^\n]*|/\*|\b[bc]?r(?P<rust_hash>\#*)".*?"(?P=rust_hash)'
    r'|(?P<swift_hash>\#+)(?:""".*?"""|"[^\n]*?")(?P=swift_hash)'
    r'|""".*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\\n])\'',
    re.DOTALL,
)
BLOCK_MARKER = re.compile(r'/\*|\*/')
TEST_CFG = r'#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]'
TEST_MODULE = re.compile(
    TEST_CFG + r'(?:\s*#\s*\[[^\[\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{'
)
TEST_FN = re.compile(
    TEST_CFG + r'(?:\s*#\s*\[[^\[\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+\w+[^{]*\{'
)


def blank(text):
    return re.sub(r"[^\n]", " ", text)


def strip_comments(text):
    parts = []
    offset = 0
    while match := CODE_LITERAL.search(text, offset):
        start, end = match.span()
        parts.append(text[offset:start])
        token = match.group(0)
        if token.startswith("//"):
            parts.append(blank(token))
        elif token == "/*":
            depth = 1
            for marker in BLOCK_MARKER.finditer(text, end):
                depth += 1 if marker.group(0) == "/*" else -1
                if depth == 0:
                    end = marker.end()
                    break
            else:
                end = len(text)
            parts.append(blank(text[start:end]))
        else:
            parts.append(token)
        offset = end
    parts.append(text[offset:])
    return "".join(parts)


def strip_comments_and_strings(text):
    parts = []
    offset = 0
    while match := CODE_LITERAL.search(text, offset):
        start, end = match.span()
        parts.append(text[offset:start])
        if match.group(0) == "/*":
            depth = 1
            for marker in BLOCK_MARKER.finditer(text, end):
                depth += 1 if marker.group(0) == "/*" else -1
                if depth == 0:
                    end = marker.end()
                    break
            else:
                end = len(text)
        parts.append(blank(text[start:end]))
        offset = end
    parts.append(text[offset:])
    return "".join(parts)


def closing_brace(source, opening):
    depth = 1
    for token in re.finditer(r"[{}]", source[opening + 1:]):
        depth += 1 if token.group() == "{" else -1
        if depth == 0:
            return opening + 1 + token.start()
    raise ValueError("unbalanced braces")


def strip_rust_tests(source):
    code = strip_comments(source)
    structural = strip_comments_and_strings(source)
    for pattern in (TEST_MODULE, TEST_FN):
        offset = 0
        while match := pattern.search(structural, offset):
            opening = match.end() - 1
            end = closing_brace(structural, opening) + 1
            code = code[:match.start()] + blank(code[match.start():end]) + code[end:]
            structural = structural[:match.start()] + blank(structural[match.start():end]) + structural[end:]
            offset = end
    return code


def iter_production_rust(root):
    src = root / "core/src"
    if not src.is_dir():
        return
    for path in sorted(src.rglob("*.rs")):
        rel = path.relative_to(root).as_posix()
        if path.name == "tests.rs" or path.name.endswith("_tests.rs") or "/tests/" in rel:
            continue
        yield rel, strip_rust_tests(path.read_text(encoding="utf-8"))


def iter_production_swift(root):
    src = root / "Sources"
    if not src.is_dir():
        return
    for path in sorted(src.rglob("*.swift")):
        rel = path.relative_to(root).as_posix()
        yield rel, strip_comments(path.read_text(encoding="utf-8"))


def extract_xpc_methods(root):
    path = root / XPC_PATH
    code = strip_comments_and_strings(path.read_text(encoding="utf-8"))
    methods = set()
    prefix_map = {
        "AlwaysConnectHelperProtocol": "helper",
        "AlwaysConnectHelperClientProtocol": "client",
    }
    for match in re.finditer(r"@objc\s+protocol\s+(\w+)[^{]*\{", code):
        proto = match.group(1)
        prefix = prefix_map.get(proto, proto)
        body = code[match.end():closing_brace(code, match.end() - 1)]
        for fn in re.finditer(r"\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", body):
            methods.add(f"{prefix}.{fn.group(1)}")
    return sorted(methods)


def extract_engine_events(root):
    path = root / ENGINE_PATH
    code = strip_comments_and_strings(path.read_text(encoding="utf-8"))
    match = re.search(r"\benum\s+Event\s*\{", code)
    if match is None:
        raise ValueError(f"{ENGINE_PATH}: enum Event not found")
    body = code[match.end():closing_brace(code, match.end() - 1)]
    events = []
    depth = 0
    chunk = []
    for ch in body:
        if ch in "{([":
            depth += 1
            chunk.append(ch)
        elif ch in "})]":
            depth -= 1
            chunk.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(chunk).strip()
            chunk = []
            if item:
                events.append(item)
        else:
            chunk.append(ch)
    tail = "".join(chunk).strip()
    if tail:
        events.append(tail)

    result = []
    for item in events:
        if re.search(TEST_CFG, item):
            continue
        cleaned = re.sub(r"(?:#\s*\[[^\[\]]*\]\s*)+", "", item).strip()
        ident = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", cleaned)
        if ident:
            result.append(ident.group(1))
    return sorted(set(result))


def extract_external_commands(root):
    commands = set()
    errors = []

    cmd_new_re = re.compile(r"\bCommand::new\s*\(\s*((?:(?:crate::child_io::)?system_tool\s*\([^)]*\)|[^)]+?))\s*\)")
    rust_helper_call_re = re.compile(
        r'\b(?:system_command|read_command|read_bounded|get|read)\s*\(\s*"(/(?:sbin|usr/sbin|usr/bin|bin)/[^"]+)"'
    )
    for rel, code in iter_production_rust(root):
        for match in cmd_new_re.finditer(code):
            arg = match.group(1).strip()
            lit = re.fullmatch(r'"([^"]+)"', arg) or re.fullmatch(
                r'(?:crate::child_io::)?system_tool\s*\(\s*"([^"]+)"\s*\)', arg
            )
            if lit:
                commands.add(Path(lit.group(1)).name)
                continue
            matched = False
            for (file_rel, expr_key), logical in RUST_DYNAMIC_COMMANDS.items():
                if rel == file_rel and expr_key in arg:
                    if logical is not None:
                        commands.add(logical)
                    matched = True
                    break
            if not matched:
                line = code.count("\n", 0, match.start()) + 1
                errors.append(
                    f"external_commands: unrecognized dynamic Command::new({arg}) at {rel}:{line}; "
                    f"register it in RUST_DYNAMIC_COMMANDS and spec/test-matrix.toml"
                )
        for match in rust_helper_call_re.finditer(code):
            commands.add(Path(match.group(1)).name)
        if "bin/alwaysconnect-gate" in code:
            commands.add("alwaysconnect-gate")
        if "bin/alwaysconnect-proxy" in code:
            commands.add("alwaysconnect-proxy")

    exec_url_re = re.compile(r"\.executableURL\s*=\s*([^\n;]+)")
    posix_spawn_re = re.compile(r'\bposix_spawn\s*\([^,]+,\s*"([^"]+)"')
    for rel, code in iter_production_swift(root):
        for match in exec_url_re.finditer(code):
            rhs = match.group(1).strip()
            lit = re.search(r'URL\s*\(\s*fileURLWithPath:\s*"([^"]+)"', rhs)
            if lit:
                commands.add(Path(lit.group(1)).name)
                continue
            matched = False
            for (file_rel, expr_key), logical in SWIFT_DYNAMIC_COMMANDS.items():
                if rel == file_rel and expr_key == rhs:
                    commands.add(logical)
                    matched = True
                    break
            if not matched:
                line = code.count("\n", 0, match.start()) + 1
                errors.append(
                    f"external_commands: unrecognized dynamic executableURL = {rhs} at {rel}:{line}; "
                    f"register it in SWIFT_DYNAMIC_COMMANDS and spec/test-matrix.toml"
                )
        for match in posix_spawn_re.finditer(code):
            commands.add(Path(match.group(1)).name)

    return sorted(commands), errors


def normalize_persisted(raw):
    if not raw or "\\" in raw or "$(" in raw or "{" in raw:
        return None
    if raw in NON_PERSISTED_LITERALS:
        return None
    if raw in PERSISTED_NORMALIZE:
        return PERSISTED_NORMALIZE[raw]
    if raw.startswith(".") or "XXXXXX" in raw or raw.endswith(".tmp"):
        return None
    return raw


def extract_persisted_files(root):
    files = set()

    rust_cstr_re = re.compile(r'\bconst\s+[A-Z0-9_]+\s*:\s*&CStr\s*=\s*c"([^"]+)"')
    rust_const_str_re = re.compile(r'\bconst\s+(?:LEDGER|PROXY_ROUTES)\s*:\s*&str\s*=\s*"([^"]+)"')
    rust_join_re = re.compile(
        r'(?:dir|support|support_dir|directory|pending\(\)|path|base|root|home|PathBuf::from\([^)]*\)|Path::new\([^)]*\))\s*\.join\(\s*"([^"]+)"\s*\)'
    )
    rust_log_path_re = re.compile(r'"(/Library/Logs/AlwaysConnect/[^"]+|Library/Logs/AlwaysConnect/[^"]+)"')

    for _, code in iter_production_rust(root):
        for pattern in (rust_cstr_re, rust_const_str_re, rust_join_re, rust_log_path_re):
            for match in pattern.finditer(code):
                name = normalize_persisted(match.group(1))
                if name:
                    files.add(name)

    swift_append_re = re.compile(r'\.appendingPathComponent\(\s*"([^"]+)"(?:\s*,\s*isDirectory:\s*(?:true|false))?\s*\)')
    swift_fixed_path_re = re.compile(
        r'"(/Library/Logs/AlwaysConnect/[^"]+|/Library/LaunchDaemons/com\.alwaysconnect\.[^"]+)"'
    )
    for _, code in iter_production_swift(root):
        for pattern in (swift_append_re, swift_fixed_path_re):
            for match in pattern.finditer(code):
                name = normalize_persisted(match.group(1))
                if name:
                    files.add(name)

    return sorted(files)


def extract_system_notifications(root):
    items = set()

    observer_re = re.compile(r'\baddObserver\s*\([^)]*?forName:\s*([A-Za-z_][A-Za-z0-9_.]*)', re.S)
    publisher_re = re.compile(r'\.publisher\s*\(\s*for:\s*([A-Za-z_][A-Za-z0-9_.]*)')
    sig_source_re = re.compile(r'\bDispatchSource\.makeSignalSource\s*\(\s*signal:\s*([A-Za-z_][A-Za-z0-9_]*)')
    for_sig_re = re.compile(r'\bfor\s+(\w+)\s+in\s+\[([^\]]+)\]')

    for rel, code in iter_production_swift(root):
        stem = Path(rel).stem
        for match in observer_re.finditer(code):
            items.add(f"Notification:{match.group(1)}")
        for match in publisher_re.finditer(code):
            items.add(f"Notification:{match.group(1)}")
        if "DistributedNotificationCenter" in code and "addObserver" in code:
            items.add(f"DistributedNotification:{stem}")
        if "SCDynamicStoreSetNotificationKeys(" in code:
            items.add(f"SCDynamicStore:{stem}")
        if re.search(r"\bNWPathMonitor\s*\(", code):
            items.add(f"NWPathMonitor:{stem}")
        if "IORegisterForSystemPower(" in code:
            items.add(f"IOKit.SystemPower:{stem}")
        for match in sig_source_re.finditer(code):
            sig = match.group(1)
            if sig.startswith("SIG"):
                items.add(f"Signal:{stem}:{sig}")
            else:
                for loop in for_sig_re.finditer(code):
                    if loop.group(1) == sig:
                        for name in re.findall(r"\bSIG[A-Z0-9]+\b", loop.group(2)):
                            items.add(f"Signal:{stem}:{name}")

    rust_signal_re = re.compile(r"\blibc::signal\s*\(\s*libc::(SIG[A-Z0-9]+)\s*,\s*([^)]+)\)")
    for rel, code in iter_production_rust(root):
        stem = Path(rel).stem
        if "SYSPROTO_EVENT" in code:
            items.add(f"KernelEvent.PF_SYSTEM:{stem}")
        for match in rust_signal_re.finditer(code):
            sig, handler = match.group(1), match.group(2).strip()
            if "SIG_IGN" in handler or "SIG_DFL" in handler:
                continue
            items.add(f"Signal:{stem}:{sig}")

    return sorted(items)


def extract_cli_actions(root):
    text = (root / CLI_ACTIONS_PATH).read_text(encoding="utf-8")
    actions = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        actions.append(line.split("\t")[0])
    return sorted(set(actions))


def extract_all(root):
    commands, cmd_errors = extract_external_commands(root)
    return {
        "xpc_methods": extract_xpc_methods(root),
        "engine_events": extract_engine_events(root),
        "external_commands": commands,
        "persisted_files": extract_persisted_files(root),
        "system_notifications": extract_system_notifications(root),
        "cli_actions": extract_cli_actions(root),
    }, cmd_errors


def canonical_reason(text):
    return re.sub(r"[\s，。、；：！？,.;:!?\-—_()（）\[\]【】\"'“”‘’]+", "", text).lower()


def validate_na_reason(label, reason, errors):
    if not reason:
        errors.append(f"{label}: '不适用' requires a concrete reason")
        return False
    norm = canonical_reason(reason)
    meaningful = len(MEANINGFUL_CHAR_RE.findall(reason))
    if norm in GENERIC_REASONS or meaningful < 8:
        errors.append(
            f"{label}: '不适用' reason is too vague ({reason!r}); "
            f"explain concretely why it does not apply (>= 8 characters)"
        )
        return False
    for bad in FORBIDDEN_EXCUSE_SUBSTRINGS:
        if bad in reason:
            errors.append(f"{label}: forbidden lazy excuse {bad!r} in {reason!r}")
            return False
    return True


def validate_cell(label, value, known_cases, allow_todo, errors, counts):
    if isinstance(value, list):
        if not value:
            errors.append(f"{label}: case list must not be empty")
            return
        seen = set()
        bad = False
        for item in value:
            if not isinstance(item, str) or not CASE_ID_RE.fullmatch(item):
                errors.append(f"{label}: invalid case ID {item!r}")
                bad = True
            elif item in seen:
                errors.append(f"{label}: duplicate case ID {item!r}")
                bad = True
            elif item not in known_cases:
                errors.append(f"{label}: case {item!r} does not exist in {CASES_PATH}")
                bad = True
            else:
                seen.add(item)
        if not bad:
            counts["covered"] += 1
        return

    if not isinstance(value, str):
        errors.append(f"{label}: expected a case ID list, '不适用：理由', or '待补：批次'")
        return

    text = value.strip()
    if text.startswith(("不适用：", "不适用:")):
        reason = text[4:].strip()
        if validate_na_reason(label, reason, errors):
            counts["na"] += 1
        return

    if text.startswith(("待补：", "待补:")):
        detail = text[3:].strip()
        if not allow_todo:
            errors.append(f"{label}: pending entry not allowed in strict mode ({text!r})")
            return
        if not detail or not BATCH_RE.search(detail):
            errors.append(f"{label}: '待补' must specify the responsible batch (甲/乙/丙/丁)")
            return
        counts["todo"] += 1
        return

    errors.append(
        f"{label}: invalid value {value!r}; expected a case ID list, '不适用：理由', or '待补：批次'"
    )


def collect_c04_inventory(root, known_cases):
    rust_tests = set()
    rust_root = root / "core/src"
    if rust_root.is_dir():
        for path in rust_root.rglob("*.rs"):
            rust_tests.update(RUST_TEST_RE.findall(path.read_text(encoding="utf-8", errors="ignore")))
    swift_scenarios = set()
    swift_root = root / "core/scripts"
    if swift_root.is_dir():
        for path in swift_root.glob("*.swift"):
            swift_scenarios.update(SWIFT_CASE_RE.findall(path.read_text(encoding="utf-8", errors="ignore")))
    scripts = set()
    scripts_root = root / "scripts"
    if scripts_root.is_dir():
        for pattern in ("*-test.sh", "*-test.py"):
            scripts.update(path.name for path in scripts_root.glob(pattern))
    return known_cases, rust_tests, swift_scenarios, scripts


def check_c04_state_matrix(root, rel_path, engine_events, known_cases, allow_todo, errors):
    """Validate the single shared C-04 state x event matrix (spec/test-matrix-c04.toml)."""
    path = root / rel_path
    if not path.is_file():
        return None
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        errors.append(f"{rel_path}: schema must be 1")
    states = data.get("states", [])
    if list(states) != list(REQUIRED_C04_STATES):
        errors.append(f"{rel_path}: states must equal {list(REQUIRED_C04_STATES)}")
    entries = data.get("entry", [])
    if not isinstance(entries, list) or not entries:
        errors.append(f"{rel_path}: missing [[entry]] rows")
        return Counter()

    inventory = collect_c04_inventory(root, known_cases)
    case_ids, rust_tests, swift_scenarios, scripts = inventory
    seen_ids = set()
    engine_registered = set()
    counts = Counter()

    for entry in entries:
        eid = entry.get("id")
        if not isinstance(eid, str) or not eid.strip():
            errors.append(f"{rel_path}: entry missing id")
            continue
        if eid in seen_ids:
            errors.append(f"{rel_path}: duplicate entry id {eid!r}")
        seen_ids.add(eid)
        if entry.get("category") == "engine_event" or eid.startswith("eng."):
            engine_registered.add(eid.split(".", 1)[1] if "." in eid else eid)

        cells = entry.get("cells")
        if not isinstance(cells, dict):
            errors.append(f"{rel_path}: {eid} missing [entry.cells]")
            continue
        extra_states = set(cells.keys()) - set(REQUIRED_C04_STATES)
        if extra_states:
            errors.append(f"{rel_path}: {eid} has unknown state columns {sorted(extra_states)}")
        for state in REQUIRED_C04_STATES:
            label = f"{rel_path}[{eid} x {state}]"
            val = cells.get(state)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{label}: empty cell")
                continue
            text = val.strip()
            if text.startswith(("不适用：", "不适用:")):
                reason = text[4:].strip()
                if validate_na_reason(label, reason, errors):
                    counts["na"] += 1
                continue
            if text.startswith(("待补：", "待补:")):
                detail = text[3:].strip()
                if not allow_todo:
                    errors.append(f"{label}: pending entry not allowed in strict mode ({text!r})")
                elif not detail or not BATCH_RE.search(detail):
                    errors.append(f"{label}: '待补' must specify the responsible batch (甲/乙/丙/丁)")
                else:
                    counts["todo"] += 1
                continue
            refs = [r.strip() for r in text.split(",") if r.strip()]
            if not refs:
                errors.append(f"{label}: no references")
                continue
            bad = False
            for ref in refs:
                if ref.startswith("rust:"):
                    fn = ref.split(":", 1)[1]
                    if fn not in rust_tests:
                        errors.append(f"{label}: unknown Rust test {fn!r}")
                        bad = True
                elif ref.startswith("swift:"):
                    sc = ref.split(":", 1)[1]
                    if sc not in swift_scenarios:
                        errors.append(f"{label}: unknown Swift scenario {sc!r}")
                        bad = True
                elif ref.startswith("script:"):
                    sc = ref.split(":", 1)[1]
                    if sc not in scripts:
                        errors.append(f"{label}: unknown script {sc!r}")
                        bad = True
                elif CASE_ID_RE.fullmatch(ref):
                    if ref not in case_ids:
                        errors.append(f"{label}: unknown case ID {ref!r}")
                        bad = True
                else:
                    errors.append(f"{label}: invalid reference {ref!r}")
                    bad = True
            if not bad:
                counts["covered"] += 1

    code_events = set(engine_events)
    for missing in sorted(code_events - engine_registered):
        errors.append(f"{rel_path}: oc_engine::Event::{missing} missing from [[entry]] (expected eng.{missing})")
    for stale in sorted(engine_registered - code_events):
        errors.append(f"{rel_path}: eng.{stale} registered but no longer in oc_engine::Event")

    return counts


def check(root, strict=False):
    root = Path(root)
    errors = []
    extracted, extract_errors = extract_all(root)
    errors.extend(extract_errors)

    cases_data = tomllib.loads((root / CASES_PATH).read_text(encoding="utf-8"))
    known_cases = {case["id"] for case in cases_data.get("case", []) if isinstance(case.get("id"), str)}

    matrix = tomllib.loads((root / MATRIX_PATH).read_text(encoding="utf-8"))
    if matrix.get("schema") != 1:
        errors.append(f"{MATRIX_PATH}: schema must be 1")
    if "state_event_matrix" in matrix:
        errors.append(
            f"{MATRIX_PATH}: do not duplicate [state_event_matrix] here; "
            f"point 'state_event_matrix_file' to the single shared C-04 matrix file"
        )
    allow_todo = bool(matrix.get("allow_todo", False)) and not strict

    section_counts = {}
    total_counts = Counter()

    for section in SECTIONS:
        table = matrix.get(section)
        if not isinstance(table, dict):
            errors.append(f"{MATRIX_PATH}: missing [{section}]")
            continue
        code_keys = set(extracted[section])
        reg_keys = set(table.keys())
        for missing in sorted(code_keys - reg_keys):
            errors.append(f"[{section}] {missing}: present in code but missing from {MATRIX_PATH}")
        for stale in sorted(reg_keys - code_keys):
            errors.append(f"[{section}] {stale}: registered in {MATRIX_PATH} but no longer present in code")
        counts = Counter()
        for key in sorted(code_keys & reg_keys):
            validate_cell(f"[{section}].{key}", table[key], known_cases, allow_todo, errors, counts)
        section_counts[section] = counts
        total_counts.update(counts)

    c04_rel = matrix.get("state_event_matrix_file", DEFAULT_STATE_MATRIX_PATH)
    if not isinstance(c04_rel, str) or not c04_rel.strip():
        errors.append(f"{MATRIX_PATH}: state_event_matrix_file must be a non-empty relative path")
    else:
        c04_counts = check_c04_state_matrix(
            root, c04_rel, extracted["engine_events"], known_cases, allow_todo, errors
        )
        if c04_counts is not None:
            section_counts["state_event_matrix"] = c04_counts
            total_counts.update(c04_counts)

    return errors, section_counts, total_counts


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=ROOT, type=Path)
    parser.add_argument("--strict", action="store_true", help="reject '待补' entries regardless of allow_todo")
    parser.add_argument("--dump", action="store_true", help="print extracted code inventory as JSON")
    parser.add_argument("--summary", action="store_true", help="print per-section counts")
    args = parser.parse_args(argv)

    try:
        if args.dump:
            extracted, extract_errors = extract_all(args.root)
            print(json.dumps({"extracted": extracted, "errors": extract_errors}, ensure_ascii=False, indent=2))
            return 1 if extract_errors else 0
        errors, section_counts, total = check(args.root, strict=args.strict)
    except (OSError, ValueError) as error:
        print(f"test matrix check: {error}", file=sys.stderr)
        return 1

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1

    grand = total["covered"] + total["todo"] + total["na"]
    if args.summary:
        for name, c in section_counts.items():
            sub = c["covered"] + c["todo"] + c["na"]
            print(f"  {name}: total={sub}, covered={c['covered']}, todo={c['todo']}, na={c['na']}")
        if "state_event_matrix" not in section_counts:
            print(f"  state_event_matrix: deferred (awaiting {DEFAULT_STATE_MATRIX_PATH})")
    print(
        f"test matrix: total={grand}, covered={total['covered']}, "
        f"todo={total['todo']}, na={total['na']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
