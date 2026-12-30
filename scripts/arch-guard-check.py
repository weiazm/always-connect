#!/usr/bin/env python3
"""Check source size, FFI references, Swift timers and test wiring (DESIGN §97.2)."""

import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
LINE_LIMIT = 1400
LEGACY_LINE_LIMITS = {}
HELPER_TIMER_LIMIT = 2
LEGACY_FFI = set()
MANUAL_TESTS = {
    "scripts/own-drop-test.sh", "scripts/split-test.sh",
    "scripts/accept-check.sh", "scripts/soak-check.sh",
}
FFI_EXPORT = re.compile(
    r'(?P<attrs>(?:#\s*\[[^\[\]]*\]\s*)*)\bpub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(?P<name>\w+)\s*\('
)
SILGEN = re.compile(
    r'@_silgen_name\s*\(\s*"(\w+)"\s*\)\s*(?:(?:private|fileprivate|internal|public|package)\s+)?func\s+\w+\s*\('
)
TEST_CFG = r'#\s*\[\s*cfg\s*\(\s*(?:test|feature\s*=\s*"test-stubs")\s*\)\s*\]'
TEST_MODULE = re.compile(TEST_CFG + r'(?:\s*#\s*\[[^\[\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{')
APP_TIMER = re.compile(r'\bTimer\s*\.\s*publish\s*\(')
HELPER_TIMER = re.compile(r'\b(?:DispatchSource\s*\.\s*makeTimerSource|Timer\s*\.\s*(?:scheduledTimer|publish))\b')
# What the 2026-12-29 outage was made of (DESIGN §134.6): each pattern may
# appear only so many times, in these files.
RESTRICTED = [
    ("core/src/oc_engine", re.compile(r'\bcore\s*\.\s*(?:try_)?lock\s*\('), {"core/src/oc_engine/lifecycle.rs": 1},
     "only the engine's own thread takes its lock; read Info or use Engine::ask (DESIGN §134.3)"),
    ("", re.compile(r'"(?:en|bridge)\d+"'), {"Sources/Helper/HelperDaemon.swift": 3, "Sources/Helper/HelperMain.swift": 1},
     "no network card is named in code; ask physical_path / PhysicalNetwork (DESIGN §134.2)"),
    ("Sources/App/", re.compile(r'\bensureConnection\s*(?:\(\s*)?\{'),
     {"Sources/App/HelperClient.swift": 1, "Sources/App/HelperClient+SplitProxy.swift": 1},
     "ask the background service through HelperClient.ask, which always ends (DESIGN §134.4)"),
    # NetworkGuard snapshot readers are strictly for read-only UI / status XPC /
    # diagnostics; decision code must use *_locked or atomic Guard ops (DESIGN §144).
    ("core/src/", re.compile(r'\.\s*(?:is_holding|is_blocking_own|is_confirmed|held|held_record|expected_rules|holder|direct_addresses|excludes_tunnel_dns|has_pending_login_deadline)_snapshot\s*\('),
     {
         "core/src/dns_forwarder/candidate.rs": 1,
         "core/src/ffi/diagnostics.rs": 1,
         "core/src/ffi/network.rs": 2,
         "core/src/network_events.rs": 1,
         "core/src/network_snapshot/system.rs": 2,
         "core/src/oc_engine.rs": 1,
         "core/src/oc_engine/check.rs": 3,
         "core/src/oc_engine/lifecycle.rs": 1,
     },
     "decision code must not read NetworkGuard snapshots; use *_locked or an atomic Guard operation (DESIGN §144)"),
    ("core/src/", re.compile(r'\blocal_network_held_snapshot\b'),
     {"core/src/oc_engine.rs": 1, "core/src/ffi/oc.rs": 1},
     "decision code must call local_network_held_locked, not local_network_held_snapshot (DESIGN §144)"),
    ("Sources/Helper/", re.compile(r'\b(?:isHoldingSnapshot|isBlockingOwnSnapshot|isConfirmedSnapshot|heldSnapshot|holderSnapshot|directAddressesSnapshot|localNetworkHeldSnapshot)\b'),
     {
         "Sources/Helper/CLIOrchestrator.swift": 1,
         "Sources/Helper/HelperDaemon+ReadSnapshot.swift": 3,
         "Sources/Helper/NetworkGuard.swift": 2,
     },
     "Helper decision code must not read NetworkGuard snapshots; use *Locked or an atomic Guard operation (DESIGN §144)"),
    # Test-only stand-in tool root (DESIGN §145.2) must never appear in production
    # App, Helper, CLI control code, or read ALWAYSCONNECT_TEST_ROOT from child_io.
    ("Sources/App/", re.compile(r'\b(?:ac_test_set_tool_root|set_test_tool_root|ALWAYSCONNECT_TEST_ROOT|ALWAYSCONNECT_FAKE_ROUTES)\b|test-stubs'),
     {},
     "production App must not call or enable test tool stubs (DESIGN §145.2)"),
    ("Sources/Helper/", re.compile(r'\b(?:ac_test_set_tool_root|set_test_tool_root|ALWAYSCONNECT_FAKE_ROUTES)\b|test-stubs'),
     {},
     "production Helper must not call or enable test-stubs tool overrides (DESIGN §145.2)"),
    ("core/src/control/", re.compile(r'\b(?:ac_test_set_tool_root|set_test_tool_root|ALWAYSCONNECT_TEST_ROOT|ALWAYSCONNECT_FAKE_ROUTES)\b|test-stubs'),
     {},
     "CLI control code must not call or enable test tool stubs (DESIGN §145.2)"),
    ("core/src/bin/", re.compile(r'\b(?:ac_test_set_tool_root|set_test_tool_root|ALWAYSCONNECT_TEST_ROOT|ALWAYSCONNECT_FAKE_ROUTES)\b|test-stubs'),
     {},
     "CLI binaries must not call or enable test tool stubs (DESIGN §145.2)"),
    ("core/src/child_io.rs", re.compile(r'\bALWAYSCONNECT_TEST_ROOT\b'),
     {},
     "child_io must not read ALWAYSCONNECT_TEST_ROOT from env; use explicit test-stubs opt-in (DESIGN §145.2)"),
    ("Sources/App/", re.compile(r'\bProcessInfo\s*\.\s*processInfo\s*\.\s*environment\b'),
     {},
     "production App code must not read ProcessInfo.processInfo.environment directly; use TestEnvOverrides (DESIGN §150)"),
]
# Every ALWAYSCONNECT_* literal in non-test Sources/App/, Sources/Shared/, and
# core/src/ must be registered here with its exact purpose so new test env vars
# cannot silently activate in production binaries (DESIGN §149).
ALWAYSCONNECT_ENV_LITERAL = re.compile(r'"(ALWAYSCONNECT_[A-Z0-9_]+)"')
REGISTERED_APP_CORE_ENV_VARS = {
    ("Sources/App/GeoUpdater.swift", "ALWAYSCONNECT_GEO_FEED"):
        "site-list feed override, gated by TestEnvOverrides (root marker or -D ALWAYSCONNECT_TEST_ENV)",
    ("Sources/App/HelperInstaller.swift", "ALWAYSCONNECT_SERVICE_UPDATE"):
        "key read from root-owned launchd plist EnvironmentVariables, not process env",
    ("Sources/App/ListRules.swift", "ALWAYSCONNECT_GEO_DIR"):
        "site-list download dir override, gated by TestEnvOverrides",
    ("Sources/App/ListRules.swift", "ALWAYSCONNECT_GEODATA"):
        "bundled geodata dir override, gated by TestEnvOverrides",
    ("Sources/App/UpdateChecker.swift", "ALWAYSCONNECT_UPDATE_URL"):
        "release feed override, gated by TestEnvOverrides",
    ("Sources/Shared/TestEnvOverrides.swift", "ALWAYSCONNECT_RELEASES_API"):
        "explicitly passed to bundled install.sh from validated feedURL",
    ("Sources/Shared/TestEnvOverrides.swift", "ALWAYSCONNECT_RELEASE_SIGNER"):
        "passed to install.sh only under -D ALWAYSCONNECT_TEST_ENV",
    ("Sources/Shared/TestEnvOverrides.swift", "ALWAYSCONNECT_DOWNLOAD_PREFIX"):
        "passed to install.sh only under -D ALWAYSCONNECT_TEST_ENV",
    ("Sources/Shared/TestEnvOverrides.swift", "ALWAYSCONNECT_INSTALL_NO_OPEN"):
        "passed to install.sh only under -D ALWAYSCONNECT_TEST_ENV",
    ("core/src/oc_engine/lifecycle/process.rs", "ALWAYSCONNECT_MANUAL_DISCONNECT"):
        "cleared from child vpnc-script environment before spawning openconnect",
    ("core/src/oc_engine/lifecycle/process.rs", "ALWAYSCONNECT_MANUAL_FLAG_PATH"):
        "passed to child vpnc-script environment",
    ("core/src/oc_engine/lifecycle/process.rs", "ALWAYSCONNECT_GATEWAY_IP"):
        "passed to child vpnc-script environment",
    ("core/src/oc_engine/lifecycle/process.rs", "ALWAYSCONNECT_DNS_FIRST"):
        "passed to child vpnc-script environment",
    ("core/src/oc_engine/lifecycle/process.rs", "ALWAYSCONNECT_NO_ROUTES"):
        "passed to child vpnc-script environment in non-root harness mode",
    ("core/src/relay_log.rs", "ALWAYSCONNECT_RELAY_LOG"):
        "relay log redirect, compiled only under #[cfg(any(test, feature = \"test-stubs\"))]",
    ("core/src/split_proxy/managed/process.rs", "ALWAYSCONNECT_TEST_PROXY_ENGINE"):
        "proxy engine override, compiled only under #[cfg(any(test, feature = \"test-stubs\"))]",
}
CODE_LITERAL = re.compile(
    r'//[^\n]*|/\*|\b[bc]?r(?P<rust_hash>\#*)".*?"(?P=rust_hash)'
    r'|(?P<swift_hash>\#+)(?:""".*?"""|"[^\n]*?")(?P=swift_hash)'
    r'|""".*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\\n])\'',
    re.DOTALL,
)
BLOCK_MARKER = re.compile(r'/\*|\*/')
IDENTIFIER_STRING = re.compile(r'"\w+"')
SCRIPT = re.compile(r'scripts/[^/\s]+\.(?:sh|py|rb)')
SHELL_TOKEN = re.compile(
    r'''(?P<comment>\#[^\n]*)|(?P<separator>[\n;|&()]+)|[<>]+'''
    r'''|(?:"(?:\\.|[^"\\])*"|'[^']*'|\\[^\n]|[^\s;|&()<>"'\\])+'''
)
HEREDOC = re.compile(r'''(?<!<)<<(-?)\s*['"]?(\w+)''')
TMP_PATH = re.compile(r'/tmp/(?:ac|alwaysconnect)-[^\s"\'`;|&()<>]*')


def blank(text):
    return re.sub(r'[^\n]', ' ', text)


def code_only(text, *, keep_strings=False):
    """Keep offsets and identifier literals such as the FFI ABI and symbol names."""
    parts = []
    offset = 0
    while match := CODE_LITERAL.search(text, offset):
        start, end = match.span()
        parts.append(text[offset:start])
        is_comment = match[0].startswith("//") or match[0] == "/*"
        if match[0] == "/*":
            depth = 1
            for marker in BLOCK_MARKER.finditer(text, end):
                depth += 1 if marker[0] == "/*" else -1
                if depth == 0:
                    break
            end = marker.end() if depth == 0 else len(text)
        literal = text[start:end]
        if is_comment:
            parts.append(blank(literal))
        elif keep_strings or IDENTIFIER_STRING.fullmatch(literal):
            parts.append(literal)
        else:
            parts.append(blank(literal))
        offset = end
    parts.append(text[offset:])
    return "".join(parts)


def argument_has_tolerance(code, start):
    depth = 0
    for token in re.finditer(r'[()\[\]{},]|\w+|\S', code[start:]):
        if token[0] == ")" and depth == 0:
            break
        if depth == 0 and token[0] == "tolerance" and re.match(r'\s*:', code[start + token.end():]):
            return True
        if token[0] in {"(", "[", "{"}:
            depth += 1
        elif token[0] in {")", "]", "}"}:
            depth -= 1
    return False


def helper_timers(sources):
    for path, source in sources.items():
        if path.startswith("Sources/Helper/"):
            code = code_only(source)
            for timer in HELPER_TIMER.finditer(code):
                line = code.count("\n", 0, timer.start()) + 1
                yield f"{path}:{line}"


def check_sources(sources, harnesses, previous):
    errors = []
    exports = {}
    imports = {match[1] for source in harnesses for match in SILGEN.finditer(code_only(source))}
    for path, source in sources.items():
        size = len(source.splitlines())
        limit = LEGACY_LINE_LIMITS.get(path, LINE_LIMIT)
        if previous is not None and path in LEGACY_LINE_LIMITS:
            before = len(previous.get(path, "").splitlines())
            limit = min(limit, max(LINE_LIMIT, before))
        if size > limit:
            errors.append(f"{path}: {size} lines exceed limit {limit}")

        code = code_only(source)
        if path.endswith(".rs"):
            # Exclude inline #[cfg(test)] modules as well as tests.rs / *_tests.rs.
            offset = 0
            while module := TEST_MODULE.search(code, offset):
                depth = 1
                for brace in re.finditer(r'[{}]', code[module.end():]):
                    depth += 1 if brace[0] == "{" else -1
                    if depth == 0:
                        break
                offset = module.end() + brace.end() if depth == 0 else len(code)
                code = code[:module.start()] + blank(code[module.start():offset]) + code[offset:]
            for export in FFI_EXPORT.finditer(code):
                if not re.search(TEST_CFG, export["attrs"]):
                    exports[export["name"]] = (path, code.count("\n", 0, export.start("name")) + 1)
        for prefix, pattern, allowed, reason in RESTRICTED:
            if path.startswith(prefix):
                for found in list(pattern.finditer(code))[allowed.get(path, 0):]:
                    errors.append(f"{path}:{code.count(chr(10), 0, found.start()) + 1}: {reason}")
        if path.startswith(("Sources/App/", "Sources/Shared/", "core/src/")):
            for env_match in ALWAYSCONNECT_ENV_LITERAL.finditer(code):
                var_name = env_match.group(1)
                if (path, var_name) not in REGISTERED_APP_CORE_ENV_VARS:
                    line = code.count("\n", 0, env_match.start()) + 1
                    errors.append(
                        f"{path}:{line}: unregistered ALWAYSCONNECT_* env var {var_name}; "
                        "register purpose in scripts/arch-guard-check.py and ensure production isolation (DESIGN §149)"
                    )
        if path.endswith(".rs"):
            continue

        imports.update(match[1] for match in SILGEN.finditer(code))
        if path.startswith("Sources/App/"):
            for timer in APP_TIMER.finditer(code):
                if not argument_has_tolerance(code, timer.end()):
                    line = code.count("\n", 0, timer.start()) + 1
                    errors.append(f"{path}:{line}: Timer.publish requires an explicit tolerance:")

    unused = exports.keys() - imports
    for name in sorted(unused - LEGACY_FFI):
        path, line = exports[name]
        errors.append(f"{path}:{line}: FFI export {name} has no @_silgen_name declaration")

    timers = list(helper_timers(sources))
    limit = HELPER_TIMER_LIMIT
    if previous is not None:
        limit = min(limit, sum(1 for _ in helper_timers(previous)))
    if len(timers) > limit:
        errors.append(f"Sources/Helper: {len(timers)} timers exceed limit {limit} ({', '.join(timers)})")
    return errors


def run_steps(workflow):
    """Read the workflow's run scalars, including literal and folded shell blocks."""
    lines = workflow.splitlines()
    steps_indent = step_indent = None
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        content = line.lstrip()
        indent = len(line) - len(content)
        if not content or content.startswith("#"):
            continue
        if re.fullmatch(r'steps:\s*(?:#.*)?', content):
            steps_indent, step_indent = indent, None
            continue
        if steps_indent is None:
            continue
        if indent <= steps_indent and not content.startswith("- "):
            steps_indent = None
            continue
        if step_indent is None and content.startswith("- "):
            step_indent = indent
        if indent == step_indent and content.startswith("- "):
            content = content[2:]
        elif step_indent is None or indent != step_indent + 2:
            continue
        if not content.startswith("run:"):
            continue
        value = content.removeprefix("run:").strip()
        key_indent = step_indent + 2
        if not value.startswith(("|", ">")):
            if value.startswith("'") and value.endswith("'"):
                value = value[1:-1].replace("''", "'")
            elif value.startswith('"') and value.endswith('"'):
                value = value[1:-1].replace(r'\"', '"')
            yield value
            continue
        block = []
        while index < len(lines):
            body = lines[index]
            if body.strip() and len(body) - len(body.lstrip()) <= key_indent:
                break
            block.append(body)
            index += 1
        yield ("\n" if value.startswith("|") else " ").join(block)


def shell_commands(shell):
    """Yield shell words by command segment, preserving quotes on each word."""
    words = []
    start = 0
    for token in SHELL_TOKEN.finditer(shell):
        if not words:
            start = token.start()
        if token.lastgroup == "separator":
            if words:
                yield start, words
                words = []
        elif token.lastgroup != "comment":
            words.append(token[0])
    if words:
        yield start, words


def script_calls(shell):
    # Quoted heredoc bodies are input data, not shell commands of the run step.
    lines = []
    delimiter = None
    for line in shell.splitlines():
        if delimiter:
            if line.strip() == delimiter:
                delimiter = None
            continue
        lines.append(line)
        if match := HEREDOC.search(line):
            delimiter = match[2]
    for _, words in shell_commands("\n".join(lines).replace("\\\n", "")):
        interpreter = None
        for word in words:
            word = word.strip('"\'')
            if word in {"if", "then", "elif", "else", "do", "!", "{", "sudo", "env", "exec", "command"}:
                continue
            if (interpreter in {"bash", "sh", "ruby"} and word in {"-n", "--noexec"}
                    or interpreter in {"python", "python3"} and word == "-m"):
                break
            if re.match(r'\w+=', word) or word.startswith("-"):
                continue
            if interpreter is None and Path(word).name in {"bash", "sh", "ruby", "python", "python3"}:
                interpreter = Path(word).name
                continue
            for prefix in ("./", "$REPO/", "${REPO}/", "$PWD/", "${PWD}/"):
                if word.startswith(prefix):
                    word = word[len(prefix):]
                    break
            if SCRIPT.fullmatch(word):
                yield word
            break


def local_checks(shell):
    scheduled = set()
    for match in re.finditer(r'(?m)^(?:PARALLEL|SERIAL)="([^"]*)"', shell):
        scheduled.update(match[1].split())
    for function in re.finditer(r'(?m)^check_([\w-]+)\(\)\s*\{([^\n]*?)(?:;\s*}\s*$|\n([\s\S]*?)^})', shell):
        if function[1] in scheduled:
            yield function[2] + "\n" + (function[3] or "")


def check_test_wiring(root, local):
    features = tomllib.loads((root / "docs/features.toml").read_text(encoding="utf-8"))
    scripts = {
        path for feature in features.get("feature", []) for path in feature.get("tests", [])
        if SCRIPT.fullmatch(path) and path not in MANUAL_TESTS
    }
    workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    called = {script for block in (*run_steps(workflow), *local_checks(local)) for script in script_calls(block)}
    return [f"docs/features.toml: {script} is not called by CI or local-checks.sh" for script in sorted(scripts - called)]


def check_tmp_files(root):
    files = sorted((root / "scripts").glob("*-test.sh"))
    files.extend(root / "scripts" / name for name in ("local-checks.sh", "build-local.sh"))
    for path in files:
        source = path.read_text(encoding="utf-8")
        for offset, words in shell_commands(source.replace("\\\n", "  ")):
            command = next((word for word in words if word not in {"if", "then", "elif", "!", "{"}), "")
            for index, word in enumerate(words):
                if not (match := TMP_PATH.search(word)):
                    continue
                redirected = index > 0 and ">" in words[index - 1]
                if not redirected and command in {"[", "[[", "test", "cat", "ls", "grep", "readlink", "stat"}:
                    continue
                if not redirected and command in {"mktemp", "/usr/bin/mktemp"} and match[0].endswith("XXXXXX"):
                    continue
                line = source.count("\n", 0, offset) + 1
                yield f"{path.relative_to(root)}:{line}: fixed temporary path {match[0]}; use mktemp"


def read_sources(root):
    sources = {}
    for directory, extension in (("core/src", "rs"), ("Sources", "swift")):
        for path in sorted((root / directory).rglob(f"*.{extension}")):
            if extension == "rs" and (path.name == "tests.rs" or path.name.endswith("_tests.rs")):
                continue
            sources[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
    return sources


def read_baseline(root, ref):
    # Git is already required by CI. The static scan and fixture tests can run without it.
    archive = subprocess.run(
        ["git", "archive", ref, "--", "Sources/Helper", *LEGACY_LINE_LIMITS],
        cwd=root, check=True, capture_output=True,
    )
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as snapshot:
        return {
            member.name: snapshot.extractfile(member).read().decode("utf-8")
            for member in snapshot if member.isfile() and member.name.endswith((".rs", ".swift"))
        }


def check_production_build_configs(root):
    """Production build definitions must never enable test-stubs or ALWAYSCONNECT_TEST_ENV."""
    errors = []
    for rel in ("project.yml", "scripts/build-local.sh", "scripts/package-release.sh"):
        path = root / rel
        if not path.is_file():
            continue
        for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if re.search(r'--features\b[^\n]*\btest-stubs\b', line):
                errors.append(f"{rel}:{idx}: production build must not enable test-stubs feature (DESIGN §145.2)")
            if re.search(r'(?:-D\s*ALWAYSCONNECT_TEST_ENV\b|\bALWAYSCONNECT_TEST_ENV\b)', line):
                errors.append(f"{rel}:{idx}: production build must not enable ALWAYSCONNECT_TEST_ENV (DESIGN §150)")
    return errors


def check_checkup_ids(sources):
    """Every Rust Item and Swift LeakCheckItem id must be registered in diagnostics::checkup_id."""
    diag_source = sources.get("core/src/diagnostics.rs")
    if diag_source is None:
        return []
    errors = []
    diag_code = code_only(diag_source, keep_strings=True)
    block = re.search(r'const\s+IDS\s*:\s*&\s*\[\s*&\s*str\s*\]\s*=\s*&\[(.*?)\]\s*;', diag_code, re.S)
    if not block:
        return ["core/src/diagnostics.rs: missing checkup_id IDS whitelist"]
    listed = re.findall(r'"([^"]+)"', block.group(1))
    seen = set()
    for cid in listed:
        if cid in seen:
            errors.append(f"core/src/diagnostics.rs: duplicate checkup_id {cid!r}")
        seen.add(cid)

    def strip_rs_tests(code):
        offset = 0
        while module := TEST_MODULE.search(code, offset):
            depth = 1
            for brace in re.finditer(r'[{}]', code[module.end():]):
                depth += 1 if brace[0] == "{" else -1
                if depth == 0:
                    break
            offset = module.end() + brace.end() if depth == 0 else len(code)
            code = code[:module.start()] + blank(code[module.start():offset]) + code[offset:]
        return code

    rust_ctor = re.compile(r'\bItem\s*::\s*(?:new|observed)\s*\(\s*([^,\n)]+)')
    probe_row = re.compile(r'\brow\s*\(\s*"([^"]+)"')
    probe_verdict = re.compile(r'\bverdict\s*\(\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*"([^"]+)"')
    swift_ctor = re.compile(r'\bLeakCheckItem\s*\(')

    for path, source in sources.items():
        code = code_only(source, keep_strings=True)
        if path.endswith(".rs"):
            code = strip_rs_tests(code)
            for match in rust_ctor.finditer(code):
                arg = match.group(1).strip()
                line = code.count("\n", 0, match.start()) + 1
                lit = re.fullmatch(r'"([^"]+)"', arg)
                if lit:
                    cid = lit.group(1)
                    if cid not in seen:
                        errors.append(
                            f"{path}:{line}: checkup item id {cid!r} is not registered in "
                            "core/src/diagnostics.rs checkup_id IDS"
                        )
                elif not (path == "core/src/leak_probe.rs" and arg == "id"):
                    errors.append(
                        f"{path}:{line}: Item::new/observed must pass a literal checkup id registered "
                        f"in core/src/diagnostics.rs (got {arg!r})"
                    )
            if path == "core/src/leak_probe.rs":
                for pattern in (probe_row, probe_verdict):
                    for match in pattern.finditer(code):
                        cid = match.group(1)
                        if cid not in seen:
                            line = code.count("\n", 0, match.start()) + 1
                            errors.append(
                                f"{path}:{line}: checkup item id {cid!r} is not registered in "
                                "core/src/diagnostics.rs checkup_id IDS"
                            )
        elif path.endswith(".swift"):
            for match in swift_ctor.finditer(code):
                depth = 1
                end = match.end()
                for ch_idx in range(match.end(), len(code)):
                    ch = code[ch_idx]
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            end = ch_idx
                            break
                args = code[match.end():end]
                line = code.count("\n", 0, match.start()) + 1
                id_match = re.search(r'\bid\s*:\s*"([^"]+)"', args)
                if not id_match:
                    errors.append(
                        f"{path}:{line}: LeakCheckItem(...) must pass a literal id registered in "
                        "core/src/diagnostics.rs checkup_id IDS"
                    )
                elif id_match.group(1) not in seen:
                    errors.append(
                        f"{path}:{line}: checkup item id {id_match.group(1)!r} is not registered in "
                        "core/src/diagnostics.rs checkup_id IDS"
                    )
    return errors


def check(root, previous=None):
    sources = read_sources(root)
    harnesses = [path.read_text(encoding="utf-8") for path in sorted((root / "core/scripts").rglob("*.swift"))]
    local = (root / "scripts/local-checks.sh").read_text(encoding="utf-8")
    return (
        check_sources(sources, harnesses, previous)
        + check_checkup_ids(sources)
        + check_test_wiring(root, local)
        + list(check_tmp_files(root))
        + check_production_build_configs(root)
    )


def main():
    try:
        ref = os.environ.get("ARCH_GUARD_BASE")
        errors = check(ROOT, read_baseline(ROOT, ref) if ref else None)
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError) as error:
        print(f"arch guard: {error}", file=sys.stderr)
        return 1
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("arch guard: source size, FFI, timers and test wiring passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
