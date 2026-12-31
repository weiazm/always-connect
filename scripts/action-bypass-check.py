#!/usr/bin/env python3
"""Reject new direct writes from the SwiftUI and AppKit interface files."""

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys


ALLOWLIST = "scripts/action-bypass-allowlist.txt"
SWIFT_TEXT = re.compile(
    r'//[^\n]*|/\*.*?\*/|(?P<hash>#+)(?P<quote>"""|").*?(?P=quote)(?P=hash)'
    r'|""".*?"""|"(?:\\.|[^"\\\n])*"', re.S,
)
UI_SOURCE = re.compile(
    r"\bimport\s+SwiftUI\b|:\s*(?:NSView|NSViewController|NSWindowController|NSWindowDelegate)\b"
)
UI_FILENAME = re.compile(r"(?:Page|Panel|View|Window)s?$")
# Calls that read data, test a draft, or refresh presentation from existing state.
HELPER_READS = set("""
    certificateDER evaluateRule fetchConnections fetchEgressJSON
    fetchNetworkHeld fetchObservability fetchSessionInfo fetchSplitStatusForDiagnostics fetchStats fetchTrustedLoginGateway
    probeManagedProxy refreshEgress refreshPreProtectionFlows refreshSplitActivity refreshStatus remoteSnapshot runLeakCheck
    sampleDNSCandidate storedPassword waitUntilServiceAnswers
""".split())
STORE_READS = set("""
    loadAppSettings loadDropHistory loadProfile loadRules loadServers loadUsername
    selectedServerName trimmedDropHistory
""".split())


def code_text(source):
    return SWIFT_TEXT.sub(lambda match: re.sub(r"[^\n]", " ", match[0]), source)


def methods(source, kind, name):
    # The top-level type ends on an unindented brace. Its API methods are
    # indented one level. Private methods cannot be called by a UI file.
    declaration = re.search(rf"\b{kind}\s+{name}\b[^{{}}]*\{{(.*?)^\}}", source, re.M | re.S)
    if declaration is None:
        raise ValueError(f"Swift {kind} {name} not found")
    method_declarations = re.findall(
        r"^(?: {4}|\t)((?:(?:@\w+(?:\([^\n]*?\))?|\w+)[ \t]+)*)func\s+(\w+)",
        declaration[1], re.M,
    )
    return {name for modifiers, name in method_declarations
            if not {"private", "fileprivate"}.intersection(modifiers.split())}


def alternatives(names):
    return "|".join(map(re.escape, sorted(names))) or r"(?!)"


def presentation_preference(path, source, code, match):
    # Inspect just this call's arguments. A navigation write on the same
    # line cannot exempt an unrelated write, and newlines are immaterial.
    start = re.match(r"\s*\(", code[match.end():])
    if start is None:
        return False
    start = match.end() + start.end()
    depth = 1
    for token in re.finditer(r"[()]", code[start:]):
        depth += 1 if token[0] == "(" else -1
        if depth == 0:
            args = source[start:start + token.start()].strip()
            if match.lastgroup == "storage":
                # The panel's one-time note only remembers that it was read.
                return args in {'"settingsTab"', '"splitSection"', "ProfileStore.connectionMovedNoteKey"}
            key = re.search(r"\bforKey:\s*(.+)$", args)
            return key is not None and (key[1] in {'"settingsTab"', '"splitSection"'}
                                       or (key[1] == "positionKey" and path.name == "AlwaysConnectApp.swift"))
    return False


def violations(root):
    app = root / "Sources/App"
    helper_source = code_text((app / "HelperClient.swift").read_text(encoding="utf-8"))
    store_source = code_text((app / "ProfileStore.swift").read_text(encoding="utf-8"))
    helper_methods = methods(helper_source, "class", "HelperClient")
    for path in sorted(app.glob("HelperClient+*.swift")):
        if path.name.endswith("+FFI.swift"):
            continue
        extension_source = code_text(path.read_text(encoding="utf-8"))
        helper_methods.update(methods(extension_source, "extension", "HelperClient"))
    helper_writes = helper_methods - HELPER_READS
    store_writes = methods(store_source, "enum", "ProfileStore") - STORE_READS
    patterns = (
        # Match by HelperClient method name so aliases and trailing closures count.
        rf"\.\s*`?(?P<helper>{alternatives(helper_writes)})\b",
        rf"\bProfileStore\s*\.\s*`?(?P<store>{alternatives(store_writes)})\b",
        r"\bConfigShare\s*\.\s*(?P<share>importNow|undo)\b",
        r"\bHelperInstaller\s*\.\s*(?P<installer>install|forceRecover)\b",
        r"\bNetworkReset\s*\.\s*(?P<recover>run)\b",
        r"\bAppQuit\s*\.\s*(?P<quit>request)\b",
        r"\bSettingsLink\s*\.\s*shared\s*\.\s*(?P<link>send)\b",
        r"\bUserDefaults\s*(?:\.\s*standard|\([^()]*\))\s*\??\s*\.\s*"
        r"(?P<defaults>set|setValue|removeObject|setPersistentDomain|removePersistentDomain)\b",
        r"@(?P<storage>AppStorage)\b",
    )
    pattern = re.compile("|".join(f"(?:{entry})" for entry in patterns))
    hits = []
    for path in sorted(app.rglob("*.swift")):
        source = path.read_text(encoding="utf-8")
        code = code_text(source)
        if not (UI_SOURCE.search(code) or UI_FILENAME.search(path.stem)):
            continue
        lines = code.splitlines()
        for match in pattern.finditer(code):
            if match.lastgroup in {"storage", "defaults"} and presentation_preference(path, source, code, match):
                continue
            line = code.count("\n", 0, match.start(match.lastgroup)) + 1
            statement = " ".join(lines[line - 1].split())
            hits.append((f"{path.relative_to(root).as_posix()}\t{match[match.lastgroup]}\t{statement}", line))
    return hits


def entries(content):
    return Counter(line for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def base_entries(root, base):
    git = ["git", "-C", str(root)]
    path = subprocess.check_output([*git, "ls-tree", "--name-only", base, "--", ALLOWLIST], text=True)
    if not path.strip():
        # The first PR introducing the allowlist has no earlier baseline.
        return None
    return entries(subprocess.check_output([*git, "show", f"{base}:{ALLOWLIST}"], text=True))


def check(root, base):
    allowed = entries((root / ALLOWLIST).read_text(encoding="utf-8"))
    hits = violations(root)
    remaining = allowed.copy()
    errors = []
    for entry, line in hits:
        if remaining[entry] > 0:
            remaining[entry] -= 1
        else:
            path, method, _ = entry.split("\t", maxsplit=2)
            errors.append(f"{path}:{line}: {method} bypasses ActionDispatcher")
    errors.extend(f"{ALLOWLIST}: remove stale entry {entry}" for entry in sorted(+remaining))
    if base:
        previous = base_entries(root, base)
        if previous is not None:
            errors.extend(f"{ALLOWLIST}: new entry {entry}" for entry in sorted(allowed - previous))
    for error in errors:
        print(f"FAIL {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"PASS action bypass ({len(hits)} existing calls)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--base", help="Git revision whose allowlist can only shrink")
    args = parser.parse_args()
    try:
        return check(args.root, args.base)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"FAIL action bypass: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
