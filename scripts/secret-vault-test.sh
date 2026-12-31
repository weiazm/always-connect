#!/bin/bash
# Every secret in one keychain item (DESIGN.md §69.19), with an in-memory
# stand-in for the keychain: no prompt, no real keychain item touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
python3 - "$ROOT" "$WORK/ClientPassword.swift" <<'PY'
from pathlib import Path
import sys

root, out = Path(sys.argv[1]), Path(sys.argv[2])
helper_src = (root / "Sources/App/HelperClient.swift").read_text()
control_src = (root / "Sources/App/ControlStatus.swift").read_text()


def decl(src: str, marker: str) -> str:
    idx = src.index(marker)
    opening = src.index("{", idx)
    level = 1
    end = opening + 1
    while level:
        level += (src[end] == "{") - (src[end] == "}")
        end += 1
    return src[idx:end]


control_prompt = decl(control_src, "enum ControlPrompt")
start = helper_src.index("    /// The password, read from the Keychain")
cred_decl = decl(helper_src, "    func credentialsChanged(certificateChanged: Bool = false)")
end = helper_src.index(cred_decl) + len(cred_decl)
password_block = helper_src[start:end]

out.write_text(f"""import Foundation

enum AppRole {{ static var isSettings = false }}
final class SettingsLink {{
    static let shared = SettingsLink()
    func send(_ _: String) {{}}
}}
final class StubOnDemand {{
    var changedCount = 0
    func credentialsChanged() {{ changedCount += 1 }}
}}

{control_prompt}

final class TestHelperClient {{
    let onDemand = StubOnDemand()
    var appliedCount = 0
    func applyCredentialsToRunningSession(certificateChanged: Bool) {{ appliedCount += 1 }}
    enum LoginTurn {{ case accountSaved }}
    var keychainRefused = false
    func continueLogin(after turn: LoginTurn) {{}}
{password_block}
}}
""")
PY
swiftc -O -parse-as-library "$ROOT/Sources/App/KeychainStore.swift" \
    "$WORK/ClientPassword.swift" \
    "$ROOT/core/scripts/SecretVaultTest.swift" \
    -o "$WORK/test" 2>&1 | grep -v "built for newer" || true
"$WORK/test"
DONE=1
