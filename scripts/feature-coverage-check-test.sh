#!/bin/bash
# The real registry must pass, and each fixture verifies a specific rejection.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHECK="$ROOT/scripts/feature-coverage-check.py"
BYPASS="$ROOT/scripts/action-bypass-check.py"
python3 -I "$CHECK"
if [ -n "${ACTION_BYPASS_BASE:-}" ]; then
    python3 -I "$BYPASS" --base "$ACTION_BYPASS_BASE"
else
    python3 -I "$BYPASS"
fi

python3 -I - "$CHECK" "$BYPASS" <<'PY'
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

checker, bypass = sys.argv[1:]
registry = '''\
[non_features]
"85" = "Fixture for a maintenance chapter"

[[feature]]
id = "fixture"
title = "Fixture"
design = ["86.1"]
settings = "Fixture settings"
panel = "none: Uses the settings page"
panel_status = ["fixtureRunning"]
checkup = "fixture.check"
diagnostics_bundle = "fixture.bundle"
share = "todo: Work package 1 adds sharing"
uninstall = "Fixture cleanup"
cli = ["fixture.read", "fixture.set", "todo: W4 add another switch"]
tests = ["scripts/example-test.sh"]
mac_proof = "L1"

[settings_fields.AppSettings]
enabled = "general.enabled"
observed = "none: Local setting"
oldVersion = "none: Migration marker"

[settings_fields."EgressProtection.Group"]
enabled = "none: Import starts paused"
'''
settings = '''\
struct AppSettings: Codable {
    // var commented: Int
    private(set) var enabled = false
    var computed: Bool
    { enabled }
    var observed: Int { didSet { log() } }
    let oldVersion: String = "not a brace: }"
    static var typeProperty = false
    struct Nested {
        var unrelated: Int
    }
    func doSomething() {
        var local = false
    }
}
'''
design = "## 八十四、Existing\n## 八十五、Maintenance\n## 86、Feature\n### 86.1 Settings\n"
actions = ("# id kind human feature command\n"
           "fixture.read\tread\tnone\tfixture\tfixture read\n"
           "fixture.set\twrite\tphone\tfixture\tfixture set --to <value>\n")
files = {
    "docs/features.toml": registry,
    "docs/cli-actions.txt": actions,
    "DESIGN.md": design,
    "docs/mac-proof-checklist.md": "- [ ] L1（Fixture）\n",
    "Sources/App/ProfileStore.swift": settings,
    "Sources/Shared/Models.swift": "struct Profile: Codable {}\n",
    "Sources/App/ProxyRoutes.swift": "struct ProxyRoute: Codable {}\n",
    "Sources/App/ControlStatus.swift": "",
    "Sources/App/DiagnosticCheckup.swift": "",
    "Sources/App/DiagnosticsSettingsPage.swift": 'let row = LeakCheckItem(id: "connection.neighbors")\n',
    "Sources/App/SettingsPages.swift": "",
    "Sources/Shared/EgressProtection.swift": '''\
struct EgressProtection: Codable { struct Group: Codable { var enabled = false } }
struct TunnelDNSSettings: Codable {}
struct DNSOverride: Codable { struct Fallback: Codable {} }
''',
    "core/src/network_check.rs": '''\
Item { id: "fixture.check" }
let trimmed = value.trim_matches('"');
Item::new("connection.lan", "Fixture")
Item::observed("protection.pf", "Fixture")
// Item { id: "commented.check" }
let sample = "Item { id: \\"example.check\\" }";
let raw = r#"Item { id: "raw.check" }"#;
''',
    "core/src/leak_probe.rs": '''\
row("fixture.probe", "Fixture");
verdict(&mut out, reference, protection, "probe.dns", "Fixture");
''',
    "core/src/diagnostics.rs": 'Section { id: "fixture.bundle" }\n',
    "core/src/network_snapshot/system.rs": "",
    "core/src/skywalk_residuals.rs": "",
    "scripts/example-test.sh": "",
    "Sources/App/HelperClient.swift": (
        "final class HelperClient {\n"
        "    @Published private(set) var fixtureRunning = false\n"
        "    var hiddenState: Bool { false }\n"
        "    // var commentedState = 1\n"
        "}\n"
    ),
    "Sources/App/FixturePanel.swift": "Text(manager.fixtureRunning ? \"on\" : \"off\")\n// manager.hiddenState\n",
}


def write(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def run_check(label, script, root, expected=None, *args):
    result = subprocess.run([sys.executable, "-I", script, "--root", str(root), *args],
                            capture_output=True, text=True)
    output = result.stdout + result.stderr
    if expected is None:
        passed = result.returncode == 0
    else:
        passed = result.returncode == 1 and expected in output
    if not passed:
        raise SystemExit(f"FAIL {label}: exit {result.returncode}\n{output}")
    print(f"PASS {label}")


def verify(label, expected=None, changes=None):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        for path, content in (files | (changes or {})).items():
            write(root, path, content)
        run_check(label, checker, root, expected)


def edit(label, expected, old, new):
    assert old in registry
    verify(label, expected, {"docs/features.toml": registry.replace(old, new, 1)})


verify("valid registry, including nested model and stored property observer")
edit("missing surface", "fixture.panel: expected", 'panel = "none: Uses the settings page"\n', "")
edit("none without a reason", "fixture.panel: none: requires a reason", "none: Uses the settings page", "none:  ")
edit("missing panel status", "fixture.panel_status: expected", 'panel_status = ["fixtureRunning"]\n', "")
edit("panel status from a setting", "fixture.panel_status: settings.enabled is not a state",
     '["fixtureRunning"]', '["settings.enabled"]')
edit("commented service state", "fixture.panel_status: commentedState is not a state",
     '["fixtureRunning"]', '["commentedState"]')
edit("service state the panel never reads", "fixture.panel_status: the panel never reads manager.hiddenState",
     '["fixtureRunning"]', '["fixtureRunning", "hiddenState"]')
edit("panel status exemption", None, '["fixtureRunning"]', '"none: No panel row"')
edit("panel status reference as text", "fixture.panel_status: expected a list",
     '["fixtureRunning"]', '"fixtureRunning"')
edit("todo without a reason", "fixture.share: todo: requires a reason", "todo: Work package 1 adds sharing", "todo:")
edit("commented checkup id", "fixture.checkup: unknown id commented.check", "fixture.check", "commented.check")
edit("checkup id inside a string", "fixture.checkup: unknown id example.check", "fixture.check", "example.check")
edit("checkup id inside a raw string", "fixture.checkup: unknown id raw.check", "fixture.check", "raw.check")
edit("real active probe id", None, "fixture.check", "fixture.probe")
edit("probe verdict id", None, "fixture.check", "probe.dns")
edit("Rust constructor checkup id", None, "fixture.check", "connection.lan")
edit("Rust observed checkup id", None, "fixture.check", "protection.pf")
edit("Swift checkup id", None, "fixture.check", "connection.neighbors")
edit("several checkup ids", None, 'checkup = "fixture.check"', 'checkup = ["fixture.check", "fixture.probe"]')
edit("unknown id in a list", "fixture.checkup: unknown id fixture.bundle",
     'checkup = "fixture.check"', 'checkup = ["fixture.check", "fixture.bundle"]')
edit("unknown diagnostic section", "fixture.diagnostics_bundle: unknown id fixture.check", "fixture.bundle", "fixture.check")
edit("unknown test file", "test file not found", "example-test.sh", "missing-test.sh")
edit("unlisted Mac proof", "fixture.mac_proof: expected a checklist id", '"L1"', '"L999"')
edit("empty Mac proof exemption", "fixture.mac_proof: none: requires a reason", '"L1"', '"none:"')
edit("nonexistent DESIGN subsection", "unknown DESIGN section 86.9", "86.1", "86.9")
verify("new unregistered DESIGN chapter", "DESIGN section 87: register", {"DESIGN.md": design + "## 八十七、新章节\n"})
verify("maintenance subsection registers the chapter", changes={
    "DESIGN.md": design + "## 八十七、新章节\n### 87.2 Maintenance\n",
    "docs/features.toml": registry.replace("[non_features]", '[non_features]\n"87.2" = "Maintenance"'),
})
edit("unknown maintenance subsection", "non_features.85.2: expected a DESIGN section", '"85" =', '"85.2" =')
edit("maintenance subsection already registered as a feature", "non_features.86.1: already referenced",
     "[non_features]", '[non_features]\n"86.1" = "Maintenance"')
verify("duplicate DESIGN chapter", "DESIGN section 86: duplicate chapter", {"DESIGN.md": design + "## 八十六、重复\n"})
verify("new Swift setting without share decision", "settings_fields.AppSettings.tunnelDNS: missing share decision",
       {"Sources/App/ProfileStore.swift": settings.replace("    let oldVersion", "    var tunnelDNS: String?\n    let oldVersion")})
edit("stale Swift setting", "settings_fields.AppSettings.removed: no stored Swift property", "oldVersion =", "removed =")

cli_entry = 'cli = ["fixture.read", "fixture.set", "todo: W4 add another switch"]'
edit("missing CLI surface", "fixture.cli: expected", cli_entry, "")
edit("empty CLI list", "fixture.cli: expected", cli_entry, "cli = []")
edit("unknown command", "fixture.cli: unknown action fixture.typo", '"fixture.read"', '"fixture.typo"')
edit("action absent from its feature's CLI surface", "fixture.cli: missing action fixture.read", '"fixture.read", ', "")
edit("duplicate CLI registration", "fixture.cli: duplicate action fixture.read", '"fixture.set"', '"fixture.read"')
verify("action has no feature", "action fixture.set has unknown feature missing",
       {"docs/cli-actions.txt": actions.replace("phone\tfixture", "phone\tmissing")})
features, settings_fields = registry.split('[settings_fields.AppSettings]', 1)
second_feature = features[features.index('[[feature]]'):].replace('id = "fixture"', 'id = "other"')
verify("action registered under the wrong feature", "other.cli: action fixture.read belongs to fixture",
       {"docs/features.toml": features + second_feature + '[settings_fields.AppSettings]' + settings_fields})
verify("duplicate action in the snapshot", "duplicate action fixture.set",
       {"docs/cli-actions.txt": actions + "fixture.set\twrite\tphone\tfixture\tfixture set\n"})
verify("malformed action", "expected TSV columns id kind human feature command",
       {"docs/cli-actions.txt": actions.replace("write\tphone", "write\tunexpected")})
verify("space-separated rows", "expected TSV columns", {"docs/cli-actions.txt": actions.replace("\t", " ")})
verify("empty action snapshot", "expected at least one action", {"docs/cli-actions.txt": "# Only a comment\n"})

with TemporaryDirectory() as directory:
    root = Path(directory)
    for path, content in files.items():
        if path != "docs/cli-actions.txt":
            write(root, path, content)
    run_check("missing snapshot with registered actions", checker, root, "docs/cli-actions.txt")
    write(root, "docs/features.toml", registry.replace(cli_entry, 'cli = "todo: add command"'))
    run_check("missing snapshot even with no registered actions", checker, root, "docs/cli-actions.txt")

with TemporaryDirectory() as directory:
    root = Path(directory)
    prefix = "Sources/App/"
    allowlist = "scripts/action-bypass-allowlist.txt"
    panel = prefix + "ExamplePanel.swift"
    direct_call = "controller.switchServer(to: draft)"
    record = f"{panel}\tswitchServer\t{direct_call}\n"
    sources = '''\
import SwiftUI
let controller = HelperClient.shared
controller.refreshStatus()
ProfileStore.loadProfile()
ActionDispatcher.shared.perform(id: "fixture.set")
UserDefaults.standard.set("general",
                          forKey: "settingsTab")
@AppStorage("splitSection") var tab = "direct"
// controller.switchServer(to: "comment")
let sample = "controller.switchServer(to: old)"
let raw = #"ProfileStore.saveProfile(draft)"#
'''
    write(root, prefix + "HelperClient.swift", '''\
final class HelperClient {
    func refreshStatus() {}
}
''')
    write(root, prefix + "HelperClient+Connection.swift", '''\
extension HelperClient {
    func switchServer(to target: String) {}
}
''')
    write(root, prefix + "HelperClient+ServiceAdmin.swift", '''\
extension HelperClient {
    @MainActor func futureMutation() {}
}
''')
    write(root, prefix + "ProfileStore.swift", '''\
enum ProfileStore {
    static func loadProfile() {}
    static func saveProfile(_ draft: String) {}
}
''')
    write(root, prefix + "ActionDispatcher.swift", direct_call)
    write(root, panel, sources + direct_call + "\n")
    write(root, allowlist, record)
    run_check("existing direct invocation alongside reads and dispatch", bypass, root)

    write(root, panel, sources + direct_call + "\n" + direct_call + "\n")
    run_check("repeated bypass counts separately", bypass, root, "switchServer bypasses ActionDispatcher")
    for label, code, method in (
        ("new helper mutation", "controller.futureMutation()", "futureMutation"),
        ("multiline access and callback", "let callback = controller\n    .switchServer", "switchServer"),
        ("settings model write", "ProfileStore.saveProfile(draft)", "saveProfile"),
        ("settings import bypass", "ConfigShare.importNow(file)", "importNow"),
        ("recover bypass", "NetworkReset.run { _ in }", "run"),
        ("direct preference write", 'UserDefaults.standard.set(false, forKey: "dropProtection")', "set"),
        ("navigation write cannot exempt a second preference write",
         'UserDefaults.standard.set("general", forKey: "settingsTab"); '
         'UserDefaults.standard.removeObject(forKey: "dropProtection")', "removeObject"),
        ("persistent preference binding", '@AppStorage("dropProtection") var on = false', "AppStorage"),
    ):
        write(root, panel, sources + direct_call + "\n" + code + "\n")
        run_check(label, bypass, root, f"{method} bypasses ActionDispatcher")

    write(root, panel, sources + direct_call + "\n")
    appkit = prefix + "ExampleController.swift"
    write(root, appkit, "import AppKit\nclass ExampleController: NSViewController {\n"
          "    func apply() { ProfileStore.saveProfile(draft) }\n}\n")
    run_check("AppKit controller write", bypass, root, f"{appkit}:3: saveProfile bypasses")
    (root / appkit).unlink()

    git = ["git", "-C", str(root)]
    subprocess.run([*git, "init", "--quiet"], check=True)
    subprocess.run([*git, "add", allowlist], check=True)
    subprocess.run([*git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                    "commit", "--quiet", "-m", "Initial allowlist"], check=True)
    write(root, panel, sources + direct_call + "\n" + direct_call + "\n")
    write(root, allowlist, record * 2)
    run_check("no allowlist growth against the PR base", bypass, root, "new entry", "--base", "HEAD")
    write(root, panel, sources)
    run_check("stale allowlist after migration", bypass, root, "remove stale entry")
    write(root, allowlist, "# Existing writes have been migrated.\n")
    run_check("allowlist may shrink", bypass, root, None, "--base", "HEAD")
PY
