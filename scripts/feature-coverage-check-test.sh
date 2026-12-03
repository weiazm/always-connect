#!/bin/bash
# The real registry must pass, and each fixture verifies a specific rejection.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHECK="$ROOT/scripts/feature-coverage-check.py"
python3 -I "$CHECK"

python3 -I - "$CHECK" <<'PY'
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

checker = sys.argv[1]
registry = '''\
[non_features]
"85" = "Fixture for a maintenance chapter"

[[feature]]
id = "fixture"
title = "Fixture"
design = ["86.1"]
settings = "Fixture settings"
panel = "none: Uses the settings page"
checkup = "fixture.check"
diagnostics_bundle = "fixture.bundle"
share = "todo: Work package 1 adds sharing"
uninstall = "Fixture cleanup"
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
files = {
    "docs/features.toml": registry,
    "DESIGN.md": design,
    "docs/mac-proof-checklist.md": "- [ ] L1（Fixture）\n",
    "Sources/App/ProfileStore.swift": settings,
    "Sources/Shared/Models.swift": "struct Profile: Codable {}\n",
    "Sources/App/ProxyRoutes.swift": "struct ProxyRoute: Codable {}\n",
    "Sources/App/ControlStatus.swift": "",
    "Sources/App/SettingsPages.swift": 'let row = LeakCheckItem(id: "connection.neighbors")\n',
    "Sources/Shared/EgressProtection.swift": '''\
struct EgressProtection: Codable { struct Group: Codable { var enabled = false } }
struct TunnelDNSSettings: Codable {}
struct DNSOverride: Codable { struct Fallback: Codable {} }
''',
    "core/src/network_check.rs": '''\
Item { id: "fixture.check" }
let trimmed = value.trim_matches('"');
Item::new("connection.lan", "Fixture")
// Item { id: "commented.check" }
let sample = "Item { id: \\"example.check\\" }";
let raw = r#"Item { id: "raw.check" }"#;
''',
    "core/src/leak_probe.rs": '''\
row("fixture.probe", "Fixture");
verdict(&mut out, reference, protection, "probe.dns", "Fixture");
''',
    "core/src/diagnostics.rs": 'Section { id: "fixture.bundle" }\n',
    "scripts/example-test.sh": "",
}


def verify(label, expected=None, changes=None):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        for path, content in (files | (changes or {})).items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        result = subprocess.run([sys.executable, "-I", checker, "--root", directory],
                                capture_output=True, text=True)
        output = result.stdout + result.stderr
        if expected is None:
            passed = result.returncode == 0
        else:
            passed = result.returncode == 1 and expected in output
        if not passed:
            raise SystemExit(f"FAIL {label}: exit {result.returncode}\n{output}")
        print(f"PASS {label}")


def edit(label, expected, old, new):
    assert old in registry
    verify(label, expected, {"docs/features.toml": registry.replace(old, new, 1)})


verify("valid registry, including nested model and stored property observer")
edit("missing surface", "fixture.panel: expected", 'panel = "none: Uses the settings page"\n', "")
edit("none without a reason", "fixture.panel: none: requires a reason", "none: Uses the settings page", "none:  ")
edit("todo without a reason", "fixture.share: todo: requires a reason", "todo: Work package 1 adds sharing", "todo:")
edit("commented checkup id", "fixture.checkup: unknown id commented.check", "fixture.check", "commented.check")
edit("checkup id inside a string", "fixture.checkup: unknown id example.check", "fixture.check", "example.check")
edit("checkup id inside a raw string", "fixture.checkup: unknown id raw.check", "fixture.check", "raw.check")
edit("real active probe id", None, "fixture.check", "fixture.probe")
edit("probe verdict id", None, "fixture.check", "probe.dns")
edit("Rust constructor checkup id", None, "fixture.check", "connection.lan")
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
verify("duplicate DESIGN chapter", "DESIGN section 86: duplicate chapter", {"DESIGN.md": design + "## 八十六、重复\n"})
verify("new Swift setting without share decision", "settings_fields.AppSettings.tunnelDNS: missing share decision",
       {"Sources/App/ProfileStore.swift": settings.replace("    let oldVersion", "    var tunnelDNS: String?\n    let oldVersion")})
edit("stale Swift setting", "settings_fields.AppSettings.removed: no stored Swift property", "oldVersion =", "removed =")
PY
