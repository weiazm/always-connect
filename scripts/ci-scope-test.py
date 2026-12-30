#!/usr/bin/env python3
"""Cases for ci-scope.py: which pull requests skip which CI jobs."""

import importlib.util
import pathlib
import sys

spec = importlib.util.spec_from_file_location(
    "ci_scope", pathlib.Path(__file__).with_name("ci-scope.py"))
scope_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope_module)
scope = scope_module.scope

CASES = [
    # (label, event, files, diff lines, expected)
    ("push to main runs everything", "push", ["DESIGN.md"], {}, {"code": True, "intel": True, "os_e2e": True}),
    ("manual run runs everything", "workflow_dispatch", [], {}, {"code": True, "intel": True, "os_e2e": True}),
    ("unreadable diff runs everything", "pull_request", None, {}, {"code": True, "intel": True, "os_e2e": True}),
    ("documentation only", "pull_request",
     ["DESIGN.md", "docs/mac-proof-checklist.md", "spec/x.md", "docs/features.toml"], {},
     {"code": False, "intel": False, "os_e2e": False}),
    ("CLI action snapshot is not documentation", "pull_request", ["docs/cli-actions.txt"], {},
     {"code": True, "intel": False, "os_e2e": False}),
    ("ordinary Rust change", "pull_request", ["core/src/dns_forwarder.rs", "DESIGN.md"], {},
     {"code": True, "intel": False, "os_e2e": False}),
    ("C ABI change", "pull_request", ["core/src/ffi.rs"], {}, {"code": True, "intel": True, "os_e2e": False}),
    ("C ABI submodule change", "pull_request", ["core/src/ffi/proxy.rs"], {}, {"code": True, "intel": True, "os_e2e": False}),
    ("kernel table offsets", "pull_request", ["core/src/reroute.rs"], {}, {"code": True, "intel": True, "os_e2e": False}),
    ("proxy packet translation", "pull_request", ["core/src/split_proxy/tun_packet.rs"], {}, {"code": True, "intel": True, "os_e2e": False}),
    ("tunnel descriptor I/O", "pull_request", ["core/src/tun/darwin.rs"], {}, {"code": True, "intel": True, "os_e2e": False}),
    ("CI itself", "pull_request", [".github/workflows/ci.yml"], {}, {"code": True, "intel": True, "os_e2e": False}),
    ("Swift without a Rust declaration", "pull_request", ["Sources/App/PanelAndSettings.swift"],
     {"Sources/App/PanelAndSettings.swift": ["+        Text(notice)"]}, {"code": True, "intel": False, "os_e2e": False}),
    ("Swift Rust declaration", "pull_request", ["Sources/Helper/NetworkFallback.swift"],
     {"Sources/Helper/NetworkFallback.swift": ['+@_silgen_name("ac_x") func ac_x()']},
     {"code": True, "intel": True, "os_e2e": False}),
    ("bundled binaries", "pull_request", ["scripts/bundle-openconnect.sh"], {}, {"code": True, "intel": True, "os_e2e": True}),
    ("real macOS runner E2E script", "pull_request", ["scripts/ci-macos-e2e-runner.sh"], {}, {"code": True, "intel": True, "os_e2e": True}),
    ("helper installer script", "pull_request", ["scripts/dev-helper.sh"], {}, {"code": True, "intel": False, "os_e2e": True}),
    ("uninstall script", "pull_request", ["scripts/uninstall.sh"], {}, {"code": True, "intel": False, "os_e2e": True}),
    ("a new version runs what its release needs", "pull_request", ["Sources/App/Info.plist"], {}, {"code": True, "intel": True, "os_e2e": True}),
]

failed = 0
for label, event, files, lines, expected in CASES:
    actual = scope(event, files, lines)
    status = "PASS" if actual == expected else "FAIL"
    if actual != expected:
        failed += 1
    print(f"{status} {label}: {actual}")
sys.exit(1 if failed else 0)
