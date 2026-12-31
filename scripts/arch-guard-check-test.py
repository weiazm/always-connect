#!/usr/bin/env python3
"""Offline fixtures for the architecture guard (no build or network access)."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "arch_guard", Path(__file__).with_name("arch-guard-check.py"),
)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

WORKFLOW = """\
jobs:
  checks:
    steps:
      - name: Linux fixtures
        run: |
          python3 -I scripts/linux-test.py
          cat <<'EXAMPLE'
          scripts/unwired-test.sh
          EXAMPLE
      - run: >-
          env MODE=fixture ruby
          scripts/extra-test.rb
"""
LOCAL = """\
PARALLEL="mac-test"
SERIAL="second-test"
check_mac-test() { "$REPO/scripts/mac-test.sh" && pass mac-test || fail mac-test; }
check_second-test() {
    /bin/bash "$REPO/scripts/second-test.sh"
}
check_unscheduled() { "$REPO/scripts/unwired-test.sh"; }
"""
RUST = '''\
#[no_mangle]
pub extern "C" fn ac_connected() {}
pub unsafe extern "C" fn ac_fixture() {}
// pub extern "C" fn ac_comment() {}
const EXAMPLE: &str = r#"pub extern "C" fn ac_example() {}"#;
#[cfg(test)]
#[allow(dead_code)]
mod tests {
    pub extern "C" fn ac_test_only() {}
}
#[cfg(test)]
#[no_mangle]
pub extern "C" fn ac_test_item() {}
'''
APP = '''\
@_silgen_name("ac_connected") private func connected()
// Timer.publish(every: 1)
/* /* nested */ Timer.publish(every: 1) */
let example = "Timer.publish(every: 1)"
let raw = #"Timer.publish(every: 1)"#
let timer = Timer.publish(
    every: period(1),
    tolerance: 0.4,
    on: .main,
    in: .common
)
'''
HELPER = '''\
let idle = DispatchSource.makeTimerSource(queue: idleQueue)
let quick = DispatchSource.makeTimerSource(queue: idleQueue)
// let example = Timer.scheduledTimer(withTimeInterval: 1, repeats: true)
'''


class ArchitectureGuardTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="arch-guard-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.put("core/src/engine.rs", RUST)
        self.put("core/scripts/Fixture.swift", '@_silgen_name("ac_fixture") func fixture()')
        self.put("Sources/App/Screen.swift", APP)
        self.put("Sources/Helper/Daemon.swift", HELPER)
        self.put(".github/workflows/ci.yml", WORKFLOW)
        self.put("scripts/local-checks.sh", LOCAL)
        self.put("scripts/build-local.sh", 'work=$(mktemp -d /tmp/alwaysconnect-build.XXXXXX)\n')
        scripts = ["linux-test.py", "extra-test.rb", "mac-test.sh", "second-test.sh", "own-drop-test.sh", "vm-tests/host.py"]
        for script in scripts:
            self.put(f"scripts/{script}", "")
        self.register(*scripts)

    def put(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def register(self, *scripts):
        entries = [f"scripts/{script}" for script in scripts]
        self.put("docs/features.toml", f"[[feature]]\nid = 'fixture'\ntests = {entries!r}\n")

    def test_clean_tree(self):
        self.put("core/src/engine/tests.rs", RUST * 200)
        self.put("core/src/engine_tests.rs", RUST * 200)
        self.put("scripts/fixed-test.sh", '''\
# echo x >/tmp/ac-comment
test -f /tmp/ac-product-output
cat < /tmp/ac-product-output
ls -d /tmp/alwaysconnect-product-output.*
''')
        self.assertEqual(guard.check(self.root), [])

    def test_what_made_the_outage_cannot_come_back(self):
        self.put("core/src/oc_engine/lifecycle.rs", "fn run() { let c = self.core.lock().unwrap(); }\n")
        self.put("core/src/oc_engine/storm_tests.rs", "fn t() { shared.core.lock(); }\n")
        self.put("Sources/App/HelperClient.swift", "func ask() { ensureConnection { proxy in } }\n")
        self.put("core/src/path.rs", '// "en0"\n#[cfg(test)]\nmod tests { const A: &str = "en0"; }\n')
        self.assertEqual(guard.check(self.root), [])
        self.put("core/src/oc_engine/lifecycle.rs", "fn run() { self.core.lock(); }\nfn status() { self.core.try_lock(); }\n")
        self.put("core/src/oc_engine/check.rs", "fn status() {\n shared.core\n  .lock(); }\n")
        self.put("core/src/path.rs", 'fn path() -> &str { "en0" }\n')
        self.put("Sources/App/Panel.swift", "func stop() {\n    client.ensureConnection { $0.disconnect {} }\n}\n")
        errors = guard.check(self.root)
        self.assertEqual([error.split(": ")[0] for error in errors], [
            "core/src/oc_engine/check.rs:2", "core/src/oc_engine/lifecycle.rs:2", "core/src/path.rs:1", "Sources/App/Panel.swift:2"])

    def test_decision_code_cannot_read_guard_snapshots(self):
        self.put("Sources/Helper/HelperDaemon+ReadSnapshot.swift",
                 "let a = CLIOrchestrator.localNetworkHeldSnapshot()\nlet b = NetworkGuard.shared.isBlockingOwnSnapshot\n")
        self.put("core/src/network_events.rs", "let _ = guard.held_snapshot();\n")
        self.assertEqual(guard.check(self.root), [])
        self.put("Sources/Helper/HelperDaemon.swift", "let x = NetworkGuard.shared.isBlockingOwnSnapshot\nlet y = CLIOrchestrator.localNetworkHeldSnapshot()\n")
        self.put("core/src/oc_engine/split.rs", "let _ = self.guard.held_snapshot();\n")
        self.put("core/src/oc_engine/lifecycle.rs", "let a = self.guard.is_blocking_own_snapshot();\nlet b = self.guard.is_holding_snapshot();\n")
        self.put("core/src/split_proxy/managed.rs", "let _ = crate::oc_engine::local_network_held_snapshot(p);\n")
        errors = guard.check(self.root)
        self.assertEqual([error.split(": ")[0] for error in errors], [
            "core/src/oc_engine/lifecycle.rs:2",
            "core/src/oc_engine/split.rs:1",
            "core/src/split_proxy/managed.rs:1",
            "Sources/Helper/HelperDaemon.swift:1",
            "Sources/Helper/HelperDaemon.swift:2",
        ])

    def test_general_limit_accepts_1400_and_rejects_1401(self):
        self.put("Sources/App/Large.swift", "//\n" * 1400)
        self.put("core/src/large.rs", "//\n" * 1401)
        self.assertEqual(guard.check(self.root), ["core/src/large.rs: 1401 lines exceed limit 1400"])

    def test_legacy_hard_limit(self):
        path = "core/src/legacy_fixture.rs"
        self.put(path, "//\n" * 1501)
        with patch.object(guard, "LEGACY_LINE_LIMITS", {path: 1500}):
            self.assertEqual(guard.check(self.root), [f"{path}: 1501 lines exceed limit 1500"])

    def test_legacy_file_cannot_grow_under_fixed_ceiling(self):
        path = "core/src/legacy_fixture.rs"
        with patch.object(guard, "LEGACY_LINE_LIMITS", {path: 1500}):
            self.put(path, "//\n" * 1450)
            previous = guard.read_sources(self.root)
            self.assertEqual(guard.check(self.root, previous), [])
            self.put(path, "//\n" * 1451)
            self.assertEqual(guard.check(self.root, previous), [f"{path}: 1451 lines exceed limit 1450"])
            self.put(path, "//\n" * 1400)
            self.assertEqual(guard.check(self.root, previous), [])
            previous = guard.read_sources(self.root)
            self.put(path, "//\n" * 1401)
            self.assertEqual(guard.check(self.root, previous), [f"{path}: 1401 lines exceed limit 1400"])

    def test_legacy_ffi_only_exempts_the_listed_symbol(self):
        self.put("core/src/legacy_fixture.rs", 'pub extern "C" fn ac_fixture_legacy() {}\n')
        self.put("core/src/dead.rs", 'pub extern "C" fn ac_unused() {}\n')
        with patch.object(guard, "LEGACY_FFI", {"ac_fixture_legacy"}):
            self.assertEqual(guard.check(self.root), [
                "core/src/dead.rs:1: FFI export ac_unused has no @_silgen_name declaration",
            ])

    def test_unused_ffi_requires_a_real_declaration(self):
        self.put("core/src/dead.rs", 'pub unsafe extern "C" fn ac_unused() {}\n')
        self.put("Sources/App/Comment.swift", '''\
// @_silgen_name("ac_unused") func ignored()
let name = "ac_unused"
let example = """
@_silgen_name("ac_unused") func alsoIgnored()
"""
''')
        self.assertEqual(guard.check(self.root), ["core/src/dead.rs:1: FFI export ac_unused has no @_silgen_name declaration"])

    def test_app_tolerance_must_be_a_top_level_argument(self):
        self.put("Sources/App/Missing.swift", '''\
let timer = Timer.publish(every: period(tolerance: 1), /* tolerance: 0.4 */ on: .main, in: .common)
''')
        self.assertEqual(guard.check(self.root), ["Sources/App/Missing.swift:1: Timer.publish requires an explicit tolerance:"])

    def test_helper_timer_limit(self):
        self.put("Sources/Helper/Extra.swift", "let poll = Timer.scheduledTimer(withTimeInterval: 1, repeats: true)\n")
        self.assertTrue(guard.check(self.root)[0].startswith("Sources/Helper: 3 timers exceed limit 2"))

    def test_helper_timer_count_cannot_rebound(self):
        previous = guard.read_sources(self.root)
        previous["Sources/Helper/Daemon.swift"] = HELPER.splitlines()[0]
        self.assertTrue(guard.check(self.root, previous)[0].startswith("Sources/Helper: 2 timers exceed limit 1"))

    def test_path_mentions_and_unscheduled_functions_do_not_count_as_runs(self):
        self.put("scripts/unwired-test.sh", "")
        self.register("unwired-test.sh")
        self.put(".github/workflows/ci.yml", WORKFLOW + '''\
      - name: scripts/unwired-test.sh
        # run: scripts/unwired-test.sh
        env:
          run: scripts/unwired-test.sh
        run: |
          echo scripts/unwired-test.sh
          SCRIPT=scripts/unwired-test.sh
          bash scripts/unwired-test.sh.old
          bash -n scripts/unwired-test.sh
''')
        self.assertEqual(guard.check(self.root), [
            "docs/features.toml: scripts/unwired-test.sh is not called by CI or local-checks.sh",
        ])

    def test_shared_tmp_writes(self):
        cases = {
            "scripts/bad-test.sh": 'printf x > "/tmp/ac-fixed"\n',
            "scripts/build-local.sh": 'touch /tmp/alwaysconnect-fixed\n',
            "scripts/local-checks.sh": LOCAL + 'cat "$log" \\\n  >>/tmp/ac-local-fixed\n',
        }
        for path, source in cases.items():
            with self.subTest(path=path):
                file = self.root / path
                before = file.read_text() if file.exists() else ""
                self.put(path, source)
                errors = guard.check(self.root)
                self.assertEqual(len(errors), 1)
                self.assertTrue(errors[0].startswith(path + ":"))
                self.assertIn("fixed temporary path", errors[0])
                self.put(path, before)

    def test_production_code_cannot_use_test_tool_stubs(self):
        cases = (
            ("Sources/App/Leak.swift", '@_silgen_name("ac_test_set_tool_root") func x(_ p: UnsafePointer<CChar>) -> UInt32\n', "production App"),
            ("Sources/App/LeakEnv.swift", 'let r = TestEnvOverrides.value("ALWAYSCONNECT_TEST_ROOT")\n', "production App"),
            ("Sources/Helper/Leak.swift", '@_silgen_name("ac_test_set_tool_root") func x(_ p: UnsafePointer<CChar>) -> UInt32\n', "production Helper"),
            ("core/src/control/leak.rs", 'fn f() { let _ = crate::child_io::set_test_tool_root(None); }\n', "CLI control code"),
            ("core/src/child_io.rs", 'fn f() { let _ = std::env::var_os("ALWAYSCONNECT_TEST_ROOT"); }\n', "child_io must not read ALWAYSCONNECT_TEST_ROOT"),
        )
        for path, source, expected in cases:
            with self.subTest(path=path):
                self.put(path, source)
                errors = guard.check(self.root)
                self.assertTrue(any(expected in e for e in errors), f"expected {expected!r} in {errors}")
                (self.root / path).unlink()
        self.put("project.yml", "run: cargo build --release --features test-stubs\n")
        errors = guard.check(self.root)
        self.assertTrue(any("production build must not enable test-stubs" in e for e in errors), errors)

    def test_unregistered_alwaysconnect_env_var_and_direct_app_env_read_fail(self):
        self.put("Sources/App/Sneaky.swift", 'let x = TestEnvOverrides.value("ALWAYSCONNECT_SNEAKY_BACKDOOR")\n')
        errors = guard.check(self.root)
        self.assertTrue(any("ALWAYSCONNECT_SNEAKY_BACKDOOR" in e for e in errors), errors)

        self.put("Sources/App/Sneaky.swift", 'let x = ProcessInfo.processInfo.environment["HOME"]\n')
        errors = guard.check(self.root)
        self.assertTrue(any("ProcessInfo.processInfo.environment" in e for e in errors), errors)

        self.put("Sources/App/Sneaky.swift", "")
        self.put("core/src/sneaky.rs", 'fn f() { let _ = std::env::var("ALWAYSCONNECT_UNREGISTERED"); }\n')
        errors = guard.check(self.root)
        self.assertTrue(any("ALWAYSCONNECT_UNREGISTERED" in e for e in errors), errors)

    def test_production_build_configs_cannot_enable_test_env_flags(self):
        self.put("scripts/build-local.sh", "cargo build --release --features test-stubs\nswiftc -D ALWAYSCONNECT_TEST_ENV\n")
        errors = guard.check(self.root)
        self.assertTrue(any("test-stubs" in e for e in errors), errors)
        self.assertTrue(any("ALWAYSCONNECT_TEST_ENV" in e for e in errors), errors)

    def test_every_checkup_item_id_must_be_registered_in_diagnostics(self):
        self.put("core/src/diagnostics.rs", 'const IDS: &[&str] = &["proxy.dns", "connection.neighbors", "probe.dns"];\n')
        self.put("core/src/network_check.rs", 'fn ok() { let _ = Item::new("proxy.dns", "x", true, "d"); }\n')
        self.put("core/src/leak_probe.rs", 'fn row(id: &str) { let _ = Item::new(id, "x", true, "d"); }\nfn p() { row("probe.dns"); }\n')
        self.put("Sources/App/Check.swift", 'let _ = LeakCheckItem(id: "connection.neighbors", item: "x", passed: true, detail: "d")\n')
        self.assertEqual(guard.check(self.root), [])

        self.put("core/src/network_check.rs",
                 'fn bad1() { let _ = Item::new("proxy.missing", "x", false, "d"); }\n'
                 'fn bad2(v: &str) { let _ = Item::observed(v, "x", None, "d"); }\n')
        self.put("core/src/leak_probe.rs",
                 'fn row(id: &str) { let _ = Item::new(id, "x", true, "d"); }\n'
                 'fn p() { row("probe.missing"); }\n')
        self.put("Sources/App/Check.swift",
                 'let _ = LeakCheckItem(id: "ui.missing", item: "x", passed: false, detail: "d")\n')
        errors = guard.check(self.root)
        self.assertTrue(any("proxy.missing" in e for e in errors), errors)
        self.assertTrue(any("must pass a literal checkup id" in e for e in errors), errors)
        self.assertTrue(any("probe.missing" in e for e in errors), errors)
        self.assertTrue(any("ui.missing" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
