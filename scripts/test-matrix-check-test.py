#!/usr/bin/env python3
"""Offline positive and negative fixtures for scripts/test-matrix-check.py."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("test-matrix-check.py")
spec = importlib.util.spec_from_file_location("test_matrix_check", SCRIPT)
matrix_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix_check)

XPC_SWIFT = """\
@objc protocol AlwaysConnectHelperProtocol {
    func connect(server: String, withReply reply: @escaping (Bool) -> Void)
    // func commentedOut()
    /* func blockCommented() */
}
@objc protocol AlwaysConnectHelperClientProtocol {
    func statusChanged(state: Int, detail: String)
}
"""

ENGINE_RS = """\
enum Event {
    Start,
    Stop { keep_session: bool },
    // CommentedEvent,
    #[cfg(test)]
    Barrier(mpsc::Sender<()>),
}
"""

PROD_RS = """\
fn run_things(support_dir: &Path) {
    let _ = Command::new("/sbin/pfctl").arg("-s");
    let _ = support_dir.join("guard.json");
    unsafe { libc::signal(libc::SIGTERM, handler); }
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN); }
}
#[cfg(test)]
mod tests {
    #[test]
    fn sample_rust_matrix_test() {}
    fn ignored() {
        let _ = Command::new("/bin/should-not-appear");
        let _ = support_dir.join("test-only.json");
    }
}
"""

PROD_SWIFT = """\
func setup(dir: URL) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
    let _ = dir.appendingPathComponent("session.json")
    NotificationCenter.default.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in }
}
"""

HARNESS_SWIFT = 'switch scenario { case "sample-swift-scenario": break default: break }\n'

CLI_ACTIONS = "status\tread\tnone\tcli-control\tstatus\n"

CASES_TOML = """\
schema = 2
[[case]]
id = "OWN-01"
[[case]]
id = "CLI-01"
"""

GOOD_MATRIX = """\
schema = 1
allow_todo = true
state_event_matrix_file = "spec/test-matrix-c04.toml"

[xpc_methods]
"client.statusChanged" = ["OWN-01"]
"helper.connect" = ["OWN-01"]

[engine_events]
Start = ["OWN-01"]
Stop = ["OWN-01"]

[external_commands]
openssl = ["OWN-01"]
pfctl = ["OWN-01"]

[persisted_files]
"guard.json" = "待补：乙批（C-05：损坏恢复）"
"session.json" = ["OWN-01"]

[system_notifications]
"Notification:NSWorkspace.willSleepNotification" = ["OWN-01"]
"Signal:prod:SIGTERM" = ["OWN-01"]

[cli_actions]
"status" = ["CLI-01"]
"""

C04_STATES = list(matrix_check.REQUIRED_C04_STATES)


def make_c04(extra_entries=""):
    cells = "\n".join(
        f'{s} = "OWN-01, rust:sample_rust_matrix_test, swift:sample-swift-scenario"'
        if s != "disconnected"
        else f'{s} = "不适用：未连接状态下不存在活跃隧道与等待态会话"'
        for s in C04_STATES
    )
    return (
        f"schema = 1\nstates = {C04_STATES!r}\n\n"
        f'[[entry]]\nid = "eng.Start"\ncategory = "engine_event"\ntitle = "Start"\n[entry.cells]\n{cells}\n\n'
        f'[[entry]]\nid = "eng.Stop"\ncategory = "engine_event"\ntitle = "Stop"\n[entry.cells]\n{cells}\n'
        + extra_entries
    )


class TestMatrixCheckTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="test-matrix-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.put("Sources/Shared/HelperXPC.swift", XPC_SWIFT)
        self.put("core/src/oc_engine.rs", ENGINE_RS)
        self.put("core/src/prod.rs", PROD_RS)
        self.put("Sources/App/Prod.swift", PROD_SWIFT)
        self.put("core/scripts/SampleHarness.swift", HARNESS_SWIFT)
        self.put("docs/cli-actions.txt", CLI_ACTIONS)
        self.put("spec/vm-tests/cases.toml", CASES_TOML)
        self.put("spec/test-matrix.toml", GOOD_MATRIX)
        self.put("spec/test-matrix-c04.toml", make_c04())

    def put(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_check(self, strict=False):
        errors, _, _ = matrix_check.check(self.root, strict=strict)
        return errors

    def test_valid_fixture_passes_with_and_without_c04(self):
        self.assertEqual(self.run_check(), [])
        (self.root / "spec/test-matrix-c04.toml").unlink()
        self.assertEqual(self.run_check(), [])

    def test_duplicate_inline_state_matrix_rejected(self):
        self.put("spec/test-matrix.toml", GOOD_MATRIX + "\n[state_event_matrix.disconnected]\nconnect = ['OWN-01']\n")
        errors = self.run_check()
        self.assertTrue(any("do not duplicate [state_event_matrix]" in e for e in errors), errors)

    def test_missing_xpc_method_fails(self):
        self.put("Sources/Shared/HelperXPC.swift", XPC_SWIFT.replace(
            "func connect(", "func disconnect(withReply reply: @escaping () -> Void)\n    func connect("
        ))
        errors = self.run_check()
        self.assertTrue(any("[xpc_methods] helper.disconnect: present in code" in e for e in errors), errors)

    def test_missing_engine_event_fails(self):
        self.put("core/src/oc_engine.rs", ENGINE_RS.replace("Start,", "Start,\n    Woke,"))
        errors = self.run_check()
        self.assertTrue(any("[engine_events] Woke: present in code" in e for e in errors), errors)
        self.assertTrue(any("oc_engine::Event::Woke missing" in e for e in errors), errors)

    def test_missing_external_command_fails(self):
        self.put("core/src/prod.rs", PROD_RS.replace('"/sbin/pfctl"', '"/sbin/pfctl"); let _ = Command::new("/sbin/route"'))
        errors = self.run_check()
        self.assertTrue(any("[external_commands] route: present in code" in e for e in errors), errors)

    def test_unrecognized_dynamic_command_fails(self):
        self.put("core/src/prod.rs", PROD_RS + "\nfn extra(p: &str) { let _ = Command::new(p); }\n")
        errors = self.run_check()
        self.assertTrue(any("unrecognized dynamic Command::new" in e for e in errors), errors)

    def test_missing_persisted_file_fails(self):
        self.put("core/src/prod.rs", PROD_RS.replace('"guard.json"', '"guard.json"); let _ = support_dir.join("new-state.json"'))
        errors = self.run_check()
        self.assertTrue(any("[persisted_files] new-state.json: present in code" in e for e in errors), errors)

    def test_missing_system_notification_fails(self):
        self.put("Sources/App/Prod.swift", PROD_SWIFT + "\nlet m = NWPathMonitor()\n")
        errors = self.run_check()
        self.assertTrue(any("[system_notifications] NWPathMonitor:Prod: present in code" in e for e in errors), errors)

    def test_missing_cli_action_fails(self):
        self.put("docs/cli-actions.txt", CLI_ACTIONS + "connect\twrite\tphone\town\tconnect\n")
        errors = self.run_check()
        self.assertTrue(any("[cli_actions] connect: present in code" in e for e in errors), errors)

    def test_stale_registered_entry_fails(self):
        self.put("spec/test-matrix.toml", GOOD_MATRIX.replace(
            '"helper.connect" = ["OWN-01"]',
            '"helper.connect" = ["OWN-01"]\n"helper.deletedMethod" = ["OWN-01"]'
        ))
        errors = self.run_check()
        self.assertTrue(any("[xpc_methods] helper.deletedMethod: registered" in e for e in errors), errors)

    def test_unknown_case_id_fails(self):
        self.put("spec/test-matrix.toml", GOOD_MATRIX.replace('["CLI-01"]', '["NOPE-99"]'))
        errors = self.run_check()
        self.assertTrue(any("case 'NOPE-99' does not exist" in e for e in errors), errors)

    def test_empty_and_duplicate_case_lists_fail(self):
        self.put("spec/test-matrix.toml", GOOD_MATRIX.replace('["CLI-01"]', '[]').replace('Start = ["OWN-01"]', 'Start = ["OWN-01", "OWN-01"]'))
        errors = self.run_check()
        self.assertTrue(any("must not be empty" in e for e in errors), errors)
        self.assertTrue(any("duplicate case ID" in e for e in errors), errors)

    def test_empty_vague_or_lazy_na_reason_fails(self):
        for bad in ("不适用：", "不适用：不用测", "不适用：内部实现", "不适用：N/A", "不适用：太短了",
                    "不适用：这种组合在生产上很少见所以不测"):
            self.put("spec/test-matrix.toml", GOOD_MATRIX.replace('["CLI-01"]', f'"{bad}"'))
            errors = self.run_check()
            self.assertTrue(errors, f"expected failure for {bad!r}")

    def test_todo_without_batch_and_strict_mode_fail(self):
        self.put("spec/test-matrix.toml", GOOD_MATRIX.replace("待补：乙批（C-05：损坏恢复）", "待补：后面再说"))
        errors = self.run_check()
        self.assertTrue(any("responsible batch" in e for e in errors), errors)

        self.put("spec/test-matrix.toml", GOOD_MATRIX)
        strict_errors = self.run_check(strict=True)
        self.assertTrue(any("pending entry not allowed" in e for e in strict_errors), strict_errors)

        self.put("spec/test-matrix.toml", GOOD_MATRIX.replace("allow_todo = true", "allow_todo = false"))
        self.assertTrue(any("pending entry not allowed" in e for e in self.run_check()))

    def test_c04_matrix_bad_refs_and_lazy_excuse_fail(self):
        bad_c04 = make_c04().replace("rust:sample_rust_matrix_test", "rust:missing_fn")
        self.put("spec/test-matrix-c04.toml", bad_c04)
        errors = self.run_check()
        self.assertTrue(any("unknown Rust test 'missing_fn'" in e for e in errors), errors)

        lazy_c04 = make_c04().replace("未连接状态下不存在活跃隧道与等待态会话", "这种情况在真实环境里很少见")
        self.put("spec/test-matrix-c04.toml", lazy_c04)
        errors = self.run_check()
        self.assertTrue(any("forbidden lazy excuse" in e for e in errors), errors)

    def test_real_repository_passes(self):
        repo_root = Path(__file__).resolve().parents[1]
        errors, _, total = matrix_check.check(repo_root)
        self.assertEqual(errors, [], "\n".join(errors))
        self.assertGreater(total["covered"], 0)


if __name__ == "__main__":
    unittest.main()
