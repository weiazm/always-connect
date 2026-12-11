"""Check the VM regression path map and Git change detection without a guest."""

from copy import deepcopy
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest

from regression_scope import changed_files, select_for_files


class ScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        repo = Path(__file__).resolve().parents[2]
        with (repo / "spec/vm-tests/cases.toml").open("rb") as stream:
            cls.catalogue = tomllib.load(stream)

    def test_product_paths(self):
        cases = {
            "core/src/split_proxy.rs": {"utun", "hysteria", "proxy", "reroute"},
            "core/src/tun/device.rs": {"utun", "hysteria", "proxy", "reroute"},
            "Sources/App/ProxyPage.swift": {"utun", "hysteria", "proxy", "reroute"},
            "core/src/dns_forwarder/cache.rs": {"dns", "proxy"},
            "core/src/rule_dns.rs": {"dns", "proxy"},
            "Sources/App/RouteDNSFields.swift": {"dns", "proxy"},
            "Sources/App/DNSCandidateTable.swift": {"dns", "proxy"},
            "core/src/egress_gate/state.rs": {"egress"},
            "Sources/App/EgressViews.swift": {"egress"},
            "Sources/Helper/EgressProbe.swift": {"egress"},
            "core/src/pf_verify.rs": {"protection", "fallback", "network-faults", "own-tunnel"},
            "core/src/network_guard.rs": {"protection", "fallback", "network-faults", "own-tunnel"},
            "core/src/network_fallback.rs": {"protection", "fallback", "network-faults"},
            "Sources/Helper/KillSwitch.swift": {"protection", "fallback", "network-faults", "own-tunnel"},
            "Sources/App/CertificateRelay.swift": {"own-tunnel", "protection", "network-faults"},
            "scripts/vm-tests/mock_cstp_gateway.py": {"own-tunnel", "protection", "network-faults"},
            "core/src/route_owner.rs": {"reroute", "utun", "protection"},
            "Sources/Helper/DirectRoutes.swift": {"reroute", "utun", "protection"},
            "core/src/control/run.rs": {"cli-run"},
            "Sources/App/ControlServer.swift": {"cli-run"},
            "docs/cli-actions.txt": {"cli-run"},
            "core/src/config_share/parse.rs": {"sharing-diag", "diagnostics"},
            "core/src/network_snapshot.rs": {"sharing-diag", "diagnostics"},
            "Sources/App/DiagnosticsExporter.swift": {"sharing-diag", "diagnostics"},
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                scope = select_for_files([path], self.catalogue)
                self.assertEqual((scope.mode, scope.groups[0]), ("selected", "smoke"))
                self.assertEqual(set(scope.groups[1:]), expected)

    def test_full_engine_changes_take_precedence_over_unknown_code(self):
        for path in ("core/src/oc_engine/state.rs", "Sources/Helper/HelperDaemon.swift",
                     "Sources/Helper/HelperMain.swift", "Sources/App/HelperClient+Connection.swift",
                     "Sources/App/HelperInstaller.swift"):
            with self.subTest(path=path):
                scope = select_for_files(["core/src/lib.rs", path], self.catalogue)
                self.assertEqual((scope.mode, scope.groups[0]), ("full", "smoke"))
                self.assertIn("service-security", scope.groups)
                self.assertIn("own-tunnel", scope.groups)
                targeted = select_for_files([path], self.catalogue, broaden=False)
                self.assertEqual((targeted.mode, targeted.groups[0]), ("selected", "smoke"))
                self.assertIn("own-tunnel", targeted.groups)

    def test_guest_script_uses_all_registered_groups(self):
        scope = select_for_files(["scripts/vm-tests/cases_proxy.rb"], self.catalogue)
        self.assertEqual(set(scope.groups), {"smoke", "egress", "hysteria", "proxy", "reroute"})
        scope = select_for_files(["scripts/vm-tests/cases_protection.rb"], self.catalogue)
        self.assertEqual(set(scope.groups), {"smoke", "protection", "network-faults"})
        scope = select_for_files(["scripts/vm-tests/cases_observability.rb"], self.catalogue)
        self.assertEqual(scope.groups, ("smoke", "diagnostics"))
        scope = select_for_files(["scripts/vm-tests/cases_release_recovery.rb"], self.catalogue)
        self.assertEqual(set(scope.groups), {"smoke", "cli-run", "lifecycle", "reboot"})

    def test_multiple_paths_deduplicate_and_ignore_documentation(self):
        paths = ["core/src/dns_forwarder.rs", "core/src/split_proxy/README.md", "Sources/App/ProxyPage.swift",
                 "Sources/App/ProxyPage.swift", "docs/setup.txt"]
        scope = select_for_files(paths, self.catalogue)
        self.assertEqual(scope, select_for_files(reversed(paths), self.catalogue))
        self.assertEqual(scope.groups[0], "smoke")
        self.assertEqual(sorted(scope.groups[1:]), ["dns", "hysteria", "proxy", "reroute", "utun"])
        self.assertFalse(scope.doc_only)

    def test_documentation_and_empty_diffs_select_no_guest_groups(self):
        scope = select_for_files(["README.md", "docs/example.txt", "spec/vm-tests/README.md"], self.catalogue)
        self.assertEqual((scope.mode, scope.groups, scope.doc_only), ("none", (), True))
        scope = select_for_files([], self.catalogue)
        self.assertEqual((scope.mode, scope.groups, scope.doc_only), ("none", (), False))

    def test_unmapped_code_catalogue_and_shared_scripts_fall_back_to_p0(self):
        for path in ("core/src/lib.rs", "spec/vm-tests/cases.toml", "scripts/vm-tests/host.py",
                     "scripts/vm-tests/faults.rb", "scripts/vm-tests/fixtures.rb", "scripts/vm-tests/guest.rb"):
            with self.subTest(path=path):
                self.assertEqual(select_for_files(["core/src/rule_dns.rs", path], self.catalogue).mode, "p0")
        self.assertEqual(select_for_files(None, self.catalogue).mode, "p0")

    def test_group_names_are_validated_even_for_docs_only(self):
        select_for_files([], self.catalogue)
        catalogue = deepcopy(self.catalogue)
        del catalogue["groups"]["egress"]
        with self.assertRaisesRegex(ValueError, "unknown guest groups: egress"):
            select_for_files(["README.md"], catalogue)


class ChangedFilesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        self.git("init", "-q")
        self.git("config", "user.name", "VM Scope Tests")
        self.git("config", "user.email", "scope@example.com")
        self.git("config", "commit.gpgsign", "false")
        (self.repo / ".gitignore").write_text("ignored\n")
        (self.repo / "before.swift").write_text("before\n")
        (self.repo / "working.swift").write_text("original\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.git("tag", "base")

    def git(self, *args):
        subprocess.run(("git", *args), cwd=self.repo, env=self.env, check=True, capture_output=True)

    def test_diff_includes_renames_pending_and_untracked_with_unusual_names(self):
        self.git("mv", "before.swift", "after.swift")
        self.git("commit", "-qm", "rename")
        (self.repo / "working.swift").write_text("local edit\n")
        (self.repo / "staged file.swift").touch()
        self.git("add", "staged file.swift")
        (self.repo / "untracked\nfile.swift").touch()
        (self.repo / "ignored").touch()
        self.assertEqual(changed_files(self.repo, "base"),
                         ["after.swift", "before.swift", "staged file.swift", "untracked\nfile.swift", "working.swift"])

    def test_invalid_ref_is_distinct_from_an_empty_diff(self):
        self.assertEqual(changed_files(self.repo, "HEAD"), [])
        self.assertIsNone(changed_files(self.repo, "--name-only"))
        self.assertIsNone(changed_files(self.repo, "no-such-ref"))


if __name__ == "__main__":
    unittest.main()
