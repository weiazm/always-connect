"""Select guest regression groups from repository-relative changed paths."""

from dataclasses import dataclass
import os
from pathlib import Path
import subprocess


# Prefixes match both module directories and their root files.
GROUPS_BY_PREFIX = (
    (("core/src/split_proxy", "core/src/tun", "Sources/App/Proxy"),
     ("utun", "hysteria", "proxy", "reroute")),
    (("core/src/dns_forwarder", "core/src/rule_dns", "Sources/App/RouteDNS",
      "Sources/App/DNSCandidateTable", "Sources/App/DNSPickerHistory", "core/src/ffi/dns_picker",
      "Sources/Helper/HelperSession+DNSCandidate"),
     ("dns", "proxy")),
    (("core/src/egress_", "Sources/App/Egress", "Sources/Helper/Egress"),
     ("egress",)),
    (("core/src/pf", "core/src/network_guard",
      "Sources/Helper/NetworkGuard", "Sources/Helper/Pf"), ("protection", "fallback", "network-faults", "own-tunnel")),
    (("core/src/network_fallback", "Sources/Helper/NetworkFallback"), ("protection", "fallback", "network-faults")),
    (("core/src/oc_engine", "Sources/App/CertificateRelay", "scripts/vm-tests/mock_cstp_gateway.py",
      "scripts/mock-cstp-gateway-test.py"), ("own-tunnel", "protection", "network-faults")),
    (("Sources/Helper/HelperDaemon", "Sources/Helper/HelperMain", "Sources/App/HelperInstaller"),
     ("own-tunnel", "protection", "fallback", "lifecycle", "reboot", "service-security")),
    (("Sources/App/HelperClient",), ("own-tunnel", "cli-run", "lifecycle", "protection")),
    (("core/src/route_owner", "core/src/reroute", "core/src/direct_routes", "Sources/Helper/DirectRoutes"),
     ("reroute", "utun", "protection")),
    (("core/src/control/", "Sources/App/Control", "docs/cli-actions.txt"), ("cli-run",)),
    (("core/src/control/run",), ("fallback",)),
    (("core/src/config_share", "core/src/diagnostics", "core/src/event_history", "core/src/network_snapshot",
      "Sources/App/ConfigShare", "Sources/App/Diagnostics", "Sources/Helper/HelperSession+Observability"),
     ("sharing-diag", "diagnostics")),
)
FULL_PREFIXES = ("core/src/oc_engine", "Sources/Helper/HelperDaemon", "Sources/Helper/HelperMain",
                 "Sources/App/HelperClient", "Sources/App/HelperInstaller")
VM_TESTS = "scripts/vm-tests/"
SHARED_TEST_FILES = {"host.py", "batch.py", "faults.rb", "fixtures.rb", "guest.rb", "tcp.rb"}
# Some case entries point to a Python coordinator which calls a Ruby case.
RUBY_CASE_GROUPS = {
    "cases_cli_extra.rb": ("fallback",),
    "cases_chaos.rb": ("network-faults",),
    "cases_env.rb": ("network-faults",),
    "cases_time.rb": ("system-edge",),
    "cases_soak.rb": ("system-edge",),
    "cases_foresight.rb": ("own-tunnel", "proxy", "hysteria", "split-proxy"),
    "cases_imm_04.rb": ("reroute",),
    "cases_lifecycle.rb": ("fallback", "lifecycle", "reboot"),
    "cases_protection.rb": ("protection", "network-faults"),
    "cases_proxy_perf.rb": ("split-proxy", "system-edge"),
    "cases_recovery.rb": ("lifecycle", "reroute"),
    "cases_release_recovery.rb": ("cli-run", "lifecycle", "reboot"),
    "cases_service.rb": ("service-security",),
}
CATALOGUE = "spec/vm-tests/cases.toml"


@dataclass(frozen=True)
class Selection:
    mode: str
    groups: tuple[str, ...]
    doc_only: bool = False


def changed_files(repo, base_ref):
    """Return the changes since the merge base, including pending local files."""
    def git(*args):
        return subprocess.run(("git", *args), cwd=repo, capture_output=True, check=True, timeout=10).stdout

    try:
        base = git("rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}").decode("ascii").strip()
        # See both sides of a rename so moving a file cannot hide its old group.
        committed = git("diff", "--name-only", "-z", "--no-renames", f"{base}...HEAD", "--")
        pending = git("diff", "--name-only", "-z", "--no-renames", "HEAD", "--")
        untracked = git("ls-files", "--others", "--exclude-standard", "-z", "--")
    except (OSError, subprocess.SubprocessError):
        return None
    return sorted({os.fsdecode(path) for paths in (committed, pending, untracked)
                   for path in paths.split(b"\0") if path})


def _groups_for_test_files(catalogue):
    groups = {f"{VM_TESTS}{name}": set(members) for name, members in RUBY_CASE_GROUPS.items()}
    for case in catalogue["case"]:
        kind, _, entry = case.get("entry", "").partition(":")
        if kind in ("ruby", "py") and catalogue["groups"][case["group"]]["method"] == "vm":
            suffix = "rb" if kind == "ruby" else "py"
            name = entry.split(":", 1)[0]
            groups.setdefault(f"{VM_TESTS}{name}.{suffix}", set()).add(case["group"])
    return groups


def select_for_files(files, catalogue, *, broaden=True):
    """Prefer full for engine changes, then P0 for unresolved code, then matched groups."""
    guest_groups = {name for name, info in catalogue["groups"].items() if info["method"] == "vm"}
    declared = ({"smoke"} | {name for _, groups in GROUPS_BY_PREFIX for name in groups}
                | {name for groups in RUBY_CASE_GROUPS.values() for name in groups})
    if missing := declared - guest_groups:
        raise ValueError(f"VM regression scope refers to unknown guest groups: {', '.join(sorted(missing))}")
    order = ("smoke", *(name for name in catalogue["groups"] if name in guest_groups and name != "smoke"))
    if files is None:
        return Selection("p0", order)

    test_groups = _groups_for_test_files(catalogue)
    selected = set()
    use_p0 = False
    doc_only = False
    for path in files:
        if path != "docs/cli-actions.txt" and path != CATALOGUE and (
                path.endswith(".md") or path.startswith(("docs/", "spec/"))):
            doc_only = True
            continue
        if broaden and path.startswith(FULL_PREFIXES):
            return Selection("full", order)
        if path == CATALOGUE or (path.startswith(VM_TESTS) and Path(path).name in SHARED_TEST_FILES):
            use_p0 = True
            continue
        matched = set(test_groups.get(path, ()))
        for prefixes, groups in GROUPS_BY_PREFIX:
            if path.startswith(prefixes):
                matched.update(groups)
        use_p0 |= not matched
        selected.update(matched)
    if use_p0:
        return Selection("p0", order if broaden else tuple(name for name in order if name in selected))
    if selected:
        selected.add("smoke")
        return Selection("selected", tuple(name for name in order if name in selected))
    return Selection("none", (), doc_only=doc_only)
