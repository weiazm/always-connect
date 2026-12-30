#!/usr/bin/env python3
"""Decide which CI jobs a pull request needs (DESIGN §82.4).

    ci-scope.py <event> <base-sha> <head-sha>

Prints GitHub step outputs:
  code=true|false   anything besides documentation changed
  intel=true|false  something the x86_64 job checks that arm64 does not
  os_e2e=true|false install/bundle/daemon/version changes that need real macOS 15/Intel/26 runner E2E

Pushes to main and manual runs always get the whole set: main's run after a
merge is the full gate, and releases require it. When the diff cannot be
read, everything runs.
"""

import subprocess
import sys

# Files whose only consumers are people or the fast `checks` job.
DOC_PREFIXES = ("docs/", "spec/")
DOC_SUFFIXES = (".md", ".png", ".jpg", ".jpeg", ".svg", ".gif")
DOC_FILES = ("LICENSE", "NOTICE", ".gitignore")
# Consumed by build or test steps despite living under docs/.
NOT_DOCS = ("docs/cli-actions.txt",)

# What only the x86_64 job exercises: the C ABI (§79.5), kernel table
# layouts read by offset (reroute), tunnel I/O and packet translation, the
# bundled binaries, the whole local-checks run, and CI or release plumbing.
INTEL_PREFIXES = (
    "core/src/ffi", "core/src/reroute", "core/build.rs", "core/Cargo.",
    "core/src/split_proxy/tun_packet", "core/src/tun",
    "third_party/sing-box/",
    ".github/", "project.yml",
    "scripts/build-local.sh", "scripts/local-checks.sh", "scripts/bundle-",
    "scripts/install-openconnect.sh", "scripts/check-app-bundle.sh",
    "scripts/ci-macos-e2e-runner.sh",
    "scripts/release-ci", "scripts/ci-scope", "scripts/ffi-abi-check.py",
    # A new version number: the code about to be released. Its merge reuses
    # this run only if every job was in it, and the release waits for that.
    "Sources/App/Info.plist",
)

# Real macOS 15 / Intel / 26 full install-tunnel-pf-uninstall runners are scarce:
# on PRs, run them only when install/bundle/daemon/uninstall/runner or release
# version files change; pushes to main and workflow_dispatch run the full matrix.
OS_E2E_PREFIXES = (
    "scripts/ci-macos-e2e-runner.sh",
    "scripts/dev-helper.sh",
    "scripts/uninstall.sh",
    "scripts/reset-network.sh",
    "scripts/build-local.sh",
    "scripts/bundle-",
    "scripts/install-openconnect.sh",
    "scripts/check-app-bundle.sh",
    "scripts/release-keychain",
    "Sources/App/Info.plist",
)


def is_doc(path):
    if path in NOT_DOCS:
        return False
    return path.startswith(DOC_PREFIXES) or path.endswith(DOC_SUFFIXES) or path in DOC_FILES


def is_intel(path, added_lines):
    if path.startswith(INTEL_PREFIXES):
        return True
    # A changed Swift -> Rust declaration is checked on Intel (§79.5).
    return path.endswith(".swift") and any("_silgen_name" in line for line in added_lines)


def is_os_e2e(path):
    return path.startswith(OS_E2E_PREFIXES)


def scope(event, files, diff_lines):
    if event != "pull_request" or files is None:
        return {"code": True, "intel": True, "os_e2e": True}
    code = any(not is_doc(path) for path in files)
    intel = code and any(is_intel(path, diff_lines.get(path, ())) for path in files)
    os_e2e = code and any(is_os_e2e(path) for path in files)
    return {"code": code, "intel": intel, "os_e2e": os_e2e}


def changed(base, head):
    """Changed paths and, per path, its added or removed lines."""
    try:
        names = subprocess.run(["git", "diff", "--name-only", f"{base}...{head}"],
                               check=True, capture_output=True, text=True).stdout.split()
        patch = subprocess.run(["git", "diff", "--unified=0", f"{base}...{head}"],
                               check=True, capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None, {}
    lines, current = {}, None
    for line in patch.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
        elif current and line[:1] in "+-" and not line.startswith(("+++", "---")):
            lines.setdefault(current, []).append(line)
    return names, lines


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    event, base, head = argv[1:]
    files, lines = changed(base, head) if event == "pull_request" and base else (None, {})
    result = scope(event, files, lines)
    for key, value in result.items():
        print(f"{key}={'true' if value else 'false'}")
    print(f"ci-scope: {len(files) if files is not None else 'all'} files -> {result}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
