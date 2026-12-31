"""Check a disposable guest between cases without changing its network or settings.

Keep the value from snapshot in memory and reuse it only in the same guest
boot. Take it after shared fixtures are ready and before running cases.
"""

from dataclasses import dataclass
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

import lifecycle_cases as lifecycle


_PROXY_ANCHOR = "com.apple/301.AlwaysConnectProxy"
_PROXY_DNS_KEY = "State:/Network/Service/AlwaysConnect-Proxy/DNS"
_SEPARATOR = "\n-- reuse gate --\n"
_TIMEOUT = 8
_FALLBACK_SETTLE_SECONDS = 3.0
_NETWORK_SETTLE_SECONDS = 2.0
_POLL_INTERVAL = 0.2
_FORBIDDEN_PROCESSES = frozenset({
    "openconnect",
    "alwaysconnect-proxy",
    "sing-box",
    "sing-box-test-server",
    "alwaysconnect-gate",
    "tcpdump",
})

_NETWORK = f"""
/usr/sbin/netstat -rn -f inet
printf '%s' '{_SEPARATOR}'
/usr/sbin/netstat -rn -f inet6
printf '%s' '{_SEPARATOR}'
/sbin/ifconfig lo0
printf '%s' '{_SEPARATOR}'
/sbin/ifconfig en0
printf '%s' '{_SEPARATOR}'
printf '%s\\n' 'show {_PROXY_DNS_KEY}' quit | /usr/sbin/scutil
printf '%s' '{_SEPARATOR}'
/usr/sbin/scutil --dns
printf '%s' '{_SEPARATOR}'
printf 'list State:/Network/Service/.*AlwaysConnect.*\\nquit\\n' | /usr/sbin/scutil
printf '%s' '{_SEPARATOR}'
/bin/ps -axo comm=
"""

_KEYCHAIN = f"""
/usr/bin/security list-keychains -d user
printf '%s' '{_SEPARATOR}'
/bin/ls -1 "$HOME/Library/Keychains" 2>/dev/null || true
printf '%s' '{_SEPARATOR}'
/usr/bin/security dump-keychain login.keychain-db 2>/dev/null | /usr/bin/awk '
  /^class: / {{ acct="" }}
  /"acct"<blob>=/ {{ acct=$0 }}
  /"svce"<blob>="com\\.alwaysconnect\\./ {{ print $0 "|" acct }}
' | /usr/bin/sort
printf '%s' '{_SEPARATOR}'
/usr/bin/security find-certificate -a -c "AlwaysConnect CSTP fixture CA" -Z /Library/Keychains/System.keychain 2>/dev/null || true
"""

_ANCHORS = """
for anchor do
    filter=$(/sbin/pfctl -a "$anchor" -sr)
    redirect=$(/sbin/pfctl -a "$anchor" -sn)
    if [ -n "$filter$redirect" ]; then
        printf 'present'
        exit 0
    fi
done
printf 'absent'
"""

_SIGNATURE = """
/usr/bin/codesign --verify --deep --strict "$1"
details=$(/usr/bin/codesign -dvvv "$1" 2>&1)
printf '%s\n' "$details" | /usr/bin/sed -n 's/^CDHash=//p'
"""

_CONFIG_DIGEST = """
require 'digest'
require 'open3'
require 'tmpdir'

Dir.mktmpdir('alwaysconnect-reuse-gate-') do |dir|
  path = File.join(dir, 'settings.json')
  abort unless system(ARGV.fetch(0), 'config', 'export', path, '--snapshot',
                      out: File::NULL, err: File::NULL)
  stat = File.lstat(path)
  abort unless stat.file? && stat.uid == Process.uid && stat.nlink == 1 &&
               (stat.mode & 0o7777) == 0o600 && stat.size.between?(1, 8 * 1024 * 1024)
  user_out, _, user_status = Open3.capture3('/usr/bin/defaults', 'read', 'group.com.alwaysconnect.app', 'username')
  user_tag = user_status.success? ? "user:#{user_out.strip}" : 'user:<unset>'
  digest = Digest::SHA256.new
  digest.update(File.binread(path))
  digest.update("\\n#{user_tag}\\n")
  puts digest.hexdigest
end
"""


class ReuseGateError(RuntimeError):
    """A baseline or one of its observations could not be verified."""

    def __init__(self, *errors):
        self.errors = errors
        super().__init__(", ".join(errors))


@dataclass(frozen=True, repr=False)
class Baseline:
    _guest: str
    _app: str
    _status: str
    _routes: str
    _aliases: str
    _dns: str
    _dns_summary: tuple
    _keychain: str
    _config: str
    _app_version: str


def _check(condition, reason):
    if not condition:
        raise ReuseGateError(reason)


def _read(reason, read, *args):
    try:
        return read(*args)
    except ReuseGateError:
        raise
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        # Guest commands and replies can contain paths, addresses and settings.
        raise ReuseGateError(reason) from None


def _call(guest, *args):
    output = guest.call(*args, capture_output=True, timeout=_TIMEOUT).stdout
    if not isinstance(output, str):
        raise ValueError("Expected text from guest command")
    return output


def _fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _identity(guest):
    marker = _call(guest, *guest.runner, "identity").strip()
    _check(marker == "alwaysconnect-test-guest" and bool(guest.name), "Guest identity unavailable")
    return _fingerprint((guest.name, str(lifecycle._boot(guest))))


def _app_signature(guest):
    signature = _call(guest, "/bin/sh", "-ec", _SIGNATURE, "reuse-gate", lifecycle.APP).strip().lower()
    _check(re.fullmatch(r"[a-f0-9]{40}", signature), "App signature unavailable")
    return signature


def _status(guest, version):
    status = json.loads(_call(guest, guest.cli, "--json", "status"))

    def value(*keys):
        current = status
        for key in keys:
            if not isinstance(current, dict) or key not in current:
                raise ReuseGateError("Incomplete App status")
            current = current[key]
        return current

    checks = (
        (bool(version) and value("version") == version, "App version differs from candidate"),
        (value("connection", "state") == "disconnected", "Guest is not disconnected"),
        (value("split", "proxy") is False and value("split", "proxy_running") is False,
         "Split proxy is on or running"),
        (value("egress", "on") is False and value("egress", "active") is False,
         "Exit protection is on or running"),
        (value("drop_protection", "holding") is False, "Drop protection is holding"),
        (value("helper", "installed") is True and value("helper", "matches_bundle") is True,
         "Background service is missing or mismatched"),
        (value("waiting") is None and value("helper", "updating") is False,
         "App is waiting for input or updating"),
    )
    errors = tuple(reason for passed, reason in checks if not passed)
    if errors:
        raise ReuseGateError(*errors)

    # Configured drop protection is normally on even while fully disconnected.
    # Compare the saved preference and direct split state rather than toggling them.
    preferences = (value("connection", "engine"), value("drop_protection", "on"), value("split", "direct"))
    _check(preferences[0] == "own" and all(type(flag) is bool for flag in preferences[1:]),
           "Incomplete App status")
    return _fingerprint((version, preferences))


def _stable_routes(text):
    routes = lifecycle._configured_routes(text)
    # Darwin marks transient cloned/dynamic destinations W/D. Keep default
    # routes and static routes even when they carry one of those flags.
    return sorted(row for row in routes if row[0] == "default" or "S" in row[2]
                  or not any(flag in row[2] for flag in "WD"))


def _aliases(text, interface):
    _check(text.startswith(f"{interface}: flags="), "Guest interface unavailable")
    rows = []
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] not in ("inet", "inet6"):
            continue
        # IPv6 privacy addresses rotate independently of the case fixtures.
        if fields[0] == "inet6" and "temporary" in fields[4:]:
            continue
        field = "netmask" if fields[0] == "inet" else "prefixlen"
        _check(len(fields) >= 4 and fields[2] == field, "Guest address read incomplete")
        address = ipaddress.ip_address(fields[1].split("%", 1)[0])
        rows.append((address.version, str(address), fields[3]))
    _check(any(family == 4 for family, _, _ in rows), "Guest IPv4 address unavailable")
    return sorted(rows)


def _classify_ip(value):
    try:
        addr = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return "other"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_private:
        return f"private-v{addr.version}"
    if addr.is_global:
        return f"global-v{addr.version}"
    return f"special-v{addr.version}"


def parse_unicast_dns(scutil_dns):
    """Return sorted unicast resolvers from `scutil --dns`, ignoring mDNS blocks."""
    resolvers = []
    section = "main"
    current = None
    for raw in scutil_dns.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("DNS configuration (for scoped queries)"):
            section = "scoped"
            continue
        if line.startswith("resolver #"):
            if current is not None:
                resolvers.append(current)
            current = {
                "section": section,
                "domain": None,
                "search": [],
                "nameservers": [],
                "if_index": None,
                "mdns": False,
            }
            continue
        if current is None:
            continue
        if line.startswith("options") and ":" in line and "mdns" in line.split(":", 1)[1].split():
            current["mdns"] = True
        elif line.startswith("domain") and ":" in line:
            current["domain"] = line.split(":", 1)[1].strip()
        elif line.startswith("search domain[") and ":" in line:
            current["search"].append(line.split(":", 1)[1].strip())
        elif line.startswith("nameserver[") and ":" in line:
            current["nameservers"].append(line.split(":", 1)[1].strip())
        elif line.startswith("if_index") and ":" in line:
            current["if_index"] = line.split(":", 1)[1].strip()
    if current is not None:
        resolvers.append(current)
    unicast = [item for item in resolvers if not item["mdns"]]
    return sorted(
        (item["section"], item["domain"] or "", tuple(item["search"]),
         tuple(item["nameservers"]), item["if_index"] or "")
        for item in unicast
    )


def unicast_dns_fingerprint(scutil_dns):
    """Hash unicast resolvers from `scutil --dns`, or return None if unavailable."""
    unicast = parse_unicast_dns(scutil_dns)
    return _fingerprint(unicast) if unicast else None


def _redact_dns_summary(unicast):
    """Redacted structural summary of unicast resolvers (no domains or raw IPs)."""
    summary = []
    for section, domain, search, nameservers, if_index in unicast:
        iface = re.search(r"\((en\d+|utun\d+|lo\d+)\)", if_index)
        iface_tag = iface[1] if iface else ("if" if if_index else "none")
        ns_kinds = tuple(_classify_ip(ns) for ns in nameservers)
        summary.append(
            f"{section}:{iface_tag}:dom={int(bool(domain))}:search={len(search)}:ns=[{','.join(ns_kinds)}]"
        )
    return tuple(sorted(summary))


def _dns_diff_summary(before_summary, after_summary):
    before_counts = {}
    for entry in before_summary:
        before_counts[entry] = before_counts.get(entry, 0) + 1
    after_counts = {}
    for entry in after_summary:
        after_counts[entry] = after_counts.get(entry, 0) + 1
    added = []
    removed = []
    for key in sorted(set(before_counts) | set(after_counts)):
        delta = after_counts.get(key, 0) - before_counts.get(key, 0)
        if delta > 0:
            added.extend([key] * delta)
        elif delta < 0:
            removed.extend([key] * (-delta))
    parts = []
    if removed:
        parts.append("removed=" + ";".join(removed[:4]))
    if added:
        parts.append("added=" + ";".join(added[:4]))
    return ", ".join(parts) if parts else "values changed with identical structure"


def _dns_fingerprint(scutil_dns, ac_services):
    _check("AlwaysConnect" not in ac_services, "AlwaysConnect DNS registration remains")
    unicast = parse_unicast_dns(scutil_dns)
    _check(bool(unicast), "Guest DNS state unavailable")
    return _fingerprint(unicast), _redact_dns_summary(unicast)


def _check_processes(ps_output):
    for raw in ps_output.splitlines():
        name = Path(raw.strip()).name
        if name in _FORBIDDEN_PROCESSES:
            raise ReuseGateError("Residual tunnel or capture processes remain")


def _keychain(guest):
    parts = _call(guest, "/bin/sh", "-ec", _KEYCHAIN).split(_SEPARATOR)
    _check(len(parts) == 4, "Guest keychain state unavailable")
    search_raw, files_raw, items_raw, cstp_system_certs = parts
    search_list = [line.strip() for line in search_raw.splitlines() if line.strip()]
    files = [line.strip() for line in files_raw.splitlines() if line.strip()]
    items = sorted(line.strip() for line in items_raw.splitlines() if line.strip())
    _check(bool(search_list), "Guest keychain state unavailable")
    _check(not any("cstp-" in entry for entry in search_list)
           and not any(name.startswith("cstp-") for name in files),
           "Temporary CSTP keychain remains")
    _check(not cstp_system_certs.strip(), "Temporary CSTP CA remains in System.keychain")
    return _fingerprint((search_list, items))


def _network(guest):
    parts = _call(guest, "/bin/sh", "-ec", _NETWORK).split(_SEPARATOR)
    _check(len(parts) == 8, "Guest network state unavailable")
    ipv4, ipv6, lo0, en0, proxy_dns, scutil_dns, ac_services, ps_output = parts
    _check(proxy_dns.strip() == "No such key", "Proxy DNS registration remains")
    _check_processes(ps_output)
    dns, dns_summary = _dns_fingerprint(scutil_dns, ac_services)
    routes = _stable_routes(ipv4), _stable_routes(ipv6)
    _check(not any(re.fullmatch(r"198\.19\.128(?:\.0)?/17", dst) for dst, _, _, _ in routes[0]),
           "Synthetic proxy route remains")
    defaults = {(gateway, interface) for dst, gateway, flags, interface in routes[0]
                if dst == "default" and "U" in flags and re.fullmatch(r"en[0-9]+", interface)}
    _check(bool(defaults), "Direct IPv4 route unavailable")
    return _fingerprint(routes), _fingerprint((_aliases(lo0, "lo0"), _aliases(en0, "en0"))), dns, dns_summary, defaults


def _config_digest(guest):
    digest = _call(guest, "/usr/bin/ruby", "-e", _CONFIG_DIGEST, guest.cli).strip()
    _check(re.fullmatch(r"[a-f0-9]{64}", digest), "Private config comparison unavailable")
    return digest


def _direct_tls(host, guest, defaults):
    # Use the guest's system resolver. A leading '=' in a remote argument
    # triggers zsh filename expansion before curl sees the protocol list.
    try:
        reply = _call(guest, "/usr/bin/curl", "--disable", "--noproxy", "*", "--ipv4", "--head",
                      "--proto", "-all,https", "--silent", "--fail", "--max-time", "6",
                      "--output", "/dev/null", "--write-out", "%{http_code} %{ssl_verify_result} %{remote_ip}",
                      f"https://{host.GUEST_PROBE_HOST}/")
    except subprocess.CalledProcessError as error:
        raise ReuseGateError(f"Direct TLS probe exited {error.returncode}") from None
    except subprocess.TimeoutExpired:
        raise ReuseGateError("Direct TLS probe timed out") from None
    fields = reply.split()
    _check(len(fields) == 3 and fields[0].isdecimal(), "Direct TLS probe returned incomplete results")
    code, verified, peer = fields
    _check(200 <= int(code) < 400 and verified == "0", "Direct TLS probe failed")
    address = ipaddress.IPv4Address(peer)
    _check(address.is_global, "Direct TLS probe reached a non-public IPv4 address")
    route = _call(guest, "/sbin/route", "-n", "get", str(address))
    gateway = re.search(r"^\s*gateway:\s*(\S+)\s*$", route, re.M)
    interface = re.search(r"^\s*interface:\s*(\S+)\s*$", route, re.M)
    _check(gateway and interface and (gateway[1], interface[1]) in defaults,
           "TLS probe route differs from the physical default")


def _check_fallback(guest):
    """Verify fallback is disarmed.

    If `deadline.json` is still present, fail immediately (real disarm failure).
    If `deadline.json` is already gone but launchd's WatchPaths worker is still
    exiting, wait up to `_FALLBACK_SETTLE_SECONDS` before reporting the worker
    as stuck.
    """
    deadline = time.monotonic() + _FALLBACK_SETTLE_SECONDS
    while True:
        status = _read("Guest fallback status unavailable", lifecycle._fallback_status, guest)
        if status.get("deadline_present"):
            raise ReuseGateError("Guest network fallback deadline file remains")
        if lifecycle._fallback_is_clean(status):
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ReuseGateError("Guest network fallback worker is still running")
        time.sleep(min(_POLL_INTERVAL, remaining))


def _check_network_settled(guest, before):
    """Read network state, allowing a short settle window for async OS teardown.

    Synchronous residue (routes, aliases, AlwaysConnect/Proxy DNS keys) fails
    immediately. Dying child processes (`ps` reap) and `scutil --dns` unicast
    propagation after cleanup get up to `_NETWORK_SETTLE_SECONDS` when verifying
    against a baseline.
    """
    deadline = time.monotonic() + (_NETWORK_SETTLE_SECONDS if before is not None else 0.0)
    while True:
        try:
            routes, aliases, dns, dns_summary, defaults = _read("Guest network state unavailable", _network, guest)
        except ReuseGateError as error:
            if before is not None and error.errors == ("Residual tunnel or capture processes remain",):
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(_POLL_INTERVAL, remaining))
                    continue
            raise
        _check(before is None or routes == before._routes, "Guest routes changed")
        _check(before is None or aliases == before._aliases, "Guest interface aliases changed")
        if before is not None and dns != before._dns:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(_POLL_INTERVAL, remaining))
                continue
            diff = _dns_diff_summary(before._dns_summary, dns_summary)
            raise ReuseGateError(f"Guest DNS state changed ({diff})")
        return routes, aliases, dns, dns_summary, defaults


def _inspect(host, guest, before=None):
    identity = _read("Guest identity unavailable", _identity, guest)
    _check(before is None or identity == before._guest, "Baseline belongs to another guest boot")
    if before is None:
        version = _read("Signed App verification failed", _call, guest, *guest.runner, "verify").strip()
        _check(version == getattr(guest, "installed_version", version), "App version differs from candidate")
    else:
        version = before._app_version
    app = _read("Signed App verification failed", _app_signature, guest)
    status = _read("App control status unavailable", _status, guest, version)
    _check(before is None or app == before._app, "Installed App changed")
    _check(before is None or status == before._status, "Configured connection state changed")

    _check_fallback(guest)
    anchors = _read("Project PF anchors unavailable", guest.root, "/bin/sh", "-ec", _ANCHORS, "reuse-gate",
                    host.PROTECTION_ANCHOR, _PROXY_ANCHOR).stdout
    _check(anchors in ("present", "absent"), "Project PF anchors unavailable")
    _check(anchors == "absent", "Project PF rules remain")
    routes, aliases, dns, dns_summary, defaults = _check_network_settled(guest, before)
    keychain = _read("Guest keychain state unavailable", _keychain, guest)
    _check(before is None or keychain == before._keychain, "Guest keychain state changed")
    config = _read("Private config comparison unavailable", _config_digest, guest)
    _check(before is None or config == before._config, "Private config changed")
    _read("Direct TLS probe failed", _direct_tls, host, guest, defaults)
    return Baseline(identity, app, status, routes, aliases, dns, dns_summary, keychain, config, version)


def snapshot(host, guest) -> Baseline:
    """Capture a clean baseline or raise ReuseGateError with redacted reasons."""
    return _inspect(host, guest)


def verify(host, guest, baseline: Baseline) -> dict[str, bool | list[str]]:
    """Return a redacted gate verdict without attempting cleanup."""
    if not isinstance(baseline, Baseline):
        return {"ok": False, "errors": ["Guest baseline unavailable"]}
    try:
        _inspect(host, guest, baseline)
    except ReuseGateError as error:
        return {"ok": False, "errors": list(error.errors)}
    return {"ok": True, "errors": []}
