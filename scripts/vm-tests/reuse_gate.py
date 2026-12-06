"""Check a disposable guest between cases without changing its network or settings.

Keep the value from snapshot in memory and reuse it only in the same guest
boot. Take it after shared fixtures are ready and before running cases.
"""

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import re
import subprocess

import lifecycle_cases as lifecycle


_PROXY_ANCHOR = "com.apple/301.AlwaysConnectProxy"
_PROXY_DNS_KEY = "State:/Network/Service/AlwaysConnect-Proxy/DNS"
_SEPARATOR = "\n-- reuse gate --\n"
_TIMEOUT = 8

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
require 'tmpdir'

Dir.mktmpdir('alwaysconnect-reuse-gate-') do |dir|
  path = File.join(dir, 'settings.json')
  abort unless system(ARGV.fetch(0), 'config', 'export', path, '--snapshot',
                      out: File::NULL, err: File::NULL)
  stat = File.lstat(path)
  abort unless stat.file? && stat.uid == Process.uid && stat.nlink == 1 &&
               (stat.mode & 0o7777) == 0o600 && stat.size.between?(1, 8 * 1024 * 1024)
  puts Digest::SHA256.file(path).hexdigest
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
    _check(preferences[0] in ("cisco", "own") and all(type(flag) is bool for flag in preferences[1:]),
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


def _network(guest):
    ipv4, ipv6, lo0, en0, proxy_dns = _call(guest, "/bin/sh", "-ec", _NETWORK).split(_SEPARATOR)
    _check(proxy_dns.strip() == "No such key", "Proxy DNS registration remains")
    routes = _stable_routes(ipv4), _stable_routes(ipv6)
    _check(not any(re.fullmatch(r"198\.19\.128(?:\.0)?/17", dst) for dst, _, _, _ in routes[0]),
           "Synthetic proxy route remains")
    defaults = {(gateway, interface) for dst, gateway, flags, interface in routes[0]
                if dst == "default" and "U" in flags and re.fullmatch(r"en[0-9]+", interface)}
    _check(bool(defaults), "Direct IPv4 route unavailable")
    return _fingerprint(routes), _fingerprint((_aliases(lo0, "lo0"), _aliases(en0, "en0"))), defaults


def _config_digest(guest):
    digest = _call(guest, "/usr/bin/ruby", "-e", _CONFIG_DIGEST, guest.cli).strip()
    _check(re.fullmatch(r"[a-f0-9]{64}", digest), "Private config comparison unavailable")
    return digest


def _direct_tls(host, guest, defaults):
    name = host.GUEST_PROBE_HOST
    pin = ()
    if guest.dns_fixture:
        # Check the active system resolver before pinning curl to the same
        # fixture answer. Do not use host DNS to recover a failed guest lookup.
        records, _ = guest.dns_fixture
        expected = records.get(name)
        lookup = _read("Guest probe DNS lookup failed", _call, guest,
                       "/usr/bin/dscacheutil", "-q", "host", "-a", "name", name)
        addresses = re.findall(r"^ip_address:\s+(\S+)$", lookup, re.M)
        _check(expected and addresses == [expected], "Guest probe DNS did not return its fixture IPv4 address")
        pin = ("--resolve", f"{name}:443:{expected}")
    try:
        reply = _call(guest, "/usr/bin/curl", "--disable", "--noproxy", "*", "--ipv4", "--head",
                      "--proto", "=https", "--silent", "--fail", "--max-time", "6",
                      "--output", "/dev/null", "--write-out", "%{http_code} %{ssl_verify_result} %{remote_ip}",
                      *pin, f"https://{name}/")
    except subprocess.CalledProcessError as error:
        raise ReuseGateError(f"Direct TLS probe exited {error.returncode}") from None
    except subprocess.TimeoutExpired:
        raise ReuseGateError("Direct TLS probe timed out") from None
    fields = reply.split()
    _check(len(fields) == 3 and fields[0].isdecimal(), "Direct TLS probe returned incomplete results")
    code, verified, peer = fields
    _check(200 <= int(code) < 400 and verified == "0", "Direct TLS probe failed")
    address = ipaddress.IPv4Address(peer)
    _check(address.is_global and (not pin or peer == expected), "Direct TLS probe reached an unexpected IPv4 address")
    route = _call(guest, "/sbin/route", "-n", "get", str(address))
    gateway = re.search(r"^\s*gateway:\s*(\S+)\s*$", route, re.M)
    interface = re.search(r"^\s*interface:\s*(\S+)\s*$", route, re.M)
    _check(gateway and interface and (gateway[1], interface[1]) in defaults,
           "TLS probe route differs from the physical default")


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

    _check(_read("Guest fallback status unavailable", lifecycle._fallback_clean, guest),
           "Guest network fallback is still armed or running")
    anchors = _read("Project PF anchors unavailable", guest.root, "/bin/sh", "-ec", _ANCHORS, "reuse-gate",
                    host.PROTECTION_ANCHOR, _PROXY_ANCHOR).stdout
    _check(anchors in ("present", "absent"), "Project PF anchors unavailable")
    _check(anchors == "absent", "Project PF rules remain")
    routes, aliases, defaults = _read("Guest network state unavailable", _network, guest)
    _check(before is None or routes == before._routes, "Guest routes changed")
    _check(before is None or aliases == before._aliases, "Guest interface aliases changed")
    config = _read("Private config comparison unavailable", _config_digest, guest)
    _check(before is None or config == before._config, "Private config changed")
    _read("Direct TLS probe failed", _direct_tls, host, guest, defaults)
    return Baseline(identity, app, status, routes, aliases, config, version)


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
