import Foundation

/// The Helper's custom vpnc-script (DESIGN.md §16.4).
///
/// openconnect runs --script as a shell command line (/bin/sh -c, so
/// the engine passes the path shell-quoted: it contains a space) with
/// the reason in the environment as $reason (vpnc-script standard:
/// pre-init, connect, disconnect, attempt-reconnect) next to the tunnel
/// parameters ($TUNDEV, $VPNGATEWAY, $INTERNAL_IP4_ADDRESS,
/// $INTERNAL_IP4_DNS, ...). Tests may pass the reason as $1 instead.
/// Both were wrong until the first real own-connection run (§23.5).
///
/// The two properties that matter for AlwaysConnect, both fully
/// implemented here and testable without a Mac:
/// - connect emits `AC_HOOK connect tun=<if> gateway=<ip>` on stdout
///   so the engine (and only the engine) learns the tunnel is up;
/// - disconnect NEVER tears anything down unless the engine marked
///   this stop as manual: the engine passes the flag file's path in
///   the child's environment at spawn time
///   (ALWAYSCONNECT_MANUAL_FLAG_PATH) and creates that file before
///   terminating the child on a manual stop; the script tests the
///   file's existence. A value set after spawn could never reach
///   the script (its environment is frozen at launch), so no env
///   VALUE is ever consulted here. An unexpected drop leaves routes
///   and pf in place: fail closed.
///
/// The hook configures the interface and publishes DNS. A synchronous call
/// to the installed background service reconciles and confirms routes before
/// the hook can report a tunnel as ready. Tests may skip the system changes.
enum VpncScript {
    static let text = #"""
    #!/bin/sh
    # AlwaysConnect vpnc-script. See DESIGN.md §16.4, §20.4.
    # Reason: $reason from openconnect, or $1 from tests.
    # Env: TUNDEV, VPNGATEWAY, INTERNAL_IP4_ADDRESS,
    # INTERNAL_IP4_MTU, INTERNAL_IP4_DNS, CISCO_DEF_DOMAIN,
    # ALWAYSCONNECT_MANUAL_FLAG_PATH,
    # ALWAYSCONNECT_NO_ROUTES, ALWAYSCONNECT_GATEWAY_IP,
    # ALWAYSCONNECT_DNS_FIRST (the domain
    # split's forwarder, asked before the tunnel's servers, §26.5).
    log() { echo "AC-SCRIPT [$1] $2" >&2; }
    # Only explicit includes from this negotiated session can identify an internal
    # destination. Excludes, the default route and the user's direct list do not.
    tunnel_dns_domains() {
      printf '%s,%s' "${CISCO_DEF_DOMAIN:-}" "${CISCO_SPLIT_DNS:-}" |
        /usr/bin/tr -s '[:space:],;' ',' |
        /usr/bin/tr -cd 'a-zA-Z0-9,._-' |
        /usr/bin/sed 's/^,*//; s/,*$//'
    }
    internal_web_routes() {
      local prefix count n addr bits routes=""
      for prefix in CISCO_SPLIT_INC CISCO_IPV6_SPLIT_INC; do
        count=$(/usr/bin/printenv "$prefix" 2>/dev/null) || continue
        case "$count" in ''|*[!0-9]*|????*) continue ;; esac
        n=0
        while [ "$n" -lt "$count" ] && [ "$n" -lt 64 ]; do
          addr=$(/usr/bin/printenv "${prefix}_${n}_ADDR" 2>/dev/null)
          bits=$(/usr/bin/printenv "${prefix}_${n}_MASKLEN" 2>/dev/null)
          case "$addr" in ''|*[!0-9a-fA-F:.]*) ;; *)
            case "$bits" in ''|*[!0-9]*|????*) ;; *) routes="${routes:+$routes,}$addr/$bits" ;; esac ;;
          esac
          n=$((n+1))
        done
      done
      printf '%s' "$routes"
    }
    hook() { echo "AC_HOOK $*"; }
    ROUTE_HELPER=/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper
    # Through the certificate relay openconnect connects to 127.0.0.1;
    # the gateway's real address comes from the Helper (DESIGN.md §二十三).
    [ -n "$ALWAYSCONNECT_GATEWAY_IP" ] && VPNGATEWAY="$ALWAYSCONNECT_GATEWAY_IP"

    REASON=${1:-${reason:-}}
    case "$REASON" in
      pre-init)
        exit 0
        ;;
      connect)
        if [ -n "$ALWAYSCONNECT_NO_ROUTES" ]; then
          log connect "routes skipped (test mode)"
        else
          log connect "split-include=${CISCO_SPLIT_INC:-0} split-exclude=${CISCO_SPLIT_EXC:-0} (full tunnel regardless)"
          ifconfig "$TUNDEV" inet "$INTERNAL_IP4_ADDRESS" "$INTERNAL_IP4_ADDRESS" \
            netmask 255.255.255.255 mtu "${INTERNAL_IP4_MTU:-1300}" up || {
            log connect "ifconfig $TUNDEV failed"; exit 1; }
          physical=$("$ROUTE_HELPER" routes connect "$VPNGATEWAY" "$TUNDEV" "$INTERNAL_IP4_ADDRESS") || {
            log connect "route setup failed"; exit 1; }
          [ -n "$physical" ] || { log connect "physical path unavailable"; exit 1; }
          if [ -n "$INTERNAL_IP4_DNS$ALWAYSCONNECT_DNS_FIRST" ]; then
            # With split DNS, only the bound forwarder may query upstreams.
            # A system fallback would bypass its interface and epoch checks.
            servers="${ALWAYSCONNECT_DNS_FIRST:-$INTERNAL_IP4_DNS}"
            printf 'open\nd.init\nd.add ServerAddresses * %s\nset State:/Network/Service/%s/DNS\nd.init\nd.add Router %s\nd.add Addresses * %s\nd.add SubnetMasks * 255.255.255.255\nd.add InterfaceName %s\nd.add OverridePrimary # 1\nset State:/Network/Service/%s/IPv4\nclose\n' \
              "$servers" "$TUNDEV" "$INTERNAL_IP4_ADDRESS" "$INTERNAL_IP4_ADDRESS" "$TUNDEV" "$TUNDEV" | scutil >/dev/null 2>&1 || {
              log connect "scutil DNS setup failed"; exit 1; }
            if [ -n "$CISCO_DEF_DOMAIN" ]; then
              printf 'open\nget State:/Network/Service/%s/DNS\nd.add DomainName %s\nd.add SearchDomains * %s\nset State:/Network/Service/%s/DNS\nclose\n' \
                "$TUNDEV" "$CISCO_DEF_DOMAIN" "$CISCO_DEF_DOMAIN" "$TUNDEV" | scutil >/dev/null 2>&1 || true
            fi
          fi
        fi
        # Report the tunnel DNS set to the engine (DESIGN.md §十九):
        # INTERNAL_IP4_DNS is whitespace-separated; the hook line
        # carries it comma-joined. When the gateway sends no DNS,
        # the line has no dns= field at all. phys= is the interface
        # the physical default route used (pf blocks THAT interface,
        # DESIGN.md §20.7); absent in test mode.
        dns_csv=""
        for d in $INTERNAL_IP4_DNS; do
          if [ -z "$dns_csv" ]; then dns_csv="$d"; else dns_csv="$dns_csv,$d"; fi
        done
        line="connect tun=$TUNDEV gateway=$VPNGATEWAY"
        intweb=$(internal_web_routes)
        if [ -n "$intweb" ]; then line="$line intweb=$intweb"; fi
        if [ -n "$dns_csv" ]; then line="$line dns=$dns_csv"; fi
        dns_domains=$(tunnel_dns_domains)
        if [ -n "$dns_domains" ]; then line="$line dnsdomains=$dns_domains"; fi
        # Private networks the company's gateway itself excludes from the
        # VPN (DESIGN.md §28.5): home LAN gear behind the router (a
        # modem at 192.168.100.1) goes direct, as it does under Cisco.
        lanex=""
        n=0
        while [ "$n" -lt "${CISCO_SPLIT_EXC:-0}" ]; do
          eval "a=\${CISCO_SPLIT_EXC_${n}_ADDR:-} m=\${CISCO_SPLIT_EXC_${n}_MASKLEN:-}"
          case "$a" in
            10.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
              case "$m" in [0-9]|[12][0-9]|3[0-2]) lanex="${lanex:+$lanex,}$a/$m" ;; esac ;;
          esac
          n=$((n + 1))
        done
        if [ -n "$lanex" ]; then line="$line lanex=$lanex"; fi
        if [ -n "$physical" ]; then
          line="$line phys=${physical%% *} physgw=${physical#* }"
        fi
        hook "$line"
        exit 0
        ;;
      disconnect)
        if [ -n "$ALWAYSCONNECT_MANUAL_FLAG_PATH" ] && [ -f "$ALWAYSCONNECT_MANUAL_FLAG_PATH" ]; then
          # Only a user-confirmed manual disconnect restores the
          # local network. Everything else keeps holding the line.
          if [ -z "$ALWAYSCONNECT_NO_ROUTES" ]; then
            "$ROUTE_HELPER" routes restore || { log disconnect "route cleanup remains pending"; exit 1; }
          fi
          hook "disconnect-manual"
        else
          log disconnect "held: routes and pf left in place (not a manual disconnect)"
          hook "disconnect-held"
        fi
        exit 0
        ;;
      restore)
        if [ -z "$ALWAYSCONNECT_NO_ROUTES" ]; then
          "$ROUTE_HELPER" routes restore || { log restore "route cleanup remains pending"; exit 1; }
        fi
        hook "restore"
        exit 0
        ;;
      attempt-reconnect)
        log attempt-reconnect "tunnel layer retrying internally"
        if [ -z "$ALWAYSCONNECT_NO_ROUTES" ]; then
          physical=$("$ROUTE_HELPER" routes follow "$TUNDEV") || {
            log attempt-reconnect "gateway route move remains pending"; physical=""; }
        fi
        if [ -n "$physical" ]; then
          hook "attempt-reconnect phys=${physical%% *} physgw=${physical#* }"
        else
          hook "attempt-reconnect"
        fi
        exit 0
        ;;
      reconnect)
        # openconnect 9: the session is back on the same tun after an
        # internal reconnect; routes and DNS are still in place.
        log reconnect "tunnel re-established"
        dns_csv=""
        for d in $INTERNAL_IP4_DNS; do dns_csv="${dns_csv:+$dns_csv,}$d"; done
        dns_domains=$(tunnel_dns_domains)
        line="reconnect tun=$TUNDEV dns=$dns_csv"
        if [ -n "$dns_domains" ]; then line="$line dnsdomains=$dns_domains"; fi
        hook "$line"
        exit 0
        ;;
      *)
        log "$REASON" "unknown reason, ignoring"
        exit 0
        ;;
    esac
    """#

    /// Writes the script to a Helper-owned file (0700 dir, 0700 file)
    /// and returns its path. The engine passes this path to openconnect
    /// via --script. `overridePath` (run-once tests) skips the install.
    ///
    /// Domain fallback: the root daemon writes to the local domain
    /// (/Library/Application Support); a user-run Helper (run-once
    /// tests, CI) falls back to the user domain when the local domain
    /// is not writable, instead of failing the whole session.
    static func install(to directory: URL? = nil) throws -> String {
        if let directory {
            return try installIn(directory)
        }
        if let dir = TestSeam.supportDir {
            return try installIn(dir)
        }
        let fm = FileManager.default
        let local = fm.urls(for: .applicationSupportDirectory, in: .localDomainMask)
            .first!.appendingPathComponent("AlwaysConnect")
        do {
            return try installIn(local)
        } catch {
            let user = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)
                .first!.appendingPathComponent("AlwaysConnect")
            return try installIn(user)
        }
    }

    private static func installIn(_ dir: URL) throws -> String {
        let url = dir.appendingPathComponent("alwaysconnect-vpnc.sh")
        if existingMatches(dir: dir, url: url) {
            return url.path
        }
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        try text.write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o700], ofItemAtPath: url.path)
        return url.path
    }

    /// Reuses an existing owner-private `0700` script when its bytes match
    /// `text` exactly so logins do not fail on a full disk (DESIGN §140.3).
    private static func existingMatches(dir: URL, url: URL) -> Bool {
        var dirInfo = stat()
        guard lstat(dir.path, &dirInfo) == 0,
              (dirInfo.st_mode & S_IFMT) == S_IFDIR,
              dirInfo.st_uid == geteuid(),
              (dirInfo.st_mode & 0o077) == 0 else { return false }
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return false }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var fileInfo = stat()
        let expected = Data(text.utf8)
        guard fstat(fd, &fileInfo) == 0,
              (fileInfo.st_mode & S_IFMT) == S_IFREG,
              fileInfo.st_uid == geteuid(),
              (fileInfo.st_mode & 0o777) == 0o700,
              Int(fileInfo.st_size) == expected.count,
              let current = try? handle.read(upToCount: expected.count + 1),
              current == expected else { return false }
        return true
    }
}
