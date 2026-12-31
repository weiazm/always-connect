import Foundation
import Network
import Security

/// Minimal QUIC client/server probe for DROP-23 (DESIGN §163).
/// Establishes a real TLS 1.3 / QUICv1 Network.framework connection (Skywalk
/// user-space `quic4` / `quic6` when `net.filter_state` has no `pf`) using a
/// self-contained temporary keychain (works in headless SSH sessions).
func logLine(_ msg: String) {
    let ts = String(format: "%.6f", Date().timeIntervalSince1970)
    fputs("[\(ts)] \(msg)\n", stderr)
    fflush(stderr)
}

func loadIdentity(p12Path: String, password: String) -> sec_identity_t? {
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: p12Path)) else {
        logLine("failed to read p12")
        return nil
    }
    let kcPath = (NSTemporaryDirectory() as NSString).appendingPathComponent("ac-quic-probe-\(getpid())-\(UUID().uuidString).keychain-db")
    try? FileManager.default.removeItem(atPath: kcPath)
    defer { try? FileManager.default.removeItem(atPath: kcPath) }
    var kc: SecKeychain?
    let cr = SecKeychainCreate(kcPath, UInt32(password.utf8.count), password, false, nil, &kc)
    guard cr == errSecSuccess, let keychain = kc else {
        logLine("SecKeychainCreate failed: \(cr)")
        return nil
    }
    var fmt = SecExternalFormat.formatPKCS12
    var itype = SecExternalItemType.itemTypeAggregate
    var kp = SecItemImportExportKeyParameters()
    kp.version = UInt32(SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION)
    kp.passphrase = Unmanaged.passRetained(password as CFString)
    var out: CFArray?
    let ir = SecItemImport(data as CFData, nil, &fmt, &itype, [], &kp, keychain, &out)
    guard ir == errSecSuccess else {
        logLine("SecItemImport failed: \(ir)")
        return nil
    }
    let q: [String: Any] = [
        kSecClass as String: kSecClassIdentity,
        kSecMatchSearchList as String: [keychain],
        kSecReturnRef as String: true,
    ]
    var ref: CFTypeRef?
    let qr = SecItemCopyMatching(q as CFDictionary, &ref)
    guard qr == errSecSuccess, let secRef = ref else {
        logLine("SecItemCopyMatching failed: \(qr)")
        return nil
    }
    let ident = secRef as! SecIdentity
    return sec_identity_create(ident)
}

func makeQUICServerParams(identity: sec_identity_t) -> NWParameters {
    let opts = NWProtocolQUIC.Options(alpn: ["ac-drop23"])
    opts.direction = .bidirectional
    opts.idleTimeout = 60_000
    opts.initialMaxStreamsBidirectional = 16
    sec_protocol_options_set_local_identity(opts.securityProtocolOptions, identity)
    let params = NWParameters(quic: opts)
    params.allowLocalEndpointReuse = true
    return params
}

func makeQUICClientParams() -> NWParameters {
    let opts = NWProtocolQUIC.Options(alpn: ["ac-drop23"])
    opts.direction = .bidirectional
    opts.idleTimeout = 60_000
    sec_protocol_options_set_verify_block(opts.securityProtocolOptions, { _, _, complete in
        complete(true)
    }, DispatchQueue.global())
    let params = NWParameters(quic: opts)
    params.allowLocalEndpointReuse = true
    return params
}

let args = CommandLine.arguments
guard args.count >= 5 else {
    logLine("usage: server <bind_ip> <port> <p12> <pass> | client <dst_ip> <port> <dur_s> <ival_ms>")
    exit(2)
}

if args[1] == "server" {
    let bindIP = args[2]
    let port = NWEndpoint.Port(rawValue: UInt16(args[3])!)!
    guard let ident = loadIdentity(p12Path: args[4], password: args.count > 5 ? args[5] : "testpass") else {
        exit(3)
    }
    let params = makeQUICServerParams(identity: ident)
    if bindIP != "-" {
        if let ip6 = IPv6Address(bindIP) {
            params.requiredLocalEndpoint = .hostPort(host: .ipv6(ip6), port: port)
        } else if let ip4 = IPv4Address(bindIP) {
            params.requiredLocalEndpoint = .hostPort(host: .ipv4(ip4), port: port)
        }
    }
    let listener = (bindIP != "-") ? try! NWListener(using: params) : try! NWListener(using: params, on: port)
    let q = DispatchQueue(label: "quic.srv")
    listener.stateUpdateHandler = { st in logLine("SRV_STATE \(st)") }
    listener.newConnectionHandler = { conn in
        logLine("SRV_CONN_NEW")
        func recvLoop(_ c: NWConnection) {
            c.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
                if let d = data, !d.isEmpty {
                    let s = String(data: d, encoding: .utf8) ?? "bytes(\(d.count))"
                    logLine("SRV_RX \(d.count) \(s.trimmingCharacters(in: .whitespacesAndNewlines))")
                }
                if err != nil { return }
                if !isComplete { recvLoop(c) }
            }
        }
        conn.stateUpdateHandler = { st in
            logLine("SRV_CONN_STATE \(st)")
            if case .ready = st { recvLoop(conn) }
        }
        conn.start(queue: q)
    }
    listener.start(queue: q)
    dispatchMain()
} else if args[1] == "client" {
    let dstIP = args[2]
    let port = NWEndpoint.Port(rawValue: UInt16(args[3])!)!
    let durSec = Double(args[4]) ?? 60.0
    let intervalMs = args.count > 5 ? (Int(args[5]) ?? 250) : 250
    let params = makeQUICClientParams()
    let host: NWEndpoint.Host = IPv6Address(dstIP).map { .ipv6($0) } ?? IPv4Address(dstIP).map { .ipv4($0) } ?? .name(dstIP, nil)
    let conn = NWConnection(host: host, port: port, using: params)
    let q = DispatchQueue(label: "quic.cli")
    var seq = 0
    var timer: DispatchSourceTimer?
    conn.stateUpdateHandler = { st in
        logLine("CLI_STATE \(st)")
        if case .ready = st, timer == nil {
            let t = DispatchSource.makeTimerSource(queue: q)
            t.schedule(deadline: .now(), repeating: .milliseconds(intervalMs))
            t.setEventHandler {
                seq += 1
                let payload = "AC_DROP23_SEQ=\(seq)\n".data(using: .utf8)!
                conn.send(content: payload, completion: .contentProcessed { err in
                    if let err = err { logLine("CLI_TX_ERR seq=\(seq) \(err)") }
                    else { logLine("CLI_TX_OK seq=\(seq)") }
                })
            }
            t.resume()
            timer = t
        }
    }
    conn.start(queue: q)
    DispatchQueue.global().asyncAfter(deadline: .now() + durSec) {
        timer?.cancel()
        conn.cancel()
        exit(0)
    }
    dispatchMain()
}
