import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Network
import os
import Security

/// Certificate relay for the own-connection engine (DESIGN.md §二十三,
/// proven by the PoC in §22.5–§22.14).
///
/// The company gateway demands a client certificate whose private key
/// sits in the login keychain and cannot be exported, so openconnect
/// (root, in the Helper) cannot present it. This relay runs in the App,
/// inside the user's session where the keychain identity is usable:
///
///     openconnect --resolve host:127.0.0.1 --servercert <pin>
///         └─ local mutual TLS ─▶ relay (127.0.0.1:<gateway port>)
///                                  └─ TLS with the keychain identity
///                                     ─▶ gateway's pinned IPv4, same SNI
///
/// - The private key never leaves the keychain: Network.framework asks
///   it to sign the handshake.
/// - The local side is mutual TLS on loopback: a throwaway listener
///   identity (openconnect pins its public key) and the client
///   certificate the Helper generated for openconnect (anything else is
///   refused), so no other local process can ride the user's identity.
/// - One gateway IPv4 per session: the Helper needs it for the host
///   route and pf (openconnect itself only ever sees 127.0.0.1).
/// - After the CSTP CONNECT is answered 200, each direction is cut back
///   into whole CSTP packets and every packet goes out as its own TLS
///   write: CSTP reads one packet per TLS record, and a plain byte relay
///   merges or splits them (§22.13; measured both ways).
/// - The data channel (DTLS) needs no client certificate: openconnect
///   and the gateway resume a session from the master secret the CSTP
///   CONNECT carries. So the CONNECT answer's X-DTLS-Port is pointed at
///   a local UDP port and the datagrams are forwarded as they are, off
///   the tunnel; PSK-NEGOTIATE (keys bound to each TLS leg) is dropped
///   from the offer (§26.10). Without DTLS everything rode one TCP
///   connection and melted down under load (§26.9).
/// - Nothing here logs request bodies, cookies or addresses.
///
/// Split of work (DESIGN.md §32.7, resident logic in Rust): this file
/// keeps what needs Apple frameworks — the keychain identity, both TLS
/// legs (Network.framework), the listener and the network watch. The
/// plaintext side of each pair (request/answer headers, CSTP packets,
/// the login trace), the DTLS datagram channel and the gateway address
/// choice are Rust (core/src/relay.rs), called through ac_relay_*.
final class CertificateRelay {
    var onGatewayNetworkFailure: ((Observability.Detail) -> Void)?
    struct IssuerSubject: Equatable {
        let issuer: String
        let subject: String
    }

    struct ClientIdentity {
        let identity: SecIdentity
        let name: String
        let expires: Date?
        let issued: Date?
        /// Subject and issuer are the same: a device's own identity
        /// (e.g. the MDM enrolment one), never a VPN login certificate.
        let selfSigned: Bool
        /// SHA-256 of the certificate, the stable key saved in settings.
        let digest: String
        /// SHA-256 of normalized issuer and subject sequences (F-15).
        var issuerDigest: String? = nil
        var subjectDigest: String? = nil
    }

    struct Prepared {
        let gatewayIp: String
        /// openconnect --servercert value for the listener identity.
        let serverPin: String
        /// Every IPv4 address the gateway's name had (§30.6).
        var addresses: [String] = []
    }

    /// Called on the relay queue after several connections in a row
    /// found the gateway address silent (§30.6), with that address.
    var onDatagramFlow: ((String) -> Void)?
    var onGatewayUnreachable: ((String) -> Void)?
    var onGatewayTrustChanged: ((Bool) -> Void)?
    /// Called on the relay queue when waiting for the user to approve
    /// using the client certificate's private key in the keychain (F-16).
    var onKeyPermissionChanged: ((Bool) -> Void)?
    /// Called on the relay queue when the gateway rejects an expired client
    /// certificate at the TLS layer with no valid renewal in the keychain
    /// (TIME-04), or with `nil` once a valid certificate is active again.
    var onClientCertificateExpired: ((String?) -> Void)?
    /// Handshake budgets (overridable in the relay harness to test F-16 quickly).
    var gatewaySilentTimeout: TimeInterval = 10
    var handshakeMaxTimeout: TimeInterval = 20
    var keyPermissionTimeout: TimeInterval = 300
    var keyPromptRevealDelay: TimeInterval = 1.5
    var keyPromptWatchInterval: TimeInterval = 1.0
    var challengeDelay: TimeInterval = 0
    /// Positive evidence that macOS is currently showing a keychain permission
    /// dialog on screen (CGWindowListCopyWindowInfo owner == "SecurityAgent",
    /// which requires no screen-recording permission). Overridable in tests.
    var isKeyPromptVisible: () -> Bool = CertificateRelay.hasSecurityAgentPromptOnScreen
    /// Path-loss and better-path close delays (overridable in the relay harness).
    var pathGoneDelay: TimeInterval = 8
    var betterPathDelay: TimeInterval = 3
    var unviableBetterPathDelay: TimeInterval = 2
    /// Test seam: inject synthetic NWConnection path events onto the relay queue.
    struct PathEventSink {
        let number: Int
        let setViable: (Bool) -> Void
        let setBetterPath: (Bool) -> Void
    }
    var onPairStarted: ((PathEventSink) -> Void)?
    private var gatewayTrusted: Bool?
    private var silentHandshakes = 0
    private var keyPermissionPairs = 0

    static func hasSecurityAgentPromptOnScreen() -> Bool {
        guard let list = CGWindowListCopyWindowInfo(
            [.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID
        ) as? [[String: Any]] else { return false }
        return list.contains { window in
            guard let owner = window[kCGWindowOwnerName as String] as? String,
                  owner == "SecurityAgent" else { return false }
            if let bounds = window[kCGWindowBounds as String] as? [String: Any],
               let width = bounds["Width"] as? Double, let height = bounds["Height"] as? Double {
                return width > 0 && height > 0
            }
            return true
        }
    }

    enum RelayError: LocalizedError, Equatable {
        case noIdentity
        case badAddress
        case unresolved
        case diskFull
        case certificate
        case listener(String)

        var errorDescription: String? {
            switch self {
            case .noIdentity: return "钥匙串里没有可用的公司证书，请在设置里选择证书"
            case .badAddress: return "服务器地址无效"
            case .unresolved: return "解析不到网关地址，请检查网络"
            case .diskFull: return "磁盘空间不足，无法启动登录，请清理磁盘后再试"
            case .certificate: return "生成本地临时证书失败"
            case .listener(let reason): return reason
            }
        }
    }

    private static let log = Logger(subsystem: "com.alwaysconnect.app", category: "relay")

    let host: String
    let port: UInt16
    /// The keychain certificate the next gateway connection presents;
    /// read and swapped on `queue` only (§45).
    private var clientIdentity: SecIdentity
    private var clientExpires: Date?
    private var clientDigest: String
    private let renewal: (() -> ClientIdentity?)?
    private let isPresent: ((String) -> Bool)?
    private var reportedNoRenewal = false
    private var clientExpiredMessage: String?
    private var notifiedClientCertExpired = false

    /// Clears `lastError` on `incoming == nil` only when still showing the
    /// exact expired-cert notice, never wiping password/approval errors.
    static func applyClientCertificateExpiredNotice(currentLastError: String?, activeNotice: inout String?, incoming: String?) -> String? {
        if let incoming { activeNotice = incoming; return incoming }
        let previous = activeNotice
        activeNotice = nil
        return (previous != nil && currentLastError == previous) ? nil : currentLastError
    }
    private let upstreamPort: UInt16
    private let anchor: SecCertificate?
    private let queue = DispatchQueue(label: "com.alwaysconnect.app.relay")
    private var listenerIdentity: sec_identity_t?
    private var gatewayIp: String? {
        didSet {
            endpointLock.lock()
            endpoint = gatewayIp.map { "\($0):\(upstreamPort)" }
            endpointLock.unlock()
        }
    }
    private var listener: NWListener?
    private var pairs: [ObjectIdentifier: Pair] = [:]
    private var pairCount = 0

    /// The gateway this session connects to, "ip:port", for the panel's
    /// network health (§一百一十二); nil before `prepare`. Its own lock:
    /// the panel reads it every second and must never wait on `queue`.
    var gatewayEndpoint: String? { endpointLock.lock(); defer { endpointLock.unlock() }; return endpoint }
    /// Issuer and subject digests of the client certificate currently in use (F-15).
    var activeCertificateIdentity: IssuerSubject? {
        endpointLock.lock(); defer { endpointLock.unlock() }; return activeIdentity
    }
    /// SHA-256 digest of the client certificate currently in use (F-09).
    var activeCertificateDigest: String {
        endpointLock.lock(); defer { endpointLock.unlock() }; return activeDigest
    }
    private let endpointLock = NSLock()
    private var endpoint: String?
    private var activeIdentity: IssuerSubject?
    private var activeDigest = ""

    private func setActiveIdentity(digest: String, issuer: String?, subject: String?) {
        endpointLock.lock()
        activeDigest = digest
        activeIdentity = issuer.flatMap { i in subject.map { IssuerSubject(issuer: i, subject: $0) } }
        endpointLock.unlock()
    }

    /// `upstreamPort` and `anchor` exist for the harness only (a mock
    /// gateway on another loopback port, trusted through its test CA);
    /// the App keeps the gateway's own port and the system trust store.
    /// `renewal` (the automatic choice only) names the certificate to
    /// use once `expires` has passed (§45) or the identity is removed (§137).
    init(host: String, port: UInt16, identity: SecIdentity, expires: Date? = nil,
         digest: String = "", issuerDigest: String? = nil, subjectDigest: String? = nil,
         renewal: (() -> ClientIdentity?)? = nil,
         isPresent: ((String) -> Bool)? = nil,
         upstreamPort: UInt16? = nil, anchor: SecCertificate? = nil) {
        self.host = host
        self.port = port
        self.clientIdentity = identity
        self.clientExpires = expires
        self.clientDigest = digest
        self.renewal = renewal
        self.isPresent = isPresent ?? (renewal != nil && !digest.isEmpty ? { Self.identityExists(digest: $0) } : nil)
        self.upstreamPort = upstreamPort ?? port
        self.anchor = anchor
        setActiveIdentity(digest: digest, issuer: issuerDigest, subject: subjectDigest)
    }

    // MARK: - Keychain identities

    /// Client-authentication identities in the keychain, without
    /// touching their private keys (no prompt).
    static func clientIdentities() -> [ClientIdentity] {
        allClientIdentities(validOnly: true)
    }

    static func allClientIdentities(validOnly: Bool) -> [ClientIdentity] {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnRef as String: true,
            kSecMatchPolicy as String: SecPolicyCreateSSL(false, nil),
            kSecUseAuthenticationContext as String: context,
        ]
        if validOnly {
            query[kSecMatchValidOnDate as String] = Date()
        }
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let entries = result as? [SecIdentity] else { return [] }
        let clientAuth = Data([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])
        var seen = Set<String>()
        return entries.compactMap { identity in
            var certificate: SecCertificate?
            guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess,
                  let certificate,
                  let values = SecCertificateCopyValues(
                    certificate,
                    [kSecOIDExtendedKeyUsage, kSecOIDX509V1ValidityNotAfter,
                     kSecOIDX509V1ValidityNotBefore] as CFArray,
                    nil) as? [String: Any],
                  let eku = values[kSecOIDExtendedKeyUsage as String] as? [String: Any],
                  let usages = eku[kSecPropertyKeyValue as String] as? [Data],
                  usages.contains(clientAuth)
            else { return nil }
            let digest = SHA256.hash(data: SecCertificateCopyData(certificate) as Data)
                .map { String(format: "%02x", $0) }.joined()
            guard seen.insert(digest).inserted else { return nil }
            func date(_ oid: CFString) -> Date? {
                ((values[oid as String] as? [String: Any])?[kSecPropertyKeyValue as String] as? NSNumber)
                    .map { Date(timeIntervalSinceReferenceDate: $0.doubleValue) }
            }
            let subject = SecCertificateCopyNormalizedSubjectSequence(certificate) as Data?
            let issuer = SecCertificateCopyNormalizedIssuerSequence(certificate) as Data?
            func sha256Hex(_ data: Data?) -> String? {
                data.map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
            }
            return ClientIdentity(
                identity: identity,
                name: SecCertificateCopySubjectSummary(certificate) as String? ?? "证书",
                expires: date(kSecOIDX509V1ValidityNotAfter),
                issued: date(kSecOIDX509V1ValidityNotBefore),
                selfSigned: subject != nil && subject == issuer,
                digest: digest,
                issuerDigest: sha256Hex(issuer),
                subjectDigest: sha256Hex(subject))
        }.sorted { $0.name < $1.name }
    }

    static func identityExists(digest: String) -> Bool {
        !digest.isEmpty && clientIdentities().contains { $0.digest == digest }
    }

    /// Certificates that can be the VPN login one: issued by someone
    /// else (a CA), newest first. When `preferred` (the issuer and subject
    /// that last succeeded, DESIGN.md §137 F-15) is given, matching renewals
    /// come first; otherwise the newest valid one wins (§23.10).
    static func loginCandidates(preferring preferred: IssuerSubject? = nil) -> [ClientIdentity] {
        let sorted = clientIdentities().filter { !$0.selfSigned }.sorted {
            ($0.expires ?? .distantPast, $0.issued ?? .distantPast)
                > ($1.expires ?? .distantPast, $1.issued ?? .distantPast)
        }
        guard let preferred else { return sorted }
        let matching = sorted.filter {
            $0.issuerDigest == preferred.issuer && $0.subjectDigest == preferred.subject
        }
        let others = sorted.filter {
            !($0.issuerDigest == preferred.issuer && $0.subjectDigest == preferred.subject)
        }
        return matching + others
    }

    /// Expired CA-issued client certificates in the keychain, most recently
    /// expired first (DESIGN.md §137, F-11).
    static func expiredLoginCandidates(now: Date = Date()) -> [ClientIdentity] {
        allClientIdentities(validOnly: false)
            .filter { !$0.selfSigned && ($0.expires ?? .distantFuture) <= now }
            .sorted {
                ($0.expires ?? .distantPast, $0.issued ?? .distantPast)
                    > ($1.expires ?? .distantPast, $1.issued ?? .distantPast)
            }
    }

    /// Pure metadata for certificate selection and expiry decisions (testable
    /// without touching the login keychain).
    struct IdentityRecord: Equatable {
        let digest: String
        let expires: Date?
        let issued: Date?
        let selfSigned: Bool
        var issuerDigest: String? = nil
        var subjectDigest: String? = nil
    }

    enum LoginIdentityDecision: Equatable {
        case use(String)
        case noneExplicit
        case noCertificate
        case expired(Date, manual: Bool)
        case missingManual
    }

    enum LoginIdentityResolution {
        case use(ClientIdentity)
        case noneExplicit
        case noCertificate
        case expired(Date, manual: Bool)
        case missingManual
    }

    static func decideLoginIdentity(choice: String?, valid: [IdentityRecord], all: [IdentityRecord],
                                    preferred: IssuerSubject? = nil,
                                    hostPreviouslyUsedCertificate: Bool = false,
                                    now: Date = Date()) -> LoginIdentityDecision {
        if choice == "none" { return .noneExplicit }
        if let digest = choice {
            if let match = valid.first(where: { $0.digest == digest }) {
                return .use(match.digest)
            }
            if let expired = all.first(where: { $0.digest == digest }),
               let date = expired.expires, date <= now {
                return .expired(date, manual: true)
            }
            return .missingManual
        }
        let validCandidates = valid.filter { !$0.selfSigned }.sorted {
            ($0.expires ?? .distantPast, $0.issued ?? .distantPast)
                > ($1.expires ?? .distantPast, $1.issued ?? .distantPast)
        }
        if let preferred,
           let matched = validCandidates.first(where: {
               $0.issuerDigest == preferred.issuer && $0.subjectDigest == preferred.subject
           }) {
            return .use(matched.digest)
        }
        if let best = validCandidates.first {
            return .use(best.digest)
        }
        // Only stop locally for an expired automatic certificate when this exact
        // gateway previously logged in with a client certificate (F-11). Gateways
        // that do not require a client certificate (§133) must keep logging in direct.
        guard hostPreviouslyUsedCertificate else { return .noCertificate }
        let expiredCandidates = all
            .filter { !$0.selfSigned && ($0.expires ?? .distantFuture) <= now }
            .sorted {
                ($0.expires ?? .distantPast, $0.issued ?? .distantPast)
                    > ($1.expires ?? .distantPast, $1.issued ?? .distantPast)
            }
        if let preferred,
           let matched = expiredCandidates.first(where: {
               $0.issuerDigest == preferred.issuer && $0.subjectDigest == preferred.subject
           }),
           let date = matched.expires {
            return .expired(date, manual: false)
        }
        if let latestExpired = expiredCandidates.first, let date = latestExpired.expires {
            return .expired(date, manual: false)
        }
        return .noCertificate
    }

    static func resolveLoginIdentity(choice: String?, preferred: IssuerSubject? = nil,
                                     hostPreviouslyUsedCertificate: Bool = false,
                                     now: Date = Date()) -> LoginIdentityResolution {
        if choice == "none" { return .noneExplicit }
        let valid = clientIdentities()
        let validRecords = valid.map {
            IdentityRecord(digest: $0.digest, expires: $0.expires, issued: $0.issued,
                           selfSigned: $0.selfSigned, issuerDigest: $0.issuerDigest, subjectDigest: $0.subjectDigest)
        }
        if let digest = choice, let match = valid.first(where: { $0.digest == digest }) {
            return .use(match)
        }
        if choice == nil, let best = loginCandidates(preferring: preferred).first {
            return .use(best)
        }
        guard choice != nil || hostPreviouslyUsedCertificate else { return .noCertificate }
        let all = allClientIdentities(validOnly: false)
        let allRecords = all.map {
            IdentityRecord(digest: $0.digest, expires: $0.expires, issued: $0.issued,
                           selfSigned: $0.selfSigned, issuerDigest: $0.issuerDigest, subjectDigest: $0.subjectDigest)
        }
        switch decideLoginIdentity(choice: choice, valid: validRecords, all: allRecords,
                                   preferred: preferred,
                                   hostPreviouslyUsedCertificate: hostPreviouslyUsedCertificate,
                                   now: now) {
        case .use(let digest):
            if let match = valid.first(where: { $0.digest == digest }) { return .use(match) }
            return .noCertificate
        case .noneExplicit: return .noneExplicit
        case .noCertificate: return .noCertificate
        case .expired(let date, let manual): return .expired(date, manual: manual)
        case .missingManual: return .missingManual
        }
    }

    /// When a gateway explicitly rejects client certificates (Certificate Validation
    /// Failure) and this Mac has only an expired company certificate, return the
    /// message naming its expiry date (F-11).
    static func expiredDetailAfterGatewayRefusal(choice: String?, valid: [IdentityRecord],
                                                 all: [IdentityRecord], now: Date = Date()) -> String? {
        guard choice != "none" else { return nil }
        if case .expired(let date, let manual) = decideLoginIdentity(
            choice: choice, valid: valid, all: all, hostPreviouslyUsedCertificate: true, now: now
        ) {
            return expiredMessage(expires: date, manual: manual)
        }
        return nil
    }

    static func expiredDetailAfterGatewayRefusal(choice: String?, now: Date = Date()) -> String? {
        guard choice != "none" else { return nil }
        let valid = clientIdentities().map {
            IdentityRecord(digest: $0.digest, expires: $0.expires, issued: $0.issued,
                           selfSigned: $0.selfSigned, issuerDigest: $0.issuerDigest, subjectDigest: $0.subjectDigest)
        }
        let all = allClientIdentities(validOnly: false).map {
            IdentityRecord(digest: $0.digest, expires: $0.expires, issued: $0.issued,
                           selfSigned: $0.selfSigned, issuerDigest: $0.issuerDigest, subjectDigest: $0.subjectDigest)
        }
        return expiredDetailAfterGatewayRefusal(choice: choice, valid: valid, all: all, now: now)
    }

    static func expiredMessage(expires: Date, manual: Bool) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd"
        let date = formatter.string(from: expires)
        return manual
            ? "设置里选的登录证书已于 \(date) 过期，请在账号设置里更换证书或联系管理员更新"
            : "公司登录证书已于 \(date) 过期，钥匙串里还没有新证书，请联系管理员更新后再连接"
    }

    /// The user's manual choice when there is one, else the automatic
    /// pick: the newest login candidate.
    static func selectedIdentity(digest: String?) -> ClientIdentity? {
        if let digest, let match = clientIdentities().first(where: { $0.digest == digest }) {
            return match
        }
        return digest == nil ? loginCandidates().first : nil
    }

    // MARK: - Lifecycle

    /// Blocking (openssl + DNS): call off the main thread. Makes the
    /// throwaway listener identity and pins one gateway IPv4.
    /// The gateway's name often has several addresses, handed out in
    /// turn (§30.6): `prefer` (the one the last session used) is kept
    /// while it is still among them, `avoid` (one that stopped
    /// answering) is skipped while another exists, and `known` (the
    /// addresses seen before) stands in when the name does not resolve
    /// right now (DNS points into a dead tunnel during a drop).
    func prepare(prefer: String? = nil, avoid: String? = nil, known: [String] = [], resolved: [String]? = nil) throws -> Prepared {
        let (identity, pin) = try Self.makeListenerIdentity()
        let resolved = resolved ?? Self.resolveAllIPv4(host, port: upstreamPort)
        guard let ip = Self.pick(resolved.isEmpty ? known : resolved, prefer: prefer, avoid: avoid)
        else { throw RelayError.unresolved }
        queue.sync {
            listenerIdentity = identity
            gatewayIp = ip
        }
        return Prepared(gatewayIp: ip, serverPin: pin, addresses: resolved)
    }

    /// The address for this session (§30.6; the rule is in Rust,
    /// core/src/relay.rs): the preferred one while the name still has it,
    /// never `avoid` while another exists.
    static func pick(_ addresses: [String], prefer: String?, avoid: String?) -> String? {
        guard let raw = ac_relay_pick(addresses.joined(separator: ","), prefer, avoid) else { return nil }
        defer { ac_string_free(raw) }
        return String(cString: raw)
    }

    /// Listens on 127.0.0.1:<port>, accepting only `clientCertificate`
    /// (DER, from the Helper). Completion on the relay queue.
    func start(clientCertificate: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            guard let identity = self.listenerIdentity, self.gatewayIp != nil else {
                completion(RelayError.certificate)
                return
            }
            let tls = NWProtocolTLS.Options()
            let options = tls.securityProtocolOptions
            sec_protocol_options_set_local_identity(options, identity)
            sec_protocol_options_set_peer_authentication_required(options, true)
            sec_protocol_options_set_verify_block(options, { _, trust, complete in
                let object = sec_trust_copy_ref(trust).takeRetainedValue()
                let leaf = (SecTrustCopyCertificateChain(object) as? [SecCertificate])?.first
                complete(leaf.map { SecCertificateCopyData($0) as Data == clientCertificate } ?? false)
            }, self.queue)
            let parameters = NWParameters(tls: tls)
            parameters.requiredLocalEndpoint = .hostPort(
                host: "127.0.0.1", port: NWEndpoint.Port(rawValue: self.port)!)
            let listener: NWListener
            do {
                listener = try NWListener(using: parameters)
            } catch {
                completion(RelayError.listener("本机转接启动失败"))
                return
            }
            var reported = false
            listener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    if !reported { reported = true; completion(nil) }
                case .failed(let error):
                    Self.log.error("relay listener failed: \(String(describing: error), privacy: .public)")
                    let reason: String
                    if case .posix(let code) = error, code == .EADDRINUSE {
                        reason = "本机 \(self?.port ?? 0) 端口被其他程序占用，转接无法启动"
                    } else {
                        reason = "本机转接启动失败"
                    }
                    if !reported { reported = true; completion(RelayError.listener(reason)) }
                    self?.stopLocked()
                default:
                    break
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                self?.accept(connection)
            }
            self.listener = listener
            listener.start(queue: self.queue)
            self.watchNetwork()
        }
    }

    func stop() {
        queue.async { self.stopLocked() }
    }

    /// A handshake on a retired physical route can wait for its full
    /// timeout (§30.10). Check the connection's own path when the system
    /// publishes a usable new path.
    private var pathMonitor: NWPathMonitor?

    private func watchNetwork() {
        // The physical network only: our own tunnel coming and going is
        // not a change of network (the relay itself needs macOS 15).
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other])
        monitor.pathUpdateHandler = { [weak self, weak monitor] _ in
            guard let self, let path = monitor?.currentPath, path.status == .satisfied else { return }
            let route = Pair.physicalRoute(path)
            for pair in self.pairs.values where pair.handshaking {
                pair.closeHandshakeOnRetiredRoute(route)
            }
        }
        monitor.start(queue: queue)
        pathMonitor = monitor
    }

    private func stopLocked() {
        pathMonitor?.cancel()
        pathMonitor = nil
        listener?.cancel()
        listener = nil
        for pair in pairs.values { pair.close("relay stopped") }
        pairs.removeAll()
    }

    /// The certificate for the next gateway connection (§45, §137 F-15).
    /// With the automatic choice, an expired or removed identity is swapped
    /// for the best valid candidate in the keychain at the next connection.
    private func identityForNextConnection() -> SecIdentity {
        let expired = clientExpires.map { $0 <= Date() } ?? false
        guard let renewal else {
            if expired, let expires = clientExpires {
                clientExpiredMessage = Self.expiredMessage(expires: expires, manual: true)
                if !reportedNoRenewal {
                    reportedNoRenewal = true
                    RelayLog.write("manual client certificate expired")
                }
            } else {
                clientExpiredMessage = nil
            }
            return clientIdentity
        }
        let removed = !expired && !clientDigest.isEmpty && (isPresent.map { !$0(clientDigest) } ?? false)
        guard expired || removed else {
            clientExpiredMessage = nil
            return clientIdentity
        }
        if let fresh = renewal(), (fresh.expires ?? .distantFuture) > Date() {
            clientIdentity = fresh.identity
            clientExpires = fresh.expires
            clientDigest = fresh.digest
            setActiveIdentity(digest: fresh.digest, issuer: fresh.issuerDigest, subject: fresh.subjectDigest)
            reportedNoRenewal = false
            clientExpiredMessage = nil
            if notifiedClientCertExpired {
                notifiedClientCertExpired = false
                onClientCertificateExpired?(nil)
            }
            RelayLog.write(removed
                ? "client certificate removed: switched to another valid one in the keychain"
                : "client certificate expired: switched to the newest valid one in the keychain")
        } else {
            if expired, let expires = clientExpires {
                clientExpiredMessage = Self.expiredMessage(expires: expires, manual: false)
            }
            if !reportedNoRenewal {
                reportedNoRenewal = true
                RelayLog.write(removed
                    ? "client certificate removed and the keychain has no valid one"
                    : "client certificate expired and the keychain has no valid one")
            }
        }
        return clientIdentity
    }

    private func accept(_ incoming: NWConnection) {
        guard let ip = gatewayIp else { incoming.cancel(); return }
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        let anchor = self.anchor
        let pairBox = BoxPair()
        sec_protocol_options_set_challenge_block(options, { [weak self] _, complete in
            guard let self else { complete(nil); return }
            pairBox.pair?.noteCertificateRequested()
            let identity = self.identityForNextConnection()
            let secId = sec_identity_create(identity)
            if self.challengeDelay > 0 {
                self.queue.asyncAfter(deadline: .now() + self.challengeDelay) {
                    complete(secId)
                }
            } else {
                complete(secId)
            }
        }, queue)
        sec_protocol_options_set_tls_server_name(options, host)
        sec_protocol_options_set_verify_block(options, { [weak self] _, trust, complete in
            let object = sec_trust_copy_ref(trust).takeRetainedValue()
            var configured = true
            if let anchor {
                configured = SecTrustSetAnchorCertificates(object, [anchor] as CFArray) == errSecSuccess
                    && SecTrustSetAnchorCertificatesOnly(object, true) == errSecSuccess
                    && SecTrustSetNetworkFetchAllowed(object, false) == errSecSuccess
            }
            // System trust and the gateway's host name, as any client.
            let accepted = configured && SecTrustEvaluateWithError(object, nil)
            if !accepted {
                Self.log.error("relay: gateway certificate rejected")
                pairBox.pair?.markGatewayCertificateRejected()
            }
            if let self, self.gatewayTrusted != accepted {
                self.gatewayTrusted = accepted
                self.onGatewayTrustChanged?(accepted)
            }
            complete(accepted)
        }, queue)
        let parameters = NWParameters(tls: tls)
        // Never through a tunnel, our own included: once the tunnel is
        // the default route, a connection to the gateway that is not
        // kept off utun loses viability and its sends stall while
        // receives still trickle in (first real full-tunnel run, §23.6).
        parameters.prohibitedInterfaceTypes = [.other]
        // Nor through a proxy set in the system settings (§135.4).
        parameters.preferNoProxies = true
        let outgoing = NWConnection(
            host: NWEndpoint.Host(ip), port: NWEndpoint.Port(rawValue: upstreamPort)!,
            using: parameters)
        pairCount += 1
        let pair = Pair(incoming: incoming, outgoing: outgoing, queue: queue, number: pairCount,
                        gatewayIp: ip,
                        gatewaySilentTimeout: gatewaySilentTimeout,
                        handshakeMaxTimeout: handshakeMaxTimeout,
                        keyPermissionTimeout: keyPermissionTimeout,
                        keyPromptRevealDelay: keyPromptRevealDelay,
                        keyPromptWatchInterval: keyPromptWatchInterval,
                        isKeyPromptVisible: isKeyPromptVisible,
                        pathGoneDelay: pathGoneDelay,
                        betterPathDelay: betterPathDelay,
                        unviableBetterPathDelay: unviableBetterPathDelay)
        pairBox.pair = pair
        let key = ObjectIdentifier(pair)
        pair.onDatagramFlow = onDatagramFlow
        pair.onGatewayNetworkFailure = onGatewayNetworkFailure
        pair.onKeyPermissionChanged = { [weak self] waiting in
            guard let self else { return }
            let before = self.keyPermissionPairs > 0
            self.keyPermissionPairs = max(0, self.keyPermissionPairs + (waiting ? 1 : -1))
            let after = self.keyPermissionPairs > 0
            if before != after { self.onKeyPermissionChanged?(after) }
        }
        pair.onClientCertificateRejected = { [weak self] in
            guard let self, let message = self.clientExpiredMessage else { return }
            self.notifiedClientCertExpired = true
            self.onClientCertificateExpired?(message)
        }
        pair.onClose = { [weak self] outcome in
            guard let self else { return }
            self.pairs.removeValue(forKey: key)
            switch outcome {
            case .carried:
                self.silentHandshakes = 0
                if self.clientExpiredMessage == nil, self.notifiedClientCertExpired {
                    self.notifiedClientCertExpired = false
                    self.onClientCertificateExpired?(nil)
                }
            case .gatewaySilent:
                // openconnect was there, the gateway never answered: three
                // in a row (about a minute) and this address is given up.
                self.silentHandshakes += 1
                if self.silentHandshakes == 3 { self.onGatewayUnreachable?(ip) }
            case .other: break
            }
        }
        pairs[key] = pair
        pair.start()
        onPairStarted?(PathEventSink(
            number: pair.number,
            setViable: { [weak pair, queue] viable in
                queue.async { pair?.handleViabilityUpdate(viable) }
            },
            setBetterPath: { [weak pair, queue] better in
                queue.async { pair?.handleBetterPathUpdate(better) }
            }
        ))
    }

    // MARK: - Helpers

    /// Throwaway listener identity: a self-signed RSA certificate made
    /// by the system's openssl, imported into memory only (never the
    /// keychain), files removed at once. Returns the openconnect pin
    /// (pin-sha256 of the public key).
    static func isOutOfSpaceError(_ error: Error) -> Bool {
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain && ns.code == NSFileWriteOutOfSpaceError { return true }
        if ns.domain == NSPOSIXErrorDomain && ns.code == Int(ENOSPC) { return true }
        if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? Error, isOutOfSpaceError(underlying) {
            return true
        }
        return false
    }

    static func isOutOfSpaceStderr(_ stderr: String) -> Bool {
        stderr.localizedCaseInsensitiveContains("no space left on device")
            || stderr.contains("ENOSPC")
    }

    private static func volumeHasSpace(at url: URL) -> Bool {
        var fs = statfs()
        guard statfs(url.path, &fs) == 0 else { return true }
        return UInt64(fs.f_bavail) * UInt64(fs.f_bsize) >= 65_536
    }

    static func makeListenerIdentity() throws -> (sec_identity_t, String) {
        let fm = FileManager.default
        let base = fm.temporaryDirectory
        let dir = base.appendingPathComponent("ac-relay-\(UUID().uuidString)")
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: false,
                                   attributes: [.posixPermissions: 0o700])
        } catch {
            if isOutOfSpaceError(error) || !volumeHasSpace(at: base) { throw RelayError.diskFull }
            throw error
        }
        defer { try? fm.removeItem(at: dir) }
        let pass = UUID().uuidString
        let key = dir.appendingPathComponent("k.pem").path
        let cert = dir.appendingPathComponent("c.pem").path
        let p12 = dir.appendingPathComponent("i.p12").path
        let spki = dir.appendingPathComponent("p.der").path
        let steps: [([String], [String: String])] = [
            (["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
              "-subj", "/CN=localhost",
              "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
              "-addext", "extendedKeyUsage=serverAuth",
              "-keyout", key, "-out", cert], [:]),
            // The encoding Apple's PKCS#12 import accepts (an EC key
            // or LibreSSL's defaults crash the memory-only import).
            (["pkcs12", "-export", "-inkey", key, "-in", cert, "-out", p12,
              "-passout", "env:AC_RELAY_PASS", "-keypbe", "PBE-SHA1-3DES",
              "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"],
             ["AC_RELAY_PASS": pass]),
            // SubjectPublicKeyInfo, which pin-sha256 hashes. (LibreSSL's
            // x509 -pubkey ignores -out under -noout.)
            (["pkey", "-in", key, "-pubout", "-outform", "DER", "-out", spki], [:]),
        ]
        for (arguments, env) in steps {
            let (ok, errText) = openssl(arguments, environment: env)
            if !ok {
                if isOutOfSpaceStderr(errText) || !volumeHasSpace(at: dir) { throw RelayError.diskFull }
                throw RelayError.certificate
            }
        }
        guard let p12Data = fm.contents(atPath: p12),
              let spkiData = fm.contents(atPath: spki)
        else { throw volumeHasSpace(at: dir) ? RelayError.certificate : RelayError.diskFull }
        var items: CFArray?
        let options = [kSecImportExportPassphrase as String: pass,
                       kSecImportToMemoryOnly as String: true] as CFDictionary
        guard SecPKCS12Import(p12Data as CFData, options, &items) == errSecSuccess,
              let first = (items as? [[String: Any]])?.first,
              let value = first[kSecImportItemIdentity as String],
              let identity = sec_identity_create(value as! SecIdentity)
        else { throw RelayError.certificate }
        let pin = "pin-sha256:" + Data(SHA256.hash(data: spkiData)).base64EncodedString()
        return (identity, pin)
    }

    private static func openssl(_ arguments: [String], environment: [String: String] = [:]) -> (Bool, String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = arguments
        process.environment = environment
        process.standardOutput = FileHandle.nullDevice
        let errPipe = Pipe()
        process.standardError = errPipe
        guard (try? process.run()) != nil else { return (false, "") }
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus == 0, String(decoding: errData, as: UTF8.self))
    }

    static func resolveIPv4(_ host: String, port: UInt16) -> String? {
        resolveAllIPv4(host, port: port).first
    }

    static func resolveAllIPv4(_ host: String, port: UInt16) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &result) == 0, let result else { return [] }
        defer { freeaddrinfo(result) }
        var out: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = result
        while let entry = cursor {
            defer { cursor = entry.pointee.ai_next }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(entry.pointee.ai_addr, entry.pointee.ai_addrlen,
                              &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0
            else { continue }
            let ip = String(cString: buffer)
            if !out.contains(ip) { out.append(ip) }
        }
        return out
    }
}

// MARK: - One relayed connection

/// openconnect's connection on one side, the gateway on the other. Both
/// handshakes must finish within 20 s; after that the pair lives as
/// long as either side keeps it open. Every pair's end goes to RelayLog
/// with who ended it and how much it carried.
private final class Pair {
    let incoming: NWConnection
    let outgoing: NWConnection
    let queue: DispatchQueue
    let number: Int
    let gatewayIp: String
    enum Outcome { case carried, gatewaySilent, other }
    var onDatagramFlow: ((String) -> Void)?
    var onClose: ((Outcome) -> Void)?
    var onGatewayNetworkFailure: ((Observability.Detail) -> Void)?
    var onKeyPermissionChanged: ((Bool) -> Void)?
    var onClientCertificateRejected: (() -> Void)?
    private let gatewaySilentTimeout: TimeInterval
    private let handshakeMaxTimeout: TimeInterval
    private let keyPermissionTimeout: TimeInterval
    private let keyPromptRevealDelay: TimeInterval
    private let keyPromptWatchInterval: TimeInterval
    private let isKeyPromptVisible: () -> Bool
    private let pathGoneDelay: TimeInterval
    private let betterPathDelay: TimeInterval
    private let unviableBetterPathDelay: TimeInterval
    private var lastGatewayError = "none"
    private var gatewayHandshakeFailed = false
    private var gatewayCertificateRejected = false
    private var certificateRequested = false
    private var showingKeyPermission = false
    private var shortTimeoutWork: DispatchWorkItem?
    private var longTimeoutWork: DispatchWorkItem?
    private var keyPromptWork: DispatchWorkItem?
    private var pathCloseWork: DispatchWorkItem?
    private var betterPathCloseWork: DispatchWorkItem?
    /// The plaintext side — request and answer headers, CSTP packets,
    /// the login trace, the DTLS channel — is Rust (core/src/relay.rs,
    /// §32.7); this class keeps the two TLS connections.
    private let stream: OpaquePointer
    private var incomingReady = false
    private var outgoingReady = false
    private var started = false
    private var closed = false
    private var viable = true
    private var betterPath = false
    private let opened = Date()

    init(incoming: NWConnection, outgoing: NWConnection, queue: DispatchQueue, number: Int,
         gatewayIp: String,
         gatewaySilentTimeout: TimeInterval = 10,
         handshakeMaxTimeout: TimeInterval = 20,
         keyPermissionTimeout: TimeInterval = 300,
         keyPromptRevealDelay: TimeInterval = 1.5,
         keyPromptWatchInterval: TimeInterval = 1.0,
         isKeyPromptVisible: @escaping () -> Bool = CertificateRelay.hasSecurityAgentPromptOnScreen,
         pathGoneDelay: TimeInterval = 8,
         betterPathDelay: TimeInterval = 3,
         unviableBetterPathDelay: TimeInterval = 2) {
        self.incoming = incoming
        self.outgoing = outgoing
        self.queue = queue
        self.number = number
        self.gatewayIp = gatewayIp
        self.gatewaySilentTimeout = gatewaySilentTimeout
        self.handshakeMaxTimeout = handshakeMaxTimeout
        self.keyPermissionTimeout = keyPermissionTimeout
        self.keyPromptRevealDelay = keyPromptRevealDelay
        self.keyPromptWatchInterval = keyPromptWatchInterval
        self.isKeyPromptVisible = isKeyPromptVisible
        self.pathGoneDelay = pathGoneDelay
        self.betterPathDelay = betterPathDelay
        self.unviableBetterPathDelay = unviableBetterPathDelay
        // gatewayIp is always a resolved IPv4 address.
        stream = ac_relay_stream_new(UInt32(number), gatewayIp, nil)
            ?? ac_relay_stream_new(UInt32(number), "0.0.0.0", nil)!
    }

    deinit { ac_relay_stream_free(stream) }

    func start() {
        RelayLog.write("pair \(number) opened")
        // A network change or sleep leaves the gateway connection dead
        // while openconnect's link to us stays healthy, so openconnect
        // kept waiting on it (half an hour once, §28.1). Once a tunnel
        // is established, a better path closes the pair after 3 s so
        // openconnect reconnects. Before the tunnel is established
        // (e.g. waiting for phone approval or OTP, §137.8), a still-viable
        // login connection stays open to receive the gateway's answer, and
        // only closes once the old path actually loses viability (faster
        // when a better path is already up).
        outgoing.viabilityUpdateHandler = { [weak self] viable in
            self?.handleViabilityUpdate(viable)
        }
        outgoing.betterPathUpdateHandler = { [weak self] better in
            self?.handleBetterPathUpdate(better)
        }
        incoming.stateUpdateHandler = { [weak self] state in self?.state(state, incoming: true) }
        outgoing.stateUpdateHandler = { [weak self] state in self?.state(state, incoming: false) }
        incoming.start(queue: queue)
        outgoing.start(queue: queue)
        scheduleNormalHandshakeTimeouts()
    }

    private var inTunnel: Bool { ac_relay_stream_in_tunnel(stream) }

    func handleViabilityUpdate(_ viable: Bool) {
        guard !closed else { return }
        RelayLog.write("pair \(number) gateway connection viable=\(viable)")
        self.viable = viable
        pathCloseWork?.cancel()
        pathCloseWork = nil
        guard !viable else { return }
        let faster = !inTunnel && betterPath
        let delay = faster ? unviableBetterPathDelay : pathGoneDelay
        let reason = faster
            ? "gateway path gone while another network is available"
            : "gateway path gone (network changed or asleep)"
        schedulePathClose(after: delay, reason: reason)
    }

    func handleBetterPathUpdate(_ better: Bool) {
        guard !closed else { return }
        betterPath = better
        guard better else { return }
        if inTunnel {
            RelayLog.write("pair \(number) gateway connection: better path available")
            guard betterPathCloseWork == nil else { return }
            let work = DispatchWorkItem { [weak self] in
                guard let self, !self.closed else { return }
                self.close("another network took over")
            }
            betterPathCloseWork = work
            queue.asyncAfter(deadline: .now() + betterPathDelay, execute: work)
            return
        }
        if viable {
            RelayLog.write("pair \(number) gateway connection: better path available (keeping viable login connection)")
            return
        }
        RelayLog.write("pair \(number) gateway connection: better path available while path is unviable")
        schedulePathClose(after: unviableBetterPathDelay,
                          reason: "gateway path gone while another network is available")
    }

    private func schedulePathClose(after delay: TimeInterval, reason: String) {
        pathCloseWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, !self.closed, !self.viable else { return }
            self.close(reason)
        }
        pathCloseWork = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func scheduleNormalHandshakeTimeouts() {
        shortTimeoutWork?.cancel()
        longTimeoutWork?.cancel()
        // The gateway answers within a second or two (relay log); one that
        // has not after 10 s while openconnect is there is not going to —
        // unless SecurityAgent is visibly prompting for the private key right now.
        let short = DispatchWorkItem { [weak self] in
            guard let self, !self.started, !self.closed, self.incomingReady, !self.outgoingReady else { return }
            if self.certificateRequested && self.isKeyPromptVisible() {
                self.enterKeyPermissionWait()
                return
            }
            self.handshakeTimeout()
        }
        let long = DispatchWorkItem { [weak self] in
            guard let self, !self.started, !self.closed else { return }
            if self.certificateRequested && self.isKeyPromptVisible() {
                self.enterKeyPermissionWait()
                return
            }
            self.handshakeTimeout()
        }
        shortTimeoutWork = short
        longTimeoutWork = long
        queue.asyncAfter(deadline: .now() + gatewaySilentTimeout, execute: short)
        queue.asyncAfter(deadline: .now() + handshakeMaxTimeout, execute: long)
    }

    /// Both sides not yet connected and relaying.
    var handshaking: Bool { !started && !closed }

    func markGatewayCertificateRejected() { gatewayCertificateRejected = true }

    /// The gateway sent TLS CertificateRequest (DESIGN.md §137, F-16). Keep the
    /// normal 10 s / 20 s deadlines intact unless positive evidence shows a
    /// SecurityAgent prompt on screen. Only check once after `keyPromptRevealDelay`
    /// (and once more at timeout) while the handshake is still unfinished.
    func noteCertificateRequested() {
        guard !closed, !outgoingReady, !certificateRequested else { return }
        certificateRequested = true
        let check = DispatchWorkItem { [weak self] in
            guard let self, !self.closed, !self.outgoingReady, !self.started else { return }
            if self.isKeyPromptVisible() {
                self.enterKeyPermissionWait()
            }
        }
        keyPromptWork?.cancel()
        keyPromptWork = check
        queue.asyncAfter(deadline: .now() + keyPromptRevealDelay, execute: check)
    }

    private func enterKeyPermissionWait() {
        guard !closed, !outgoingReady, !started, !showingKeyPermission else { return }
        showingKeyPermission = true
        shortTimeoutWork?.cancel()
        shortTimeoutWork = nil
        longTimeoutWork?.cancel()
        let extended = DispatchWorkItem { [weak self] in
            guard let self, !self.started, !self.closed else { return }
            self.close("handshake timeout while awaiting certificate key permission")
        }
        longTimeoutWork = extended
        queue.asyncAfter(deadline: .now() + keyPermissionTimeout, execute: extended)
        RelayLog.write("pair \(number) waiting for user to allow client certificate key (SecurityAgent visible)")
        onKeyPermissionChanged?(true)
        watchKeyPromptDismissal()
    }

    /// One-shot recheck while SecurityAgent is visible during an unfinished
    /// handshake; stops as soon as the handshake finishes or the dialog closes.
    private func watchKeyPromptDismissal() {
        guard !closed, !outgoingReady, !started, showingKeyPermission else { return }
        let check = DispatchWorkItem { [weak self] in
            guard let self, !self.closed, !self.outgoingReady, !self.started, self.showingKeyPermission else { return }
            if self.isKeyPromptVisible() {
                self.watchKeyPromptDismissal()
            } else {
                // Dialog dismissed: drop the notice and restore normal deadlines.
                self.clearKeyPermissionWait()
                self.scheduleNormalHandshakeTimeouts()
            }
        }
        keyPromptWork?.cancel()
        keyPromptWork = check
        queue.asyncAfter(deadline: .now() + keyPromptWatchInterval, execute: check)
    }

    private func clearKeyPermissionWait() {
        keyPromptWork?.cancel()
        keyPromptWork = nil
        if showingKeyPermission {
            showingKeyPermission = false
            onKeyPermissionChanged?(false)
        }
    }

    static func physicalRoute(_ path: NWPath) -> (interfaces: String, gateways: String) {
        let interfaces = path.availableInterfaces
            .filter { path.usesInterfaceType($0.type) && PhysicalNetwork.isPhysical($0.name) }
            .map(\.name)
        let gateways = path.gateways.compactMap { endpoint -> String? in
            guard case .hostPort(.ipv4(let address), _) = endpoint else { return nil }
            return "\(address)"
        }
        return (interfaces.joined(separator: " "), gateways.joined(separator: " "))
    }

    func closeHandshakeOnRetiredRoute(_ current: (interfaces: String, gateways: String)) {
        guard let path = outgoing.currentPath, path.status == .satisfied else { return }
        let actual = Self.physicalRoute(path)
        if ac_relay_handshake_uses_old_route(actual.interfaces, actual.gateways, current.interfaces, current.gateways) {
            close("gateway handshake on retired physical route")
        }
    }

    private func side(_ incoming: Bool) -> String { incoming ? "openconnect" : "gateway" }

    private func state(_ state: NWConnection.State, incoming: Bool) {
        switch state {
        case .ready:
            if incoming { incomingReady = true } else {
                outgoingReady = true
                clearKeyPermissionWait()
                shortTimeoutWork?.cancel()
                shortTimeoutWork = nil
                longTimeoutWork?.cancel()
                longTimeoutWork = nil
                Observability.record(.gatewayConnected)
                onGatewayNetworkFailure?(.none)
                // The DTLS channel leaves through the interface this TLS
                // connection uses (never a tunnel, §23.6).
                let path = outgoing.currentPath
                var local: String?
                if case .hostPort(let host, _)? = path?.localEndpoint, case .ipv4(let address) = host {
                    local = "\(address)".split(separator: "%").first.map(String.init)
                }
                let interface = path?.availableInterfaces.first { $0.type != .other }?.name
                ac_relay_stream_set_path(stream, local, interface)
            }
            if incomingReady, outgoingReady, !started {
                started = true
                pump(self.incoming, self.outgoing)
                pump(self.outgoing, self.incoming)
            }
        case .failed(let error):
            if !incoming { observeGatewayError(error) }
            // "Network is down" on a path that is still satisfied: the
            // system dropped this connection, not the network (seen when
            // a content filter is registered again, DESIGN §114).
            let systemDrop = !incoming && error == .posix(.ENETDOWN) && outgoing.currentPath?.status == .satisfied
            close("\(side(incoming)) failed: \(error)" + (systemDrop ? " (path still up: dropped by the system, e.g. a network filter reloading)" : ""))
        case .waiting(let error):
            if !incoming { observeGatewayError(error) }
            close("\(side(incoming)) waiting: \(error)")
        case .cancelled:
            close("\(side(incoming)) cancelled")
        default:
            break
        }
    }

    private func observeGatewayError(_ error: NWError) {
        let detail: Observability.Detail
        if case .posix(.EHOSTUNREACH) = error {
            lastGatewayError = "EHOSTUNREACH"
            detail = .hostUnreachable
        } else if case .posix(.ENETUNREACH) = error {
            lastGatewayError = "ENETUNREACH"
            detail = .networkUnreachable
        } else {
            lastGatewayError = "other"
            detail = .none
        }
        if !started && !outgoingReady {
            switch error {
            case .posix(let code) where [.ECONNREFUSED, .ECONNRESET, .ECONNABORTED, .ETIMEDOUT, .EHOSTUNREACH, .ENETUNREACH, .EPIPE].contains(code):
                gatewayHandshakeFailed = true
            case .tls(let status) where [errSSLClosedAbort, errSSLClosedGraceful, errSSLClosedNoNotify, errSSLConnectionRefused].contains(status):
                gatewayHandshakeFailed = true
            default:
                break
            }
        }
        if Self.isClientCertificateRejectedError(error) {
            onClientCertificateRejected?()
        }
        onGatewayNetworkFailure?(detail)
    }

    static func isClientCertificateRejectedError(_ error: NWError) -> Bool {
        switch error {
        case .tls(let s):
            return [errSSLPeerCertExpired, errSSLCertExpired, errSSLPeerBadCert, errSSLPeerAccessDenied, errSSLPeerUnknownCA, errSSLClosedAbort, errSSLClosedNoNotify].contains(s)
        case .posix(let c): return c == .ECONNRESET || c == .EPIPE
        default: return false
        }
    }

    private func handshakeTimeout() {
        Observability.record(.handshakeTimeout)
        let interface = outgoing.currentPath?.availableInterfaces.first { $0.type != .other }?.name ?? "-"
        close("handshake timeout (openconnect ready: \(incomingReady), gateway ready: \(outgoingReady)) errno=\(lastGatewayError) if=\(interface)")
    }

    private func pump(_ source: NWConnection, _ destination: NWConnection) {
        let fromClient = source === incoming
        source.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, end, error in
            guard let self, !self.closed else { return }
            if let error {
                if !fromClient, Self.isClientCertificateRejectedError(error) {
                    self.onClientCertificateRejected?()
                }
                self.close("receive from \(self.side(fromClient)): \(error)")
                return
            }
            var batch = Data()
            var count = 0
            if let data, !data.isEmpty {
                count = Int(data.withUnsafeBytes { raw in
                    ac_relay_stream_feed(self.stream, fromClient,
                                         raw.baseAddress?.assumingMemoryBound(to: UInt8.self), raw.count)
                })
                guard count >= 0 else {
                    let why = count == -2 ? "oversized" : "invalid"
                    self.close("framing \(self.side(fromClient)) -> \(self.side(!fromClient)): \(why)")
                    return
                }
                if !fromClient, let notify = self.onDatagramFlow, let raw = ac_relay_datagram_flow(self.stream) {
                    self.onDatagramFlow = nil
                    notify(String(cString: raw))
                    ac_string_free(raw)
                }
                if count > 0 {
                    var bytes: UnsafePointer<UInt8>?
                    let length = ac_relay_stream_batch(self.stream, fromClient ? 1 : 0, &bytes)
                    guard let bytes else { self.close("missing frame batch"); return }
                    batch = Data(bytes: bytes, count: length)
                }
            }
            self.send(batch, fromClient: fromClient, count: count, index: 0, offset: 0,
                      to: destination, end: end) { [weak self] error in
                guard let self, !self.closed else { return }
                if let error {
                    self.close("send to \(self.side(!fromClient)): \(error)")
                } else if end {
                    self.close("end of stream from \(self.side(fromClient))")
                } else {
                    self.pump(source, destination)
                }
            }
        }
    }

    private func send(_ batch: Data, fromClient: Bool, count: Int, index: Int, offset: Int,
                      to destination: NWConnection, end: Bool,
                      completion: @escaping (NWError?) -> Void) {
        guard !closed else { return }
        guard index < count else { completion(nil); return }
        var bytes: UnsafePointer<UInt8>?
        let next = offset + ac_relay_stream_chunk(stream, fromClient ? 1 : 0, index, &bytes)
        let last = end && index == count - 1
        // This direction is fed again only after all these sends complete.
        // One TLS write per chunk: after CONNECT a chunk is one packet.
        destination.send(content: batch[offset..<next], contentContext: last ? .finalMessage : .defaultMessage,
                         isComplete: true, completion: .contentProcessed { [weak self] error in
            if let error { completion(error); return }
            self?.send(batch, fromClient: fromClient, count: count, index: index + 1, offset: next,
                       to: destination, end: end, completion: completion)
        })
    }

    func close(_ reason: String) {
        guard !closed else { return }
        closed = true
        let wasWaitingForKeyPrompt = showingKeyPermission
        shortTimeoutWork?.cancel()
        shortTimeoutWork = nil
        longTimeoutWork?.cancel()
        longTimeoutWork = nil
        pathCloseWork?.cancel()
        pathCloseWork = nil
        betterPathCloseWork?.cancel()
        betterPathCloseWork = nil
        clearKeyPermissionWait()
        let age = Int(Date().timeIntervalSince(opened))
        var counters = ""
        if let raw = ac_relay_stream_close(stream) {
            counters = String(cString: raw)
            ac_string_free(raw)
        }
        RelayLog.write("pair \(number) closed after \(age)s (\(counters)): \(reason)")
        incoming.cancel()
        outgoing.cancel()
        let unreachable = !started && !outgoingReady && !gatewayCertificateRejected && !wasWaitingForKeyPrompt
            && ((incomingReady && reason.hasPrefix("handshake timeout")) || gatewayHandshakeFailed)
        let outcome: Outcome = started ? .carried : (unreachable ? .gatewaySilent : .other)
        onClose?(outcome)
    }
}

private final class BoxPair { weak var pair: Pair? }

/// Why relayed connections end, readable without administrator rights
/// (~/Library/Logs/AlwaysConnect/relay.log, bounded). Written by Rust
/// (core/src/relay_log.rs, §32.9), off the caller's queue cost: one
/// append per line. Reasons and counts only: no addresses, no content.
enum RelayLog {
    static func write(_ line: String) { ac_relay_log(line) }
}

// The Rust side (core/src/ffi.rs). Declared here: the App links the
// staticlib without a bridging header (as the Helper does).
@_silgen_name("ac_relay_stream_new")
func ac_relay_stream_new(_ pair: UInt32, _ gatewayIp: UnsafePointer<CChar>,
                         _ log: (@convention(c) (UnsafePointer<CChar>?) -> Void)?) -> OpaquePointer?
@_silgen_name("ac_relay_stream_set_path")
func ac_relay_stream_set_path(_ s: OpaquePointer, _ localIp: UnsafePointer<CChar>?, _ interface: UnsafePointer<CChar>?)
@_silgen_name("ac_relay_handshake_uses_old_route")
private func ac_relay_handshake_uses_old_route(_ interfaces: UnsafePointer<CChar>, _ gateways: UnsafePointer<CChar>,
                                              _ newInterfaces: UnsafePointer<CChar>, _ newGateways: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_relay_stream_feed")
private func ac_relay_stream_feed_c32(_ s: OpaquePointer, _ fromClient: UInt32, _ data: UnsafePointer<UInt8>?, _ len: Int) -> Int32
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_relay_stream_feed(_ s: OpaquePointer, _ fromClient: Bool, _ data: UnsafePointer<UInt8>?, _ len: Int) -> Int32 { ac_relay_stream_feed_c32(s, fromClient ? 1 : 0, data, len) }
@_silgen_name("ac_relay_stream_batch")
private func ac_relay_stream_batch(_ s: OpaquePointer, _ fromClient: UInt32, _ data: UnsafeMutablePointer<UnsafePointer<UInt8>?>) -> Int
@_silgen_name("ac_relay_stream_chunk")
private func ac_relay_stream_chunk(_ s: OpaquePointer, _ fromClient: UInt32, _ index: Int,
                                   _ data: UnsafeMutablePointer<UnsafePointer<UInt8>?>) -> Int
@_silgen_name("ac_relay_datagram_flow") private func ac_relay_datagram_flow(_ s: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_relay_stream_in_tunnel")
func ac_relay_stream_in_tunnel(_ s: OpaquePointer) -> Bool
@_silgen_name("ac_relay_stream_close")
func ac_relay_stream_close(_ s: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_relay_stream_free")
func ac_relay_stream_free(_ s: OpaquePointer)
@_silgen_name("ac_relay_pick")
func ac_relay_pick(_ addresses: UnsafePointer<CChar>, _ prefer: UnsafePointer<CChar>?,
                   _ avoid: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_relay_log")
func ac_relay_log(_ line: UnsafePointer<CChar>)
@_silgen_name("ac_string_free")
func ac_string_free(_ s: UnsafeMutablePointer<CChar>?)
