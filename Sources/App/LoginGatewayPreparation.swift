import Darwin
import Foundation
import Network
import Security

/// One TLS connection during explicitly confirmed direct networking. Rust owns
/// the result lifetime and its binding to the selected host and port.
final class LoginGatewayPreparation {
    enum Status: Int32 {
        case idle, preparing, ready, certificateRejected, unavailable, timedOut, dnsFailed
    }

    private let queue = DispatchQueue(label: "com.alwaysconnect.login-gateway")
    private let preparation = ac_login_preparation_new()
    private var connection: NWConnection?
    private var peerChecks: [NWConnection] = []
    private var peerCheckTimeout: DispatchWorkItem?
    private var timeout: DispatchWorkItem?
    private var peekTimeout: DispatchWorkItem?
    private var transportDeadline: DispatchTime?
    private var request: UInt64?
    private var certificateVerified = false
    private var directLogin = false
    private var entryLeaf: Data?
    private var followedRedirect = false
    private var completion: (() -> Void)?
    private static let maxRedirectHops = 2
    private static let redirectPeekBudget: DispatchTimeInterval = .milliseconds(400)
    static let directLoginBudget: DispatchTimeInterval = .seconds(10)

    #if LOGIN_GATEWAY_PREPARATION_TEST
    var testAnchor: SecCertificate?
    var testResolveAll: ((String, UInt16) -> [String])?
    var onTestStart: (() -> Void)?
    var onTestFinish: (() -> Void)?
    #endif

    deinit {
        timeout?.cancel()
        peekTimeout?.cancel()
        peerCheckTimeout?.cancel()
        connection?.forceCancel()
        for check in peerChecks { check.forceCancel() }
        ac_login_preparation_free(preparation)
    }

    /// The caller confirmed direct networking for an idle check or received
    /// the service's bounded preparation ticket for this connection intent.
    func confirmDirect() {
        queue.sync { ac_login_preparation_confirm_direct(preparation) }
    }

    @discardableResult
    func prepareWhileDirect(_ target: GatewayAddress,
                            completion: (() -> Void)? = nil) -> Status {
        prepareWhileDirect(target, deadline: .now() + .seconds(2), completion: completion)
    }

    /// Reuse an in-flight check for the same target. A caller can take over
    /// its completion and shorten its deadline without starting new I/O.
    @discardableResult
    func prepareWhileDirect(_ target: GatewayAddress, deadline: DispatchTime,
                            joinOnly: Bool = false, directLogin: Bool = false,
                            completion: (() -> Void)?) -> Status {
        queue.sync {
            let now = DispatchTime.now()
            guard now < deadline else { return .unavailable }
            let deadline = min(deadline, now + (directLogin ? Self.directLoginBudget : .seconds(2)))
            // A probe already running at click time may have failed during the service round trip.
            // Read that result under the transport queue without issuing a second lookup.
            let token = joinOnly ? 0 : ac_login_preparation_begin(preparation, target.host, UInt32(target.port),
                                                                  directLogin ? 1 : 0)
            guard token != 0 else {
                let current = statusLocked(for: target)
                if current == .preparing, let request {
                    if let completion { self.completion = completion }
                    limitTransport(request, deadline: deadline)
                }
                return current
            }
            stopTransport()
            request = token
            self.directLogin = directLogin
            followedRedirect = false
            self.completion = completion
            startTransport(target, token: token, deadline: deadline)
            return statusLocked(for: target)
        }
    }

    func status(for target: GatewayAddress) -> Status {
        queue.sync { statusLocked(for: target) }
    }

    private func statusLocked(for target: GatewayAddress) -> Status {
        Status(rawValue: ac_login_preparation_status(preparation, target.host, target.port)) ?? .idle
    }

    func takeForIntent(_ target: GatewayAddress?) -> String? {
        takeResultForIntent(target).address
    }

    /// Consume the matching ready result and synchronously cancel in-flight
    /// I/O. Only a completed system trust rejection sets the failure flag.
    func takeResultForIntent(_ target: GatewayAddress?) -> (address: String?, certificateRejected: Bool) {
        let result = takeLandingForIntent(target)
        return (result.address, result.certificateRejected)
    }

    /// Consume the matching ready result, including any TLS-verified HTTPS
    /// redirect landing server (`host` or `host:port`) and all verified peers.
    func takeLandingForIntent(_ target: GatewayAddress?) -> (address: String?, addresses: [String], server: String?, certificateRejected: Bool, redirected: Bool) {
        queue.sync {
            stopTransport()
            defer { followedRedirect = false }
            var rejected = false
            var rawServer: UnsafeMutablePointer<CChar>?
            guard let raw = ac_login_preparation_take_result_for_intent(
                preparation, target?.host, target?.port ?? 0, &rejected, &rawServer
            ) else {
                if let rawServer { ac_login_preparation_freeString(rawServer) }
                return (nil, [], nil, rejected, followedRedirect)
            }
            defer { ac_login_preparation_freeString(raw) }
            let server = rawServer.map { pointer -> String in
                defer { ac_login_preparation_freeString(pointer) }
                return String(cString: pointer)
            }
            let addresses = String(cString: raw).split(separator: ",").map(String.init)
            return (addresses.first, addresses, server, rejected, followedRedirect)
        }
    }

    func cancel() {
        _ = takeForIntent(nil)
    }

    private func startTransport(_ target: GatewayAddress, token: UInt64, deadline: DispatchTime,
                                hop: Int = 0, redirected: Bool = false) {
        guard let port = NWEndpoint.Port(rawValue: target.port) else {
            finish(token)
            return
        }
        certificateVerified = false
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        let endpointHost = target.host.hasPrefix("[") && target.host.hasSuffix("]")
            ? String(target.host.dropFirst().dropLast()) : target.host
        let host = endpointHost.hasSuffix(".") ? String(endpointHost.dropLast()) : endpointHost
        let policy = SecPolicyCreateSSL(true, host as CFString)
        sec_protocol_options_set_tls_server_name(options, host)
        sec_protocol_options_set_tls_resumption_enabled(options, false)
        sec_protocol_options_set_peer_authentication_required(options, true)

        sec_protocol_options_set_verify_block(options, { [weak self] _, trust, complete in
            guard let self, self.request == token else { complete(false); return }
            let object = sec_trust_copy_ref(trust).takeRetainedValue()
            guard SecTrustSetPolicies(object, policy) == errSecSuccess,
                  SecTrustSetNetworkFetchAllowed(object, false) == errSecSuccess else {
                complete(false)
                return
            }
            #if LOGIN_GATEWAY_PREPARATION_TEST
            if let anchor = self.testAnchor {
                guard SecTrustSetAnchorCertificates(object, [anchor] as CFArray) == errSecSuccess,
                      SecTrustSetAnchorCertificatesOnly(object, true) == errSecSuccess else {
                    complete(false)
                    return
                }
            }
            #endif
            let status = SecTrustEvaluateAsyncWithError(object, self.queue) { [weak self] trust, accepted, _ in
                guard let self, self.request == token else { complete(false); return }
                // A valid public certificate alone does not authorize a new login destination.
                // Keep this comparison local to this attempt, never pin across renewals.
                if accepted && self.directLogin {
                    guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                          let leaf = chain.first else { complete(false); self.finish(token); return }
                    let der = SecCertificateCopyData(leaf) as Data
                    if hop == 0 { self.entryLeaf = der }
                    guard self.entryLeaf == der else {
                        complete(false)
                        self.finish(token, certificateRejected: true)
                        return
                    }
                }
                self.certificateVerified = accepted
                let rejected = !accepted && Self.isTrustRejection(trust)
                complete(accepted)
                if rejected { self.finish(token, certificateRejected: true) }
            }
            if status != errSecSuccess { complete(false) }
        }, queue)

        // Network.framework resolves the configured host and reports the
        // numeric remote endpoint of the connection that completed TLS.
        let parameters = NWParameters(tls: tls)
        parameters.preferNoProxies = true
        if let ip = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options {
            ip.version = .v4
        }
        let stream = NWConnection(host: NWEndpoint.Host(endpointHost), port: port, using: parameters)
        connection = stream
        stream.stateUpdateHandler = { [weak self, weak stream] state in
            guard let self, let stream, self.request == token, self.connection === stream else { return }
            switch state {
            case .ready:
                let peer = self.certificateVerified ? Self.remoteAddress(of: stream, port: port) : nil
                guard let peer else {
                    self.finish(token)
                    return
                }
                if hop < Self.maxRedirectHops, DispatchTime.now() < deadline {
                    stream.stateUpdateHandler = nil
                    self.probeRedirect(stream: stream, current: target, peer: peer,
                                       token: token, deadline: deadline,
                                       hop: hop, redirected: redirected)
                } else {
                    self.completeVerified(token: token, target: target, primaryPeer: peer,
                                          landing: redirected ? target : nil, deadline: deadline)
                }
            case .failed(.dns), .waiting(.dns):
                self.finish(token, dnsFailed: true)
            case .waiting(let error) where Self.isTerminalWaitingError(error):
                self.finish(token)
            case .failed, .cancelled:
                self.finish(token)
            default:
                break
            }
        }
        limitTransport(token, deadline: deadline)
        #if LOGIN_GATEWAY_PREPARATION_TEST
        if hop == 0 { onTestStart?() }
        #endif
        stream.start(queue: queue)
    }

    private func probeRedirect(stream: NWConnection, current: GatewayAddress, peer: String,
                               token: UInt64, deadline: DispatchTime,
                               hop: Int, redirected: Bool) {
        var settled = false
        let keepCurrent = { [weak self] in
            guard let self, !settled, self.request == token, self.connection === stream else { return }
            settled = true
            self.peekTimeout?.cancel()
            self.peekTimeout = nil
            self.completeVerified(token: token, target: current, primaryPeer: peer,
                                  landing: redirected ? current : nil, deadline: deadline)
        }
        let peekDeadline = min(deadline, DispatchTime.now() + (directLogin ? .milliseconds(1500) : Self.redirectPeekBudget))
        let peekTimer = DispatchWorkItem(block: keepCurrent)
        peekTimeout?.cancel()
        peekTimeout = peekTimer
        queue.asyncAfter(deadline: peekDeadline, execute: peekTimer)

        let hostHeader = current.port == 443 ? current.host : "\(current.host):\(current.port)"
        let probe = "GET / HTTP/1.1\r\nHost: \(hostHeader)\r\nUser-Agent: AnyConnect\r\n"
            + "X-Transcend-Version: 1\r\nX-Aggregate-Auth: 1\r\nConnection: close\r\n\r\n"
        var response = Data()

        func readMore() {
            stream.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
                guard let self, !settled, self.request == token, self.connection === stream else { return }
                if let data, !data.isEmpty {
                    response.append(data.prefix(max(0, 4096 - response.count)))
                }
                let hasHeaders = response.range(of: Data("\r\n\r\n".utf8)) != nil
                    || response.range(of: Data("\n\n".utf8)) != nil
                if !hasHeaders && !isComplete && error == nil && response.count < 4096 {
                    readMore()
                    return
                }
                settled = true
                self.peekTimeout?.cancel()
                self.peekTimeout = nil
                if let next = Self.parseRedirect(response, current: current) {
                    self.followedRedirect = true
                    guard DispatchTime.now() < deadline else { self.finish(token); return }
                    self.connection?.forceCancel()
                    self.connection = nil
                    self.startTransport(next, token: token,
                                        deadline: deadline, hop: hop + 1, redirected: true)
                } else {
                    self.completeVerified(token: token, target: current, primaryPeer: peer,
                                          landing: redirected ? current : nil, deadline: deadline)
                }
            }
        }

        stream.send(content: Data(probe.utf8), completion: .contentProcessed { [weak self] error in
            guard let self, !settled, self.request == token, self.connection === stream else { return }
            if error != nil { keepCurrent() }
            else { readMore() }
        })
    }

    private static func parseRedirect(_ response: Data, current: GatewayAddress) -> GatewayAddress? {
        guard !response.isEmpty else { return nil }
        var port: UInt32 = 0
        let rawHost: UnsafeMutablePointer<CChar>? = response.withUnsafeBytes { bytes in
            guard let base = bytes.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return ac_login_preparation_parse_redirect(base, bytes.count, current.host, UInt32(current.port), &port)
        }
        guard let rawHost else { return nil }
        defer { ac_login_preparation_freeString(rawHost) }
        guard (1...65535).contains(port) else { return nil }
        let host = String(cString: rawHost)
        return GatewayAddress(port == 443 ? host : "\(host):\(port)")
    }

    /// Verify any other IPv4 addresses the gateway name resolved to, within
    /// a short slice of the remaining direct budget, using the exact same TLS
    /// hostname and trust checks (DESIGN.md §137, F-08).
    private func completeVerified(token: UInt64, target: GatewayAddress, primaryPeer: String,
                                  landing: GatewayAddress?, deadline: DispatchTime) {
        guard request == token else { return }
        let endpointHost = target.host.hasPrefix("[") && target.host.hasSuffix("]")
            ? String(target.host.dropFirst().dropLast()) : target.host
        let host = endpointHost.hasSuffix(".") ? String(endpointHost.dropLast()) : endpointHost
        var literal = in_addr()
        let isLiteral = inet_pton(AF_INET, host, &literal) == 1
        let resolved: [String]
        #if LOGIN_GATEWAY_PREPARATION_TEST
        if let resolver = testResolveAll {
            resolved = resolver(host, target.port)
        } else {
            resolved = isLiteral ? [] : Self.resolveAllIPv4(host, port: target.port)
        }
        #else
        resolved = isLiteral ? [] : Self.resolveAllIPv4(host, port: target.port)
        #endif
        let extras = Array(resolved.filter { $0 != primaryPeer }.prefix(3))
        guard !extras.isEmpty, DispatchTime.now() < deadline,
              let port = NWEndpoint.Port(rawValue: target.port) else {
            finish(token, address: primaryPeer, landing: landing)
            return
        }
        connection?.stateUpdateHandler = nil
        connection?.forceCancel()
        connection = nil
        var verified = [primaryPeer]
        var remaining = extras.count
        let policy = SecPolicyCreateSSL(true, host as CFString)
        let requireLeaf = directLogin ? entryLeaf : nil

        func doneAll() {
            guard self.request == token else { return }
            self.peerCheckTimeout?.cancel()
            self.peerCheckTimeout = nil
            for check in self.peerChecks { check.stateUpdateHandler = nil; check.forceCancel() }
            self.peerChecks.removeAll()
            self.finish(token, address: verified.joined(separator: ","), landing: landing)
        }

        let extraDeadline = min(deadline, DispatchTime.now() + .milliseconds(600))
        let timer = DispatchWorkItem(block: doneAll)
        peerCheckTimeout?.cancel()
        peerCheckTimeout = timer
        queue.asyncAfter(deadline: extraDeadline, execute: timer)

        for extraIP in extras {
            let tls = NWProtocolTLS.Options()
            let options = tls.securityProtocolOptions
            sec_protocol_options_set_tls_server_name(options, host)
            sec_protocol_options_set_tls_resumption_enabled(options, false)
            sec_protocol_options_set_peer_authentication_required(options, true)
            var peerAccepted = false
            sec_protocol_options_set_verify_block(options, { [weak self] _, trust, complete in
                guard let self, self.request == token else { complete(false); return }
                let object = sec_trust_copy_ref(trust).takeRetainedValue()
                guard SecTrustSetPolicies(object, policy) == errSecSuccess,
                      SecTrustSetNetworkFetchAllowed(object, false) == errSecSuccess else {
                    complete(false); return
                }
                #if LOGIN_GATEWAY_PREPARATION_TEST
                if let anchor = self.testAnchor {
                    guard SecTrustSetAnchorCertificates(object, [anchor] as CFArray) == errSecSuccess,
                          SecTrustSetAnchorCertificatesOnly(object, true) == errSecSuccess else {
                        complete(false); return
                    }
                }
                #endif
                let status = SecTrustEvaluateAsyncWithError(object, self.queue) { [weak self] trust, accepted, _ in
                    guard let self, self.request == token else { complete(false); return }
                    var ok = accepted
                    if ok, let expectedLeaf = requireLeaf {
                        let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate]
                        let der = chain?.first.map { SecCertificateCopyData($0) as Data }
                        ok = der == expectedLeaf
                    }
                    peerAccepted = ok
                    complete(ok)
                }
                if status != errSecSuccess { complete(false) }
            }, queue)
            let parameters = NWParameters(tls: tls)
            parameters.preferNoProxies = true
            let probe = NWConnection(host: NWEndpoint.Host(extraIP), port: port, using: parameters)
            var settled = false
            func settle(_ accepted: Bool) {
                guard !settled, self.request == token else { return }
                settled = true
                probe.stateUpdateHandler = nil
                probe.forceCancel()
                if accepted && !verified.contains(extraIP) { verified.append(extraIP) }
                remaining -= 1
                if remaining == 0 { doneAll() }
            }
            probe.stateUpdateHandler = { state in
                switch state {
                case .ready: settle(peerAccepted)
                case .failed, .cancelled: settle(false)
                case .waiting(let error) where Self.isTerminalWaitingError(error): settle(false)
                default: break
                }
            }
            peerChecks.append(probe)
            probe.start(queue: queue)
        }
    }

    private static func resolveAllIPv4(_ host: String, port: UInt16) -> [String] {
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

    private func limitTransport(_ token: UInt64, deadline: DispatchTime) {
        if let transportDeadline, transportDeadline <= deadline { return }
        transportDeadline = deadline
        timeout?.cancel()
        let timeout = DispatchWorkItem { [weak self] in self?.finish(token) }
        self.timeout = timeout
        queue.asyncAfter(deadline: deadline, execute: timeout)
    }

    private static func isTerminalWaitingError(_ error: NWError) -> Bool {
        switch error {
        case .tls:
            return true
        case .posix(let code):
            return [.ECONNREFUSED, .ECONNRESET, .ECONNABORTED, .EPIPE].contains(code)
        default:
            return false
        }
    }

    private static func isTrustRejection(_ trust: SecTrust) -> Bool {
        var result = SecTrustResultType.invalid
        guard SecTrustGetTrustResult(trust, &result) == errSecSuccess else { return false }
        switch result {
        case .deny, .recoverableTrustFailure, .fatalTrustFailure: return true
        default: return false
        }
    }

    private static func remoteAddress(of stream: NWConnection?, port: NWEndpoint.Port) -> String? {
        guard case .hostPort(let host, let remotePort) = stream?.currentPath?.remoteEndpoint,
              remotePort == port else { return nil }
        switch host {
        case .ipv4(let address): return address.debugDescription
        default: return nil
        }
    }

    private func finish(_ token: UInt64, address: String? = nil, landing: GatewayAddress? = nil,
                        certificateRejected: Bool = false, dnsFailed: Bool = false) {
        guard request == token else { return }
        let completion = self.completion
        let withinBudget = transportDeadline.map { DispatchTime.now() < $0 } ?? false
        stopTransport()
        if !withinBudget || dnsFailed {
            ac_login_preparation_transport_failure(preparation, token, !withinBudget)
        } else {
            ac_login_preparation_finish(preparation, token, address,
                                        landing?.host, landing?.port ?? 0, certificateRejected)
        }
        if let completion { DispatchQueue.main.async(execute: completion) }
        #if LOGIN_GATEWAY_PREPARATION_TEST
        onTestFinish?()
        #endif
    }

    private func stopTransport() {
        request = nil
        directLogin = false
        entryLeaf = nil
        certificateVerified = false
        completion = nil
        timeout?.cancel()
        timeout = nil
        peekTimeout?.cancel()
        peekTimeout = nil
        peerCheckTimeout?.cancel()
        peerCheckTimeout = nil
        transportDeadline = nil
        connection?.stateUpdateHandler = nil
        connection?.forceCancel()
        connection = nil
        for check in peerChecks { check.stateUpdateHandler = nil; check.forceCancel() }
        peerChecks.removeAll()
    }
}

/// The panel's preparation steps precede any request to connect the VPN.
enum LoginGatewayReadiness {
    case idle, checking, preparing, cached, candidate, unavailable, certificateRejected, networkUnknown, timedOut, dnsFailed

    var canConnect: Bool { self == .cached || self == .candidate }
    var isBusy: Bool { self == .checking || self == .preparing }

    /// Nil asks the caller to verify a direct route before doing any TLS I/O.
    static func afterCacheCheck(_ cached: Bool?, candidate: LoginGatewayPreparation.Status) -> Self? {
        if cached == true { return .cached }
        if candidate == .ready { return .candidate }
        return cached == nil ? .networkUnknown : nil
    }

    init(preparation: LoginGatewayPreparation.Status) {
        switch preparation {
        case .idle: self = .idle
        case .preparing: self = .preparing
        case .ready: self = .candidate
        case .unavailable: self = .unavailable
        case .timedOut: self = .timedOut
        case .dnsFailed: self = .dnsFailed
        case .certificateRejected: self = .certificateRejected
        }
    }

    var caption: String? {
        switch self {
        case .checking: return "正在检查是否有可用的 Cisco 服务器地址。"
        case .preparing: return "正在验证 Cisco 服务器，准备期间保持直连。"
        case .cached, .candidate: return "服务器地址已准备好，可以连接。"
        case .unavailable: return "暂时无法验证服务器地址，可以重新准备。"
        case .certificateRejected: return "Cisco 服务器证书校验失败，可以重新准备。"
        case .networkUnknown: return "暂未确认可直连。可以先恢复网络，再准备服务器地址。"
        case .timedOut: return "查找 Cisco 服务器超时。"
        case .dnsFailed: return "无法解析 Cisco 服务器的名称。"
        case .idle: return nil
        }
    }
}

@_silgen_name("ac_login_preparation_transport_failure")
private func ac_login_preparation_transport_failure_c32(_ preparation: OpaquePointer, _ token: UInt64, _ timedOut: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_transport_failure(_ preparation: OpaquePointer, _ token: UInt64, _ timedOut: Bool) { ac_login_preparation_transport_failure_c32(preparation, token, timedOut ? 1 : 0) }
@_silgen_name("ac_login_preparation_new")
private func ac_login_preparation_new() -> OpaquePointer
@_silgen_name("ac_login_preparation_free")
private func ac_login_preparation_free(_ preparation: OpaquePointer)
@_silgen_name("ac_login_preparation_confirm_direct")
private func ac_login_preparation_confirm_direct(_ preparation: OpaquePointer)
@_silgen_name("ac_login_preparation_begin")
private func ac_login_preparation_begin(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>,
                                        _ port: UInt32, _ directLogin: UInt32) -> UInt64
@_silgen_name("ac_login_preparation_status")
private func ac_login_preparation_status_c32(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>, _ port: UInt32) -> Int32
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_status(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>, _ port: UInt16) -> Int32 { ac_login_preparation_status_c32(preparation, host, UInt32(port)) }
@_silgen_name("ac_login_preparation_parse_redirect")
private func ac_login_preparation_parse_redirect(_ bytes: UnsafePointer<UInt8>, _ len: Int,
                                                 _ currentHost: UnsafePointer<CChar>, _ currentPort: UInt32,
                                                 _ outPort: UnsafeMutablePointer<UInt32>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_login_preparation_finish")
private func ac_login_preparation_finish_c32(_ preparation: OpaquePointer, _ token: UInt64,
                                             _ address: UnsafePointer<CChar>?,
                                             _ landingHost: UnsafePointer<CChar>?, _ landingPort: UInt32,
                                             _ certificateRejected: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_finish(_ preparation: OpaquePointer, _ token: UInt64,
                                         _ address: UnsafePointer<CChar>?,
                                         _ landingHost: UnsafePointer<CChar>?, _ landingPort: UInt16,
                                         _ certificateRejected: Bool) {
    ac_login_preparation_finish_c32(preparation, token, address, landingHost, UInt32(landingPort), certificateRejected ? 1 : 0)
}
@_silgen_name("ac_login_preparation_take_result_for_intent")
private func ac_login_preparation_take_result_for_intent_c32(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>?, _ port: UInt32,
                                                            _ certificateRejected: UnsafeMutablePointer<Bool>,
                                                            _ outServer: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_take_result_for_intent(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>?, _ port: UInt16,
                                                        _ certificateRejected: UnsafeMutablePointer<Bool>,
                                                        _ outServer: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> UnsafeMutablePointer<CChar>? {
    ac_login_preparation_take_result_for_intent_c32(preparation, host, UInt32(port), certificateRejected, outServer)
}
@_silgen_name("ac_string_free")
private func ac_login_preparation_freeString(_ text: UnsafeMutablePointer<CChar>)
