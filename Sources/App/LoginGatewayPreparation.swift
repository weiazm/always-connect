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
    private var timeout: DispatchWorkItem?
    private var transportDeadline: DispatchTime?
    private var request: UInt64?
    private var certificateVerified = false
    private var completion: (() -> Void)?

    #if LOGIN_GATEWAY_PREPARATION_TEST
    var testAnchor: SecCertificate?
    var onTestStart: (() -> Void)?
    var onTestFinish: (() -> Void)?
    #endif

    deinit {
        timeout?.cancel()
        connection?.forceCancel()
        ac_login_preparation_free(preparation)
    }

    /// The caller confirmed direct networking for an idle check or received
    /// the service's bounded preparation ticket for this connection intent.
    func confirmDirect() {
        queue.sync { ac_login_preparation_confirm_direct(preparation) }
    }

    @discardableResult
    func prepareWhileDirect(_ target: GatewayAddress, ipv4Only: Bool = false,
                            completion: (() -> Void)? = nil) -> Status {
        prepareWhileDirect(target, ipv4Only: ipv4Only, deadline: .now() + .seconds(2), completion: completion)
    }

    /// Reuse an in-flight check for the same target. A caller can take over
    /// its completion and shorten its deadline without starting new I/O.
    @discardableResult
    func prepareWhileDirect(_ target: GatewayAddress, ipv4Only: Bool, deadline: DispatchTime,
                            joinOnly: Bool = false, completion: (() -> Void)?) -> Status {
        queue.sync {
            let now = DispatchTime.now()
            guard now < deadline else { return .unavailable }
            let deadline = min(deadline, now + .seconds(2))
            // A probe already running at click time may have failed during the service round trip.
            // Read that result under the transport queue without issuing a second lookup.
            let token = joinOnly ? 0 : ac_login_preparation_begin(preparation, target.host, target.port)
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
            self.completion = completion
            startTransport(target, ipv4Only: ipv4Only, token: token, deadline: deadline)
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
        queue.sync {
            stopTransport()
            var rejected = false
            guard let raw = ac_login_preparation_take_result_for_intent(
                preparation, target?.host, target?.port ?? 0, &rejected
            ) else { return (nil, rejected) }
            defer { ac_login_preparation_freeString(raw) }
            return (String(cString: raw), rejected)
        }
    }

    func cancel() {
        _ = takeForIntent(nil)
    }

    private func startTransport(_ target: GatewayAddress, ipv4Only: Bool, token: UInt64, deadline: DispatchTime) {
        guard let port = NWEndpoint.Port(rawValue: target.port) else {
            finish(token)
            return
        }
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
        if ipv4Only, let ip = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options {
            ip.version = .v4
        }
        let stream = NWConnection(host: NWEndpoint.Host(endpointHost), port: port, using: parameters)
        connection = stream
        stream.stateUpdateHandler = { [weak self, weak stream] state in
            guard let self, self.request == token else { return }
            switch state {
            case .ready:
                let peer = self.certificateVerified ? Self.remoteAddress(of: stream, port: port, ipv4Only: ipv4Only) : nil
                self.finish(token, address: peer)
            case .failed(.dns):
                self.finish(token, dnsFailed: true)
            case .failed, .cancelled:
                self.finish(token)
            default:
                break
            }
        }
        limitTransport(token, deadline: deadline)
        #if LOGIN_GATEWAY_PREPARATION_TEST
        onTestStart?()
        #endif
        stream.start(queue: queue)
    }

    private func limitTransport(_ token: UInt64, deadline: DispatchTime) {
        if let transportDeadline, transportDeadline <= deadline { return }
        transportDeadline = deadline
        timeout?.cancel()
        let timeout = DispatchWorkItem { [weak self] in self?.finish(token) }
        self.timeout = timeout
        queue.asyncAfter(deadline: deadline, execute: timeout)
    }

    private static func isTrustRejection(_ trust: SecTrust) -> Bool {
        var result = SecTrustResultType.invalid
        guard SecTrustGetTrustResult(trust, &result) == errSecSuccess else { return false }
        switch result {
        case .deny, .recoverableTrustFailure, .fatalTrustFailure: return true
        default: return false
        }
    }

    private static func remoteAddress(of stream: NWConnection?, port: NWEndpoint.Port, ipv4Only: Bool) -> String? {
        guard case .hostPort(let host, let remotePort) = stream?.currentPath?.remoteEndpoint,
              remotePort == port else { return nil }
        switch host {
        case .ipv4(let address): return address.debugDescription
        case .ipv6(let address) where !ipv4Only: return address.debugDescription
        default: return nil
        }
    }

    private func finish(_ token: UInt64, address: String? = nil, certificateRejected: Bool = false, dnsFailed: Bool = false) {
        guard request == token else { return }
        let completion = self.completion
        let withinBudget = transportDeadline.map { DispatchTime.now() < $0 } ?? false
        stopTransport()
        if !withinBudget || dnsFailed {
            ac_login_preparation_transport_failure(preparation, token, !withinBudget)
        } else {
            ac_login_preparation_finish(preparation, token, address, certificateRejected)
        }
        if let completion { DispatchQueue.main.async(execute: completion) }
        #if LOGIN_GATEWAY_PREPARATION_TEST
        onTestFinish?()
        #endif
    }

    private func stopTransport() {
        request = nil
        certificateVerified = false
        completion = nil
        timeout?.cancel()
        timeout = nil
        transportDeadline = nil
        connection?.stateUpdateHandler = nil
        connection?.forceCancel()
        connection = nil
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
private func ac_login_preparation_begin_c32(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>, _ port: UInt32) -> UInt64
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_begin(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>, _ port: UInt16) -> UInt64 { ac_login_preparation_begin_c32(preparation, host, UInt32(port)) }
@_silgen_name("ac_login_preparation_status")
private func ac_login_preparation_status_c32(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>, _ port: UInt32) -> Int32
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_status(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>, _ port: UInt16) -> Int32 { ac_login_preparation_status_c32(preparation, host, UInt32(port)) }
@_silgen_name("ac_login_preparation_finish")
private func ac_login_preparation_finish_c32(_ preparation: OpaquePointer, _ token: UInt64, _ address: UnsafePointer<CChar>?, _ certificateRejected: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_finish(_ preparation: OpaquePointer, _ token: UInt64, _ address: UnsafePointer<CChar>?, _ certificateRejected: Bool) { ac_login_preparation_finish_c32(preparation, token, address, certificateRejected ? 1 : 0) }
@_silgen_name("ac_login_preparation_take_result_for_intent")
private func ac_login_preparation_take_result_for_intent_c32(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>?, _ port: UInt32,
                                                            _ certificateRejected: UnsafeMutablePointer<Bool>) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_preparation_take_result_for_intent(_ preparation: OpaquePointer, _ host: UnsafePointer<CChar>?, _ port: UInt16,
                                                        _ certificateRejected: UnsafeMutablePointer<Bool>) -> UnsafeMutablePointer<CChar>? {
    ac_login_preparation_take_result_for_intent_c32(preparation, host, UInt32(port), certificateRejected)
}
@_silgen_name("ac_string_free")
private func ac_login_preparation_freeString(_ text: UnsafeMutablePointer<CChar>)
