import Foundation
import Network
import Security

/// Sends only the bytes provided by Rust on a fresh, interface-bound TLS connection.
enum EgressProbe {
    private struct Request: Decodable {
        let host: String
        let connectIp: String?
        let port: UInt16
        let request: String
        let alpn: [String]
        let interface: String
        let timeoutMs: Int
    }

    #if EGRESS_PROBE_TEST
    static var testAnchor: SecCertificate?
    #endif

    private static let logLock = NSLock()
    private static var lastFailureLogUptime: TimeInterval = -.infinity
    private static var suppressedFailureLogs: Int = 0

    private static func logFailure(interface: String, stage: String, error: String, elapsedMs: Int, bytes: Int) {
        let now = ProcessInfo.processInfo.systemUptime
        logLock.lock()
        let since = now - lastFailureLogUptime
        if since < 5.0 {
            suppressedFailureLogs += 1
            logLock.unlock()
            return
        }
        let skipped = suppressedFailureLogs
        suppressedFailureLogs = 0
        lastFailureLogUptime = now
        logLock.unlock()
        let safeIf = interface.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }
        let stamp = ISO8601DateFormatter().string(from: Date())
        let extra = skipped > 0 ? " suppressed=\(skipped)" : ""
        let line = "\(stamp) [egress-probe] fail if=\(safeIf.isEmpty ? "-" : safeIf) stage=\(stage) err=\(error) ms=\(elapsedMs) bytes=\(bytes)\(extra)\n"
        FileHandle.standardError.write(Data(line.utf8))
    }

    private static func describeNWError(_ error: NWError) -> String {
        switch error {
        case .posix(let code): return "posix:\(code.rawValue)"
        case .dns(let code): return "dns:\(code)"
        case .tls(let status): return "tls:\(status)"
        default: return "nw:other"
        }
    }

    static func exchange(_ json: UnsafePointer<CChar>, length: UnsafeMutablePointer<Int>,
                         peerBuffer: UnsafeMutablePointer<UInt8>? = nil, capacity: Int = 0) -> UnsafeMutablePointer<UInt8>? {
        guard let request = try? JSONDecoder().decode(Request.self, from: Data(String(cString: json).utf8)),
              let port = NWEndpoint.Port(rawValue: request.port), !request.interface.isEmpty else { return nil }
        let endpoint: NWEndpoint.Host
        if let address = request.connectIp {
            if let v4 = IPv4Address(address) { endpoint = .ipv4(v4) }
            else if let v6 = IPv6Address(address) { endpoint = .ipv6(v6) }
            else { return nil }
        } else {
            endpoint = NWEndpoint.Host(request.host)
        }
        let startedAt = ProcessInfo.processInfo.systemUptime
        let deadline = DispatchTime.now() + .milliseconds(request.timeoutMs)
        let queue = DispatchQueue(label: "com.alwaysconnect.egress-probe")
        let loopback = request.interface == "lo0"
        #if !EGRESS_PROBE_TEST
        if loopback {
            // Production lo0 probes are only permitted to the service's own
            // one-shot loopback bridge on 127.0.0.1 (DESIGN §71).
            guard request.connectIp == "127.0.0.1" else { return nil }
        }
        let monitor = NWPathMonitor(requiredInterfaceType: loopback ? .loopback : .other)
        #else
        let monitor = NWPathMonitor(requiredInterfaceType: .loopback)
        #endif
        let complete = DispatchSemaphore(value: 0)
        var connection: NWConnection?
        var response: Data?
        var buffer = Data()
        var finished = false
        var observedPeer: String?
        var failureStage = "no-interface"
        var failureError = "none"

        func finish(_ data: Data? = nil, stage: String? = nil, error: String? = nil) {
            guard !finished else { return }
            finished = true
            if let stage { failureStage = stage }
            if let error { failureError = error }
            if case .hostPort(let peer, let actualPort) = connection?.currentPath?.remoteEndpoint, actualPort == port {
                observedPeer = numericAddress(peer) ?? observedPeer
            }
            response = data
            monitor.cancel()
            connection?.cancel()
            complete.signal()
        }

        func receive(_ connection: NWConnection) {
            failureStage = "receiving"
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536 - buffer.count) { data, _, eof, error in
                guard !finished else { return }
                if let data { buffer.append(data) }
                if error == nil && (eof || buffer.count == 65_536) {
                    finish(buffer, stage: buffer.isEmpty ? "empty" : nil)
                } else if let error {
                    finish(stage: "recv", error: describeNWError(error))
                } else {
                    receive(connection)
                }
            }
        }

        monitor.pathUpdateHandler = { path in
            guard !finished, connection == nil else { return }
            guard let interface = path.availableInterfaces.first(where: { $0.name == request.interface }) else {
                failureError = "path:\(path.status)-ifs:\(path.availableInterfaces.count)"
                return
            }
            monitor.cancel()
            failureStage = "connecting"
            failureError = "none"
            let tls = NWProtocolTLS.Options()
            for protocolName in request.alpn {
                sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, protocolName)
            }
            sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, request.host)
            if request.connectIp != nil {
                let policy = SecPolicyCreateSSL(true, request.host as CFString)
                sec_protocol_options_set_peer_authentication_required(tls.securityProtocolOptions, true)
                sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, done in
                    let peer = sec_trust_copy_ref(trust).takeRetainedValue()
                    let policyStatus = SecTrustSetPolicies(peer, policy)
                    guard policyStatus == errSecSuccess else {
                        failureStage = "trust-policy"
                        failureError = "sec:\(policyStatus)"
                        done(false)
                        return
                    }
                    #if EGRESS_PROBE_TEST
                    if let anchor = testAnchor {
                        guard SecTrustSetAnchorCertificates(peer, [anchor] as CFArray) == errSecSuccess,
                              SecTrustSetAnchorCertificatesOnly(peer, true) == errSecSuccess else { done(false); return }
                    }
                    #endif
                    let result = SecTrustEvaluateAsyncWithError(peer, queue) { _, accepted, cfError in
                        if !accepted {
                            failureStage = "trust-rejected"
                            if let cfError {
                                failureError = "sec:\(CFErrorGetCode(cfError))"
                            } else {
                                failureError = "sec:rejected"
                            }
                        }
                        done(accepted)
                    }
                    if result != errSecSuccess {
                        failureStage = "trust-eval"
                        failureError = "sec:\(result)"
                        done(false)
                    }
                }, queue)
            }
            let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
            parameters.requiredInterface = interface
            parameters.preferNoProxies = true
            let stream = NWConnection(host: endpoint, port: port, using: parameters)
            connection = stream
            stream.stateUpdateHandler = { [weak stream] state in
                guard !finished, let stream else { return }
                switch state {
                case .waiting(let err):
                    if failureStage.hasPrefix("trust-") {
                        failureError = "\(failureError)/\(describeNWError(err))"
                    } else {
                        failureStage = "waiting"
                        failureError = describeNWError(err)
                    }
                case .ready:
                    if case .hostPort(let peer, let actualPort) = stream.currentPath?.remoteEndpoint, actualPort == port {
                        observedPeer = numericAddress(peer)
                    }
                    if request.connectIp != nil {
                        guard case .hostPort(let peer, let actualPort) = stream.currentPath?.remoteEndpoint,
                              actualPort == port, sameAddress(peer, endpoint) else {
                            finish(stage: "peer-mismatch", error: "endpoint")
                            return
                        }
                    }
                    failureStage = "sending"
                    stream.send(content: Data(request.request.utf8), completion: .contentProcessed { error in
                        guard !finished else { return }
                        if let error {
                            finish(stage: "send", error: describeNWError(error))
                        } else {
                            receive(stream)
                        }
                    })
                case .failed(let err):
                    let stage = failureStage.hasPrefix("trust-") ? failureStage : "failed"
                    let code = failureStage.hasPrefix("trust-") ? "\(failureError)/\(describeNWError(err))" : describeNWError(err)
                    finish(stage: stage, error: code)
                case .cancelled:
                    finish(stage: "cancelled")
                default: break
                }
            }
            stream.start(queue: queue)
        }
        monitor.start(queue: queue)
        queue.asyncAfter(deadline: deadline) { finish(stage: "timeout-\(failureStage)") }
        complete.wait()
        if let observedPeer, let peerBuffer, observedPeer.utf8.count < capacity {
            let bytes = Array(observedPeer.utf8) + [0]
            _ = bytes.withUnsafeBufferPointer { bytes in
                memcpy(peerBuffer, bytes.baseAddress!, bytes.count)
            }
        }
        guard let response, !response.isEmpty,
              let bytes = malloc(response.count)?.assumingMemoryBound(to: UInt8.self) else {
            let elapsedMs = Int(((ProcessInfo.processInfo.systemUptime - startedAt) * 1000).rounded())
            logFailure(interface: request.interface, stage: failureStage, error: failureError,
                       elapsedMs: elapsedMs, bytes: buffer.count)
            return nil
        }
        length.pointee = response.count
        response.copyBytes(to: bytes, count: response.count)
        return bytes
    }

    private static func sameAddress(_ a: NWEndpoint.Host, _ b: NWEndpoint.Host) -> Bool {
        switch (a, b) {
        case (.ipv4(let left), .ipv4(let right)): return left.rawValue == right.rawValue
        case (.ipv6(let left), .ipv6(let right)): return left.rawValue == right.rawValue
        default: return false
        }
    }

    private static func numericAddress(_ endpoint: NWEndpoint.Host) -> String? {
        let data: Data
        let family: Int32
        switch endpoint {
        case .ipv4(let value): data = value.rawValue; family = AF_INET
        case .ipv6(let value): data = value.rawValue; family = AF_INET6
        default: return nil
        }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return data.withUnsafeBytes { ptr in
            guard inet_ntop(family, ptr.baseAddress, &text, socklen_t(text.count)) != nil else { return nil }
            return String(cString: text)
        }
    }
}
