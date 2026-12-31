// Harness for the App's certificate relay (DESIGN.md §二十三), driven by
// scripts/relay-test.sh. Compiled together with
// Sources/App/CertificateRelay.swift and Sources/Shared/GatewayAddress.swift.
//
//   RelayHarness framing
//       CSTP packet reassembly and CONNECT detection, no network.
//   RelayHarness relay <identity.p12> <pass> <ca.der> <listen> <upstream> <client.pem>
//       Runs the relay with a test "company" identity (memory-only
//       import), trusting only the mock gateway's CA, and accepting
//       only client.pem. Prints "READY <gateway ip> <pin>".
//   RelayHarness relay ... <client.pem> <renewal.p12>
//       The same, but the first identity counts as expired and the
//       renewal (same passphrase) is the newest valid one (§45).
import Darwin
import Foundation
import Security

private var retainedSignalSources: [DispatchSourceSignal] = []

@main
struct RelayHarness {
    static func main() {
        let args = CommandLine.arguments
        if args.count == 2, args[1] == "framing" {
            framing()
        } else if args.count == 6, args[1] == "port-lifecycle" {
            portLifecycle(Array(args.dropFirst(2)))
        } else if (8...10).contains(args.count), args[1] == "relay" {
            relay(Array(args.dropFirst(2)))
        } else {
            fputs("usage: RelayHarness framing | port-lifecycle <p12> <pass> <ca.der> <client.pem> | relay <p12> <pass> <ca.der> <listen> <upstream> <client.pem> [<renewal.p12> [removed]]\n", stderr)
            exit(2)
        }
    }

    static func framing() {
        var fails = 0
        func check(_ name: String, _ ok: Bool) {
            print("\(ok ? "PASS" : "FAIL") \(name)")
            if !ok { fails += 1 }
        }
        // §30.6: which gateway address the relay uses.
        let two = ["198.51.100.7", "198.51.100.9"]
        check("the last session's address is kept while the name still has it",
              CertificateRelay.pick(two, prefer: "198.51.100.9", avoid: nil) == "198.51.100.9")
        check("a silent address is skipped while another exists",
              CertificateRelay.pick(two, prefer: "198.51.100.7", avoid: "198.51.100.7") == "198.51.100.9")
        check("with one address only, it is used even if it was silent",
              CertificateRelay.pick(["198.51.100.7"], prefer: nil, avoid: "198.51.100.7") == "198.51.100.7")
        check("a preferred address the name no longer has is not used",
              CertificateRelay.pick(two, prefer: "203.0.113.1", avoid: nil) == "198.51.100.7")
        check("nothing known, nothing picked", CertificateRelay.pick([], prefer: "198.51.100.7", avoid: nil) == nil)

        check("gateway address with port and path", GatewayAddress("https://gw.example:8443/group")
              == GatewayAddress("gw.example:8443/other") && GatewayAddress("gw.example:8443")?.port == 8443)
        check("gateway address defaults to 443", GatewayAddress("gw.example")?.port == 443)
        check("non-https address is refused", GatewayAddress("http://gw.example") == nil)

        // F-11: expired company certificate with no valid renewal stops with the date instead of going direct.
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let expiredAt = Date(timeIntervalSince1970: 1_790_000_000)
        let validUntil = Date(timeIntervalSince1970: 1_830_000_000)
        let expiredCorp = CertificateRelay.IdentityRecord(digest: "expired-corp", expires: expiredAt, issued: Date(timeIntervalSince1970: 1_760_000_000), selfSigned: false)
        let validCorp = CertificateRelay.IdentityRecord(digest: "valid-corp", expires: validUntil, issued: Date(timeIntervalSince1970: 1_795_000_000), selfSigned: false)
        let selfSignedValid = CertificateRelay.IdentityRecord(digest: "self-signed", expires: validUntil, issued: Date(timeIntervalSince1970: 1_795_000_000), selfSigned: true)
        let expiredDecision = CertificateRelay.decideLoginIdentity(
            choice: nil, valid: [selfSignedValid], all: [selfSignedValid, expiredCorp],
            hostPreviouslyUsedCertificate: true, now: now)
        check("expired company certificate stops with date when this gateway previously used a certificate",
              expiredDecision == .expired(expiredAt, manual: false))
        let directGatewayDecision = CertificateRelay.decideLoginIdentity(
            choice: nil, valid: [selfSignedValid], all: [selfSignedValid, expiredCorp],
            hostPreviouslyUsedCertificate: false, now: now)
        check("gateway that never used a client certificate keeps logging in direct despite an expired cert in keychain",
              directGatewayDecision == .noCertificate)
        let refusalDetail = CertificateRelay.expiredDetailAfterGatewayRefusal(
            choice: nil, valid: [selfSignedValid], all: [selfSignedValid, expiredCorp], now: now)
        check("gateway Certificate Validation Failure surfaces the expired certificate date",
              refusalDetail == CertificateRelay.expiredMessage(expires: expiredAt, manual: false))
        let expiredText = CertificateRelay.expiredMessage(expires: expiredAt, manual: false)
        check("expired certificate message gives the expiry date",
              expiredText.contains("过期") && expiredText.range(of: #"\d{4}-\d{2}-\d{2}"#, options: .regularExpression) != nil)
        check("valid renewal overrides expired certificate",
              CertificateRelay.decideLoginIdentity(choice: nil, valid: [validCorp], all: [validCorp, expiredCorp],
                                                   hostPreviouslyUsedCertificate: true, now: now) == .use("valid-corp"))
        check("no company certificates at all allows direct login",
              CertificateRelay.decideLoginIdentity(choice: nil, valid: [selfSignedValid], all: [selfSignedValid],
                                                   hostPreviouslyUsedCertificate: true, now: now) == .noCertificate)
        check("explicit none skips expired company certificate",
              CertificateRelay.decideLoginIdentity(choice: "none", valid: [], all: [expiredCorp],
                                                   hostPreviouslyUsedCertificate: true, now: now) == .noneExplicit)
        check("manual choice pointing at expired certificate reports expired with date",
              CertificateRelay.decideLoginIdentity(choice: "expired-corp", valid: [], all: [expiredCorp], now: now) == .expired(expiredAt, manual: true))

        // F-15: remember last successful issuer+subject so a newer unrelated cert (e.g. Wi-Fi)
        // does not steal automatic selection; manual choice always overrides.
        let vpnOld = CertificateRelay.IdentityRecord(
            digest: "vpn-old", expires: Date(timeIntervalSince1970: 1_820_000_000),
            issued: Date(timeIntervalSince1970: 1_790_000_000), selfSigned: false,
            issuerDigest: "issuer-vpn", subjectDigest: "subj-vpn")
        let vpnRenewed = CertificateRelay.IdentityRecord(
            digest: "vpn-new", expires: Date(timeIntervalSince1970: 1_840_000_000),
            issued: Date(timeIntervalSince1970: 1_795_000_000), selfSigned: false,
            issuerDigest: "issuer-vpn", subjectDigest: "subj-vpn")
        let wifiNewer = CertificateRelay.IdentityRecord(
            digest: "wifi-newer", expires: Date(timeIntervalSince1970: 1_860_000_000),
            issued: Date(timeIntervalSince1970: 1_798_000_000), selfSigned: false,
            issuerDigest: "issuer-wifi", subjectDigest: "subj-wifi")
        let lastSuccess = CertificateRelay.IssuerSubject(issuer: "issuer-vpn", subject: "subj-vpn")
        check("automatic choice prefers last successful issuer+subject over newer unrelated cert",
              CertificateRelay.decideLoginIdentity(choice: nil, valid: [wifiNewer, vpnOld],
                                                   all: [wifiNewer, vpnOld], preferred: lastSuccess, now: now) == .use("vpn-old"))
        check("automatic choice picks newer renewal matching last successful issuer+subject",
              CertificateRelay.decideLoginIdentity(choice: nil, valid: [wifiNewer, vpnOld, vpnRenewed],
                                                   all: [wifiNewer, vpnOld, vpnRenewed], preferred: lastSuccess, now: now) == .use("vpn-new"))
        check("manual choice always overrides last successful issuer+subject",
              CertificateRelay.decideLoginIdentity(choice: "wifi-newer", valid: [wifiNewer, vpnOld],
                                                   all: [wifiNewer, vpnOld], preferred: lastSuccess, now: now) == .use("wifi-newer"))
        // TIME-04 notice guard: clearing expired notice never wipes password/approval errors.
        var activeExpired: String? = nil
        let pwdDenied = "账号或密码被拒绝"
        check("password rejection survives nil expired-cert clear",
              CertificateRelay.applyClientCertificateExpiredNotice(currentLastError: pwdDenied, activeNotice: &activeExpired, incoming: nil) == pwdDenied)
        let expiredNotice = "公司登录证书已于 2026-12-01 过期，钥匙串里还没有新证书，请联系管理员更新后再连接"
        let shown = CertificateRelay.applyClientCertificateExpiredNotice(currentLastError: nil, activeNotice: &activeExpired, incoming: expiredNotice)
        check("expired-cert notice sets lastError", shown == expiredNotice && activeExpired == expiredNotice)
        check("expired-cert clear does not wipe newer password rejection",
              CertificateRelay.applyClientCertificateExpiredNotice(currentLastError: pwdDenied, activeNotice: &activeExpired, incoming: nil) == pwdDenied)
        _ = CertificateRelay.applyClientCertificateExpiredNotice(currentLastError: nil, activeNotice: &activeExpired, incoming: expiredNotice)
        check("expired-cert clear removes active expired-cert notice after renewal",
              CertificateRelay.applyClientCertificateExpiredNotice(currentLastError: expiredNotice, activeNotice: &activeExpired, incoming: nil) == nil
                && activeExpired == nil)
        print("framing FAILS=\(fails)")
        exit(fails == 0 ? 0 : 1)
    }

    static func relay(_ a: [String]) {
        guard let p12 = FileManager.default.contents(atPath: a[0]),
              let caData = FileManager.default.contents(atPath: a[2]),
              let ca = SecCertificateCreateWithData(nil, caData as CFData),
              let listen = UInt16(a[3]), let upstream = UInt16(a[4]),
              let pem = try? String(contentsOfFile: a[5], encoding: .utf8)
        else { fputs("bad arguments\n", stderr); exit(2) }
        let der = Data(base64Encoded: pem.components(separatedBy: "\n")
            .filter { !$0.hasPrefix("-----") }.joined())
        func identity(_ data: Data) -> SecIdentity? {
            var items: CFArray?
            let options = [kSecImportExportPassphrase as String: a[1],
                           kSecImportToMemoryOnly as String: true] as CFDictionary
            guard SecPKCS12Import(data as CFData, options, &items) == errSecSuccess,
                  let value = (items as? [[String: Any]])?.first?[kSecImportItemIdentity as String]
            else { return nil }
            return (value as! SecIdentity)
        }
        guard let der, let first = identity(p12) else { fputs("identity import failed\n", stderr); exit(2) }
        var renewal: (() -> CertificateRelay.ClientIdentity?)?
        let removedMode = a.count >= 8 && a[7] == "removed"
        let mode = a.count >= 8 ? a[7] : ""
        let expiredNoRenewalMode = mode == "expired-no-renewal"
        let expiredThenRenewedMode = mode == "expired-then-renewed"
        let keyModes = ["key-prompt", "slow-no-prompt", "dead-after-cert", "prompt-dismissed-dead", "path-events"]
        let isKeyMode = keyModes.contains(mode)
        if expiredNoRenewalMode {
            renewal = { nil }
        } else if expiredThenRenewedMode {
            guard a.count >= 7, let data = FileManager.default.contents(atPath: a[6]), let fresh = identity(data)
            else { fputs("renewal import failed\n", stderr); exit(2) }
            let flagPath = a[6] + ".renew-now"
            renewal = {
                guard FileManager.default.fileExists(atPath: flagPath) else { return nil }
                return CertificateRelay.ClientIdentity(identity: fresh, name: "renewal",
                                                       expires: Date(timeIntervalSinceNow: 86_400), issued: Date(),
                                                       selfSigned: false, digest: "renewal")
            }
        } else if a.count >= 7 && !isKeyMode {
            guard let data = FileManager.default.contents(atPath: a[6]), let fresh = identity(data)
            else { fputs("renewal import failed\n", stderr); exit(2) }
            renewal = {
                CertificateRelay.ClientIdentity(identity: fresh, name: "renewal",
                                                expires: Date(timeIntervalSinceNow: 86_400), issued: Date(),
                                                selfSigned: false, digest: "renewal")
            }
        }
        let relay = CertificateRelay(host: "localhost", port: listen, identity: first,
                                     expires: (renewal == nil || removedMode) && !expiredNoRenewalMode && !expiredThenRenewedMode ? Date(timeIntervalSinceNow: 86_400) : Date(timeIntervalSinceNow: -60),
                                     digest: "initial-digest",
                                     renewal: renewal,
                                     isPresent: removedMode ? { $0 != "initial-digest" } : { _ in true },
                                     upstreamPort: upstream, anchor: ca)
        switch mode {
        case "key-prompt":
            // Positive evidence: SecurityAgent dialog is visible on screen.
            relay.gatewaySilentTimeout = 0.8
            relay.handshakeMaxTimeout = 1.2
            relay.keyPermissionTimeout = 6
            relay.keyPromptRevealDelay = 0.2
            relay.keyPromptWatchInterval = 0.2
            relay.challengeDelay = 1.6
            relay.isKeyPromptVisible = { true }
        case "ask-again":
            // §175.7: SIGUSR2 asks whether the address is still silent.
            relay.gatewaySilentTimeout = 0.6
            signal(SIGUSR2, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: SIGUSR2, queue: .main)
            source.setEventHandler { print("ASKED"); fflush(stdout); relay.repeatUnreachable() }
            source.resume()
            retainedSignalSources.append(source)
        case "slow-no-prompt":
            // Slow gateway (0.6 s after CertificateRequest), no SecurityAgent dialog:
            // must complete without showing the key-permission notice.
            relay.gatewaySilentTimeout = 2.0
            relay.handshakeMaxTimeout = 4.0
            relay.keyPromptRevealDelay = 0.15
            relay.challengeDelay = 0.6
            relay.isKeyPromptVisible = { false }
        case "dead-after-cert":
            // Line stalls after CertificateRequest with no SecurityAgent dialog:
            // must time out within the normal deadline and count as silent gateway.
            relay.gatewaySilentTimeout = 0.6
            relay.handshakeMaxTimeout = 1.2
            relay.keyPermissionTimeout = 10
            relay.keyPromptRevealDelay = 0.15
            relay.challengeDelay = 3.0
            relay.isKeyPromptVisible = { false }
        case "prompt-dismissed-dead":
            // SecurityAgent appears briefly then disappears while the line is dead:
            // notice must clear and normal timeout must resume (never wait 10 s).
            var firstCheck: Date?
            relay.gatewaySilentTimeout = 0.6
            relay.handshakeMaxTimeout = 1.2
            relay.keyPermissionTimeout = 10
            relay.keyPromptRevealDelay = 0.15
            relay.keyPromptWatchInterval = 0.15
            relay.challengeDelay = 5.0
            relay.isKeyPromptVisible = {
                let start = firstCheck ?? { let now = Date(); firstCheck = now; return now }()
                return Date().timeIntervalSince(start) < 0.5
            }
        case "path-events":
            // Test seam for §137.8 (OWN-TUN-28): inject betterPath (SIGUSR1)
            // and viability=false (SIGUSR2) on the latest relayed pair.
            relay.pathGoneDelay = 3.0
            relay.betterPathDelay = 0.4
            relay.unviableBetterPathDelay = 0.25
            let sinkLock = NSLock()
            var latestSink: CertificateRelay.PathEventSink?
            relay.onPairStarted = { sink in
                sinkLock.lock()
                latestSink = sink
                sinkLock.unlock()
            }
            let sigQueue = DispatchQueue(label: "relay.harness.signals")
            signal(SIGUSR1, SIG_IGN)
            signal(SIGUSR2, SIG_IGN)
            let betterSource = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: sigQueue)
            betterSource.setEventHandler {
                sinkLock.lock()
                let sink = latestSink
                sinkLock.unlock()
                sink?.setBetterPath(true)
            }
            betterSource.resume()
            let unviableSource = DispatchSource.makeSignalSource(signal: SIGUSR2, queue: sigQueue)
            unviableSource.setEventHandler {
                sinkLock.lock()
                let sink = latestSink
                sinkLock.unlock()
                sink?.setViable(false)
            }
            unviableSource.resume()
            retainedSignalSources.append(contentsOf: [betterSource, unviableSource])
        default:
            break
        }
        relay.onKeyPermissionChanged = { waiting in
            print("KEY_PERMISSION \(waiting ? "waiting" : "done")")
            fflush(stdout)
        }
        relay.onGatewayTrustChanged = { trusted in
            print("GATEWAY_TRUST \(trusted ? "accepted" : "rejected")")
            fflush(stdout)
        }
        relay.onClientCertificateExpired = { message in
            print("CLIENT_CERT_EXPIRED \(message ?? "cleared")")
            fflush(stdout)
        }
        relay.onGatewayUnreachable = { ip in
            print("GATEWAY_UNREACHABLE \(ip)")
            fflush(stdout)
        }
        let prepared: CertificateRelay.Prepared
        do {
            prepared = try relay.prepare()
        } catch {
            fputs("prepare failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
        relay.start(clientCertificate: der) { error in
            if let error {
                fputs("start failed: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
            print("READY \(prepared.gatewayIp) \(prepared.serverPin)")
            fflush(stdout)
        }
        dispatchMain()
    }

    private static func bindLoopbackSocket(port: UInt16 = 0) -> (fd: Int32, port: UInt16)? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = port.bigEndian
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 5) == 0 else { close(fd); return nil }
        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &actual) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard named == 0 else { close(fd); return nil }
        return (fd, UInt16(bigEndian: actual.sin_port))
    }

    /// §160 (fix-relay-once): verifies real CertificateRelay stop->immediate start
    /// (20x back-to-back on the same port), transient EADDRINUSE retry, permanent
    /// external port-in-use error, and stop() during retry wait.
    static func portLifecycle(_ a: [String]) {
        guard let p12 = FileManager.default.contents(atPath: a[0]),
              let caData = FileManager.default.contents(atPath: a[2]),
              let ca = SecCertificateCreateWithData(nil, caData as CFData),
              let pem = try? String(contentsOfFile: a[3], encoding: .utf8),
              let der = Data(base64Encoded: pem.components(separatedBy: "\n")
                .filter { !$0.hasPrefix("-----") }.joined())
        else { fputs("bad arguments\n", stderr); exit(2) }
        var items: CFArray?
        let options = [kSecImportExportPassphrase as String: a[1],
                       kSecImportToMemoryOnly as String: true] as CFDictionary
        guard SecPKCS12Import(p12 as CFData, options, &items) == errSecSuccess,
              let value = (items as? [[String: Any]])?.first?[kSecImportItemIdentity as String]
        else { fputs("identity import failed\n", stderr); exit(2) }
        let identity = value as! SecIdentity

        var fails = 0
        func check(_ name: String, _ ok: Bool) {
            print("\(ok ? "PASS" : "FAIL") \(name)")
            fflush(stdout)
            if !ok { fails += 1 }
        }

        // Pick a free loopback port by binding port 0 and closing immediately.
        guard let probe = bindLoopbackSocket(port: 0) else {
            fputs("failed to reserve ephemeral test port\n", stderr); exit(2)
        }
        let port = probe.port
        close(probe.fd)

        func makePreparedRelay(port: UInt16) -> CertificateRelay {
            let r = CertificateRelay(host: "localhost", port: port, identity: identity,
                                     expires: Date(timeIntervalSinceNow: 86_400),
                                     digest: "lifecycle-digest",
                                     upstreamPort: port, anchor: ca)
            _ = try! r.prepare(known: ["127.0.0.1"])
            return r
        }

        func startSync(_ relay: CertificateRelay, timeout: TimeInterval = 5) -> Error? {
            let sem = DispatchSemaphore(value: 0)
            var result: Error?
            relay.start(clientCertificate: der) { err in
                result = err
                sem.signal()
            }
            if sem.wait(timeout: .now() + timeout) == .timedOut {
                return CertificateRelay.RelayError.listener("start timed out")
            }
            return result
        }

        // 1. Disconnect -> immediate reconnect on the exact same port, 20 times in a row.
        var previous: CertificateRelay? = makePreparedRelay(port: port)
        let firstErr = startSync(previous!)
        check("initial relay starts on port \(port)", firstErr == nil)
        var rapidFails = 0
        for i in 1...20 {
            let next = makePreparedRelay(port: port)
            previous?.stop()
            let err = startSync(next)
            if let err {
                fputs("rapid restart #\(i) failed: \(err.localizedDescription)\n", stderr)
                rapidFails += 1
                next.stop()
                previous = nil
            } else {
                previous = next
            }
        }
        previous?.stop()
        check("20 rapid stop->immediate-start cycles on the same port succeed without EADDRINUSE (fails=\(rapidFails))",
              rapidFails == 0)

        // 2. Transient port holder releasing after 150 ms: relay waits briefly and succeeds.
        guard let transient = bindLoopbackSocket(port: 0) else {
            fputs("failed to bind transient socket\n", stderr); exit(2)
        }
        let transientPort = transient.port
        let transientRelay = makePreparedRelay(port: transientPort)
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.15) {
            close(transient.fd)
        }
        let transientErr = startSync(transientRelay)
        transientRelay.stop()
        check("transient port occupation (150 ms) recovers cleanly via bounded retry (err=\(transientErr?.localizedDescription ?? "nil"))",
              transientErr == nil)

        // 3. Genuine external process permanently holding the port reports the exact port-in-use error.
        guard let permanent = bindLoopbackSocket(port: 0) else {
            fputs("failed to bind permanent socket\n", stderr); exit(2)
        }
        let permanentPort = permanent.port
        let permanentRelay = makePreparedRelay(port: permanentPort)
        let permanentErr = startSync(permanentRelay)
        permanentRelay.stop()
        close(permanent.fd)
        let expectedMsg = "本机 \(permanentPort) 端口被其他程序占用，转接无法启动"
        check("permanent external listener reports exact port-in-use error (got='\(permanentErr?.localizedDescription ?? "nil")')",
              permanentErr?.localizedDescription == expectedMsg)

        // 4. stop() while waiting on EADDRINUSE retry cancels cleanly and does not block a later relay.
        guard let cancelHolder = bindLoopbackSocket(port: 0) else {
            fputs("failed to bind cancel-holder socket\n", stderr); exit(2)
        }
        let cancelPort = cancelHolder.port
        let cancellingRelay = makePreparedRelay(port: cancelPort)
        let cancelSem = DispatchSemaphore(value: 0)
        var cancellingErr: Error?
        cancellingRelay.start(clientCertificate: der) { err in
            cancellingErr = err
            cancelSem.signal()
        }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.06) {
            cancellingRelay.stop()
            close(cancelHolder.fd)
        }
        let waited = cancelSem.wait(timeout: .now() + 3)
        let followUp = makePreparedRelay(port: cancelPort)
        let followUpErr = startSync(followUp)
        followUp.stop()
        check("stop() during retry wait ends cleanly and lets the next relay bind (waited=\(waited == .success), err=\(cancellingErr != nil), followUp=\(followUpErr == nil))",
              waited == .success && followUpErr == nil)

        print("port-lifecycle FAILS=\(fails)")
        exit(fails == 0 ? 0 : 1)
    }
}
