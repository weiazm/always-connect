import CryptoKit
import Foundation
import Security

/// Thin Swift executor for the Rust [`SessionHandover`] state machine (DESIGN §156).
///
/// Swift holds no generation counters or handover decision flags: every
/// lifecycle event is fed into `ac_handover_step`, and Swift mechanically
/// executes the returned ordered actions on `HelperSession.queue`.
/// Raw passwords stay strictly inside `HelperSession` keyed by request/engine
/// ID and are cleared as soon as the engine ends; Rust only receives a
/// per-process randomly salted SHA-256 tag.
extension HelperSession {
    struct HandoverState: Decodable {
        var activeEngine: UInt64?
        var stoppingEngine: UInt64?
        var engineActive: Bool = false
        var hasSessionIntent: Bool = false
        var isIdle: Bool = true
        var dropProtection: Bool = true
        var egressActive: Bool = false
        var userReleased: Bool = false
        var activeServer: String?
        var activeRelayPin: String?
    }

    struct HandoverAction: Decodable {
        var type: String
        var handover: Bool?
        var server: String?
        var group: String?
        var username: String?
        var reason: UInt32?
        var tx: UInt64?
        var engine: UInt64?
        var req: UInt64?
        var keepSession: Bool?
        var ok: Bool?
        var notice: String?
        var phase: Int?
        var on: Bool?
        var disabled: Bool?
        var egressGateActive: Bool?
        var releaseNetwork: Bool?
        var active: UInt64?
        var stopping: UInt64?
    }

    struct HandoverStepResponse: Decodable {
        var actions: [HandoverAction]
        var state: HandoverState
    }

    struct PendingStateReport {
        let engineId: UInt64
        let engine: CLIOrchestrator
        let state: SessionDriverClient.State
        let detail: String
        let retries: Int
    }

    struct PendingTerminalReport {
        let engineId: UInt64
        let reason: CLIOrchestrator.TerminalReason
        let retries: Int
        let error: String?
    }

    static func makePasswordSalt() -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 32)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            for i in bytes.indices { bytes[i] = UInt8.random(in: 0...255) }
        }
        return bytes
    }

    /// Process-local salted SHA-256 digest used solely for connect deduplication
    /// in Rust `SessionHandover`. Never reversible and never logged.
    func passwordTag(for password: String) -> String {
        var data = Data(passwordSalt)
        data.append(Data(password.utf8))
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func disconnectReasonCode(_ reason: String) -> UInt32 {
        switch reason {
        case NetworkGuard.Reason.appGone: return 1
        case NetworkGuard.Reason.serviceStopped: return 2
        default: return 0
        }
    }

    static func disconnectReasonString(_ code: UInt32?) -> String {
        switch code {
        case 1: return NetworkGuard.Reason.appGone
        case 2: return NetworkGuard.Reason.serviceStopped
        default: return NetworkGuard.Reason.user
        }
    }

    /// On `queue`: feed one event into the Rust state machine, update the
    /// read-only state snapshot, and execute returned actions in order.
    /// Re-entrant calls made while executing an action batch are queued FIFO
    /// and drained strictly after the current batch finishes so inner actions
    /// (e.g. `ManualStop`) can never be overwritten by outer ones (`Disconnecting`).
    @discardableResult
    func stepHandover(_ event: [String: Any]) -> [HandoverAction] {
        if handoverDispatching {
            handoverEventQueue.append(event)
            return []
        }
        handoverDispatching = true
        defer { handoverDispatching = false }
        let firstActions = runOneHandoverStep(event)
        while !handoverEventQueue.isEmpty {
            let next = handoverEventQueue.removeFirst()
            _ = runOneHandoverStep(next)
        }
        return firstActions
    }

    private func failConnectIfNeeded(_ event: [String: Any], detail: String) {
        let type = (event["type"] as? String) ?? "unknown"
        Self.log("handover: \(detail) (event=\(type))")
        if type == "connect", let req = event["req"] as? UInt64 {
            pendingConnectPasswords.removeValue(forKey: req)
            let reply = connectReplies.removeValue(forKey: req)
            reply?(false)
        }
    }

    private func runOneHandoverStep(_ event: [String: Any]) -> [HandoverAction] {
        guard JSONSerialization.isValidJSONObject(event),
              let data = try? JSONSerialization.data(withJSONObject: event),
              let json = String(data: data, encoding: .utf8) else {
            failConnectIfNeeded(event, detail: "failed to encode event JSON")
            return []
        }
        guard let raw = NetworkGuard.take(ac_handover_step(handover, json)) else {
            failConnectIfNeeded(event, detail: "Rust handover rejected event")
            return []
        }
        guard let response = try? JSONDecoder().decode(HandoverStepResponse.self, from: Data(raw.utf8)) else {
            failConnectIfNeeded(event, detail: "failed to decode Rust handover response")
            return []
        }
        handoverState = response.state
        publishReadSnapshot()
        for action in response.actions {
            executeHandoverAction(action)
        }
        return response.actions
    }

    private func executeHandoverAction(_ action: HandoverAction) {
        switch action.type {
        case "stopProxyOnly":
            let handoverFlag = action.handover ?? false
            if handoverFlag, proxyOnly != nil {
                Self.log("proxy only: handed over to the connection")
            }
            stopProxyOnly(handover: handoverFlag)

        case "stopAllProxies":
            proxyOnlyWanted = false
            stopProxyOnly(handover: false)
            ac_managed_proxy_stop_all()

        case "prepareRestart":
            if let server = action.server { prepareRestart(server: server) }

        case "clearSavedSession":
            lastHandoverPassword = nil
            CookieStore(fileURL: CookieStore.defaultFileURL).clear()

        case "enableDropProtection":
            NetworkGuard.shared.enableDropProtection()

        case "supersedeGuard":
            NetworkGuard.shared.supersedeOwnHolders()

        case "disableDropProtectionAndReleaseGuard":
            _ = NetworkGuard.shared.disableDropProtectionAndRelease(reason: NetworkGuard.Reason.user)

        case "supersedeAndReleaseGuard":
            lastHandoverPassword = nil
            let reason = Self.disconnectReasonString(action.reason)
            NetworkGuard.shared.supersedeOwnHolders()
            NetworkGuard.shared.release(holder: nil, reason: reason)

        case "stopEngine":
            guard let tx = action.tx, let engineId = action.engine else { return }
            let keepSession = action.keepSession ?? false
            if keepSession {
                lastHandoverPassword = enginePasswords[engineId]
            } else {
                lastHandoverPassword = nil
            }
            enginePasswords.removeValue(forKey: engineId)
            guard let outgoing = enginesById[engineId] else {
                stepHandover(["type": "engineStopped", "tx": tx, "engine": engineId, "engineWasAbandoned": false])
                return
            }
            outgoing.stop(keepSession: keepSession) { [weak self] in
                guard let self else { return }
                self.queue.async {
                    let abandoned = outgoing.wasAbandoned
                    self.stepHandover([
                        "type": "engineStopped",
                        "tx": tx,
                        "engine": engineId,
                        "engineWasAbandoned": abandoned,
                    ])
                    self.pruneEngineIfUnused(engineId)
                }
            }

        case "armStopTimeout":
            guard let tx = action.tx else { return }
            let timeout = stopTimeout
            queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                self?.stepHandover(["type": "waitTimeout", "tx": tx])
            }

        case "forceKillEngine":
            guard let tx = action.tx, let engineId = action.engine else { return }
            Self.log("handover: stopping engine \(engineId) (tx \(tx)) did not finish within \(Int(stopTimeout)) s; forcing child stop")
            guard let outgoing = enginesById[engineId] else {
                stepHandover(["type": "forceKillDone", "tx": tx, "engine": engineId])
                return
            }
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                outgoing.killChild()
                guard let self else { return }
                self.queue.async {
                    self.stepHandover(["type": "forceKillDone", "tx": tx, "engine": engineId])
                    self.pruneEngineIfUnused(engineId)
                }
            }

        case "restoreRoutesKeepingGuard":
            CLIOrchestrator.restoreRoutesKeepingGuard(proxyOnlyActive: proxyOnly != nil)

        case "restoreAllAndReleaseGuard":
            lastHandoverPassword = nil
            let reason = Self.disconnectReasonString(action.reason)
            CLIOrchestrator.restoreLocalNetworkWithoutEngine(reason: reason, proxyOnlyActive: proxyOnly != nil)
            NetworkGuard.shared.release(holder: nil, reason: reason)

        case "restoreWithoutEngineIfHeld":
            if CLIOrchestrator.localNetworkHeldLocked() {
                CLIOrchestrator.restoreLocalNetworkWithoutEngine(
                    reason: NetworkGuard.Reason.user, proxyOnlyActive: proxyOnly != nil)
            }

        case "startNewEngine":
            guard let engineId = action.engine,
                  let server = action.server,
                  let group = action.group,
                  let username = action.username else { return }
            let req = action.req
            let reply = req.flatMap { connectReplies.removeValue(forKey: $0) }
            let password: String
            if let req {
                password = pendingConnectPasswords.removeValue(forKey: req) ?? ""
                lastHandoverPassword = nil
            } else {
                password = lastHandoverPassword ?? ""
                lastHandoverPassword = nil
            }
            startEngineInstance(
                engineId: engineId, server: server, group: group, username: username,
                password: password, reply: reply)

        case "replyConnect":
            guard let req = action.req else { return }
            pendingConnectPasswords.removeValue(forKey: req)
            let reply = connectReplies.removeValue(forKey: req)
            reply?(action.ok ?? false)

        case "reconcileProxyOnly":
            reconcileProxyOnly()

        case "publishState":
            switch action.notice {
            case "disconnecting": publishDisconnecting()
            case "manualStop": publishManualStop()
            case "connectingRestart": publishConnectingRestart()
            case "stoppedHolding": publishStoppedHolding()
            default: break
            }

        case "forwardEngineState":
            guard let report = pendingStateReport, report.engineId == action.engine else { return }
            pendingStateReport = nil
            lastStateCode = report.state.rawValue
            lastDetail = report.detail
            lastRetryCount = report.retries
            push(state: report.state.rawValue, detail: report.detail)

        case "forwardEngineTerminal":
            guard let report = pendingTerminalReport, report.engineId == action.engine else { return }
            pendingTerminalReport = nil
            finishTerminalReport(report)

        case "updateEngineDropProtection":
            if let engineId = action.engine, let on = action.on {
                enginesById[engineId]?.updateDropProtection(on)
            }

        case "updateEngineEgress":
            if let engineId = action.engine {
                if action.disabled == true { syncDisabledEgressJSON() }
                enginesById[engineId]?.updateEgress(egressJSON)
            }

        case "rerouteDropProtectionChanged":
            ac_reroute_drop_protection_changed()

        case "shutdownFinish":
            lastHandoverPassword = nil
            enginePasswords.removeAll()
            pendingConnectPasswords.removeAll()
            lastShutdownFinish = (action.keepSession ?? false, action.active, action.stopping)

        default:
            break
        }
    }

    /// openconnect's raw lines go to the log in the test harness only: they can
    /// name the gateway, and the installed service must not obey its environment (§153.5).
    static func logsChildOutput(testing: Bool, environment: [String: String]) -> Bool {
        testing && environment["ALWAYSCONNECT_DEBUG_CHILD_OUTPUT"] == "1"
    }

    func pruneEngineIfUnused(_ engineId: UInt64) {
        if handoverState.activeEngine != engineId && handoverState.stoppingEngine != engineId {
            enginesById.removeValue(forKey: engineId)
            enginePasswords.removeValue(forKey: engineId)
        }
    }

    func syncDisabledEgressJSON() {
        if let data = try? JSONEncoder().encode(egress) {
            egressJSON = String(decoding: data, as: UTF8.self)
        }
    }

    func publishDisconnecting() {
        lastStateCode = SessionDriverClient.State.disconnected.rawValue
        lastDetail = "正在断开…"
        lastReasonCode = 0
        lastRetryCount = 0
        push(state: lastStateCode, detail: lastDetail)
    }

    func publishConnectingRestart() {
        lastStateCode = SessionDriverClient.State.connecting.rawValue
        lastDetail = "starting"
        push(state: lastStateCode, detail: lastDetail)
    }

    func publishStoppedHolding() {
        lastHandoverPassword = nil
        let detail = stoppedHoldingDetail ?? ""
        stoppedHoldingDetail = nil
        lastStateCode = SessionDriverClient.State.disconnected.rawValue
        lastDetail = detail
        lastReasonCode = 0
        lastRetryCount = 0
        push(state: lastStateCode, detail: lastDetail)
    }

    private func startEngineInstance(
        engineId: UInt64, server: String, group: String, username: String,
        password: String, reply: ((Bool) -> Void)?
    ) {
        // A helper upgrade, stale relay or direct XPC caller cannot skip protection.
        // The non-root session harness exercises legacy starts with its private firewall.
        let login = preparedLogin
        if dropProtection {
            NetworkGuard.shared.enableDropProtection()
        }
        if dropProtection && requiresLoginPreparation {
            guard let login, login.target == GatewayAddress(server),
                  relay.map({ login.gateways.contains($0.gatewayIp) }) ?? true else {
                let firewall = NetworkGuard.shared
                let holder = firewall.newOwnHolder()
                _ = firewall.installLogin(holder: holder, physical: "", gateways: [],
                                          port: GatewayAddress(server)?.port ?? 443, verify: false)
                Self.log("protected login paused: missing current preparation")
                stoppedHoldingDetail = "网络已拦截。缺少已验证的登录网关地址，请恢复直连后重试"
                stepHandover(["type": "startEngineFailed", "engine": engineId])
                if let reply { queue.async { reply(false) } }
                return
            }
        }
        lastReasonCode = 0
        lastRetryCount = 0
        let script: String
        do {
            script = try VpncScript.install()
        } catch {
            stoppedHoldingDetail = "无法安装连接脚本，登录已停止"
            stepHandover(["type": "startEngineFailed", "engine": engineId])
            if let reply { queue.async { reply(false) } }
            return
        }
        var config = CLIOrchestrator.Config(
            server: server,
            group: group,
            username: username,
            password: password,
            openconnectPath: nil,
            scriptPath: script,
            cookieStore: CookieStore(fileURL: CookieStore.defaultFileURL),
            physicalIf: loginPhysicalInterface() ?? "",
            allowNetworks: allowNetworks,
            maxAttempts: nil,
            noRoutes: TestSeam.isActive,
            supportDir: nil
        )
        config.relay = relay
        config.directDomainsText = directRuleText
        config.egress = egress
        config.dropProtection = dropProtection
        if !TestSeam.isActive || login != nil {
            config.loginTarget = GatewayAddress(server)
            config.loginGateways = login?.gateways ?? []
            if let login { config.physicalIf = login.physical }
        }
        config.debugChildOutput = Self.logsChildOutput(
            testing: TestSeam.isActive, environment: ProcessInfo.processInfo.environment)
        Self.trimLog()
        let instance = CLIOrchestrator(config: config)
        enginesById[engineId] = instance
        enginePasswords[engineId] = password
        publishReadSnapshot()
        loginTracker.begin(target: login?.target ?? GatewayAddress(server), gateways: login?.gateways ?? [],
                           primaryPeer: relay?.gatewayIp ?? login?.gateways.first, usedCache: login?.fromCache ?? false)
        terminalDetail = nil
        instance.onState = { [weak self, weak instance] state, detail in
            guard let self, let instance else { return }
            let retries = instance.episodeRetries
            Self.log("state=\(state.rawValue) \(detail)")
            self.queue.async {
                guard self.handoverState.activeEngine == engineId else { return }
                self.loginTracker.observe(state: state, detail: detail)
                if state == .connected {
                    self.loginTracker.recordConnectedPeers(
                        in: CLIOrchestrator.defaultSupportDir,
                        connectedPeer: self.relay?.gatewayIp ?? instance.gatewayAddresses.first)
                }
                if state == .disconnected {
                    self.terminalDetail = detail
                    return
                }
                self.pendingStateReport = PendingStateReport(
                    engineId: engineId, engine: instance, state: state, detail: detail, retries: retries)
                self.stepHandover([
                    "type": "engineStateChanged",
                    "engine": engineId,
                    "phase": state.rawValue,
                ])
                self.pendingStateReport = nil
            }
        }
        instance.onTerminal = { [weak self, weak instance] reason in
            guard let self, let instance else { return }
            let retries = instance.episodeRetries
            let error = instance.lastError
            Self.log("terminal=\(reason)")
            self.queue.async {
                self.pendingTerminalReport = PendingTerminalReport(
                    engineId: engineId, reason: reason, retries: retries, error: error)
                self.stepHandover(["type": "engineTerminal", "engine": engineId])
                self.pendingTerminalReport = nil
                self.pruneEngineIfUnused(engineId)
            }
        }
        instance.start()
        reply?(true)
    }

    private func finishTerminalReport(_ report: PendingTerminalReport) {
        loginTracker.observeTerminal(report.reason)
        loginTracker.forgetUnreachableCachedPeer(in: CLIOrchestrator.defaultSupportDir)
        enginesById.removeValue(forKey: report.engineId)
        enginePasswords.removeValue(forKey: report.engineId)
        lastHandoverPassword = nil
        switch report.reason {
        case .stoppedManual: lastReasonCode = 1
        case .authFailure: lastReasonCode = 2
        case .attemptsExhausted: lastReasonCode = 3
        case .componentMissing: lastReasonCode = 4
        case .approvalDeclined: lastReasonCode = 5
        case .serverDisconnected: lastReasonCode = 6
        case .credentialsRejected: lastReasonCode = 7
        }
        lastRetryCount = report.retries
        var detail = terminalDetail ?? ""
        terminalDetail = nil
        if report.reason != .stoppedManual, let error = report.error {
            detail = error
        }
        lastStateCode = SessionDriverClient.State.disconnected.rawValue
        lastDetail = detail
        push(state: lastStateCode, detail: detail)
    }
}
