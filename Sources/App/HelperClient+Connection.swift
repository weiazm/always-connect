import Foundation

extension HelperClient {
    /// Panel / Settings server switch (DESIGN.md §21.13): select it, and
    /// when a session is up or being set up, move it to the new server.
    func switchServer(to target: String) {
        var profile = ProfileStore.loadProfile()
        guard profile.server != target else { return }
        profile.server = target
        ProfileStore.saveProfile(profile)
        protection.invalidate(.serverChanged)
        let retryWasPending = protectedLoginRetryPending
        cancelProtectedLoginRetry()
        resetGatewayPreparation()
        if !loginIntentActive { prepareGatewayWhileDirect() }
        if (pendingProtectedStart != nil || retryWasPending) && loginIntentActive && state == .disconnected {
            pendingProtectedStart = nil
            loginProtectionNotice = "服务器已切换，本次登录已取消。请先恢复直连。"
            return
        }
        guard state != .disconnected || networkHeld else { return }
        if let cisco {
            cisco.disconnect { [weak self] in
                _ = self?.connectWithStoredCredentials()
            }
        } else {
            disconnect()
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                _ = self?.connectWithStoredCredentials()
            }
        }
    }

    /// Cisco engine → Helper pf (DESIGN.md §二十一). A missing or old
    /// Helper means no kill switch: say so on the panel, never hide it.
    func setKillSwitch(_ mode: Int, tunnelIf: String, gatewayIps: [String],
                       completion: @escaping (Bool) -> Void = { _ in }) {
        guard let ticket = protection.request(mode) else { completion(false); return }
        rejectedLoginHeld = false
        var finished = false
        func finish(_ ok: Bool) {
            guard !finished else { return }
            finished = true
            completion(ok)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            guard !finished else { return }
            if self.protection.isCurrent(ticket) { self.pfWarning = "后台服务未响应，拦截尚未确认" }
            finish(false)
        }
        ensureConnection { proxy in
            let matches = HelperInstaller.installedHelperMatchesBundle
            let apply = {
                guard !finished, self.protection.claim(ticket) else { finish(false); return }
                let enabled = ProfileStore.loadAppSettings().isDropProtectionOn
                let requested = enabled && self.onDemand.permitsConnection() && self.usesCisco ? mode : 0
                proxy.setKillSwitch(requested, tunnelIf: tunnelIf, gatewayIps: gatewayIps) { ok, message in
                    DispatchQueue.main.async {
                        guard !finished, self.protection.isCurrent(ticket) else { finish(false); return }
                        self.markHelperReachable()
                        self.pfWarning = ok || !self.usesCisco ? nil : message
                        self.rejectedLoginHeld = ok && matches && enabled && requested == 2 && self.usesCisco
                        // A legacy session can retain its previous kill switch. A new
                        // protected login requires a matching service and verified rule set.
                        finish(ok && (!enabled || (matches && requested == mode)))
                    }
                }
            }
            if matches { apply() }
            else { proxy.getStatus { _, _ in DispatchQueue.main.async(execute: apply) } }
        }
    }

    func watchLogin(_ kind: String, _ extra: [String: Any] = [:]) {
        guard !AppRole.isSettings else { return }
        // A fresh start that never got its hold must not mark the user's next login as one.
        if kind == "started" || kind == "stopped" { loginWatchRetrying = false }
        var event = extra
        event["kind"] = kind
        loginWatch.send(event) { [weak self] action in
            guard let self else { return }
            switch action["kind"] as? String {
            case "arm":
                let token = action["token"] ?? 0
                let seconds = action["seconds"] as? Double ?? 15
                DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [weak self] in
                    guard let self else { return }
                    self.watchLogin("due", ["token": token, "waiting": self.loginAwaitsEngine])
                }
            case "retry":
                RelayLog.write("login: the engine did not start, starting the login again (\(action["attempt"] ?? 1))")
                // The hold stays: a fresh start, never a direct-network gap.
                loginWatchRetrying = true
                pendingProtectedStart = nil
                _ = startStoredConnection()
            case "give_up":
                RelayLog.write("login: the engine did not start after fresh starts, stopped")
                loginWatchRetrying = false
                loginProtectionNotice = "没能开始登录" + (loginStepFailure.map { "：" + $0 } ?? "：后台服务没有启动 Cisco")
                    + "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」，或关掉开关再打开重试"
            default: break
            }
        }
    }

    /// A login with the network closed for it, still waiting for the engine.
    private var loginAwaitsEngine: Bool {
        state == .disconnected && loginIntentActive && networkHeld && pendingProtectedStart == nil
            && !endingApp && !resettingNetwork && !gatewayTrustFailed && !usesCisco
    }

    private func loginStepFailed(_ reason: String, kind: Observability.Detail) {
        preparingEngine = false
        loginStepFailure = reason
        RelayLog.write("login: step failed: " + reason)
        Observability.record(.loginPreparationFailed, kind)
        watchLogin("failed")
    }

    private func connect(server: String, group: String, username: String, password: String, session: UInt64,
                         onAccepted: (() -> Void)? = nil, onRefused: (() -> Void)? = nil) {
        guard onDemand.permitsConnection() else { return }
        guard protection.isSessionCurrent(session) else { return }
        autoStopNotice = nil
        ensureConnection { proxy in
            guard self.protection.isSessionCurrent(session), self.onDemand.permitsConnection() else { return }
            proxy.connect(
                server: server, group: group, username: username, password: password
            ) { [weak self] accepted in
                DispatchQueue.main.async {
                    guard self?.protection.isSessionCurrent(session) == true else { return }
                    if !accepted {
                        self?.lastError = "Helper 未接受连接请求"
                        onRefused?()
                    } else {
                        onAccepted?()
                    }
                }
            }
        }
    }

    /// 断线保护 for the own connection (DESIGN.md §26.19): sent before
    /// every own connection and on every change. Only to a service
    /// with this App's code: an unknown method drops the whole XPC
    /// connection (§26.14).
    func pushDropProtection(completion: (() -> Void)? = nil) {
        let on = ProfileStore.loadAppSettings().isDropProtectionOn
        guard !HelperInstaller.installedHelperOutdated else {
            helperIgnoresDropSetting = !on
            completion?()
            return
        }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished {
                    finished = true
                    self.helperIgnoresDropSetting = !on
                    completion?()
                }
            }
            proxy.setDropProtection(on) { _ in
                DispatchQueue.main.async {
                    guard !finished else { return }
                    finished = true
                    self.helperIgnoresDropSetting = false
                    completion?()
                }
            }
        }
    }

    /// The switch changed: the reminder and the status line follow it.
    private func refreshAfterDropSetting() {
        refreshHeld()
        updateHoldReminder()
        objectWillChange.send()
    }

    func updateHoldReminder() {
        let paused = (state == .reconnecting && (usesCisco ? protectsDrops : networkHeld))
            || (state == .disconnected && networkHeld)
        if !paused {
            holdReminder?.invalidate()
            holdReminder = nil
        } else if holdReminder == nil {
            holdReminder = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { _ in
                Notifier.shared.remindHeld()
            }
        }
    }

    /// The restore must visibly do something: no answer from the
    /// background service in 5 s offers the forced restore (F9).
    private func watchRestore(
        managed: Bool = false,
        isCurrent: @escaping () -> Bool = { true },
        _ send: (@escaping () -> Void) -> Void
    ) {
        var answered = false
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            if !managed && !answered && isCurrent() { self?.helperUnresponsive = true }
        }
        send {
            DispatchQueue.main.async {
                answered = true
                if !managed && isCurrent() { self.helperUnresponsive = false }
            }
        }
    }

    func disconnectByUser() {
        cancelProtectedLoginRetry()
        protection.invalidate(.manualStop)
        onDemand.userStop()
    }

    func disconnect(
        completion: (() -> Void)? = nil,
        onLocalStopped: (() -> Void)? = nil,
        isCurrent: @escaping () -> Bool = { true }
    ) {
        let keepRelayForLogout = showsConnected
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        pendingProtectedStart = nil
        preparingEngine = false
        loginIntentActive = false
        resetGatewayPreparation()
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        loginProtectionNotice = nil
        let protectionSession = protection.invalidate(.disconnect)
        dropTracker.noteUserStop()
        if let cisco {
            // Network first: "断开 VPN，恢复直连网络" must restore the
            // direct network at once, not after Cisco has wound down a
            // login that may still be trying (DESIGN.md §21.10).
            pfWarning = nil
            oldStateNotice = nil
            watchRestore(managed: onLocalStopped != nil, isCurrent: isCurrent) { answered in
                ensureConnection { proxy in
                    proxy.disconnect {
                        answered()
                        DispatchQueue.main.async { self.refreshHeld() }
                    }
                }
            }
            cisco.disconnect { [weak self] in
                guard let self, isCurrent() else { return }
                // A superseding start/mode change owns protection now. Still report
                // local stop completion so the separate disconnect reducer can settle.
                guard self.protection.isSessionCurrent(protectionSession) else {
                    onLocalStopped?()
                    completion?()
                    return
                }
                // Unload again in case the engine re-armed in between. But
                // if the user has meanwhile switched to the own connection
                // (按网站分流 on), a full disconnect would stop the session
                // that just started (2026-11-06, user report): only the
                // Cisco kill switch goes then.
                self.ensureConnection { proxy in
                    if self.usesCisco {
                        proxy.disconnect {
                            DispatchQueue.main.async {
                                guard isCurrent() else { return }
                                self.refreshHeld()
                                completion?()
                            }
                        }
                    } else {
                        proxy.setKillSwitch(0, tunnelIf: "", gatewayIps: []) { _, _ in
                            DispatchQueue.main.async { completion?() }
                        }
                    }
                    onLocalStopped?()
                }
            }
            return
        }
        let relay = takeRelay()
        if keepRelayForLogout {
            if onLocalStopped != nil { retire(relay) }
        } else {
            relay?.stop()
        }
        watchRestore(managed: onLocalStopped != nil, isCurrent: isCurrent) { answered in
            ensureConnection { proxy in
                proxy.disconnect { [weak self] in
                    answered()
                    // An engine-less restore (held network, no session)
                    // pushes nothing; re-read state and the held flag.
                    DispatchQueue.main.async {
                        guard isCurrent() else { return }
                        if keepRelayForLogout && onLocalStopped == nil { self?.retire(relay) }
                        self?.refreshStatus()
                        completion?()
                    }
                }
            }
        }
        onLocalStopped?()
    }

    /// Own connection only (§26.11): connected but nothing gets through
    /// for 30 s within the first two minutes -> VPN off, direct network
    /// back, and the panel and a notification say so. The user is never
    /// left to rescue the network by hand.
    func startConnectionCheck() {
        guard ProfileStore.loadAppSettings().egressProtection?.isActive != true else { return }
        connectionCheck.start { [weak self] in
            guard let self, self.state == .connected, !self.usesCisco,
                  !self.gatewayTrustFailed,
                  ProfileStore.loadAppSettings().egressProtection?.isActive != true else { return }
            self.autoStopNotice = "自建连接连上后 30 秒都上不了网，已自动断开并恢复直连。"
                + "可以先在设置里改用「经 Cisco」连接。"
            self.disconnect()
            Notifier.shared.notifyOwnConnectionUnusable()
        }
    }

    private func retire(_ relay: CertificateRelay?) {
        guard let relay else { return }
        retiringRelay?.stop()
        retiringRelay = relay
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self] in
            guard let self, self.retiringRelay === relay else { return }
            relay.stop()
            self.retiringRelay = nil
        }
    }

    /// Detaches the current relay (and cancels one being prepared); the
    /// caller stops it once the Helper has let go of the tunnel.
    private func takeRelay(clearTrustNotice: Bool = true) -> CertificateRelay? {
        relayGeneration += 1
        relayIncident = 0
        revalidatedRelayPin = nil
        pendingRecovery = nil
        if clearTrustNotice { gatewayTrustFailed = false }
        rejectedLoginHeld = false
        let current = relay
        relay = nil
        return current
    }

    /// Switch between Cisco and the own connection. The session, if
    /// any, is disconnected with the engine that runs it.
    func setConnectionMode(own: Bool) {
        guard own != ownConnection else { return }
        if switchIsOn { disconnect() }
        protection.invalidate(.modeChanged)
        resetGatewayPreparation()
        var settings = ProfileStore.loadAppSettings()
        settings.connectionMode = own ? "own" : "cisco"
        ProfileStore.saveAppSettings(settings)
        ownConnection = own
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        pfWarning = nil
        oldStateNotice = nil
        splitActivity = nil
        prepareGatewayWhileDirect()
        syncProxyOnly()
    }

    /// The panel or the General page flipped drop protection: apply it
    /// to the live session at once. Cisco: re-send the current kill
    /// switch, which the setting now maps to the real mode or to off.
    /// Own connection: tell the background service (§26.19).
    func dropProtectionChanged() {
        if AppRole.isSettings { SettingsLink.shared.send("dropProtectionChanged"); return }
        resetGatewayPreparation()
        updateEgressMonitoring()
        if !ProfileStore.loadAppSettings().isDropProtectionOn {
            if pendingProtectedStart != nil || protectedLoginRetryPending { disconnect() }
            rejectedLoginHeld = false
            loginProtectionNotice = nil
            if state == .disconnected { loginIntentActive = false }
        } else if loginIntentActive || state != .disconnected {
            // A previously unprotected login cannot keep running on an unverified path.
            // Applying the common login barrier precedes either engine's next authentication.
            if usesCisco || state != .connected {
                _ = connectWithStoredCredentials()
                return
            }
        }
        if usesCisco {
            cisco?.rearm()
            if !ProfileStore.loadAppSettings().isDropProtectionOn {
                setKillSwitch(0, tunnelIf: "", gatewayIps: [])
            }
            prepareGatewayWhileDirect()
        } else {
            pushDropProtection { [weak self] in self?.refreshAfterDropSetting() }
        }
    }

    /// Quit = VPN off and the plain direct network (DESIGN.md §21.5):
    /// release the network through the Helper FIRST and always — not
    /// only when the cached state says something is up: that cache can
    /// lag (disconnect then quit at once), and a hold left behind would
    /// end up with the gate's grace period instead (§25.4, F10). Then
    /// wind down what the App runs, and drop our XPC connection so the
    /// Helper, with nothing left to do, exits on its own.
    func shutdownForQuit(completion: @escaping () -> Void) {
        endingApp = true
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        // Quit = nothing of ours keeps running, the proxies included (§69.20).
        stopProxyOnly()
        protection.invalidate(.manualStop)
        resetGatewayPreparation()
        if let record = dropTracker.finishForQuit() {
            appendDrop(record)
        }
        let finish = { [weak self] in
            self?.connection?.invalidate()
            self?.connection = nil
            completion()
        }
        pfWarning = nil
        oldStateNotice = nil
        if let cisco, cisco.isManaging {
            // A Cisco login still waiting for the phone can take its
            // time to wind down; the network is already direct.
            ensureConnection { proxy in proxy.disconnect {} }
            cisco.disconnect { [weak self] in
                guard let self else { finish(); return }
                self.ensureConnection { proxy in
                    proxy.disconnect { DispatchQueue.main.async { finish() } }
                }
            }
            return
        }
        let relay = takeRelay()
        ensureConnection { proxy in
            proxy.disconnect {
                DispatchQueue.main.async {
                    // openconnect logs out through the relay on its way
                    // down: keep it until the engine has stopped, at
                    // most 6 s (as on disconnect, §23.7; F16).
                    self.whenOwnEngineStopped(timeout: relay == nil ? 0 : 6) {
                        relay?.stop()
                        self.retiringRelay?.stop()
                        self.retiringRelay = nil
                        finish()
                    }
                }
            }
        }
    }

    /// Main thread. Calls `done` once the Helper reports the own
    /// engine's manual stop as finished (terminal reason 1: openconnect
    /// has exited, after logging out through the relay), or after
    /// `timeout`. The pushed "disconnected" state comes at the START of
    /// the stop, so it cannot be the signal.
    private func whenOwnEngineStopped(timeout: TimeInterval, _ done: @escaping () -> Void) {
        let deadline = Date().addingTimeInterval(timeout)
        func poll() {
            guard Date() < deadline else { done(); return }
            fetchSessionInfo { info in
                if let (reason, _) = info, reason == 1 {
                    done()
                } else {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { poll() }
                }
            }
        }
        poll()
    }

    /// Connect with the stored profile + username + Keychain password.
    /// Returns false when credentials are incomplete; the caller shows
    /// the panel's no-credential state in that case.
    @discardableResult
    func connectWithStoredCredentials(manual: Bool = false) -> Bool {
        if AppRole.isSettings {
            guard hasCredentials else { return false }
            SettingsLink.shared.send("connect")
            return true
        }
        if manual { cancelProtectedLoginRetry() }
        onDemand.requestConnection(manual: manual) { [weak self] in
            _ = self?.startStoredConnection(allowLookup: manual, start: manual ? .manual : .automatic)
        }
        return hasCredentials
    }

    @discardableResult
    func startStoredConnection(allowLookup: Bool = false, start: ProtectedLoginStart = .automatic,
                               retry: Bool = false) -> Bool {
        // Include service checks and leave time inside the three-second budget to load PF.
        let deadline = DispatchTime.now() + .milliseconds(2500)
        guard !endingApp, !resettingNetwork else { return false }
        if AppRole.isSettings {
            guard hasCredentials else { return false }
            SettingsLink.shared.send("connect")
            return true
        }
        if protectedLoginRetryPending { return true }
        if let pending = pendingProtectedStart, loginIntentActive, protection.isSessionCurrent(pending) {
            return true
        }
        if !retry { cancelProtectedLoginRetry() }
        let profile = ProfileStore.loadProfile()
        guard hasCredentials, let username = ProfileStore.loadUsername() else { return false }
        clearOwnLoginError()
        let allowPreparation = allowLookup && (!loginIntentActive || retry) && state == .disconnected && !networkHeld && !gatewayTrustFailed
        splitWarning = nil
        loginIntentActive = true
        let native = usesCisco
        awaitingCiscoStart = native
        let session = protection.startSession(usesCisco: native)
        let server = CiscoProfiles.resolve(profile.server)
        let target = GatewayAddress(server)
        startObservationAttempt(withHelper: !native || protectsDrops, gateway: target?.host)
        guard protectsDrops else {
            resetGatewayPreparation()
            loginProtectionNotice = nil
            return continueStoredConnection(profile, username: username, server: server,
                                            addresses: nil, session: session)
        }
        guard HelperInstaller.installedHelperMatchesBundle else {
            resetGatewayPreparation()
            loginProtectionNotice = "请更新后台服务。网络拦截尚未确认，已停止登录。"
            return false
        }
        // The service uses the current static networks when it installs
        // the login firewall, before the relay and engine are ready.
        if !native { pushDirectDomains() }
        pendingProtectedStart = session
        loginProtectionNotice = "正在确认登录前的网络保护"
        let status = target.map { loginPreparation.status(for: $0) }
        var candidate = ""
        var rejected = false
        if status == .ready || status == .certificateRejected || !allowPreparation {
            let result = loginPreparation.takeResultForIntent(target)
            candidate = result.address ?? ""
            rejected = result.certificateRejected
        }
        if rejected { showGatewayRejection() }

        func current() -> Bool {
            pendingProtectedStart == session && loginIntentActive && !endingApp && !resettingNetwork
                && protection.isSessionCurrent(session) && usesCisco == native && protectsDrops
                && ProfileStore.loadProfile().server == profile.server
        }
        func protected(_ result: (Bool, [String], String)?, failure: LoginGatewayReadiness?) {
            guard current() else { return }
            pendingProtectedStart = nil
            resetGatewayPreparation()
            let servicePending = result == nil || result?.2 == ProtectedLoginNotice.requestExpired
            let networkPending = result?.2 == ProtectedLoginNotice.physicalNetworkUnavailable
            if networkPending { networkHeld = true }
            if (servicePending || networkPending) && !gatewayTrustFailed && failure != .certificateRejected,
               let delay = protectedLoginRetry.wait(forNetwork: networkPending, start: start) {
                loginProtectionNotice = networkPending ? ProtectedLoginNotice.waitingForPhysicalNetwork
                    : ProtectedLoginNotice.serviceSlowRetrying
                refreshHeld()
                scheduleProtectedLoginRetry(after: delay, session: session, server: profile.server, username: username,
                                            start: start, allowLookup: allowLookup)
                return
            }
            cancelProtectedLoginRetry()
            guard !servicePending, let (ok, peers, notice) = result else {
                loginProtectionNotice = ProtectedLoginNotice.serviceDidNotAnswer
                refreshHeld()
                return
            }
            guard ok else {
                loginProtectionNotice = notice
                if [ProtectedLoginNotice.noTrustedAddress, ProtectedLoginNotice.preparationTimedOut,
                    ProtectedLoginNotice.preparationUnavailable].contains(notice) {
                    networkHeld = true
                    switch failure {
                    case .certificateRejected:
                        showGatewayRejection()
                        rejectedLoginHeld = true
                    case .timedOut:
                        loginProtectionNotice = ProtectedLoginNotice.preparationTimedOut
                    case .unavailable:
                        loginProtectionNotice = "没有取得可用的 Cisco 服务器地址。网络已拦截，请恢复直连后重试。"
                    case .dnsFailed:
                        loginProtectionNotice = "无法解析 Cisco 服务器的名称。网络已拦截，请恢复直连后重试。"
                    case .networkUnknown:
                        loginProtectionNotice = ProtectedLoginNotice.preparationUnavailable
                    default: break
                    }
                }
                refreshHeld()
                return
            }
            networkHeld = true
            loginProtectionNotice = "网络已拦截，正在连接 Cisco"
            if !native {
                if !loginWatchRetrying { loginStepFailure = nil }
                RelayLog.write("login: network held, preparing the relay")
                watchLogin("held", ["retry": loginWatchRetrying])
            }
            loginWatchRetrying = false
            _ = continueStoredConnection(profile, username: username, server: server, addresses: peers, session: session)
        }

        typealias Opening = (ticket: UInt64, ok: Bool, peers: [String], notice: String)
        egressRPC({ proxy, done in
            proxy.requestProtectedLogin(server, cisco: native, candidate: candidate, rejected: rejected,
                                        allowPreparation: allowPreparation, deadline: deadline.uptimeNanoseconds) {
                done((ticket: $0, ok: $1, peers: $2, notice: $3))
            }
        }) { [weak self] (opening: Opening?) in
            guard let self, current() else { return }
            guard let opening else { protected(nil, failure: nil); return }
            guard opening.ticket != 0 else {
                protected((opening.ok, opening.peers, opening.notice), failure: rejected ? .certificateRejected : nil)
                return
            }
            var submitted = false
            func finish(_ readiness: LoginGatewayReadiness) {
                guard current(), !submitted else { return }
                submitted = true
                let prep = self.loginPreparation.takeResultForIntent(target)
                let failedTrust = prep.certificateRejected || readiness == .certificateRejected
                if failedTrust { self.showGatewayRejection() }
                let withinBudget = DispatchTime.now() < deadline
                let peer = withinBudget && !failedTrust && readiness == .candidate ? prep.address ?? "" : ""
                let failure: LoginGatewayReadiness
                if failedTrust { failure = .certificateRejected }
                else if !withinBudget { failure = .timedOut }
                else { failure = readiness }
                self.loginProtectionNotice = "正在确认登录前的网络拦截"
                self.egressRPC({ proxy, done in
                    proxy.finishProtectedLogin(opening.ticket, candidate: peer) { done(($0, $1, $2)) }
                }) { protected($0, failure: failure) }
            }
            guard DispatchTime.now() < deadline else { finish(.timedOut); return }
            self.loginProtectionNotice = ProtectedLoginNotice.preparingGateway
            DispatchQueue.main.asyncAfter(deadline: deadline) { finish(.timedOut) }
            self.prepareGatewayForConnection(deadline: deadline, expectedTarget: target,
                                             joinOnly: status == .preparing, completion: finish)
        }
        return true
    }

    func cancelProtectedLoginRetry() {
        protectedLoginRetryTimer?.cancel()
        protectedLoginRetryTimer = nil
        wakeProtectedLoginForNetwork = nil
        protectedLoginRetry.reset()
    }

    func protectedLoginPathChanged() {
        guard let wakeProtectedLoginForNetwork, PhysicalNetwork.current(preferring: "") != nil else { return }
        wakeProtectedLoginForNetwork()
    }

    private func scheduleProtectedLoginRetry(after delay: TimeInterval, session: UInt64, server: String, username: String,
                                             start: ProtectedLoginStart, allowLookup: Bool) {
        let fire = { [weak self] in
            guard let self else { return }
            self.protectedLoginRetryTimer?.cancel()
            self.protectedLoginRetryTimer = nil
            self.wakeProtectedLoginForNetwork = nil
            guard self.loginIntentActive, self.state == .disconnected, self.pendingProtectedStart == nil,
                  self.protection.isSessionCurrent(session), !self.endingApp, !self.resettingNetwork,
                  self.protectsDrops, !self.gatewayTrustFailed, self.onDemand.permitsConnection(),
                  ProfileStore.loadProfile().server == server, ProfileStore.loadUsername() == username else {
                self.cancelProtectedLoginRetry()
                return
            }
            let ready = !self.protectedLoginRetry.waitingForNetwork || PhysicalNetwork.current(preferring: "") != nil
            switch self.protectedLoginRetry.timerFired(physicalReady: ready) {
            case .ignore: break
            case .retry: _ = self.startStoredConnection(allowLookup: allowLookup, start: start, retry: true)
            case .wait(let delay):
                self.scheduleProtectedLoginRetry(after: delay, session: session, server: server, username: username,
                                                 start: start, allowLookup: allowLookup)
            }
        }
        let timer = DispatchWorkItem(block: fire)
        protectedLoginRetryTimer = timer
        if protectedLoginRetry.waitingForNetwork { wakeProtectedLoginForNetwork = fire }
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: timer)
    }

    private func continueStoredConnection(_ profile: Profile, username: String, server: String,
                                          addresses: [String]?, session: UInt64) -> Bool {
        guard protection.isSessionCurrent(session), onDemand.permitsConnection() else { return false }
        if let cisco {
            // The engine reads the password itself, once, when it logs in.
            // Allowlist first, so the kill switch's first load has it.
            updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
            awaitingCiscoStart = false
            cisco.connect()
            return true
        }
        preparingEngine = true
        let target = profile.server
        watchLogin("keychain_started")
        // A system keychain dialog can block this read; keep the panel and
        // control channel active, and recheck the existing session ticket.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let password = self?.storedPassword(server: target, username: username)
            DispatchQueue.main.async { [weak self] in
                guard let self, self.protection.isSessionCurrent(session), self.onDemand.permitsConnection() else { return }
                self.watchLogin("keychain_finished")
                guard let password else {
                    self.preparingEngine = false
                    self.loginStepFailed("未能读取钥匙串中的登录密码", kind: .credentialUnavailable)
                    return
                }
                self.startOwnConnection(profile, username: username, password: password,
                                        server: server, addresses: addresses, session: session)
            }
        }
        return true
    }

    private func startOwnConnection(_ profile: Profile, username: String, password: String,
                                    server: String, addresses: [String]?, session: UInt64) {
        // Keychain stays keyed by the entry name the user typed; only
        // the Helper gets the resolved address (DESIGN.md §20.6).
        prepareRelay(server: server, authorisedAddresses: addresses) { [weak self] error in
            guard let self, self.protection.isSessionCurrent(session) else { return }
            if let error {
                self.lastError = error
                self.detail = error
                self.loginStepFailed(error, kind: .relayUnavailable)
                return
            }
            RelayLog.write("login: relay ready")
            Observability.record(.relayReady)
            self.watchLogin("progress")
            // The split's list and 断线保护 go first; XPC keeps the
            // order (§26.5, §26.19).
            if !self.usesCisco {
                self.pushDirectDomains()
                self.pushDropProtection()
                // The LAN too: an engine that starts under a held set
                // takes it over at once and must pass the LAN (§30.1).
                self.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
            }
            let begin = {
                guard self.protection.isSessionCurrent(session) else { return }
                RelayLog.write("login: asking the service to start the engine")
                self.watchLogin("progress")
                self.connect(server: server, group: profile.group,
                             username: username, password: password, session: session, onAccepted: {
                    // The connect reply means the engine exists and can take the LAN list.
                    HelperClient.shared.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
                    RelayLog.write("login: the service took the connect")
                    self.watchLogin("progress")
                }, onRefused: {
                    self.loginStepFailed("后台服务没有接受连接请求", kind: .serviceUnavailable)
                })
            }
            let settings = ProfileStore.loadAppSettings()
            let egress = settings.egressProtection ?? EgressProtection()
            if egress.isActive && settings.isDropProtectionOn && !self.usesCisco {
                let generation = self.relayGeneration
                self.sendEgress(egress) { ok in
                    guard self.relayGeneration == generation, !self.usesCisco else { return }
                    if ok { begin() }
                    else {
                        self.lastError = "后台服务未接受出口保护设置。请更新后台服务后再连接。"
                        self.detail = self.lastError ?? ""
                        self.loginStepFailed("后台服务没有及时接受出口保护设置", kind: .serviceUnavailable)
                    }
                }
            } else if !self.usesCisco, settings.isDropProtectionOn, settings.egressProtection != nil {
                self.sendEgress(egress) { _ in }
                begin()
            } else {
                begin()
            }
        }
    }

    /// nil permits system bootstrap only after a fresh unheld reply; empty
    /// results keep the gateway-memory-only path under protection/unknown state.
    private func resolveGatewayIPv4(_ host: String, completion: @escaping ([String]?) -> Void) {
        if let raw = ac_gateway_literal(host) {
            let address = String(cString: raw)
            ac_string_free(raw)
            completion([address])
            return
        }
        let finish: ([String]) -> Void = { [weak self] addresses in
            guard addresses.isEmpty else { completion(addresses); return }
            guard let self else { completion([]); return }
            self.fetchNetworkHeld { held in
                completion(ac_gateway_system_bootstrap(held.map { $0 ? 1 : 0 } ?? -1) ? nil : [])
            }
        }
        guard HelperInstaller.installedHelperMatchesBundle else { finish([]); return }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; finish([]) }
            }
            proxy.resolveGatewayIPv4(host) { addresses in
                DispatchQueue.main.async {
                    if !finished { finished = true; finish(addresses) }
                }
            }
        }
    }

    /// Own connection (DESIGN.md §二十三): start a certificate relay
    /// for `server` with the chosen keychain certificate and tell the
    /// Helper to go through it; with no certificate in use, tell it to
    /// go straight to the gateway. Completion on main: nil = ready to
    /// connect, else what to show the user.
    private func prepareRelay(server: String, authorisedAddresses: [String]? = nil, completion: @escaping (String?) -> Void) {
        takeRelay(clearTrustNotice: false)?.stop()
        retiringRelay?.stop()
        retiringRelay = nil
        let generation = relayGeneration
        let choice = ProfileStore.loadAppSettings().clientCertificate
        // A disconnect during the preparation wins: nothing to report.
        let finish: (String?) -> Void = { error in
            DispatchQueue.main.async {
                guard generation == self.relayGeneration else { return }
                completion(error)
            }
        }
        DispatchQueue.global(qos: .userInitiated).async {
            // One VPN at a time: Cisco's filter would block this tunnel.
            if CiscoEngine.isAvailable,
               CiscoEngine.parseState(CiscoEngine.run(["state"], timeout: 8).output) == "Connected" {
                _ = CiscoEngine.run(["disconnect"], timeout: 20)
            }
            let identity = choice == "none" ? nil : CertificateRelay.selectedIdentity(digest: choice)
            guard let identity else {
                if choice != nil, choice != "none" {
                    finish("找不到设置里选的证书，请重新选择")
                    return
                }
                DispatchQueue.main.async {
                    guard self.relayGeneration == generation else { return }
                    if self.gatewayTrustFailed { self.revalidatedRelayPin = "" }
                    self.sendPrepareRelay(gatewayIp: "", serverPin: "") { _ in finish(nil) }
                }
                return
            }
            guard let address = GatewayAddress(server) else { finish("服务器地址无效"); return }
            // The automatic choice follows renewals while connected (§45);
            // a manual one stays the user's choice.
            let relay = CertificateRelay(host: address.host, port: address.port,
                                         identity: identity.identity, expires: identity.expires,
                                         renewal: choice == nil ? { CertificateRelay.loginCandidates().first } : nil)
            let attempt = Observability.attempt
            relay.onGatewayNetworkFailure = { [weak self] detail in
                if Observability.relayFailure(attempt: attempt, detail: detail) {
                    DispatchQueue.main.async { self?.noteObservation(.gatewayUnreachable, detail: detail, attempt: attempt) }
                }
            }
            let memory = GatewayMemory.load(address.host)
            let avoid = DispatchQueue.main.sync { () -> String? in
                defer { self.gatewayToAvoid = nil }
                return self.gatewayToAvoid
            }
            DispatchQueue.main.async {
                guard generation == self.relayGeneration else { return }
                let prepare: ([String]?) -> Void = { addresses in
                    DispatchQueue.global(qos: .userInitiated).async {
                        let prepared: CertificateRelay.Prepared
                        do {
                            prepared = try relay.prepare(prefer: memory.last, avoid: avoid, known: authorisedAddresses ?? memory.addresses, resolved: addresses)
                        } catch {
                            finish(error.localizedDescription)
                            return
                        }
                        GatewayMemory.save(address.host, last: prepared.gatewayIp,
                                           addresses: prepared.addresses.isEmpty ? memory.addresses : prepared.addresses)
                        relay.onDatagramFlow = { [weak self] flow in
                            DispatchQueue.main.async {
                                guard let self, generation == self.relayGeneration, !self.gatewayTrustFailed else { return }
                                self.egressRPC({ $0.noteRelayDatagram(prepared.serverPin, flow: flow, withReply: $1) }) { _ in }
                            }
                        }
                        relay.onGatewayTrustChanged = { [weak self] trusted in
                            DispatchQueue.main.async {
                                self?.observeRelayTrust(trusted, pin: prepared.serverPin, generation: generation)
                            }
                        }
                        relay.onGatewayUnreachable = { [weak self] silent in
                            DispatchQueue.main.async { self?.gatewayUnreachable(silent, host: address.host, generation: generation) }
                        }
                        DispatchQueue.main.async {
                            guard generation == self.relayGeneration else { return }
                            self.sendPrepareRelay(gatewayIp: prepared.gatewayIp,
                                                  serverPin: prepared.serverPin) { pem in
                                guard generation == self.relayGeneration else { return }
                                guard let pem, let der = Self.certificateDER(pem: pem) else {
                                    finish("后台服务需要更新：在菜单栏面板里点「更新」")
                                    return
                                }
                                self.relay = relay
                                relay.start(clientCertificate: der) { error in
                                    DispatchQueue.main.async {
                                        guard generation == self.relayGeneration else {
                                            relay.stop()
                                            return
                                        }
                                        if let error {
                                            self.relay = nil
                                            relay.stop()
                                            completion(error.localizedDescription)
                                            return
                                        }
                                        completion(nil)
                                    }
                                }
                            }
                        }
                    }
                }
                if let authorisedAddresses { prepare(authorisedAddresses) }
                else { self.resolveGatewayIPv4(address.host, completion: prepare) }
            }
        }
    }

    func showGatewayRejection() {
        guard !gatewayTrustFailed else { return }
        gatewayTrustFailed = true
        Observability.record(.certificateRejected)
        Notifier.shared.notifyGatewayCertificateFailure()
    }

    func updateCiscoTrust(rejected: Bool, state: State) {
        if rejected {
            showGatewayRejection()
            loginProtectionNotice = nil
        } else if state == .connected && gatewayTrustFailed && !awaitingCiscoStart {
            // Cisco sends this clean state only after confirming the current native session.
            gatewayTrustFailed = false
            rejectedLoginHeld = false
        }
    }

    private func observeRelayTrust(_ trusted: Bool, pin: String, generation: Int) {
        guard generation == relayGeneration, !usesCisco else { return }
        if trusted {
            guard gatewayTrustFailed else { return }
            revalidatedRelayPin = pin
            confirmRelayRecovery()
            return
        }
        relayIncident &+= 1
        let incident = relayIncident
        revalidatedRelayPin = nil
        pendingRecovery = nil
        showGatewayRejection()
        rejectedLoginHeld = false
        loginProtectionNotice = nil
        egressRPC({ $0.recordGatewayRejection(pin, incident: incident, withReply: $1) }) { held in
            guard generation == self.relayGeneration, self.relayIncident == incident, self.gatewayTrustFailed else { return }
            self.rejectedLoginHeld = held == true && self.protectsDrops
            self.confirmRelayRecovery()
        }
    }

    func confirmRelayRecovery() {
        let incident = relayIncident
        guard state == .connected, gatewayTrustFailed, !usesCisco,
              let pin = revalidatedRelayPin, pendingRecovery != incident else { return }
        let generation = relayGeneration
        pendingRecovery = incident
        egressRPC({ $0.hasVerifiedRelayTunnel(pin, incident: incident, withReply: $1) }) { verified in
            guard generation == self.relayGeneration, incident == self.relayIncident else { return }
            self.pendingRecovery = nil
            guard verified == true, self.state == .connected, self.revalidatedRelayPin == pin else { return }
            self.gatewayTrustFailed = false
            self.rejectedLoginHeld = false
            self.revalidatedRelayPin = nil
            self.connectedSince = Date()
            if !self.sessionProven {
                self.sessionProven = true
                self.startConnectionCheck()
            }
        }
    }

    /// The relay's gateway address went silent (§30.6): reconnect through
    /// another address of the same gateway, if it has one. The handover
    /// keeps the network closed and the session's cookie (§30.1).
    private func gatewayUnreachable(_ silent: String, host: String, generation: Int) {
        guard generation == relayGeneration, !usesCisco, switchIsOn else { return }
        let others = GatewayMemory.load(host).addresses.filter { $0 != silent }
        guard !others.isEmpty else { return }
        RelayLog.write("gateway address silent three times in a row: switching to another address of the gateway")
        gatewayToAvoid = silent
        GatewayMemory.save(host, last: others[0], addresses: GatewayMemory.load(host).addresses)
        _ = connectWithStoredCredentials()
    }

    /// prepareRelay over XPC; nil = no reply in 3 s (an older Helper)
    /// or an invalid request.
    private func sendPrepareRelay(gatewayIp: String, serverPin: String,
                                  completion: @escaping (String?) -> Void) {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.prepareRelay(gatewayIp: gatewayIp, serverPin: serverPin) { pem in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion(pem.isEmpty ? nil : pem) }
                }
            }
        }
    }

    static func certificateDER(pem: String) -> Data? {
        let body = pem.components(separatedBy: "\n")
            .filter { !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: body)
    }

    /// §25.5: only a newly launched App may replace a relay lost with
    /// its predecessor. A stop can leave an active status until cleanup.
    func resumeOwnSessionIfOrphaned(stateCode: Int) {
        guard stateCode != State.disconnected.rawValue,
              relay == nil, retiringRelay == nil,
              ProfileStore.loadAppSettings().clientCertificate != "none",
              protection.claimOrphanedOwnSession()
        else { return }
        _ = connectWithStoredCredentials()
    }

    func refreshHeld() {
        guard state == .disconnected else { return }
        updateNetworkHeld(for: .disconnected)
    }

    private var mayPrepareLoginGateway: Bool {
        protectsDrops && !AppRole.isSettings && !endingApp && !resettingNetwork && !loginIntentActive
            && state == .disconnected && !networkHeld && !gatewayTrustFailed && loginProtectionNotice == nil
    }

    func resetGatewayPreparation(cancelTransport: Bool = true) {
        loginPreparationRequest &+= 1
        loginPreparationForConnection = nil
        if cancelTransport { loginPreparation.cancel() }
        loginPreparationTarget = nil
        loginPreparationProfileName = nil
        if loginGatewayReadiness != .idle { loginGatewayReadiness = .idle }
    }

    func expireGatewayPreparation() {
        guard loginGatewayReadiness == .candidate, let target = loginPreparationTarget,
              loginPreparation.status(for: target) != .ready else { return }
        loginGatewayReadiness = .idle
    }

    /// Called by the shared connection entry after it has checked the cache,
    /// confirmed direct networking, and fixed the absolute protection deadline.
    func prepareGatewayForConnection(deadline: DispatchTime, expectedTarget: GatewayAddress? = nil, joinOnly: Bool = false,
                                     completion: @escaping (LoginGatewayReadiness) -> Void) {
        guard loginPreparationForConnection == nil, !endingApp, !resettingNetwork else { return }
        guard loginIntentActive, state == .disconnected, protectsDrops, !networkHeld else {
            completion(.networkUnknown)
            return
        }
        guard DispatchTime.now() < deadline else {
            resetGatewayPreparation()
            completion(.timedOut)
            return
        }
        let name = ProfileStore.loadProfile().server
        guard let target = GatewayAddress(CiscoProfiles.resolve(name)) else {
            completion(.unavailable)
            return
        }
        guard expectedTarget == nil || target == expectedTarget else {
            completion(.networkUnknown)
            return
        }
        if loginPreparationProfileName != name || loginPreparationTarget != target {
            resetGatewayPreparation()
        }
        let native = usesCisco
        loginPreparationRequest &+= 1
        let request = loginPreparationRequest
        loginPreparationForConnection = request
        loginPreparationTarget = target
        loginPreparationProfileName = name
        let finish = { [weak self] in
            guard let self, self.loginPreparationForConnection == request,
                  self.loginIntentActive, self.usesCisco == native,
                  ProfileStore.loadProfile().server == name else { return }
            self.loginPreparationForConnection = nil
            let result: LoginGatewayReadiness
            if DispatchTime.now() >= deadline {
                result = .timedOut
            } else if self.networkHeld {
                result = .networkUnknown
            } else {
                result = LoginGatewayReadiness(preparation: self.loginPreparation.status(for: target))
            }
            self.loginGatewayReadiness = result
            completion(result)
        }
        loginPreparation.confirmDirect()
        let status = loginPreparation.prepareWhileDirect(target, ipv4Only: !native, deadline: deadline,
                                                        joinOnly: joinOnly, completion: finish)
        if status == .preparing { loginGatewayReadiness = .preparing }
        else { finish() }
    }

    func prepareGatewayWhileDirect(retry: Bool = false) {
        guard mayPrepareLoginGateway else { return }
        let name = ProfileStore.loadProfile().server
        let server = CiscoProfiles.resolve(name)
        guard let target = GatewayAddress(server) else {
            resetGatewayPreparation()
            loginGatewayReadiness = .unavailable
            return
        }
        if let previous = loginPreparationProfileName, previous != name || loginPreparationTarget != target {
            resetGatewayPreparation()
        }
        guard !loginGatewayReadiness.isBusy else { return }
        let native = usesCisco
        loginPreparationRequest &+= 1
        let request = loginPreparationRequest
        loginPreparationTarget = target
        loginPreparationProfileName = name
        loginGatewayReadiness = .checking
        fetchTrustedLoginGateway(server, cisco: native) { [weak self] cached in
            guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
            let candidate = self.loginPreparation.status(for: target)
            if let readiness = LoginGatewayReadiness.afterCacheCheck(cached, candidate: candidate) {
                self.loginGatewayReadiness = readiness
            } else if !retry && [.unavailable, .certificateRejected, .dnsFailed, .timedOut].contains(candidate) {
                self.loginGatewayReadiness = LoginGatewayReadiness(preparation: candidate)
            } else {
                self.prepareUncachedGateway(target, request: request, name: name, native: native)
            }
        }
    }

    private func isGatewayPreparationCurrent(_ request: UInt64, name: String, native: Bool) -> Bool {
        request == loginPreparationRequest && mayPrepareLoginGateway && usesCisco == native
            && ProfileStore.loadProfile().server == name
    }

    private func prepareUncachedGateway(_ target: GatewayAddress, request: UInt64, name: String, native: Bool) {
        fetchNetworkHeld { [weak self] held in
            guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
            guard held == false else {
                if held == true { self.networkHeld = true }
                self.loginGatewayReadiness = .networkUnknown
                return
            }
            DispatchQueue.global(qos: .utility).async { [weak self] in
                let direct = ac_login_direct_route()
                DispatchQueue.main.async {
                    guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
                    guard direct else {
                        self.loginGatewayReadiness = .networkUnknown
                        return
                    }
                    self.loginPreparation.confirmDirect()
                    let status = self.loginPreparation.prepareWhileDirect(target, ipv4Only: !native) { [weak self] in
                        guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
                        self.loginGatewayReadiness = LoginGatewayReadiness(preparation: self.loginPreparation.status(for: target))
                    }
                    self.loginGatewayReadiness = LoginGatewayReadiness(preparation: status)
                }
            }
        }
    }

    /// The approval bubble's 「现在重新发起」: the next login attempt now
    /// instead of after the backoff. Either engine ignores it unless a
    /// retry is waiting, so it never starts a second login.
    func retryLoginNow(completion: @escaping (Bool) -> Void = { _ in }) {
        if let cisco {
            cisco.retryNow()
            completion(true)
            return
        }
        guard HelperInstaller.installedHelperMatchesBundle else {
            completion(false)
            return
        }
        var pending = true
        func finish(_ taken: Bool) {
            guard pending else { return }
            pending = false
            completion(taken)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(false) }
        ensureConnection { proxy in
            proxy.retryLoginNow { taken in DispatchQueue.main.async { finish(taken) } }
        }
    }

    /// Read-only panel query. An unavailable or outdated service gives an unknown result.
    func fetchTrustedLoginGateway(_ server: String, cisco: Bool, completion: @escaping (Bool?) -> Void) {
        egressRPC({ $0.getLoginGatewayReadiness(server, cisco: cisco, withReply: $1) }) { state in
            switch state {
            case 1: completion(true)
            case 0: completion(false)
            default: completion(nil)
            }
        }
    }

    func scheduleRestartRecovery(wasActive: Bool, attempt: Int = 0) {
        if attempt == 0 {
            restartRecoveryGeneration += 1
            awaitingRestartRecovery = wasActive
        }
        let generation = restartRecoveryGeneration
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self, generation == self.restartRecoveryGeneration, !self.resettingNetwork else { return }
            if attempt > 0, !self.awaitingRestartRecovery { return }
            self.recoverAfterInterruption(wasActive: wasActive)
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                guard let self, generation == self.restartRecoveryGeneration,
                      self.awaitingRestartRecovery else { return }
                if attempt < 5 {
                    self.scheduleRestartRecovery(wasActive: wasActive, attempt: attempt + 1)
                } else {
                    // Never answered: stop waiting; the panel shows the
                    // service as not running and the restore button.
                    self.awaitingRestartRecovery = false
                }
            }
        }
    }

    private func recoverAfterInterruption(wasActive: Bool) {
        ensureConnection { proxy in
            proxy.getStatus { [weak self] stateCode, detail in
                DispatchQueue.main.async {
                    guard let self else { return }
                    guard !self.resettingNetwork else { return }
                    self.onDemand.serviceRecovered { [weak self] in
                        guard let self else { return }
                        let awaited = self.awaitingRestartRecovery
                        self.awaitingRestartRecovery = false
                        self.markHelperReachable()
                        // A restarted service starts empty: what should run
                        // (rules, proxies, exit protection) comes from here
                        // again, whatever happens next (§94.3).
                        self.pushDirectDomains()
                        if let cisco = self.cisco {
                            // The tunnel is Cisco's and survived; only the
                            // restarted Helper's kill switch needs re-arming.
                            cisco.rearm()
                            return
                        }
                        if wasActive, awaited, stateCode == State.disconnected.rawValue {
                            // The service restarted under a live session (an
                            // update, a crash): a drop being recovered, not
                            // the end of one. Applied as "disconnected" it
                            // closed the episode at once as 断了 2 秒，停止重试
                            // while the App was already connecting again
                            // (user report, DESIGN.md §27.5).
                            self.applyState(
                                stateCode: State.reconnecting.rawValue,
                                detail: "后台服务重启了，正在重新连接…")
                            _ = self.connectWithStoredCredentials()
                        } else {
                            self.applyState(stateCode: stateCode, detail: detail)
                        }
                    }
                }
            }
        }
    }
}

/// The gateway addresses seen for a server name, and the one the last
/// session used (§30.6): kept on this Mac only (UserDefaults), so a
/// reconnect keeps its address while it works and still has the others
/// when DNS is unreachable during a drop.
enum GatewayMemory {
    private static let key = "AlwaysConnectGatewayAddresses"

    static func load(_ host: String) -> (last: String?, addresses: [String]) {
        let all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        let list = all[host] ?? []
        // First entry: the last used one; then every known address.
        return (list.first, Array(list.dropFirst()))
    }

    static func save(_ host: String, last: String, addresses: [String]) {
        var all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        all[host] = [last] + addresses.filter(isValidIPv4Address)
        UserDefaults.standard.set(all, forKey: key)
    }
}

@_silgen_name("ac_gateway_system_bootstrap")
private func ac_gateway_system_bootstrap(_ held: Int32) -> Bool
@_silgen_name("ac_gateway_literal")
private func ac_gateway_literal(_ host: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?


@_silgen_name("ac_login_direct_route") private func ac_login_direct_route() -> Bool
