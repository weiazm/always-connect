import CryptoKit
import Foundation

extension HelperClient {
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
                let token = action["token"] as? UInt64 ?? 0
                let seconds = action["seconds"] as? Double ?? 15
                DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [weak self] in
                    guard let self else { return }
                    let current = self.loginWatch.state["token"] as? UInt64 == token
                    self.watchLogin("due", ["token": token, "waiting": self.loginAwaitsEngine])
                    if current { self.continueLogin(after: .late) }  // It may just have stopped watching.
                }
            case "retry":
                RelayLog.write("login: the engine did not start, starting the login again (\(action["attempt"] ?? 1))")
                // The hold stays: a fresh start, never a direct-network gap.
                loginWatchRetrying = true
                pendingProtectedStart = nil
                if !startStoredConnection(allowLookup: loginAllowsLookup) { stopLogin(loginStepFailure) }
            case "give_up":
                loginWatchRetrying = false
                if continueLogin(after: .failed, facts: loginFacts(retryable: true)) { return }
                RelayLog.write("login: the engine did not start after fresh starts, stopped")
                loginProtectionNotice = "没能开始登录" + (loginStepFailure.map { "：" + $0 } ?? "：后台服务没有启动 Cisco")
                    + "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」，或关掉开关再打开重试"
                stopLogin(nil)
            default: break
            }
        }
    }

    /// The gateway asked for the second step, so its certificate was right.
    func noteLoginReachedGateway(_ state: State, detail: String) {
        if state == .awaitingApproval || detail == ApprovalPromptTracker.challengeDetail { reachedGateway.confirm() }
    }

    /// A login with the network closed for it, still waiting for the engine.
    private var loginAwaitsEngine: Bool {
        (state == .disconnected || sessionLostWithService || engineCutOff) && loginIntentActive && !loginSettled && networkHeld && pendingProtectedStart == nil
            && !protectedLoginRetryPending && !endingApp && !resettingNetwork && !gatewayTrustFailed
    }

    func loginStepFailed(_ reason: String, kind: Observability.Detail) {
        preparingEngine = false
        loginStepFailure = reason
        RelayLog.write("login: step failed: " + reason)
        Observability.record(.loginPreparationFailed, kind)
        // Retried later, stopped with this reason, or left to the login watch,
        // which starts a first login afresh twice (§69.18).
        let facts = loginFacts(retryable: kind != .credentialUnavailable)
        if !continueLogin(after: .failed, facts: facts, failure: reason), !loginSettled { watchLogin("failed") }
    }

    /// Protection is off and the session was up before: keep trying (§173).
    func retryLoginLater() {
        guard let username = ProfileStore.loadUsername(),
              let delay = protectedLoginRetry.wait(for: .service, start: .automatic) else { stopLogin(loginStepFailure); return }
        watchLogin("stopped")
        let session = sessions.start()
        loginSession = session
        scheduleProtectedLoginRetry(after: delay, session: session, server: ProfileStore.loadProfile().server,
                                    username: username, start: .automatic, allowLookup: false, requireDropProtection: false)
    }

    /// F-09: apply saved password, Group, username or certificate changes to
    /// an active connection without disconnecting the user. Clicking Save when
    /// nothing actually changed does nothing (zero reconnect).
    func applyCredentialsToRunningSession(certificateChanged: Bool) {
        guard !AppRole.isSettings, !endingApp, !resettingNetwork,
              state != .disconnected, loginIntentActive, !sessionLostWithService, onDemand.permitsConnection() else { return }
        let profile = ProfileStore.loadProfile()
        guard hasCredentials, let username = ProfileStore.loadUsername() else { return }
        let resolvedServer = CiscoProfiles.resolve(profile.server)
        let effectiveServer = (activeConnectionProfileServer == profile.server ? activeConnectionServer : nil) ?? resolvedServer
        let targetProfileServer = profile.server
        let currentRelay = relay
        let currentRelayDigest = currentRelay?.activeCertificateDigest
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let choice = ProfileStore.loadAppSettings().clientCertificate
            var chosenDigest: String?
            if certificateChanged, choice != "none" {
                let candidate = CertificateRelay.selectedIdentity(digest: choice)
                guard let candidate else {
                    DispatchQueue.main.async {
                        if choice != nil {
                            self.lastError = "找不到设置里选的证书，保留当前连接"
                        }
                    }
                    return
                }
                chosenDigest = candidate.digest
            }
            let password = self.storedPassword(server: targetProfileServer, username: username)
            let passwordDigest = password.map(Self.credentialDigest)
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.endingApp, !self.resettingNetwork,
                      self.state != .disconnected, self.loginIntentActive, self.onDemand.permitsConnection(),
                      ProfileStore.loadProfile().server == targetProfileServer else { return }
                // The relay may have gone while the password was read.
                guard self.sessionTakesCredentials else { self.continueLogin(after: .accountSaved); return }
                guard let password, let passwordDigest else {
                    self.lastError = "未能读取钥匙串中的登录密码，保留当前连接"
                    self.keychainRefused = true
                    return
                }
                // Another server saved along with it: its gateway, relay and login
                // firewall are others, too. That is a switch.
                if let connected = self.activeConnectionProfileServer, connected != targetProfileServer {
                    self.restartSession(at: targetProfileServer)
                    return
                }
                let nextCredentials = AppliedCredentials(
                    server: effectiveServer,
                    group: profile.group,
                    username: username,
                    passwordDigest: passwordDigest)
                let credentialsDiffer = self.activeConnectionCredentials != nextCredentials
                // Without a relay only when none is wanted: otherwise one is looked for first.
                let needsNewRelay = choice == "none" ? self.relay != nil
                    : self.relay == nil || (certificateChanged && chosenDigest != currentRelayDigest)
                guard credentialsDiffer || needsNewRelay else { return }
                let session = self.sessions.start()
                self.loginSession = session
                if needsNewRelay {
                    self.preparingEngine = true
                    var peers: [String]?
                    if let endpoint = self.relay?.gatewayEndpoint, let ip = endpoint.split(separator: ":").first {
                        peers = [String(ip)]
                    } else if let host = GatewayAddress(effectiveServer)?.host {
                        let remembered = GatewayMemory.load(host).addresses
                        if !remembered.isEmpty { peers = remembered }
                    }
                    self.startOwnConnection(profile, username: username, password: password,
                                            server: effectiveServer, addresses: peers, session: session)
                } else {
                    self.activeConnectionServer = effectiveServer
                    self.activeConnectionProfileServer = targetProfileServer
                    self.activeConnectionCredentials = nextCredentials
                    RelayLog.write("login: applying updated credentials to running session")
                    self.connect(server: effectiveServer, group: profile.group,
                                 username: username, password: password, session: session)
                }
            }
        }
    }

    static func credentialDigest(_ secret: String) -> String {
        SHA256.hash(data: Data(secret.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func connect(server: String, group: String, username: String, password: String, session: UInt64,
                         onAccepted: (() -> Void)? = nil, onRefused: (() -> Void)? = nil) {
        // Behind the restore dialog nothing new is started: the restore would not end it.
        guard onDemand.permitsConnection(), !resettingNetwork, sessions.isCurrent(session) else { lateLogin(session); return }
        activeConnectionCredentials = AppliedCredentials(
            server: server, group: group, username: username,
            passwordDigest: Self.credentialDigest(password))
        autoStopNotice = nil
        let before = engineRelay, used = relay
        engineRelay = used
        engineRequest = .asked(session)
        // Longer than a busy service ever took: giving up on a login that did
        // start would begin a second one, and ask on the phone again.
        ask(within: 12, late: { [weak self] in self?.readStateAgain() }, {
            $0.connect(server: server, group: group, username: username, password: password, withReply: $1)
        }) { [weak self] accepted in
            if self?.engineRequest == .asked(session) { self?.engineRequest = .none }  // Its own, whatever began since.
            // Refused: still the one before, unless another connect came after. No answer: it may still take it.
            if accepted == false, let self, self.engineRelay === used { self.engineRelay = before }
            guard self?.sessions.isCurrent(session) == true else { self?.lateLogin(session); return }
            if accepted == true {
                // The next state is its engine's; one already shown needs no waiting for.
                if self?.state == .disconnected || self?.sessionLostWithService == true { self?.engineRequest = .taken }
                else { self?.preparingEngine = false }
                onAccepted?()
                return
            }
            self?.lastError = "后台服务没有接受连接请求"
            if accepted == nil { self?.lastError = "后台服务没有回应连接请求" }
            onRefused?()
        }
    }

    func disconnectByUser() {
        cancelProtectedLoginRetry()
        dropLoginIntent()  // Also while an on-demand disconnect still runs.
        sessions.invalidate(.manualStop)
        onDemand.userStop()
    }

    /// `completion`: true once the service has let go of the network, false
    /// when it did not answer. Then the panel offers the forced restore (F9)
    /// and whatever waited for the disconnect goes on.
    func disconnect(
        cancelsRestart: Bool = true,
        keepsLogin: Bool = false,
        completion: ((Bool) -> Void)? = nil,
        onLocalStopped: (() -> Void)? = nil,
        isCurrent: @escaping () -> Bool = { true }
    ) {
        if cancelsRestart { restartSessionGeneration &+= 1; sessionRestarting = false }
        let managed = onLocalStopped != nil
        let keepRelayForLogout = showsConnected
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        pendingProtectedStart = nil
        preparingEngine = false
        // An on-demand rule or another start ends the session, not the wish.
        if managed || keepsLogin {
            loginSettled = false
            forgetLoginProgress()
        } else {
            dropLoginIntent()
        }
        resetGatewayPreparation()
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        loginProtectionNotice = nil
        clearLoginChallenge()
        sessions.invalidate(.disconnect)
        dropTracker.noteUserStop()
        let relay = takeRelay()
        if !managed {
            awaitingRestartRecovery = false
            stopAsked = keepsLogin ? nil : serviceMark
        }
        activeConnectionServer = nil
        activeConnectionProfileServer = nil
        activeConnectionCredentials = nil
        if keepRelayForLogout {
            // Ours to end from here on, whatever becomes of the request.
            retire(relay, within: managed ? Self.logoutGrace : Self.servicePatience + Self.logoutGrace)
        } else {
            relay?.stop()
        }
        ask(within: Self.servicePatience, late: { [weak self] in
            self?.stopAsked = nil
            self?.readStateAgain()
        }, { proxy, done in proxy.disconnect { done(true) } }) { [weak self] (answer: Bool?) in
            guard isCurrent() else { return }
            if !managed {
                self?.helperUnresponsive = answer == nil
                if answer != nil { self?.stopAsked = nil }
            }
            // The service has begun to stop: the usual grace from now.
            if answer != nil, !managed, let relay, self?.retiringRelay === relay { self?.retire(relay) }
            // An engine-less restore (held network, no session)
            // pushes nothing; re-read state and the held flag.
            self?.refreshStatus()
            completion?(answer != nil)
        }
        onLocalStopped?()
    }

    /// A disconnect the service has not answered by then stays unanswered
    /// (F9); openconnect logs out through the relay within the grace (§23.7).
    private static let servicePatience: TimeInterval = 5, logoutGrace: TimeInterval = 6

    private func retire(_ relay: CertificateRelay?, within grace: TimeInterval = logoutGrace) {
        guard let relay else { return }
        if retiringRelay !== relay { retiringRelay?.stop() }
        retiringRelay = relay
        DispatchQueue.main.asyncAfter(deadline: .now() + grace) { [weak self] in
            guard let self, self.retiringRelay === relay else { return }
            relay.stop()
            self.retiringRelay = nil
        }
    }

    /// Detaches the current relay (and cancels one being prepared); the
    /// caller stops it once the Helper has let go of the tunnel.
    func takeRelay(clearTrustNotice: Bool = true) -> CertificateRelay? {
        relayGeneration += 1
        relayIncident = 0
        revalidatedRelayPin = nil
        pendingRecovery = nil
        setAwaitingCertificatePermission(false)
        if clearTrustNotice { gatewayTrustFailed = false }
        rejectedLoginHeld = false
        let current = relay
        relay = nil
        return current
    }

    /// Quit = VPN off and the plain direct network (DESIGN.md §21.5):
    /// release the network through the Helper FIRST and always — not
    /// only when the cached state says something is up: that cache can
    /// lag (disconnect then quit at once), and a hold left behind would
    /// end up with the gate's grace period instead (§25.4, F10). Then
    /// wind down what the App runs, and drop our XPC connection so the
    /// Helper, with nothing left to do, exits on its own.
    /// `completion`: true when the network was released (or was never held),
    /// false when the service did not answer while the network was still held
    /// (DESIGN §140.1: the caller offers forced recovery before quitting).
    func shutdownForQuit(completion: @escaping (Bool) -> Void) {
        let wasHolding = networkHeld || rejectedLoginHeld || (switchIsOn && protectsDrops)
        endingApp = true
        dropLoginIntent()
        cancelServiceSync()
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        // Quit = nothing of ours keeps running, the proxies included (§69.20).
        stopProxyOnly()
        sessions.invalidate(.manualStop)
        resetGatewayPreparation()
        if let record = dropTracker.finishForQuit() {
            appendDrop(record)
        }
        let finish = { [weak self] (released: Bool) in
            if released {
                self?.connection?.invalidate()
                self?.connection = nil
            }
            completion(released)
        }
        pfWarning = nil
        pfConfirmed = true
        oldStateNotice = nil
        let relay = takeRelay()
        ask(within: Self.servicePatience, { proxy, done in proxy.disconnect { done(true) } }) { (answer: Bool?) in
            if answer == nil && wasHolding {
                relay?.stop()
                self.retiringRelay?.stop()
                self.retiringRelay = nil
                self.endingApp = false
                self.helperUnresponsive = true
                self.networkHeld = true
                finish(false)
                return
            }
            // openconnect logs out through the relay on its way down: keep
            // it until the engine has stopped, at most 6 s (as on
            // disconnect, §23.7; F16). A silent service is not waited for.
            self.whenOwnEngineStopped(timeout: relay == nil || answer == nil ? 0 : Self.logoutGrace) {
                relay?.stop()
                self.retiringRelay?.stop()
                self.retiringRelay = nil
                finish(true)
            }
        }
    }

    /// Main thread. Calls `done` once the Helper reports the own
    /// engine's manual stop as finished (terminal reason 1: openconnect
    /// has exited, after logging out through the relay), or after
    /// `timeout`. The pushed "disconnected" state comes at the START of
    /// the stop, so it cannot be the signal.
    func whenOwnEngineStopped(timeout: TimeInterval, _ done: @escaping () -> Void) {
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
        if manual { cancelProtectedLoginRetry(); keychainRefused = false }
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
        guard !endingApp else { return false }
        if resettingNetwork, !AppRole.isSettings {
            // Asked for behind the restore dialog: closing it goes on (§175).
            if !retry { noteLoginRequest(allowLookup: allowLookup, start: start) }
            return false
        }
        if AppRole.isSettings {
            guard hasCredentials else { return false }
            SettingsLink.shared.send("connect")
            return true
        }
        if protectedLoginRetryPending { return true }
        let profile = ProfileStore.loadProfile()
        guard hasCredentials, let username = ProfileStore.loadUsername() else { return false }
        let preparationKey = "\(profile.server)\0\(username)\0\(protectsDrops ? 1 : 0)"
        if !retry && !loginWatchRetrying && loginIntentActive && enginePreparationCurrent
            && activePreparationKey == preparationKey { return true }
        if let pending = pendingProtectedStart, loginIntentActive, sessions.isCurrent(pending),
           activePreparationKey == nil || activePreparationKey == preparationKey { return true }
        if !retry { cancelProtectedLoginRetry() }
        if keychainRefused, start == .automatic, !enginePreparationCurrent {
            noteLoginRequest(allowLookup: allowLookup, start: start)
            continueLogin(after: .late)  // Says so; nothing is held for it.
            return true
        }
        activePreparationKey = preparationKey
        clearOwnLoginError()
        let allowPreparation = allowLookup && state == .disconnected && !networkHeld && !gatewayTrustFailed
        splitWarning = nil
        noteLoginRequest(allowLookup: allowLookup, start: start)
        stopAsked = nil
        let session = sessions.start()
        loginSession = session
        let server = CiscoProfiles.resolve(profile.server)
        let target = GatewayAddress(server)
        startObservationAttempt(gateway: target?.host)
        guard protectsDrops else {
            loginStartUnfinished = false
            resetGatewayPreparation()
            loginProtectionNotice = nil
            if start == .automatic, PhysicalNetwork.current() == nil, !gatewayTrustFailed,
               let delay = protectedLoginRetry.wait(forNetwork: true, start: start) {
                detail = "等待网络恢复"
                scheduleProtectedLoginRetry(after: delay, session: session, server: profile.server, username: username,
                                            start: start, allowLookup: allowLookup, requireDropProtection: false, recheckNow: true)
                return true
            }
            if let target, state == .disconnected, !networkHeld,
               ProfileStore.loadAppSettings().clientCertificate != "none",
               let url = URLComponents(string: server.contains("://") ? server : "https://" + server),
               ["", "/"].contains(url.percentEncodedPath), url.query == nil, url.fragment == nil {
                prepareDirectLogin(profile, username: username, server: server, target: target, session: session)
                return true
            }
            return continueStoredConnection(profile, username: username, server: server,
                                            addresses: nil, session: session)
        }
        guard HelperInstaller.installedHelperMatchesBundle else {
            resetGatewayPreparation()
            loginSettled = true
            if state == .connected && !networkHeld { return false }
            if networkHeld || state != .disconnected {
                loginProtectionNotice = "后台服务版本过旧，无法恢复连接。网络仍处拦截，请先更新后台服务，或恢复直连。"
            } else {
                loginProtectionNotice = "请更新后台服务。网络拦截尚未确认，已停止登录。"
            }
            return false
        }
        // The service uses the current static networks when it installs
        // the login firewall, before the relay and engine are ready.
        pushDirectDomains()
        pendingProtectedStart = session
        if !(retry && loginProtectionNotice == ProtectedLoginNotice.previousSessionStopping) { loginProtectionNotice = "正在确认登录前的网络保护" }
        let status = target.map { loginPreparation.status(for: $0) }
        var candidate = ""
        var landingServer: String?
        var rejected = false
        if status == .ready || status == .certificateRejected || !allowPreparation {
            let result = loginPreparation.takeLandingForIntent(target)
            candidate = result.addresses.joined(separator: ",")
            landingServer = result.server
            rejected = result.certificateRejected
        }
        if rejected { reachedGateway = ReachedGateway(); showGatewayRejection() }
        // Held after a second step that failed (§132): nothing can be looked
        // up now, and a gateway that never connected is not in the service's
        // list yet. Its last login got past the certificate check there.
        if candidate.isEmpty, !rejected, networkHeld, let last = reachedGateway.recent(for: profile.server) {
            candidate = last.address
            landingServer = last.landing
        }

        func current() -> Bool {
            pendingProtectedStart == session && loginIntentActive && !endingApp && !resettingNetwork
                && sessions.isCurrent(session) && protectsDrops
                && ProfileStore.loadProfile().server == profile.server && ProfileStore.loadUsername() == username
        }
        var submitted = false
        func protected(_ result: (Bool, [String], String)?, failure: LoginGatewayReadiness?) {
            if pendingProtectedStart == session {
                loginAnswerDue = false
                // For a login replaced meanwhile, too: what the service closed stays closed.
                if result?.0 == true || (submitted && result != nil) { networkHeld = true }
            }
            guard current() else { refreshHeld(); lateLogin(session); return }
            pendingProtectedStart = nil
            loginStartUnfinished = false
            resetGatewayPreparation()
            let pendingReason = ProtectedLoginRetryMachine.pendingReason(for: result)
            if pendingReason == .physicalNetwork { networkHeld = true }
            if let reason = pendingReason, !gatewayTrustFailed && failure != .certificateRejected,
               let delay = protectedLoginRetry.wait(for: reason, start: start) {
                loginProtectionNotice = ProtectedLoginRetryMachine.waitingNotice(for: reason)
                refreshHeld()
                scheduleProtectedLoginRetry(after: delay, session: session, server: profile.server, username: username,
                                            start: start, allowLookup: allowLookup, recheckNow: !retry)
                return
            }
            // The pauses keep growing until the engine is back.
            if retry { protectedLoginRetryTimer?.cancel(); protectedLoginRetryTimer = nil } else { cancelProtectedLoginRetry() }
            if let reason = pendingReason, reason == .service || reason == .previousStop {
                loginProtectionNotice = ProtectedLoginRetryMachine.exhaustedNotice(for: reason)
                refreshHeld()
                stopLogin(nil)
                return
            }
            guard let (ok, peers, notice) = result else {
                loginProtectionNotice = ProtectedLoginNotice.serviceDidNotAnswer
                refreshHeld()
                stopLogin(nil)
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
                stopLogin(nil)
                return
            }
            networkHeld = true
            loginProtectionNotice = "网络已拦截，正在连接 Cisco"
            reachedGateway.offer(peers.first, server: profile.server, landing: landingServer)
            if !loginWatchRetrying { loginStepFailure = nil }
            RelayLog.write("login: network held, preparing the relay")
            watchLogin("held", ["retry": loginWatchRetrying])
            loginWatchRetrying = false
            let effectiveServer = landingServer ?? server
            _ = continueStoredConnection(profile, username: username, server: effectiveServer,
                                         addresses: peers, session: session)
        }

        typealias Opening = (ticket: UInt64, ok: Bool, peers: [String], notice: String)
        let requestServer = landingServer ?? server
        loginAnswerDue = true
        egressRPC(late: { [weak self] in self?.readStateAgain() }, { proxy, done in
            proxy.requestProtectedLogin(requestServer, candidate: candidate, rejected: rejected,
                                        allowPreparation: allowPreparation, deadline: deadline.uptimeNanoseconds) {
                done((ticket: $0, ok: $1, peers: $2, notice: $3))
            }
        }) { [weak self] (opening: Opening?) in
            guard let self else { return }
            if self.pendingProtectedStart == session {  // Not after a disconnect.
                self.loginAnswerDue = false
                self.loginStartUnfinished = opening.map { $0.ticket != 0 } ?? false
                self.loginLookupEnds = deadline
                if opening?.ok == true { self.networkHeld = true }  // Also for a login replaced meanwhile.
            }
            guard current() else { self.lateLogin(session); return }
            guard let opening else { protected(nil, failure: nil); return }
            guard opening.ticket != 0 else {
                protected((opening.ok, opening.peers, opening.notice), failure: rejected ? .certificateRejected : nil)
                return
            }
            func finish(_ readiness: LoginGatewayReadiness) {
                guard !submitted else { return }
                submitted = true
                guard current() else { self.lateLogin(session); return }
                let prep = self.loginPreparation.takeLandingForIntent(target)
                let failedTrust = prep.certificateRejected || readiness == .certificateRejected
                if failedTrust { self.showGatewayRejection() }
                let withinBudget = DispatchTime.now() < deadline
                let valid = withinBudget && !failedTrust && readiness == .candidate
                let verifiedPeers = valid ? prep.addresses : []
                landingServer = valid && !verifiedPeers.isEmpty ? prep.server : nil
                let joined = verifiedPeers.joined(separator: ",")
                let peer = !joined.isEmpty ? (landingServer.map { "\(joined)@\($0)" } ?? joined) : ""
                let failure: LoginGatewayReadiness
                if failedTrust { failure = .certificateRejected }
                else if !withinBudget { failure = .timedOut }
                else { failure = readiness }
                self.loginProtectionNotice = "正在确认登录前的网络拦截"
                self.loginStartUnfinished = false
                self.loginAnswerDue = true
                self.egressRPC(late: { [weak self] in self?.readStateAgain() }, { proxy, done in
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

    /// §128. The certificate relay binds a single host. Discover a cluster node
    /// before reading credentials, even when no pre-login firewall is requested.
    private func prepareDirectLogin(_ profile: Profile, username: String, server: String,
                                    target: GatewayAddress, session: UInt64) {
        let request = loginPreparationRequest
        loginPreparationForConnection = request
        preparingEngine = true
        let current = { [weak self] () -> Bool in
            guard let self, self.loginPreparationForConnection == request else { return false }
            guard self.loginIntentActive, self.sessions.isCurrent(session), !self.protectsDrops,
                  !self.endingApp, !self.resettingNetwork, self.state == .disconnected, !self.networkHeld,
                  self.onDemand.permitsConnection(), ProfileStore.loadProfile().server == profile.server,
                  ProfileStore.loadUsername() == username else {
                self.resetGatewayPreparation()
                return false
            }
            return true
        }
        fetchNetworkHeld { [weak self] held in
            guard let self else { return }
            guard current() else { self.continueLogin(after: .late); return }
            guard held == false else {
                self.resetGatewayPreparation()
                if held == true { self.networkHeld = true }
                self.lastError = "未确认网络已恢复直连，请检查后台服务后重试。"
                self.stopLogin(self.lastError)
                return
            }
            let finish = { [weak self] in
                guard let self else { return }
                guard current() else { self.continueLogin(after: .late); return }
                let result = self.loginPreparation.takeLandingForIntent(target)
                self.loginPreparationForConnection = nil
                if result.certificateRejected || (result.redirected && (result.address == nil || result.server == nil)) {
                    let reason = result.certificateRejected ? "登录网关证书校验失败" : "无法验证跳转后的登录网关，请重试"
                    self.lastError = reason
                    self.loginStepFailed(reason, kind: .relayUnavailable)
                    return
                }
                // A gateway requiring a client certificate may not answer anonymous GET.
                // Preserve the original resolver and profile unless a redirect was verified.
                let peers = result.server == nil ? nil : (result.addresses.isEmpty ? nil : result.addresses)
                if peers != nil { RelayLog.write("login: verified direct gateway redirect") }
                _ = self.continueStoredConnection(profile, username: username, server: result.server ?? server,
                                                  addresses: peers, session: session)
            }
            self.loginPreparation.confirmDirect()
            let status = self.loginPreparation.prepareWhileDirect(target,
                deadline: .now() + LoginGatewayPreparation.directLoginBudget, directLogin: true, completion: finish)
            if status != .preparing { finish() }
        }
    }

    func cancelProtectedLoginRetry() {
        let wasPending = protectedLoginRetry.pending
        protectedLoginRetryTimer?.cancel(); protectedLoginRetryTimer = nil
        wakeProtectedLoginForNetwork = nil; wakeProtectedLoginForPreviousStop = nil
        protectedLoginRetry.reset()
        if wasPending && detail == "等待网络恢复" && (state == .disconnected || state == .reconnecting) { detail = "" }
        if wasPending { scheduleDeferredHelperUpdateCheck() }
    }

    func protectedLoginPathChanged() {
        guard let wakeProtectedLoginForNetwork, PhysicalNetwork.current() != nil else { return }
        wakeProtectedLoginForNetwork()
    }

    func protectedLoginPreviousStopFinished() { wakeProtectedLoginForPreviousStop?() }

    func scheduleProtectedLoginRetry(after delay: TimeInterval, session: UInt64, server: String, username: String,
                                             start: ProtectedLoginStart, allowLookup: Bool,
                                             requireDropProtection: Bool = true, recheckNow: Bool = false) {
        let fire = { [weak self] in
            guard let self else { return }
            self.protectedLoginRetryTimer?.cancel(); self.protectedLoginRetryTimer = nil
            self.wakeProtectedLoginForNetwork = nil; self.wakeProtectedLoginForPreviousStop = nil
            guard self.loginIntentActive, (self.state == .disconnected || self.state == .reconnecting || self.engineCutOff),
                  !self.preparingEngine, self.pendingProtectedStart == nil, self.sessions.isCurrent(session),
                  !self.endingApp, !self.resettingNetwork, (!requireDropProtection || self.protectsDrops),
                  !self.gatewayTrustFailed, self.onDemand.permitsConnection() else {
                self.cancelProtectedLoginRetry(); self.continueLogin(after: .late); return
            }
            guard ProfileStore.loadProfile().server == server, ProfileStore.loadUsername() == username else {
                // Another account or server was saved while this one waited: log in with that (§173).
                self.cancelProtectedLoginRetry(); self.continueLogin(after: .late); return
            }
            let ready = !self.protectedLoginRetry.waitingForNetwork || PhysicalNetwork.current() != nil
            switch self.protectedLoginRetry.timerFired(physicalReady: ready) {
            case .ignore: break
            case .retry: if !self.startStoredConnection(allowLookup: allowLookup, start: start, retry: true) { self.stopLogin(nil) }
            case .wait(let next):
                self.scheduleProtectedLoginRetry(after: next, session: session, server: server, username: username,
                                                 start: start, allowLookup: allowLookup, requireDropProtection: requireDropProtection)
            }
        }
        let timer = DispatchWorkItem(block: fire); protectedLoginRetryTimer = timer
        if protectedLoginRetry.waitingForNetwork { wakeProtectedLoginForNetwork = fire }
        if protectedLoginRetry.waitingForPreviousStop { wakeProtectedLoginForPreviousStop = fire }
        let wait = ProtectedLoginRetryMachine.effectiveDelay(
            after: delay, waitingForNetwork: protectedLoginRetry.waitingForNetwork,
            physicalReady: protectedLoginRetry.waitingForNetwork && PhysicalNetwork.current() != nil,
            recheckNow: recheckNow, requireDropProtection: requireDropProtection)
        DispatchQueue.main.asyncAfter(deadline: .now() + wait, execute: timer)
    }

    private func continueStoredConnection(_ profile: Profile, username: String, server: String,
                                          addresses: [String]?, session: UInt64) -> Bool {
        guard sessions.isCurrent(session), onDemand.permitsConnection() else { lateLogin(session); return true }
        preparingEngine = true
        let target = profile.server
        watchLogin("keychain_started")
        // A system keychain dialog can block this read; keep the panel and
        // control channel active, and recheck the existing session ticket.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let password = self?.storedPassword(server: target, username: username)
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.watchLogin("keychain_finished")
                guard self.sessions.isCurrent(session), self.onDemand.permitsConnection() else { self.lateLogin(session); return }
                guard let password else {
                    self.lastError = "未能读取钥匙串中的登录密码"
                    self.keychainRefused = true
                    self.loginStepFailed("未能读取钥匙串中的登录密码", kind: .credentialUnavailable)
                    return
                }
                self.startOwnConnection(profile, username: username, password: password,
                                        server: server, addresses: addresses, session: session)
            }
        }
        return true
    }

    private enum RelayPreparationFailure {
        case certificateUnavailable(String)
        case retryable(String)
    }

    private func startOwnConnection(_ profile: Profile, username: String, password: String,
                                    server: String, addresses: [String]?, session: UInt64) {
        activeConnectionServer = server
        activeConnectionProfileServer = profile.server
        // Keychain stays keyed by the entry name the user typed; only
        // the Helper gets the resolved address (DESIGN.md §20.6).
        prepareRelay(server: server, authorisedAddresses: addresses) { [weak self] failure in
            guard let self else { return }
            guard self.sessions.isCurrent(session) else { self.lateLogin(session); return }
            if let failure {
                switch failure {
                case .certificateUnavailable(let message):
                    self.lastError = message
                    self.detail = message
                    self.preparingEngine = false
                    self.loginStepFailure = message
                    RelayLog.write("login: stopped before engine: certificate unavailable")
                    Observability.record(.loginPreparationFailed, .relayUnavailable)
                    self.watchLogin("stopped")
                    if self.networkHeld {
                        self.loginProtectionNotice = message + "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」"
                    }
                    self.stopLogin(self.networkHeld ? nil : message)
                    return
                case .retryable(let error):
                    self.lastError = error
                    self.detail = error
                    self.loginStepFailed(error, kind: .relayUnavailable)
                    return
                }
            }
            RelayLog.write("login: relay ready")
            let prepared = self.relay
            Observability.record(.relayReady)
            self.watchLogin("progress")
            // The split's list and 断线保护 go first; XPC keeps the
            // order (§26.5, §26.19).
            self.pushDirectDomains()
            self.pushDropProtection()
            // The LAN too: an engine that starts under a held set
            // takes it over at once and must pass the LAN (§30.1).
            self.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
            let begin = {
                guard self.sessions.isCurrent(session), self.relay === prepared else { self.lateLogin(session); return }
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
            if egress.isActive && settings.isDropProtectionOn {
                let generation = self.relayGeneration
                self.sendEgress(egress) { ok in
                    guard self.relayGeneration == generation else { return }
                    if ok { begin() }
                    else {
                        self.lastError = "后台服务未接受出口保护设置。请更新后台服务后再连接。"
                        self.detail = self.lastError ?? ""
                        self.loginStepFailed("后台服务没有及时接受出口保护设置", kind: .serviceUnavailable)
                    }
                }
            } else if settings.isDropProtectionOn, settings.egressProtection != nil {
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
        ask({ $0.resolveGatewayIPv4(host, withReply: $1) }) { finish($0 ?? []) }
    }

    /// DESIGN.md §二十三: start a certificate relay
    /// for `server` with the chosen keychain certificate and tell the
    /// Helper to go through it; with no certificate in use, tell it to
    /// go straight to the gateway. Completion on main: nil = ready to
    /// connect, else what to show the user.
    private func prepareRelay(server: String, authorisedAddresses: [String]? = nil, completion: @escaping (RelayPreparationFailure?) -> Void) {
        takeRelay(clearTrustNotice: false)?.stop()
        retiringRelay?.stop()
        retiringRelay = nil
        let generation = relayGeneration
        let choice = ProfileStore.loadAppSettings().clientCertificate
        // A disconnect during the preparation wins: nothing to report.
        let finish: (RelayPreparationFailure?) -> Void = { failure in
            DispatchQueue.main.async {
                guard generation == self.relayGeneration else { return }
                completion(failure)
            }
        }
        DispatchQueue.global(qos: .userInitiated).async {
            // One VPN at a time: the filter of a Cisco Secure Client session
            // started elsewhere would block this tunnel (§124).
            if ac_cisco_release_session() != 0 { RelayLog.write("login: ended the Cisco Secure Client session") }
            let address = GatewayAddress(server)
            let exactPrevious = address.flatMap { CertificateMemory.loadExact($0.host) }
            let preferredIdentity = exactPrevious ?? address.flatMap { CertificateMemory.load($0.host) }
            let resolution = CertificateRelay.resolveLoginIdentity(
                choice: choice,
                preferred: preferredIdentity,
                hostPreviouslyUsedCertificate: exactPrevious != nil)
            let identity: CertificateRelay.ClientIdentity
            switch resolution {
            case .use(let chosen):
                identity = chosen
            case .noneExplicit, .noCertificate:
                DispatchQueue.main.async {
                    guard self.relayGeneration == generation else { return }
                    if self.gatewayTrustFailed { self.revalidatedRelayPin = "" }
                    self.sendPrepareRelay(gatewayIp: "", serverPin: "") { _ in finish(nil) }
                }
                return
            case .expired(let date, let manual):
                finish(.certificateUnavailable(CertificateRelay.expiredMessage(expires: date, manual: manual)))
                return
            case .missingManual:
                finish(.certificateUnavailable("找不到设置里选的证书，请重新选择"))
                return
            }
            guard let address else { finish(.retryable("服务器地址无效")); return }
            // The automatic choice follows renewals and removals while connected (§45, §137);
            // a manual one stays the user's choice.
            let relayHost = address.host
            let relay = CertificateRelay(host: address.host, port: address.port,
                                         identity: identity.identity, expires: identity.expires,
                                         digest: identity.digest,
                                         issuerDigest: identity.issuerDigest,
                                         subjectDigest: identity.subjectDigest,
                                         renewal: choice == nil ? {
                                             CertificateRelay.loginCandidates(preferring: CertificateMemory.load(relayHost)).first
                                         } : nil)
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
                            finish(.retryable(error.localizedDescription))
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
                        relay.onKeyPermissionChanged = { [weak self] waiting in
                            DispatchQueue.main.async {
                                guard let self, generation == self.relayGeneration else { return }
                                self.setAwaitingCertificatePermission(waiting, serverPin: prepared.serverPin)
                            }
                        }
                        relay.onClientCertificateExpired = { [weak self] message in
                            DispatchQueue.main.async {
                                guard let self, generation == self.relayGeneration else { return }
                                self.lastError = CertificateRelay.applyClientCertificateExpiredNotice(currentLastError: self.lastError, activeNotice: &self.activeExpiredCertificateNotice, incoming: message)
                            }
                        }
                        DispatchQueue.main.async {
                            guard generation == self.relayGeneration else { return }
                            self.sendPrepareRelay(gatewayIp: prepared.gatewayIp,
                                                  serverPin: prepared.serverPin) { pem in
                                guard generation == self.relayGeneration else { return }
                                guard let pem, let der = Self.certificateDER(pem: pem) else {
                                    finish(.retryable("后台服务需要更新：在菜单栏面板里点「更新」"))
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
                                            completion(.retryable(error.localizedDescription))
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

    private func observeRelayTrust(_ trusted: Bool, pin: String, generation: Int) {
        guard generation == relayGeneration else { return }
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

    func confirmRelayRecovery(attempt: Int = 0) {
        let incident = relayIncident
        guard state == .connected, gatewayTrustFailed,
              let pin = revalidatedRelayPin, pendingRecovery != incident else { return }
        let generation = relayGeneration
        pendingRecovery = incident
        egressRPC({ $0.hasVerifiedRelayTunnel(pin, incident: incident, withReply: $1) }) { verified in
            guard generation == self.relayGeneration, incident == self.relayIncident else { return }
            self.pendingRecovery = nil
            if verified == nil, attempt < 5 {
                // No answer is not a no: the icon kept its certificate error
                // until the panel was opened (§175.4).
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                    guard let self, generation == self.relayGeneration, incident == self.relayIncident else { return }
                    self.confirmRelayRecovery(attempt: attempt + 1)
                }
                return
            }
            guard verified == true, self.state == .connected, self.revalidatedRelayPin == pin else { return }
            self.gatewayTrustFailed = false  // Checks the network again.
            self.rejectedLoginHeld = false
            self.revalidatedRelayPin = nil
            self.connectedSince = Date()
            if !self.sessionProven {
                self.sessionProven = true
                self.reachability.gone()
                self.updateReachability(unproven: true)
            }
        }
    }

    func setAwaitingCertificatePermission(_ waiting: Bool, serverPin: String? = nil) {
        guard awaitingCertificatePermission != waiting else { return }
        awaitingCertificatePermission = waiting
        watchLogin(waiting ? "keychain_started" : "keychain_finished")
        if let serverPin, !serverPin.isEmpty {
            egressRPC({ $0.noteRelayKeyPermission(serverPin, waiting: waiting, withReply: $1) }) { _ in }
        }
    }

    /// The relay's gateway address went silent, refused or reset (§30.6, §137):
    /// drop it from the service's cache and switch to another known address if
    /// one exists. The handover keeps the network closed and the cookie (§30.1).
    private func gatewayUnreachable(_ silent: String, host: String, generation: Int) {
        guard generation == relayGeneration, switchIsOn, !loginSettled, !resettingNetwork else { return }  // Said again when the dialog closes.
        let resolvedServer = CiscoProfiles.resolve(ProfileStore.loadProfile().server)
        GatewayMemory.forget(host, address: silent)
        egressRPC({ $0.forgetLoginGatewayAddress(resolvedServer, address: silent, withReply: $1) }) { _ in }
        let others = GatewayMemory.load(host).addresses.filter { $0 != silent }
        guard !others.isEmpty else { return }
        RelayLog.write("gateway address unreachable three times in a row: switching to another address of the gateway")
        gatewayToAvoid = silent
        GatewayMemory.save(host, last: others[0], addresses: others)
        // Given up on, so it is not there any more: the engine needs the next one.
        takeRelay(clearTrustNotice: false)?.stop()
        _ = connectWithStoredCredentials()
    }

    /// prepareRelay over XPC; nil = no reply in 3 s (an older Helper)
    /// or an invalid request.
    private func sendPrepareRelay(gatewayIp: String, serverPin: String,
                                  completion: @escaping (String?) -> Void) {
        ask({ $0.prepareRelay(gatewayIp: gatewayIp, serverPin: serverPin, withReply: $1) }) { (pem: String?) in
            completion(pem.flatMap { $0.isEmpty ? nil : $0 })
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
              ProfileStore.loadAppSettings().clientCertificate != "none"
        else { return }
        if protectsDrops && !HelperInstaller.installedHelperMatchesBundle {
            if stateCode != State.connected.rawValue {
                loginProtectionNotice = "后台服务版本过旧，无法恢复连接。网络仍处拦截，请先更新后台服务，或恢复直连。"
            }
            return
        }
        guard sessions.claimOrphaned() else { return }
        _ = connectWithStoredCredentials()
    }

    func refreshHeld() {
        updateNetworkHeld(for: state)
    }

    private var mayPrepareLoginGateway: Bool {
        protectsDrops && !AppRole.isSettings && !endingApp && !resettingNetwork
            && (!loginIntentActive || !onDemand.permitsConnection())
            && state == .disconnected && !networkHeld && !gatewayTrustFailed && loginProtectionNotice == nil
    }

    func resetGatewayPreparation(cancelTransport: Bool = true) {
        if loginPreparationForConnection != nil && pendingProtectedStart == nil { preparingEngine = false }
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
        loginPreparationRequest &+= 1
        let request = loginPreparationRequest
        loginPreparationForConnection = request
        loginPreparationTarget = target
        loginPreparationProfileName = name
        let finish = { [weak self] in
            guard let self, self.loginPreparationForConnection == request,
                  self.loginIntentActive,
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
        let status = loginPreparation.prepareWhileDirect(target, deadline: deadline,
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
        loginPreparationRequest &+= 1
        let request = loginPreparationRequest
        loginPreparationTarget = target
        loginPreparationProfileName = name
        loginGatewayReadiness = .checking
        fetchTrustedLoginGateway(server) { [weak self] cached in
            guard let self, self.isGatewayPreparationCurrent(request, name: name) else {
                RelayLog.write("gateway lookup: superseded before the cache check")
                return
            }
            let candidate = self.loginPreparation.status(for: target)
            if let readiness = LoginGatewayReadiness.afterCacheCheck(cached, candidate: candidate) {
                if readiness == .networkUnknown { RelayLog.write("gateway lookup: service did not answer the cache check") }
                self.loginGatewayReadiness = readiness
            } else if !retry && [.unavailable, .certificateRejected, .dnsFailed, .timedOut].contains(candidate) {
                self.loginGatewayReadiness = LoginGatewayReadiness(preparation: candidate)
            } else {
                self.prepareUncachedGateway(target, request: request, name: name)
            }
        }
    }

    private func isGatewayPreparationCurrent(_ request: UInt64, name: String) -> Bool {
        request == loginPreparationRequest && mayPrepareLoginGateway
            && ProfileStore.loadProfile().server == name
    }

    private func prepareUncachedGateway(_ target: GatewayAddress, request: UInt64, name: String) {
        fetchNetworkHeld { [weak self] held in
            guard let self, self.isGatewayPreparationCurrent(request, name: name) else {
                RelayLog.write("gateway lookup: superseded before the hold check")
                return
            }
            guard held == false else {
                RelayLog.write(held == true ? "gateway lookup: network held" : "gateway lookup: service did not answer the hold check")
                if held == true { self.networkHeld = true }
                self.loginGatewayReadiness = .networkUnknown
                return
            }
            DispatchQueue.global(qos: .utility).async { [weak self] in
                let direct = ac_login_direct_route()
                DispatchQueue.main.async {
                    guard let self, self.isGatewayPreparationCurrent(request, name: name) else { return }
                    guard direct else {
                        RelayLog.write("gateway lookup: default route is not a physical interface")
                        self.loginGatewayReadiness = .networkUnknown
                        return
                    }
                    self.loginPreparation.confirmDirect()
                    let status = self.loginPreparation.prepareWhileDirect(target) { [weak self] in
                        guard let self, self.isGatewayPreparationCurrent(request, name: name) else { return }
                        self.loginGatewayReadiness = LoginGatewayReadiness(preparation: self.loginPreparation.status(for: target))
                    }
                    self.loginGatewayReadiness = LoginGatewayReadiness(preparation: status)
                }
            }
        }
    }

    /// The approval bubble's 「现在重新发起」: the next login attempt now
    /// instead of after the backoff. The engine ignores it unless a
    /// retry is waiting, so it never starts a second login.
    func retryLoginNow(completion: @escaping (Bool) -> Void = { _ in }) {
        egressRPC({ $0.retryLoginNow(withReply: $1) }) { completion($0 == true) }
    }

    /// Read-only panel query. An unavailable or outdated service gives an unknown result.
    func fetchTrustedLoginGateway(_ server: String, completion: @escaping (Bool?) -> Void) {
        egressRPC({ $0.getLoginGatewayReadiness(server, withReply: $1) }) { state in
            switch state {
            case 1: completion(true)
            case 0: completion(false)
            default: completion(nil)
            }
        }
    }

    /// Asks the service every seven seconds, six times, and at once when it
    /// makes itself heard; `restartRecoveryPending` is true exactly as long.
    func scheduleRestartRecovery(wasActive: Bool, attempt: Int = 0) {
        if attempt == 0 {
            restartRecoveryGeneration += 1
            restartRecoveryPending = true
            awaitingRestartRecovery = wasActive
        }
        let generation = restartRecoveryGeneration
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self, generation == self.restartRecoveryGeneration, !self.resettingNetwork else { return }
            self.recoverAfterInterruption()
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                guard let self, generation == self.restartRecoveryGeneration, !self.resettingNetwork else { return }
                if attempt < 5 {
                    self.scheduleRestartRecovery(wasActive: wasActive, attempt: attempt + 1)
                } else {
                    self.giveUpOnService()
                }
            }
        }
    }

    /// Nobody waits for the service any more: its timers end, too.
    func endRestartRecovery() {
        awaitingRestartRecovery = false
        restartRecoveryPending = false
        restartRecoveryGeneration += 1
    }

    /// Never answered. The session went with it, so 已连接 or 正在重连 would be
    /// wrong; the restore button stays (`helperAvailable` is false).
    func giveUpOnService() {
        endRestartRecovery()
        if loginSettled && state == .disconnected { return }  // Over before, for the reason it shows.
        sessionLostWithService = state != .disconnected
        stopLogin(loginIntentActive ? ProtectedLoginNotice.serviceGone : nil)
    }

    /// Any sign of life from the service.
    func serviceAnswered() {
        guard !AppRole.isSettings, !resettingNetwork else { return }
        // Turned off while it was away: a hold of the old one goes, too (§175).
        if dropProtectionUntold { pushDropProtection { [weak self] in self?.refreshHeld() } }
        if restartRecoveryPending {
            recoverAfterInterruption()
        } else if loginSettled, loginProtectionNotice == ProtectedLoginNotice.serviceGone {
            // What the login was given up for is over.
            loginSettled = false
            loginProtectionNotice = nil
            scheduleRestartRecovery(wasActive: loginIntentActive)
        }
    }

    private func recoverAfterInterruption() {
        guard !restartRecoveryAsking else { return }
        restartRecoveryAsking = true
        let generation = restartRecoveryGeneration
        askDetailed({ proxy, done in proxy.getStatus { done(($0, $1)) } }) { [weak self] (outcome: AskOutcome<(Int, String)>) in
            guard let self else { return }
            self.restartRecoveryAsking = false
            if case .transportError = outcome { self.resetConnection() }
            // Silent: the caller asks again (scheduleRestartRecovery).
            guard case .value(let (stateCode, detail)) = outcome else { return }
            guard !self.resettingNetwork, generation == self.restartRecoveryGeneration else { return }
            let awaited = self.awaitingRestartRecovery
            self.restartRecoveryPending = false
            self.restartRecoveryGeneration += 1  // Answered: the timers end here.
            self.onDemand.serviceRecovered { [weak self] in
                guard let self else { return }
                self.awaitingRestartRecovery = false
                self.markHelperReachable()
                // A restarted service starts empty: what should run
                // (rules, proxies, exit protection) comes from here
                // again, whatever happens next (§94.3).
                self.pushDirectDomains()
                if self.stopUnconfirmed {
                    // Disconnect was the user's last word: say it again
                    // instead of connecting for them.
                    self.applyState(stateCode: stateCode, detail: detail)
                    self.disconnect()
                } else if awaited, self.loginIntentActive, stateCode == State.disconnected.rawValue {
                    // The service restarted under a live session (an
                    // update, a crash): a drop being recovered, not
                    // the end of one. Applied as "disconnected" it
                    // closed the episode at once as 断了 2 秒，停止重试
                    // while the App was already connecting again
                    // (user report, DESIGN.md §27.5).
                    self.applyState(
                        stateCode: State.reconnecting.rawValue,
                        detail: "后台服务重启了，正在重新连接…")
                    self.sessionLostWithService = true
                    _ = self.connectWithStoredCredentials()
                    self.continueLogin(after: .recovered)
                } else {
                    self.applyState(stateCode: stateCode, detail: detail)
                    self.continueLogin(after: .recovered)
                }
            }
        }
    }
}
