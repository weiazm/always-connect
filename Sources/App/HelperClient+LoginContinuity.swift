import Foundation

/// One way on for a login whose step was cancelled or outdated (DESIGN §175).
/// `loginIntentActive` is the App's only record of "the user wants to be
/// connected"; the user's disconnect, quitting, a restored network and a
/// refused password clear it, nothing else does. Whoever cancels a wait, and
/// every reply that finds its login replaced, ends in `continueLogin`: Rust
/// says connect now, somebody is on it, or stop and why.
extension HelperClient {
    /// Panel / Settings server switch (DESIGN.md §21.13, §120): select it,
    /// and when a session is up or being set up, finish disconnecting first
    /// then start a manual connection so an uncached server prepares its
    /// trusted gateway address while direct.
    func switchServer(to target: String) {
        var profile = ProfileStore.loadProfile()
        guard profile.server != target else { return }
        profile.server = target
        ProfileStore.saveProfile(profile)
        serverSwitchDeferred = resettingNetwork
        keychainRefused = false
        if loginIntentActive { gatewayTrustFailed = false }  // The old server's.
        if !continueLogin(after: .serverSwitched) { prepareGatewayWhileDirect() }
    }

    /// `run` and `config import --snapshot` put another server back and turn the
    /// on-demand rules off: a connection they had paused belonged to the server
    /// that goes now. Leaving the pause must not start a login for it, whose
    /// hold on the network would outlive the rollback (§175.9).
    func willRollBack(to server: String, onDemand: Bool) {
        guard onDemandPaused, !onDemand, ProfileStore.loadProfile().server != server else { return }
        disconnectByUser()
    }

    /// 「重新连接」 while Cisco is up and no site answers (§134.5).
    func reconnect() {
        guard state != .disconnected else { return }
        restartSession(at: ProfileStore.loadProfile().server)
    }

    func restartSession(at target: String) {
        dropLoginSteps()
        restartSessionGeneration &+= 1
        let gen = restartSessionGeneration
        loginIntentActive = true
        loginAllowsLookup = true
        loginStart = .manual
        let stillWanted: () -> Bool = { [weak self] in
            guard let self, self.restartSessionGeneration == gen,
                  self.loginIntentActive, !self.endingApp, !self.resettingNetwork,
                  self.onDemand.permitsConnection(),
                  ProfileStore.loadProfile().server == target else { return false }
            return true
        }
        // Interrupted (the restore dialog, another choice): whoever did it, the
        // login goes on from here or from the interruption's own end (§175).
        let ongoing: () -> Bool = { [weak self] in
            if stillWanted() { return true }
            guard let self else { return false }
            if self.restartSessionGeneration == gen { self.sessionRestarting = false }
            self.continueLogin(after: .late)
            return false
        }
        let reconnect = { [weak self] in
            guard ongoing(), let self else { return }
            self.sessionRestarting = false
            _ = self.connectWithStoredCredentials(manual: true)
            self.continueLogin(after: .late)  // Refused or no account: say so.
        }
        sessionRestarting = true
        disconnect(cancelsRestart: false, keepsLogin: true) { [weak self] _ in
            guard ongoing(), let self else { return }
            if self.state == .disconnected && !self.networkHeld {
                reconnect()
            } else {
                self.whenOwnEngineStopped(timeout: 6) { [weak self] in
                    guard ongoing(), let self else { return }
                    // Confirm both state and held flag before starting the new login
                    // so an uncached server switch sees `state == .disconnected && !networkHeld`
                    // and allows direct gateway preparation (R2-5A).
                    self.ask({ proxy, done in proxy.getStatus { done(($0, $1)) } }) { [weak self] (st: (Int, String)?) in
                        guard ongoing(), let self else { return }
                        if let (code, detail) = st { self.applyState(stateCode: code, detail: detail) }
                        self.fetchNetworkHeld { [weak self] held in
                            guard ongoing(), let self else { return }
                            if let held { self.networkHeld = held }
                            reconnect()
                        }
                    }
                }
            }
        }
    }

    enum LoginTurn: String {
        /// A reply or timer of a login that is no longer the current one.
        case late
        /// The restore dialog was closed without restoring anything.
        case resumed
        /// The background service answers again after it went away.
        case recovered
        case serverSwitched = "server_switched"
        /// The account, Group, server or certificate was saved.
        case accountSaved = "account_saved"
        case protectionOn = "protection_on"
        case protectionOff = "protection_off"
        case failed
    }

    /// Read before the caller cancels anything: what was under way decides.
    func loginFacts(retryable: Bool = false) -> [String: Any] {
        if loginStartUnfinished, DispatchTime.now() >= loginLookupEnds {
            // The service has closed the network by itself; that is not undone here.
            loginStartUnfinished = false
            networkHeld = true
        }
        let engine: String
        switch state {
        case .disconnected: engine = "idle"
        case _ where engineCutOff: engine = "cut_off"
        case .connected: engine = "connected"
        default: engine = sessionLostWithService ? "lost_with_service" : "working"
        }
        // Whoever counts as moving the login on has a timer or a request
        // behind it, not just a flag (§175.5).
        return [
            "wanted": loginIntentActive, "settled": loginSettled, "ending": endingApp, "resetting": resettingNetwork,
            "recovering": restartRecoveryPending, "service_available": helperAvailable,
            "engine": engine, "held": networkHeld, "pending": loginStartPending,
            "asking": loginStartPending && loginAnswerDue, "unfinished": loginStartUnfinished,
            "retrying": protectedLoginRetryTimer != nil, "preparing": enginePreparationCurrent,
            "watched": loginWatch.state["armed"] as? Bool == true || loginWatch.state["awaiting_keychain"] as? Bool == true,
            "restarting": sessionRestarting, "connecting": engineRequest.isAsked, "on_demand_busy": onDemand.connectionPending || onDemandDisconnect.waiting,
            "permitted": onDemand.permitsConnection(), "auth_refused": authRefused,
            "trust_failed": gatewayTrustFailed, "credentials": hasCredentials && ProfileStore.loadUsername() != nil,
            "was_up": sessionWasUp, "keychain_refused": keychainRefused, "retryable": retryable,
        ]
    }

    private var loginStartPending: Bool { pendingProtectedStart.map(sessions.isCurrent) ?? false }
    var enginePreparationCurrent: Bool { preparingEngine && sessions.isCurrent(loginSession) }

    /// `facts`: taken earlier by a caller that has cancelled steps since.
    /// `failure`: what a failed step said, shown when nothing tries again.
    /// Returns true when it started something.
    @discardableResult
    func continueLogin(after turn: LoginTurn, facts: [String: Any]? = nil, failure: String? = nil) -> Bool {
        guard !AppRole.isSettings else { return false }
        var started = false
        OnDemandMachine("login_continuation").send(["kind": turn.rawValue], context: facts ?? loginFacts()) { action in
            switch action["kind"] as? String {
            case "connect":
                started = true
                RelayLog.write("login: going on after \(turn.rawValue)")
                connect(how: action["how"] as? String ?? "")
            case "stop" where action["quiet"] as? Bool != true:
                stopLogin(failure.map { $0 + (networkHeld ? "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」" : "") }
                    ?? action["notice"] as? String)
            default: break
            }
        }
        return started
    }

    private func connect(how: String) {
        switch how {
        case "restart": restartSession(at: ProfileStore.loadProfile().server)
        case "release": continueWithoutProtection()
        case "recover": scheduleRestartRecovery(wasActive: awaitingRestartRecovery || state != .disconnected
                                                    || (loginIntentActive && !loginSettled))
        case "later": retryLoginLater()
        default:
            dropLoginSteps()
            // Only a login that has not come up yet keeps the short patience
            // of a click; a session being recovered never gives up (§106).
            let clicked = state == .disconnected && loginStart == .manual
            if !startStoredConnection(allowLookup: loginAllowsLookup, start: clicked ? .manual : .automatic) { stopLogin(nil) }
        }
    }

    /// Whatever was still under way for the login gives way to the next start.
    func dropLoginSteps() {
        sessions.invalidate(.serverChanged)
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        pendingProtectedStart = nil
        resetGatewayPreparation()
        preparingEngine = false
    }

    /// Off, because the user said so: nothing of the login goes on.
    func dropLoginIntent() {
        loginIntentActive = false
        loginSettled = false
        restartSessionGeneration &+= 1
        sessionRestarting = false
        serverSwitchDeferred = false
        pendingProtectedStart = nil
        forgetLoginProgress()
    }

    /// What the service was asked for or showed belongs to an earlier start.
    func forgetLoginProgress() {
        loginAnswerDue = false
        loginStartUnfinished = false
        engineRequest = .none
    }

    func noteLoginRequest(allowLookup: Bool, start: ProtectedLoginStart) {
        // Asked for before the restart got that far: this is its start.
        if sessionRestarting { sessionRestarting = false; restartSessionGeneration &+= 1 }
        loginIntentActive = true
        loginSettled = false
        loginAllowsLookup = allowLookup
        loginStart = start
        if start == .manual { sessionWasUp = false }
        forgetLoginProgress()
    }

    /// A reply for `session` that can no longer go on: nothing of it may keep
    /// looking alive, and somebody has to take over.
    func lateLogin(_ session: UInt64) {
        if pendingProtectedStart == session { pendingProtectedStart = nil }
        if loginSession == session { preparingEngine = false; watchLogin("stopped") }
        continueLogin(after: .late)
    }

    /// Called for every state the service reports, right after it was taken.
    func noteLoginProgress(from old: State, wasDisconnecting: Bool) {
        sessionLostWithService = false
        if state != .disconnected {
            if engineRequest != .none { watchLogin("started") }  // Its engine is there.
            if engineRequest == .taken { engineRequest = .none }
            loginStartUnfinished = false
            // A session from before this App was launched: the user's, too.
            if sessions.untouched { loginIntentActive = true }
            if state == .connected {
                sessionWasUp = true
                protectedLoginRetry.noteProgress()
                loginSettled = false  // Whatever it said before is gone from the screen.
            } else if engineCutOff {
                continueLogin(after: .late)  // Its engine cannot come back by itself.
            }
            return
        }
        guard !isDisconnecting else { return }
        let failedAtOnce = engineRequest == .taken && !detail.isEmpty
        guard old != .disconnected || wasDisconnecting || failedAtOnce else { return }
        if failedAtOnce { engineRequest = .none; preparingEngine = false }
        // The service gives a reason only for a login that ended for good; one it
        // stopped for the next start, or lost with its process, comes without.
        if !detail.isEmpty, !localNetworkRecoveryUnconfirmed, !loginStartPending, protectedLoginRetryTimer == nil,
           !enginePreparationCurrent, !sessionRestarting, !engineRequest.isAsked {
            loginSettled = true
            sessions.invalidate(.disconnect)  // Nor does a relay or password still on its way start it again.
            watchLogin("stopped")
            dropProgressNotice()
        } else {
            continueLogin(after: .late)
        }
    }

    /// The login is over; `notice` is why. The panel never keeps showing a
    /// wait that has nobody behind it.
    func stopLogin(_ notice: String?) {
        loginSettled = true  // Until it is known whether anything says why.
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        if pendingProtectedStart != nil { pendingProtectedStart = nil }
        preparingEngine = false
        if let notice {
            loginProtectionNotice = notice
        } else {
            dropProgressNotice()
        }
        // Without an engine nobody else would ever end this "reconnecting".
        if sessionLostWithService { applyState(stateCode: State.disconnected.rawValue, detail: notice ?? "") }
        loginSettled = loginExplained
    }

    /// Something on screen says why there is no connection.
    private var loginExplained: Bool {
        loginProtectionNotice.map { !Self.loginProgress.contains($0) } ?? false
            || state == .disconnected && !detail.isEmpty && !isDisconnecting
            || gatewayTrustFailed || authRefused || onDemandPaused
    }

    private func dropProgressNotice() {
        if let shown = loginProtectionNotice, Self.loginProgress.contains(shown) { loginProtectionNotice = nil }
    }

    /// Sentences that promise something is happening.
    private static let loginProgress: Set<String> = [
        "正在确认登录前的网络保护", "正在确认登录前的网络拦截", "网络已拦截，正在连接 Cisco",
        ProtectedLoginNotice.preparingGateway, ProtectedLoginNotice.waitingForPhysicalNetwork,
        ProtectedLoginNotice.serviceSlowRetrying, ProtectedLoginNotice.previousSessionStopping,
    ]

    /// A saved account goes one way only (§175.7): into the session while its
    /// engine runs well, otherwise to the login that is being brought up.
    func applyCredentials(certificateChanged: Bool) {
        if sessionTakesCredentials {
            applyCredentialsToRunningSession(certificateChanged: certificateChanged)
        } else {
            continueLogin(after: .accountSaved)
        }
    }

    var sessionTakesCredentials: Bool {
        state != .disconnected && !sessionLostWithService && !engineCutOff && !enginePreparationCurrent
            && protectedLoginRetryTimer == nil && !sessionRestarting && !restartRecoveryPending
    }

    /// The account or server was saved without switching (DESIGN §175): a
    /// login still waiting goes on with the new one, a running one stays.
    func loginSettingsSaved() {
        if AppRole.isSettings { SettingsLink.shared.send("loginSettingsSaved"); return }
        keychainRefused = false
        continueLogin(after: .accountSaved)
    }
}
