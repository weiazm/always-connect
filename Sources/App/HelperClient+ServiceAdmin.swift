import AppKit
import Foundation

extension HelperClient {
    // MARK: - Service installation and updates

    private var helperUpdateSnapshot: HelperUpdateCoordinator.Snapshot {
        HelperUpdateCoordinator.Snapshot(
            stateCode: state.rawValue,
            preparingEngine: preparingEngine,
            hasPendingProtectedStart: pendingProtectedStart != nil,
            protectedLoginRetryPending: protectedLoginRetryPending,
            loginChallengePending: loginChallengePending,
            awaitingCertificatePermission: awaitingCertificatePermission
        )
    }

    func scheduleDeferredHelperUpdateCheck() {
        guard helperUpdateCoordinator.isWaiting else { return }
        DispatchQueue.main.async { [weak self] in
            self?.resumeDeferredHelperUpdateIfReady(force: false)
        }
    }

    private func resumeDeferredHelperUpdateIfReady(generation: UInt64? = nil, force: Bool) {
        guard let activeGen = helperUpdateCoordinator.tryResume(
            generation: generation,
            snapshot: helperUpdateSnapshot,
            force: force
        ) else { return }
        performHelperInstall(generation: activeGen)
    }

    private func performHelperInstall(generation: UInt64, prompt overridePrompt: String? = nil) {
        helperUpdateWaiting = false
        helperUpdatePending = true
        let wasActive = state != .disconnected
        // No disconnect: that would log the session off. The old service
        // ends openconnect without logging off (SIGHUP), and the usual
        // recovery after a service restart (recoverAfterInterruption)
        // connects again with the saved cookie, no phone approval.
        let prompt = overridePrompt ?? (HelperInstaller.installedHelperOutdated
            ? "AlwaysConnect 要更新后台服务（断线时封网用）。" : HelperInstaller.installPrompt)
        HelperInstaller.install(prompt: prompt) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                let callbacks = self.helperUpdateCoordinator.finish(generation: generation)
                self.helperUpdateWaiting = self.helperUpdateCoordinator.isWaiting
                self.helperUpdatePending = self.helperUpdateCoordinator.isPending
                if case .success = result, wasActive, !self.awaitingRestartRecovery {
                    // The interruption may not have reached this App (the
                    // replacement fell between two messages): the install
                    // itself starts the recovery (§30.4).
                    self.scheduleRestartRecovery(wasActive: true)
                } else if !self.awaitingRestartRecovery {
                    self.refreshStatus()
                }
                for callback in callbacks {
                    callback(result)
                }
            }
        }
    }

    /// Install or update the background service from any state
    /// (§26.14, user: "程序应该能兼容各种情况"). Replacing the service
    /// restarts it, which would take a running tunnel down uncleanly; so
    /// a session that is up is ended first, the service replaced, and
    /// the session connected again, whether or not the install went
    /// through (a cancelled password prompt must not leave the VPN off).
    func installHelper(completion: @escaping (Result<Void, Error>) -> Void) {
        if !helperAvailable
            && HelperInstaller.probeUnavailableReason(connectionRefused: helperConnectionRefused) == .usedByAnotherAccount {
            completion(.failure(HelperInstaller.InstallError.usedByAnotherAccount))
            return
        }
        // A login preparing, waiting for the phone, waiting for a 2FA code
        // (including during reconnect), or awaiting certificate permission is
        // let finish first (§26.17, §146.7). Only one update runs at a time;
        // concurrent callers join it and deferred updates auto-resume once
        // state settles (at most 2 minutes backstop, §30.4).
        switch helperUpdateCoordinator.request(snapshot: helperUpdateSnapshot, completion: completion) {
        case .joinedInFlight:
            helperUpdateWaiting = helperUpdateCoordinator.isWaiting
            helperUpdatePending = helperUpdateCoordinator.isPending
        case .deferWait(let generation):
            helperUpdateWaiting = true
            helperUpdatePending = true
            whenSettled(generation: generation, tries: 240)
        case .startNow(let generation):
            performHelperInstall(generation: generation)
        }
    }

    /// Launch (§30.5): this App is newer than the background service it
    /// finds. The update goes first — one administrator password, then
    /// the connection — instead of a separate 更新 click later, and never
    /// under a live session. Cancelled: connect with the service as it
    /// is; the panel keeps offering 更新.
    func updateHelperAtLaunch(thenConnect connect: Bool) {
        guard HelperInstaller.installedHelperOutdated else {
            finishLaunchConnection(connect)
            return
        }
        // Only an idle service is replaced here: one that still runs a
        // session (this App was reopened under it) is left to the panel.
        ask({ proxy, done in proxy.getStatus { code, _ in done(code) } }) { [weak self] (code: Int?) in
            guard let self else { return }
            guard code ?? -1 <= State.disconnected.rawValue else {
                // Service already runs a session: finish launch without triggering a
                // duplicate auto-connect against an outdated Helper (DESIGN §155).
                self.finishLaunchConnection(false)
                return
            }
            let onDone: (Result<Void, Error>) -> Void = { [weak self] result in
                guard let self else { return }
                guard case .success = result else { self.finishLaunchConnection(connect); return }
                // Connect only once the new service answers (§69.10).
                self.waitUntilServiceAnswers(deadline: Date().addingTimeInterval(10)) { [weak self] _ in
                    self?.finishLaunchConnection(connect)
                }
            }
            switch self.helperUpdateCoordinator.request(snapshot: self.helperUpdateSnapshot, completion: onDone) {
            case .joinedInFlight:
                self.helperUpdateWaiting = self.helperUpdateCoordinator.isWaiting
                self.helperUpdatePending = self.helperUpdateCoordinator.isPending
            case .startNow(let generation):
                self.performHelperInstall(generation: generation, prompt: HelperInstaller.updatePrompt)
            case .deferWait(let generation):
                self.helperUpdateWaiting = true
                self.helperUpdatePending = true
                self.whenSettled(generation: generation, tries: 240)
            }
        }
    }

    /// §69.11: hands the user's approval to the installed service, which
    /// updates itself. nil = no answer in 3 s (the caller falls back to the
    /// password path); false + reason = refused; true = started.
    func askServiceToUpdate(_ authorization: Data, completion: @escaping (Bool?, String) -> Void) {
        ask({ proxy, done in proxy.updateService(authorization) { done(($0, $1)) } }) { (answer: (Bool, String)?) in
            completion(answer?.0, answer?.1 ?? "")
        }
    }

    /// After the service was replaced: true once the new one answers
    /// (getStatus), false at `deadline`. Logging in before it is ready
    /// left the first protected login unanswered (§69.10).
    /// `replacing`: the process of the service being replaced (§69.19).
    /// Its answers do not count: during a self-update the new binary is on
    /// disk a few seconds before the swap job ends the old service, and a
    /// login prepared in that gap was lost with it (the new service then
    /// refused the connect: 2026-11-26, twice).
    func waitUntilServiceAnswers(deadline: Date, replacing old: ServiceMark? = nil, completion: @escaping (Bool) -> Void) {
        ask(within: 1, { proxy, done in proxy.getStatus { _, _ in done(true) } }) { [weak self] (answer: Bool?) in
            guard let self else { return }
            if answer != nil, old.map({ self.serviceMark.replaced($0) }) ?? true { completion(true); return }
            if Date() >= deadline { completion(false); return }
            // The old one answers at once: ask again in a second.
            DispatchQueue.main.asyncAfter(deadline: .now() + (answer == nil ? 0 : 1)) {
                self.waitUntilServiceAnswers(deadline: deadline, replacing: old, completion: completion)
            }
        }
    }

    private func whenSettled(generation: UInt64, tries: Int) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self, self.helperUpdateCoordinator.isWaiting,
                  self.helperUpdateCoordinator.generation == generation else { return }
            if !self.helperUpdateSnapshot.shouldDefer {
                self.resumeDeferredHelperUpdateIfReady(generation: generation, force: false)
                return
            }
            if tries > 0 {
                self.whenSettled(generation: generation, tries: tries - 1)
                return
            }
            self.resumeDeferredHelperUpdateIfReady(generation: generation, force: true)
        }
    }

    // MARK: - Network recovery

    /// Panel: the forced restore is about to restart the service. Its
    /// restart must not read as "the service died under a session, so
    /// connect again" — that turned the VPN back on right after the
    /// user asked for the network back (§30.4).
    func prepareForForcedRestore() {
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        sessions.invalidate(.forcedRestore)
        dropTracker.noteUserStop()
        resettingNetwork = true
        onDemand.cancelResume()
        onDemandDisconnect.suspend()
    }

    /// Panel: the forced restore was cancelled or failed.
    func forcedRestoreAbandoned() {
        resettingNetwork = false
        onDemandDisconnect.recover()
    }

    /// Panel: the forced restore went through (or the service is back).
    func forcedRestoreDone() {
        resetGatewayPreparation()
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        preparingEngine = false
        loginIntentActive = false
        loginProtectionNotice = nil
        helperUnresponsive = false
        resettingNetwork = false
        awaitingRestartRecovery = false
        restartRecoveryPending = false
        onDemandDisconnect.recover()
        refreshStatus()
        refreshHeld()
        pushDirectDomains()
    }

    func prepareForNetworkReset() {
        // Hold off auto-reconnect and XPC polling while the administrator
        // password dialog and recovery script run, without mutating settings
        // or tearing down active sessions until the user approves (§153.2).
        resettingNetwork = true
        onDemandDisconnect.suspend()
    }

    func networkResetCancelled() {
        resettingNetwork = false
        onDemandDisconnect.recover()
        refreshStatus()
        refreshHeld()
        let resume = NetworkReset.cancelResumeAction(
            restartRecoveryPending: restartRecoveryPending,
            helperAvailable: helperAvailable,
            awaitingRestartRecovery: awaitingRestartRecovery,
            isDisconnected: state == .disconnected,
            isWaitingForNetwork: state == .reconnecting && detail == "等待网络恢复",
            loginIntentActive: loginIntentActive,
            preparingEngine: preparingEngine,
            pendingProtectedStart: pendingProtectedStart != nil,
            protectedLoginRetryPending: protectedLoginRetry.pending,
            endingApp: endingApp,
            gatewayTrustFailed: gatewayTrustFailed,
            authRefused: authRefused || terminalReasonCode == 7,
            onDemandPermits: onDemand.permitsConnection()
        )
        switch resume {
        case .none: break
        case .scheduleRestartRecovery(let wasActive):
            scheduleRestartRecovery(wasActive: wasActive)
        case .resumeLogin:
            _ = startStoredConnection()
        }
    }

    /// Ambiguous timeout recovery (§161): keep `resettingNetwork == true` while
    /// reading the real service status and PF hold state from the background
    /// service, then apply the real state and clear `resettingNetwork`.
    func finishNetworkResetAfterRefresh(persistDisabled: Bool, completion: @escaping () -> Void) {
        ask(within: 3, { proxy, done in proxy.getStatus { done(($0, $1)) } }) { [weak self] (st: (Int, String)?) in
            guard let self else { completion(); return }
            self.ask(within: 3, { proxy, done in proxy.getNetworkHeld(withReply: done) }) { [weak self] (held: Bool?) in
                guard let self else { completion(); return }
                if let (code, detail) = st {
                    self.markHelperReachable()
                    self.applyState(stateCode: code, detail: detail)
                }
                if let held { self.networkHeld = held }
                self.networkResetFinished(persistDisabled: persistDisabled)
                completion()
            }
        }
    }

    func networkResetFinished(persistDisabled: Bool = true) {
        // 恢复网络 turns off everything of ours, the proxies too (§69.20, §153.2):
        // persisted only after the administrator password was accepted and the
        // recovery script actually executed.
        if persistDisabled {
            var stored = ProfileStore.loadAppSettings()
            let pauseProxies = !stored.activeProxyRoutes.isEmpty
            let pauseEgress = stored.egressProtection?.enabled == true
            if pauseProxies { stored.proxiesPaused = true }
            if pauseEgress { stored.egressProtection?.enabled = false }
            if pauseProxies || pauseEgress {
                ProfileStore.saveAppSettings(stored, updatingEgress: pauseEgress)
            }
        }
        cancelProtectedLoginRetry()
        watchLogin("stopped")
        sessions.invalidate(.forcedRestore)
        dropTracker.noteUserStop()
        onDemand.cancelResume()
        takeRelay()?.stop()
        retiringRelay?.stop()
        retiringRelay = nil
        resetGatewayPreparation()
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        preparingEngine = false
        loginIntentActive = false
        loginProtectionNotice = nil
        helperUnresponsive = false
        awaitingRestartRecovery = false
        restartRecoveryPending = false
        proxyOnlyRunning = false
        proxyOnlyError = nil
        resettingNetwork = false
        onDemandDisconnect.recover()
        refreshStatus()
        refreshHeld()
        // The reset restarted the service: tell it again what should run
        // (§94.3). Recovery after an interruption skips a reset in progress.
        pushDirectDomains()
    }

    /// Launch: the network gate let go on its own while the App was
    /// gone (§25.2) — tell the user once.
    func checkLastRelease() {
        ask({ proxy, done in proxy.getLastRelease { done(($0, $1)) } }) { (release: (String, Double)?) in
            let key = "AlwaysConnectLastReleaseShown"
            guard let (reason, at) = release, reason == "app-gone",
                  at > UserDefaults.standard.double(forKey: key) else { return }
            UserDefaults.standard.set(at, forKey: key)
            Notifier.shared.notifyReleasedWhileAway()
        }
    }

    func armNetworkFallback(_ deadline: Int64, completion: @escaping (Bool, String) -> Void) {
        networkFallbackRPC(timeout: 3, { $0.armNetworkFallback(deadline, withReply: $1) }, completion: completion)
    }

    func disarmNetworkFallback(completion: @escaping (Bool, String) -> Void) {
        // Disarming waits for launchd to remove the fallback job.
        networkFallbackRPC(timeout: 25, { $0.disarmNetworkFallback(withReply: $1) }, completion: completion)
    }

    private func networkFallbackRPC(
        timeout: Int,
        _ call: @escaping (AlwaysConnectHelperProtocol, @escaping (Bool, String) -> Void) -> Void,
        completion: @escaping (Bool, String) -> Void
    ) {
        guard !helperUpdatePending else {
            completion(false, "后台服务正在更新，请稍后再运行测试")
            return
        }
        guard HelperInstaller.installedHelperMatchesBundle else {
            completion(false, "要先安装或更新后台服务")
            return
        }
        ask(within: TimeInterval(timeout), { proxy, done in call(proxy) { done(($0, $1)) } }) { (answer: (Bool, String)?) in
            completion(answer?.0 ?? false, answer?.1 ?? "后台服务 \(timeout) 秒内没有确认断网兜底")
        }
    }

    // MARK: - Drop history (Diagnostics page, DESIGN.md §21.21)

    /// Deletes one drop record. The panel's "上次掉线" follows the list,
    /// so deleting the newest one shows the one before it (or nothing).
    func deleteDrop(_ id: DropRecord.ID) {
        if AppRole.isSettings { SettingsLink.shared.send("deleteDrop", id.uuidString); return }
        dropHistory.removeAll { $0.id == id }
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = dropHistory.last
    }

    func clearDropHistory() {
        if AppRole.isSettings { SettingsLink.shared.send("clearDropHistory"); return }
        dropHistory = []
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = nil
    }

    /// Adds a finished episode; a drop of the same sleep folds into
    /// the sleep's record (DESIGN.md §41). Returns the record it is in.
    @discardableResult
    func appendDrop(_ record: DropRecord) -> DropRecord.ID? {
        dropHistory = ProfileStore.trimmedDropHistory(DropRecord.appending(record, to: dropHistory))
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = dropHistory.last
        return dropHistory.last?.id
    }

    /// Sleep windows for the drop history (DESIGN.md §41): "will sleep"
    /// opens one, the screens waking closes it (dark wakes wake none).
    func watchSleep() {
        let center = NSWorkspace.shared.notificationCenter
        sleepObservers = [
            center.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
                self?.dropTracker.noteSleep()
            },
            center.addObserver(forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main) { [weak self] _ in
                self?.dropTracker.noteWake()
                self?.reachability.networkChanged()
            },
        ]
    }

    /// Refines the record of an episode that just ended in
    /// "disconnected" with the engine's terminal reason.
    /// The final retry count comes with it.
    func applyTerminalToDrop(_ reason: Int, retries: Int? = nil) {
        guard let pending = recordAwaitingTerminal else { return }
        recordAwaitingTerminal = nil
        guard let index = dropHistory.firstIndex(where: { $0.id == pending.id }) else { return }
        var record = dropHistory[index].applyingTerminal(reason)
        if let retries, retries > pending.episodeRetries {
            record.retries = (record.retries ?? 0) + retries - pending.episodeRetries
        }
        dropHistory[index] = record
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = dropHistory.last
    }

    static func dropEvent(_ state: State) -> DropEpisodeTracker.Event {
        switch state {
        case .connected: return .connected
        case .reconnecting: return .reconnecting
        case .awaitingApproval: return .awaitingApproval
        case .connecting, .authenticating: return .connecting
        case .disconnected: return .disconnected
        }
    }

    // MARK: - Diagnostics XPC (additive methods, timeout-guarded)

    /// Every call below may target an old Helper that never replies;
    /// the 3-second timeout turns that into a nil fallback instead
    /// of a hang (see HelperXPC.swift upgrade-safety note).
    func evaluateRule(
        app: String,
        domain: String,
        ip: String,
        rules: [Rule],
        defaultMode: DefaultMode,
        completion: @escaping ((Int, String)?) -> Void
    ) {
        let rulesJSON = String(
            data: (try? JSONEncoder().encode(rules)) ?? Data("[]".utf8),
            encoding: .utf8) ?? "[]"
        ask({ proxy, done in
            proxy.evaluateRule(
                app: app, domain: domain, ip: ip,
                rulesJSON: rulesJSON, defaultMode: defaultMode == .secure ? 0 : 1
            ) { done(($0, $1)) }
        }, completion: completion)
    }

    func fetchStats(completion: @escaping ((Int64, Int64, String)?) -> Void) {
        ask({ proxy, done in proxy.getStats { done(($0, $1, $2)) } }) { [weak self] (stats: (Int64, Int64, String)?) in
            self?.endReadOnlyConnection()
            completion(stats)
        }
    }

    /// Live connections for the 连接 page (§28.7). nil = no answer in
    /// 3 s, or a background service that does not have the method yet
    /// (never asked: an unknown method drops the XPC connection).
    func fetchConnections(completion: @escaping ([ConnectionRow]?) -> Void) {
        let done: ([ConnectionRow]?) -> Void = { [weak self] result in
            self?.endReadOnlyConnection()
            completion(result)
        }
        guard !HelperInstaller.installedHelperOutdated else { done(nil); return }
        ask({ proxy, reply in
            // Decoded off the main queue: the list can be long.
            proxy.getConnections { reply(try? JSONDecoder().decode([ConnectionRow].self, from: Data($0.utf8))) }
        }) { (rows: [ConnectionRow]??) in done(rows ?? nil) }
    }

    func runLeakCheck(completion: @escaping (DiagnosticCheckupPolicy.Reply) -> Void) {
        DiagnosticCheckupPolicy.request(send: { reply in
            ask(within: 8, { $0.runLeakCheck(withReply: $1) }) { (json: String?) in json.map(reply) }
        }) { [weak self] result in
            self?.endReadOnlyConnection()
            completion(result)
        }
    }

    /// Held-network flag (DESIGN.md §20.9). Completion nil on 3s
    /// timeout (old Helper): treated as not held, the pre-§20.9 view.
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) {
        ask({ $0.getNetworkHeld(withReply: $1) }, completion: completion)
    }

    /// Terminal reason + drop-episode retries (DESIGN.md §十九).
    /// Completion nil on 3s timeout (old Helper).
    func fetchSessionInfo(completion: @escaping ((Int, Int)?) -> Void) {
        ask({ proxy, done in proxy.getSessionInfo { done(($0, $1)) } }, completion: completion)
    }
}
