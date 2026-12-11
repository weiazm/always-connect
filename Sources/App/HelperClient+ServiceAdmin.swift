import AppKit
import Foundation

extension HelperClient {
    // MARK: - Service installation and updates

    /// Install or update the background service from any state
    /// (§26.14, user: "程序应该能兼容各种情况"). Replacing the service
    /// restarts it, which would take a running tunnel down uncleanly; so
    /// a session that is up is ended first, the service replaced, and
    /// the session connected again, whether or not the install went
    /// through (a cancelled password prompt must not leave the VPN off).
    func installHelper(waited: Bool = false, completion: @escaping (Result<Void, Error>) -> Void) {
        // A login waiting for the phone is let finish first: replacing
        // the service would throw that approval away (§26.17, the user
        // got two approval pushes). At most 2 minutes, once (§30.4).
        let loggingIn: Set<State> = [.connecting, .authenticating, .awaitingApproval]
        if !waited, !usesCisco, loggingIn.contains(state) {
            helperUpdateWaiting = true
            helperUpdatePending = true
            whenSettled(tries: 240) { self.installHelper(waited: true, completion: completion) }
            return
        }
        helperUpdateWaiting = false
        helperUpdatePending = true
        let wasActive = !usesCisco && state != .disconnected
        // No disconnect: that would log the session off. The old service
        // ends openconnect without logging off (SIGHUP), and the usual
        // recovery after a service restart (recoverAfterInterruption)
        // connects again with the saved cookie, no phone approval. A
        // Cisco session is not inside the service at all; it only gets
        // its drop protection re-sent.
        let prompt = HelperInstaller.installedHelperOutdated
            ? "AlwaysConnect 要更新后台服务（断线时封网用）。" : HelperInstaller.installPrompt
        HelperInstaller.install(prompt: prompt) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                self.helperUpdatePending = false
                if case .success = result, wasActive, !self.awaitingRestartRecovery {
                    // The interruption may not have reached this App (the
                    // replacement fell between two messages): the install
                    // itself starts the recovery (§30.4).
                    self.scheduleRestartRecovery(wasActive: true)
                } else if !self.awaitingRestartRecovery {
                    self.refreshStatus()
                }
                self.cisco?.rearm()
                completion(result)
            }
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
        ensureConnection { proxy in
            var finished = false
            let decide: (Int) -> Void = { [weak self] code in
                guard let self, !finished else { return }
                finished = true
                guard code <= State.disconnected.rawValue else {
                    self.finishLaunchConnection(connect)
                    return
                }
                self.helperUpdatePending = true
                HelperInstaller.install(prompt: HelperInstaller.updatePrompt) { [weak self] result in
                    DispatchQueue.main.async {
                        guard let self else { return }
                        self.helperUpdatePending = false
                        self.refreshStatus()
                        guard case .success = result else { self.finishLaunchConnection(connect); return }
                        // Connect only once the new service answers (§69.10).
                        self.waitUntilServiceAnswers(deadline: Date().addingTimeInterval(10)) { [weak self] _ in
                            self?.finishLaunchConnection(connect)
                        }
                    }
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { decide(-1) }
            proxy.getStatus { code, _ in DispatchQueue.main.async { decide(code) } }
        }
    }

    /// §69.11: hands the user's approval to the installed service, which
    /// updates itself. nil = no answer in 3 s (the caller falls back to the
    /// password path); false + reason = refused; true = started.
    func askServiceToUpdate(_ authorization: Data, completion: @escaping (Bool?, String) -> Void) {
        var pending = true
        func finish(_ started: Bool?, _ reason: String) {
            guard pending else { return }
            pending = false
            completion(started, reason)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(nil, "") }
        ensureConnection { proxy in
            proxy.updateService(authorization) { started, reason in
                DispatchQueue.main.async { finish(started, reason) }
            }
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
        var answered = false
        ensureConnection { proxy in
            proxy.getStatus { _, _ in
                DispatchQueue.main.async {
                    guard !answered else { return }
                    if let old, !self.serviceMark.replaced(old) { return }  // the old one: ask again
                    answered = true
                    completion(true)
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
            guard let self, !answered else { return }
            answered = true
            if Date() >= deadline { completion(false); return }
            self.waitUntilServiceAnswers(deadline: deadline, replacing: old, completion: completion)
        }
    }

    private func whenSettled(tries: Int, _ body: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self else { return }
            let loggingIn: Set<State> = [.connecting, .authenticating, .awaitingApproval]
            if loggingIn.contains(self.state), tries > 0 {
                self.whenSettled(tries: tries - 1, body)
                return
            }
            body()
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
        protection.invalidate(.forcedRestore)
        dropTracker.noteUserStop()
        resettingNetwork = true
        onDemand.cancelResume()
        onDemandDisconnect.suspend()
    }

    /// Panel: the forced restore was cancelled or failed.
    func forcedRestoreAbandoned() {
        resettingNetwork = false
        protection.restoreAbandoned(managing: cisco?.isManaging == true, usesCisco: usesCisco) { [weak self] in
            self?.cisco?.rearm()
        }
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
        onDemandDisconnect.recover()
        refreshStatus()
    }

    func prepareForNetworkReset() {
        resettingNetwork = true
        // 恢复网络 turns off everything of ours, the proxies too (§69.20):
        // the switch shows it, the user turns them on again.
        // Exit protection pauses the same way (§94.3): it runs inside the
        // proxy-only session the reset ends, so leaving its switch on made
        // the panel say 保护中 while nothing enforced it.
        var stored = ProfileStore.loadAppSettings()
        let pauseProxies = !stored.activeProxyRoutes.isEmpty
        let pauseEgress = stored.egressProtection?.enabled == true
        if pauseProxies { stored.proxiesPaused = true }
        if pauseEgress { stored.egressProtection?.enabled = false }
        if pauseProxies || pauseEgress {
            ProfileStore.saveAppSettings(stored, updatingEgress: pauseEgress)
        }
        stopProxyOnly()
        resetGatewayPreparation()
        if loginIntentActive || switchIsOn || networkHeld { disconnect() }
    }

    func networkResetFinished() {
        resettingNetwork = false
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        preparingEngine = false
        loginIntentActive = false
        loginProtectionNotice = nil
        refreshStatus()
        refreshHeld()
        // The reset restarted the service: tell it again what should run
        // (§94.3). Recovery after an interruption skips a reset in progress.
        pushDirectDomains()
    }

    /// Launch: the network gate let go on its own while the App was
    /// gone (§25.2) — tell the user once.
    func checkLastRelease() {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finished = true }
            proxy.getLastRelease { reason, at in
                DispatchQueue.main.async {
                    guard !finished else { return }
                    finished = true
                    let key = "AlwaysConnectLastReleaseShown"
                    guard reason == "app-gone", at > UserDefaults.standard.double(forKey: key) else { return }
                    UserDefaults.standard.set(at, forKey: key)
                    Notifier.shared.notifyReleasedWhileAway()
                }
            }
        }
    }

    func armNetworkFallback(_ deadline: Int64, completion: @escaping (Bool, String) -> Void) {
        networkFallbackRPC(timeout: 3, { $0.armNetworkFallback(deadline, withReply: $1) }, completion: completion)
    }

    func disarmNetworkFallback(completion: @escaping (Bool, String) -> Void) {
        // Allow time for the service's host network restore and readback (§94.9).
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
        var pending = true
        func finish(_ ok: Bool, _ message: String) {
            guard pending else { return }
            pending = false
            completion(ok, message)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(timeout)) {
            finish(false, "后台服务 \(timeout) 秒内没有确认断网兜底")
        }
        ensureConnection { proxy in
            call(proxy) { ok, message in DispatchQueue.main.async { finish(ok, message) } }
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
            },
        ]
    }

    /// Refines the record of an episode that just ended in
    /// "disconnected" with the engine's terminal reason.
    /// The own connection's final retry count comes with it.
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
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.evaluateRule(
                app: app, domain: domain, ip: ip,
                rulesJSON: rulesJSON, defaultMode: defaultMode == .secure ? 0 : 1
            ) { direction, reason in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion((direction, reason)) }
                }
            }
        }
    }

    func fetchStats(completion: @escaping ((Int64, Int64, String)?) -> Void) {
        let done: ((Int64, Int64, String)?) -> Void = { [weak self] result in
            self?.endReadOnlyConnection()
            completion(result)
        }
        if usesCisco {
            guard state == .connected else { done((0, 0, "")); return }
            // Read-only and independent of the pf switch / Helper version.
            // Keep the CLI off the main thread and away from login's queue.
            DispatchQueue.global(qos: .utility).async {
                // The real CLI takes about 3 seconds even on a live session.
                let result = CiscoEngine.run(["stats"], timeout: 8)
                let counters = result.status == 0 ? CiscoTrafficStats.parse(result.output) : nil
                let tunnel = counters != nil ? CiscoEngine.defaultRouteInterface() : nil
                DispatchQueue.main.async {
                    guard self.state == .connected else { done((0, 0, "")); return }
                    if let counters, let tunnel {
                        done((counters.bytesIn, counters.bytesOut, tunnel))
                    } else {
                        done(nil)
                    }
                }
            }
            return
        }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; done(nil) }
            }
            proxy.getStats { bytesIn, bytesOut, tunnelIf in
                DispatchQueue.main.async {
                    if !finished { finished = true; done((bytesIn, bytesOut, tunnelIf)) }
                }
            }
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
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; done(nil) }
            }
            proxy.getConnections { json in
                let rows = try? JSONDecoder().decode([ConnectionRow].self, from: Data(json.utf8))
                DispatchQueue.main.async {
                    if !finished { finished = true; done(rows) }
                }
            }
        }
    }

    func runLeakCheck(completion: @escaping (DiagnosticCheckupPolicy.Reply) -> Void) {
        DiagnosticCheckupPolicy.request(send: { reply in
            ensureConnection { $0.runLeakCheck(withReply: reply) }
        }) { [weak self] result in
            self?.endReadOnlyConnection()
            completion(result)
        }
    }

    /// Held-network flag (DESIGN.md §20.9). Completion nil on 3s
    /// timeout (old Helper): treated as not held, the pre-§20.9 view.
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.getNetworkHeld { held in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion(held) }
                }
            }
        }
    }

    /// Terminal reason + drop-episode retries (DESIGN.md §十九).
    /// Completion nil on 3s timeout (old Helper).
    func fetchSessionInfo(completion: @escaping ((Int, Int)?) -> Void) {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.getSessionInfo { reason, retries in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion((reason, retries)) }
                }
            }
        }
    }

    /// Fetch only when exporting; keep the timeline out of recurring snapshots.
    func ciscoTimelineForDiagnostics(_ completion: @escaping (String) -> Void) {
        if AppRole.isSettings {
            SettingsLink.shared.send("ciscoTimeline") { result in
                completion(result ?? "未收到菜单栏 App 的时间线回复\n")
            }
            return
        }
        completion(ciscoEngine?.timelineText ?? "Cisco 引擎不可用\n")
    }
}
