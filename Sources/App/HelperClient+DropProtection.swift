import Foundation

/// 断线保护: telling the service, and what turning it on or off does to a login
/// under way (DESIGN §26.19, §173).
extension HelperClient {
    /// The panel or the General page flipped drop protection: apply it
    /// to the live session at once by telling the background service
    /// (§26.19).
    func dropProtectionChanged() {
        if AppRole.isSettings { SettingsLink.shared.send("dropProtectionChanged"); return }
        resetGatewayPreparation()
        updateEgressMonitoring()
        syncPreProtectionNotice()
        if !ProfileStore.loadAppSettings().isDropProtectionOn {
            // A login still waiting for the service or the network. Turning
            // protection off opens the network; it does not take the
            // connection back (§173).
            let waiting = pendingProtectedStart != nil || protectedLoginRetryPending
            let goesOn = waiting && loginIntentActive && !gatewayTrustFailed && onDemand.permitsConnection()
            if waiting && !goesOn { disconnect() }
            rejectedLoginHeld = false
            loginProtectionNotice = nil
            if goesOn {
                cancelProtectedLoginRetry()
                pendingProtectedStart = nil
                watchLogin("stopped")
                continueWithoutProtection()
                return
            }
            // One already preparing its relay goes on by itself.
            if state == .disconnected && !preparingEngine { loginIntentActive = false }
        } else if state != .connected, loginIntentActive || state != .disconnected {
            // A previously unprotected login cannot keep running on an unverified path.
            // Applying the login barrier precedes the engine's next authentication.
            cancelProtectedLoginRetry()  // an unprotected wait would swallow this start
            _ = connectWithStoredCredentials()
            return
        }
        pushDropProtection { [weak self] in self?.refreshAfterDropSetting() }
    }

    /// The network is let go first, then the login starts again: no
    /// disconnect in between, so the service keeps the saved session and the
    /// phone is not asked twice. Counts as a waiting login until then, and
    /// asks again while the service does not answer (it may be restarting).
    private func continueWithoutProtection() {
        guard let delay = protectedLoginRetry.wait(for: .service, start: .automatic) else { return }
        let session = sessions.start()
        let current = { [weak self] () -> Bool in
            guard let self else { return false }
            return self.sessions.isCurrent(session) && self.protectedLoginRetryPending && self.loginIntentActive
                && !self.endingApp && !self.resettingNetwork && !self.gatewayTrustFailed && self.onDemand.permitsConnection()
        }
        pushDropProtection { [weak self] in
            self?.refreshAfterDropSetting()
            guard current() else { return }
            self?.fetchNetworkHeld { [weak self] held in
                guard let self, current() else { return }
                if let held {
                    if self.state == .disconnected { self.networkHeld = held }
                    self.cancelProtectedLoginRetry()
                    _ = self.startStoredConnection()
                    return
                }
                let timer = DispatchWorkItem { [weak self] in
                    guard let self, current() else { return }
                    _ = self.protectedLoginRetry.timerFired(physicalReady: true)
                    self.continueWithoutProtection()
                }
                self.protectedLoginRetryTimer = timer
                DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: timer)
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
        ask({ $0.setDropProtection(on, withReply: $1) }) { answer in
            // Only an outdated helper ignores drop protection; a 3 s timeout on a
            // matching helper is transient and must not lock the UI into the
            // outdated-helper warning (DESIGN §155).
            self.helperIgnoresDropSetting = false
            if answer == nil { self.refreshHeld() }
            completion?()
        }
    }

    /// The switch changed: the reminder and the status line follow it.
    private func refreshAfterDropSetting() {
        refreshHeld()
        updateHoldReminder()
        objectWillChange.send()
    }

    func updateHoldReminder() {
        let paused = (state == .reconnecting || state == .disconnected) && networkHeld
        if !paused {
            holdReminder?.invalidate()
            holdReminder = nil
        } else if holdReminder == nil {
            holdReminder = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { _ in
                Notifier.shared.remindHeld()
            }
        }
    }
}
