import Foundation

extension HelperClient {
    func setupOnDemand() {
        onDemand.active = { [weak self] in self?.switchIsOn == true }
        onDemand.autoConnect = { ProfileStore.loadProfile().autoConnectOnLaunch }
        onDemand.collect = { [weak self] ssid, done in
            guard let self else { return }
            if self.onDemandPathReady {
                done(self.networkFacts.collect(path: self.pathMonitor.currentPath, needsSSID: ssid))
            } else {
                self.pendingOnDemandFacts = (ssid, done)
            }
        }
        onDemand.probe = { [weak self] probe, facts, done in
            let task = OnDemandNetworkProbe()
            self?.onDemandProbe = task
            task.run(probe, interface: self?.networkFacts.interface, servers: facts.servers) { result in
                if self?.onDemandProbe === task { self?.onDemandProbe = nil }
                done(result)
                _ = task  // retain until the bounded operation completes
            }
        }
        onDemand.cancelProbe = { [weak self] in
            self?.onDemandDebounce?.cancel()
            self?.onDemandProbe?.cancel()
            self?.onDemandProbe = nil
        }
        setupOnDemandDisconnection()
        setupReachability()
        onDemand.disconnect = { [weak self] in
            // Still asked for: a service that is gone cannot end the session itself.
            self?.awaitingRestartRecovery = false
            self?.sessions.invalidate(.onDemandStop)
            self?.onDemandDisconnect.begin()
        }
        onDemand.holdLaunch()
        onDemand.waiting = { [weak self] in self?.onDemandDisconnect.waiting == true }
        onDemand.connect = { [weak self] in _ = self?.startStoredConnection() }
        onDemand.connectAtLaunch = { [weak self] in _ = self?.startStoredConnection(allowLookup: true) }
        onDemand.stopUser = { [weak self] in self?.disconnect() }
        onDemand.recheck = { [weak self] in self?.onDemandDisconnect.recheck() }
        onDemand.debounce = { [weak self] delay, done in
            let work = DispatchWorkItem(block: done)
            self?.onDemandDebounce = work
            DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
        }
        onDemand.refreshService = { [weak self] in
            self?.endRestartRecovery()
            self?.markHelperReachable()
            self?.onDemandDisconnect.recover()
            self?.refreshStatus()
        }
        onDemand.authRefusedChanged = { ProfileStore.saveAuthRefused($0) }
        onDemand.changed = { [weak self] in
            guard let self else { return }
            self.onDemandPaused = self.onDemand.state.paused
            self.onDemandRuleName = self.onDemand.ruleName
            self.authRefused = self.onDemand.authRefused
        }
        if ProfileStore.loadAuthRefused() {
            onDemand.credentialsRefused()
            authRefused = onDemand.authRefused
        }
        networkFacts.networkChanged = { [weak self] in self?.scheduleOnDemandEvaluation() }
        onDemandSettingsChanged()
    }

    /// These callbacks are also exercised by the source-wiring fault harness.
    private func setupOnDemandDisconnection() {
        onDemandDisconnect.stop = { [weak self] token, localStopped, replied in
            guard let self else { return }
            Observability.record(.disconnected, .onDemand)
            self.disconnect(
                completion: { if $0 { replied() } },
                onLocalStopped: localStopped,
                isCurrent: { [weak self] in self?.onDemandDisconnect.isCurrent(token) == true })
        }
        onDemandDisconnect.verifyIdle = { [weak self] done in self?.verifyOnDemandIdle(done) }
        onDemandDisconnect.needsAttention = { [weak self] in self?.helperUnresponsive = true }
        onDemandDisconnect.restartRecovery = { [weak self] active in
            guard let self else { return }
            // Every request to a service that is gone ends its connection once
            // more: the tries already counting go on, not from the start (§175.8).
            if self.restartRecoveryPending { self.awaitingRestartRecovery = self.awaitingRestartRecovery || active; return }
            self.scheduleRestartRecovery(wasActive: active)
        }
        onDemandDisconnect.settled = { [weak self] in
            self?.helperUnresponsive = false
            self?.onDemand.disconnectSettled()
        }
    }

    /// Report raw observations. Rust checks the generation, deadline and idle conditions.
    /// Both RPCs use one proxy, fencing the preceding disconnect on the service queue.
    private func verifyOnDemandIdle(_ done: @escaping (Int, Bool) -> Void) {
        ask({ proxy, reply in
            proxy.getStatus { code, _ in proxy.getNetworkHeld { reply((code, $0)) } }
        }) { (idle: (Int, Bool)?) in
            if let (code, held) = idle { done(code, held) }
        }
    }

    func onDemandSettingsChanged() {
        if AppRole.isSettings {
            SettingsLink.shared.send("onDemandChanged")
            return
        }
        onDemandDebounce?.cancel()
        pendingOnDemandFacts = nil
        let settings = ProfileStore.loadAppSettings()
        networkFacts.watch(enabled: settings.onDemandEnabled == true)
        onDemand.configure(enabled: settings.onDemandEnabled == true, rules: settings.onDemandRules ?? [])
        onDemandDisconnect.recheck()
    }

    func scheduleOnDemandEvaluation() {
        onDemand.networkWillChange()
    }

    func finishLaunchConnection(_ automatic: Bool) {
        onDemand.launchFinished(automatic)
        syncProxyOnly()
    }
}
