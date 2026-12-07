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
        onDemand.disconnect = { [weak self] in
            self?.awaitingRestartRecovery = false
            self?.protection.invalidate(.onDemandStop)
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
            self?.awaitingRestartRecovery = false
            self?.markHelperReachable()
            self?.onDemandDisconnect.recover()
            self?.refreshStatus()
        }
        onDemand.changed = { [weak self] in
            guard let self else { return }
            self.onDemandPaused = self.onDemand.state.paused
            self.onDemandRuleName = self.onDemand.ruleName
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
                completion: replied,
                onLocalStopped: localStopped,
                isCurrent: { [weak self] in self?.onDemandDisconnect.isCurrent(token) == true })
        }
        onDemandDisconnect.usesCisco = { [weak self] in self?.usesCisco == true }
        onDemandDisconnect.verifyIdle = { [weak self] timeout, done in self?.verifyOnDemandIdle(timeout: timeout, done) }
        onDemandDisconnect.needsAttention = { [weak self] in self?.helperUnresponsive = true }
        onDemandDisconnect.restartRecovery = { [weak self] active in
            self?.scheduleRestartRecovery(wasActive: active)
        }
        onDemandDisconnect.settled = { [weak self] in
            self?.helperUnresponsive = false
            self?.onDemand.disconnectSettled()
        }
    }

    /// Report raw observations. Rust checks the generation, deadline and idle conditions.
    /// Both RPCs use one proxy, fencing the preceding disconnect on the service queue.
    private func verifyOnDemandIdle(timeout: TimeInterval, _ done: @escaping (Int, Bool, String?) -> Void) {
        ensureConnection { proxy in
            proxy.getStatus { code, _ in
                proxy.getNetworkHeld { held in
                    DispatchQueue.main.async {
                        // Keep all reducer calls and App state reads on the main queue.
                        // Only the bounded CLI I/O itself runs on the utility queue.
                        if self.usesCisco {
                            DispatchQueue.global(qos: .utility).async {
                                let result = CiscoEngine.run(["state"], timeout: timeout)
                                let state = result.status == 0 ? CiscoEngine.parseState(result.output) : "Unknown"
                                DispatchQueue.main.async { done(code, held, state) }
                            }
                        } else {
                            done(code, held, nil)
                        }
                    }
                }
            }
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
