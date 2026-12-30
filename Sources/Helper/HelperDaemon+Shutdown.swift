import Foundation

extension HelperDaemon {
    /// One tick of the idle-exit state machine (DESIGN §153.3, R2-11A).
    func stepIdleExit(checks: inout UInt32, retries: inout UInt32, allowLedgerRetry: Bool) {
        switch CLIOrchestrator.idleExitStep(
            sessionIdle: session.isIdle, idleChecks: &checks,
            ledgerRetries: &retries, allowLedgerRetry: allowLedgerRetry
        ) {
        case .wait: break
        case .exitClean: exitIdle()
        case .retryLedger:
            let outcome = CLIOrchestrator.undoJournalAtStart()
            HelperSession.log("idle: retried pending route-ledger cleanup -> \(outcome)")
        case .exitWithPendingLedger:
            HelperSession.log("idle: route-ledger cleanup still pending after retries, keeping ledger and exiting")
            exitIdle()
        }
    }

    func exitIdle() {
        HelperSession.log("idle, exiting")
        ac_managed_proxy_stop_all()
        Self.endOwnProcesses()
        ac_network_events_flush(1)
        Observability.flush()
        exit(0)
    }
}

extension HelperSession {
    /// SIGTERM from launchd.
    ///
    /// - `releaseNetwork == false` (service update in progress, marked by
    ///   `service-update.pending`): keep pf held for the replacement service
    ///   to adopt; finish any already-stopping connection first (§80), then
    ///   end openconnect with SIGHUP so the saved cookie survives the swap.
    /// - `releaseNetwork == true` (SIGTERM without a fresh update marker,
    ///   e.g. the user turned the background item off in Login Items, or
    ///   system shutdown, DESIGN §140.1): treat as an intentional quit —
    ///   release pf and restore routes/DNS instead of leaving the Mac blocked.
    ///   Bounded well inside launchd's 20 s SIGKILL window.
    /// Shared forced-stop fallback when stopping engines do not finish within the
    /// bounded wait: terminate children, restore routes/DNS/PF without waiting
    /// for the wedged engine, and return whether local network recovery is confirmed.
    @discardableResult
    func forceStopAndRestoreLocalNetwork(
        engines: [CLIOrchestrator],
        reason: String,
        proxyOnlyActive: Bool
    ) -> Bool {
        engines.forEach { $0.killChild() }
        CLIOrchestrator.restoreLocalNetworkWithoutEngine(
            reason: reason, proxyOnlyActive: proxyOnlyActive)
        // Guarantee PF is released even if a late engine event raced before killChild took effect.
        NetworkGuard.shared.release(holder: nil, reason: reason)
        return !CLIOrchestrator.localNetworkHeldLocked()
    }

    /// On `queue`: disconnect 5 s timeout fallback. Runs the blocking
    /// SIGHUP->SIGKILL wait off `queue` so XPC status/connect/disconnect calls
    /// stay responsive, then re-checks `startGeneration` before restoring routes/PF.
    func forceStopAfterDisconnectTimeout(
        stopping: CLIOrchestrator,
        generation: Int,
        reason: String
    ) {
        guard stoppingEngine === stopping else { return }
        Self.log("disconnect: stopping engine did not finish within \(Int(stopTimeout)) s; forcing child stop and local network restore")
        if startGeneration != generation {
            stoppingEngine = nil
            stoppingParameters = nil
            stoppingDeadline = nil
            DispatchQueue.global(qos: .userInitiated).async { stopping.killChild() }
            return
        }
        stoppingDeadline = Date().addingTimeInterval(3)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            stopping.killChild()
            guard let self else { return }
            self.queue.async {
                if self.stoppingEngine === stopping {
                    self.stoppingEngine = nil
                    self.stoppingParameters = nil
                    self.stoppingDeadline = nil
                }
                guard self.startGeneration == generation else { return }
                CLIOrchestrator.restoreLocalNetworkWithoutEngine(
                    reason: reason, proxyOnlyActive: self.proxyOnly != nil)
                NetworkGuard.shared.release(holder: nil, reason: reason)
                self.publishManualStop()
            }
        }
    }

    func shutdown(releaseNetwork: Bool = false) {
        if !releaseNetwork {
            let (current, winding) = queue.sync { () -> (CLIOrchestrator?, [CLIOrchestrator]) in
                (engine, [engine, stoppingEngine].compactMap { $0 }.filter { $0.stopRequested })
            }
            if !winding.isEmpty {
                let group = DispatchGroup()
                for engine in winding {
                    group.enter()
                    engine.stop(keepSession: true, completion: { group.leave() })
                }
                if group.wait(timeout: .now() + 10) == .timedOut {
                    Self.log("shutdown: the stopping connection did not finish within 10 s")
                }
            }
            current?.killChild()
            queue.sync { stopProxyOnly() }
            return
        }

        let engines: [CLIOrchestrator] = queue.sync {
            proxyOnlyOrphan?.cancel()
            proxyOnlyOrphan = nil
            proxyOnlyWanted = false
            stopProxyOnly(handover: false)
            pendingLogin = nil
            startGeneration += 1
            preparedLogin = nil
            relay = nil
            userReleased = true
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.serviceStopped)
            var list: [CLIOrchestrator] = []
            if let current = engine { list.append(current) }
            if let stopping = stoppingEngine, stopping !== engine { list.append(stopping) }
            engine = nil
            activeParameters = nil
            stoppingEngine = nil
            stoppingParameters = nil
            stoppingDeadline = nil
            return list
        }
        if !engines.isEmpty {
            let group = DispatchGroup()
            for item in engines {
                group.enter()
                item.stop(keepSession: false, completion: { group.leave() })
            }
            if group.wait(timeout: .now() + 10) == .timedOut {
                Self.log("shutdown: the connection did not finish releasing within 10 s")
                _ = forceStopAndRestoreLocalNetwork(
                    engines: engines, reason: NetworkGuard.Reason.serviceStopped, proxyOnlyActive: false)
            } else {
                // Guarantee pf is released even if a late engine event re-applied a hold.
                NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.serviceStopped)
            }
        } else {
            CLIOrchestrator.restoreLocalNetworkWithoutEngine(
                reason: NetworkGuard.Reason.serviceStopped, proxyOnlyActive: false)
        }
    }
}
