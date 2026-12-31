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

    /// Shutdown on launchd SIGTERM: atomically drains active/stopping engines
    /// through the Rust handover state machine so late timeout/stop callbacks
    /// cannot race with daemon exit (DESIGN §140.1, §156). Returns whether the
    /// session stays valid, so the final sweep must not log it off (§156.4).
    @discardableResult
    func shutdown(releaseNetwork: Bool = false) -> Bool {
        let (current, stopping, allEngines, keepSession): (CLIOrchestrator?, CLIOrchestrator?, [CLIOrchestrator], Bool) = queue.sync {
            if releaseNetwork {
                proxyOnlyOrphan?.cancel()
                proxyOnlyOrphan = nil
                proxyOnlyWanted = false
                stopProxyOnly(handover: false)
                pendingLogin = nil
                preparedLogin = nil
                relay = nil
                NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.serviceStopped)
            }
            lastShutdownFinish = nil
            stepHandover(["type": "shutdown", "releaseNetwork": releaseNetwork])
            let activeObj = lastShutdownFinish?.active.flatMap { enginesById[$0] }
            let stoppingObj = lastShutdownFinish?.stopping.flatMap { enginesById[$0] }
            let keepSession = lastShutdownFinish?.keepSession ?? false
            lastShutdownFinish = nil
            enginesById.removeAll()
            enginePasswords.removeAll()
            pendingConnectPasswords.removeAll()
            lastHandoverPassword = nil
            var list: [CLIOrchestrator] = []
            if let activeObj { list.append(activeObj) }
            if let stoppingObj, stoppingObj !== activeObj { list.append(stoppingObj) }
            publishReadSnapshot()
            return (activeObj, stoppingObj, list, keepSession)
        }

        if !releaseNetwork {
            let winding = [current, stopping].compactMap { $0 }.filter { $0.stopRequested }
            if !winding.isEmpty {
                let group = DispatchGroup()
                for engine in winding {
                    group.enter()
                    engine.stop(keepSession: keepSession, completion: { group.leave() })
                }
                if group.wait(timeout: .now() + 10) == .timedOut {
                    Self.log("shutdown: the stopping connection did not finish within 10 s")
                }
            }
            current?.killChild()
            queue.sync { stopProxyOnly() }
            return keepSession
        }

        if !allEngines.isEmpty {
            let group = DispatchGroup()
            for item in allEngines {
                group.enter()
                item.stop(keepSession: false, completion: { group.leave() })
            }
            if group.wait(timeout: .now() + 10) == .timedOut {
                Self.log("shutdown: the connection did not finish releasing within 10 s")
                _ = forceStopAndRestoreLocalNetwork(
                    engines: allEngines, reason: NetworkGuard.Reason.serviceStopped, proxyOnlyActive: false)
            } else if allEngines.contains(where: { $0.wasAbandoned }) {
                CLIOrchestrator.restoreLocalNetworkWithoutEngine(
                    reason: NetworkGuard.Reason.serviceStopped, proxyOnlyActive: false)
                NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.serviceStopped)
            } else {
                // Guarantee pf is released even if a late engine event re-applied a hold.
                NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.serviceStopped)
            }
        } else {
            CLIOrchestrator.restoreLocalNetworkWithoutEngine(
                reason: NetworkGuard.Reason.serviceStopped, proxyOnlyActive: false)
        }
        return keepSession
    }
}
