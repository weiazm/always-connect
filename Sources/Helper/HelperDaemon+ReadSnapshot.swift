import Foundation

/// Read-only status queries served from a tiny lock-protected snapshot instead
/// of queueing behind `HelperSession.queue` (DESIGN §141). Slow `pfctl`,
/// `route`, `scutil` or proxy-only updates on `queue` never stall `status`.
extension HelperSession {
    struct ReadSnapshot {
        var stateCode: Int = 0
        var detail: String = ""
        var reasonCode: Int = 0
        var retryCount: Int = 0
        var engine: CLIOrchestrator?
        var proxyOnly: ProxyOnlySession?
    }

    func publishReadSnapshot() {
        let next = ReadSnapshot(
            stateCode: lastStateCode,
            detail: lastDetail,
            reasonCode: lastReasonCode,
            retryCount: lastRetryCount,
            engine: engine,
            proxyOnly: proxyOnly
        )
        readLock.lock()
        readSnapshot = next
        readLock.unlock()
    }

    func currentReadSnapshot() -> ReadSnapshot {
        readLock.lock()
        let copy = readSnapshot
        readLock.unlock()
        return copy
    }

    func getSessionInfo(withReply reply: @escaping (Int, Int) -> Void) {
        let snap = currentReadSnapshot()
        reply(snap.reasonCode, snap.retryCount)
    }

    func getStatus(withReply reply: @escaping (Int, String) -> Void) {
        let snap = currentReadSnapshot()
        reply(snap.stateCode, snap.detail)
    }

    func getNetworkHeld(withReply reply: @escaping (Bool) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            reply(CLIOrchestrator.localNetworkHeldSnapshot())
        }
    }

    func getOwnProtectionHeld(withReply reply: @escaping (Bool) -> Void) {
        reply(NetworkGuard.shared.isBlockingOwnSnapshot)
    }

    func getEgressStatus(withReply reply: @escaping (String) -> Void) {
        let snap = currentReadSnapshot()
        DispatchQueue.global(qos: .userInitiated).async {
            reply(snap.engine?.egressStatus() ?? snap.proxyOnly?.egressStatus() ?? "{}")
        }
    }

    func getSplitActivity(withReply reply: @escaping ([String], Int, Bool) -> Void) {
        let snap = currentReadSnapshot()
        guard let engine = snap.engine else { reply([], 0, false); return }
        DispatchQueue.global(qos: .userInitiated).async {
            let (entries, addresses) = engine.splitActivity()
            reply(entries, addresses, true)
        }
    }

    func getSplitStatus(withReply reply: @escaping (String) -> Void) {
        let snap = currentReadSnapshot()
        let version = diagnosticsVersionField
        // Off the session's queue: neither a disconnect nor a slow command may
        // block status reads (§134.3, §141).
        DispatchQueue.global(qos: .userInitiated).async {
            let standalone = snap.engine == nil ? snap.proxyOnly?.statusJSON : nil
            var status = snap.engine?.splitStatusJSON() ?? standalone ?? NetworkGuard.take(ac_reroute_status()) ?? "{}"
            // Old connections the pre-login cleanup left (§94.2), in every mode.
            if let notice = NetworkGuard.shared.oldStateNoticeJSON, status.last == "}" {
                status = status == "{}" ? "{\"oldStateNotice\":\(notice)}" : "\(status.dropLast()),\"oldStateNotice\":\(notice)}"
            }
            if let preFlows = NetworkGuard.shared.preProtectionFlowsJSON, status.last == "}" {
                status = status == "{}" ? "{\"preProtectionFlows\":\(preFlows)}" : "\(status.dropLast()),\"preProtectionFlows\":\(preFlows)}"
            }
            if !NetworkGuard.shared.isConfirmedSnapshot, status.last == "}" {
                status = status == "{}" ? "{\"pfConfirmed\":false}" : "\(status.dropLast()),\"pfConfirmed\":false}"
            }
            guard let version, status.last == "}" else { reply(status); return }
            // Rust supplies a JSON object, including {} when no engine is running.
            reply(status == "{}" ? "{\(version)}" : "\(status.dropLast()),\(version)}")
        }
    }

    func getStats(withReply reply: @escaping (Int64, Int64, String) -> Void) {
        let snap = currentReadSnapshot()
        DispatchQueue.global(qos: .userInitiated).async {
            guard let tunnelIf = snap.engine?.tunnelInterface else {
                reply(0, 0, "")
                return
            }
            let (bytesIn, bytesOut) = SystemChecks.interfaceBytes(tunnelIf)
            reply(bytesIn, bytesOut, tunnelIf)
        }
    }
}
