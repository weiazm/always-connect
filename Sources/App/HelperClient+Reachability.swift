import Foundation

/// Whether the network works through what we run, next to the login state
/// (DESIGN §134.5). The icon, the panel and the bubble read `cutOff`.
extension HelperClient {
    /// Cisco or the proxies run and no site answers.
    var cutOff: Bool { networkVerdict == .down && (showsConnected || proxyOnlyRunning) }

    func setupReachability() {
        reachability.changed = { [weak self] verdict in
            guard let self else { return }
            RelayLog.write("network: " + (verdict == .down ? "no site answers" : verdict == .ok ? "sites answer" : "not watched"))
            if verdict == .down { Observability.record(.sitesUnreachable) }
            if verdict == .ok, self.networkVerdict == .down { Observability.record(.sitesReachable) }
            self.networkVerdict = verdict
        }
        reachability.offline = { PhysicalNetwork.current() == nil }
        reachability.namesUnanswered = { [weak self] done in
            struct Names: Decodable { var namesUnanswered: Bool? }
            self?.egressRPC({ $0.getSplitStatus(withReply: $1) }) { (text: String?) in
                done(text.flatMap { try? JSONDecoder().decode(Names.self, from: Data($0.utf8)) }?.namesUnanswered == true)
            }
        }
        // §26.11: connected but nothing gets through for 30 s within the
        // first two minutes -> VPN off, direct network back, and the panel
        // and a notification say so. The user is never left to rescue the
        // network by hand.
        reachability.giveUp = { [weak self] in
            guard let self, self.state == .connected, !self.gatewayTrustFailed, !Self.protectsExit else { return }
            self.autoStopNotice = "Cisco 连上后 30 秒都上不了网，已自动断开并恢复直连。"
                + "可以换一个服务器再连，或到设置的「诊断」页运行体检。"
            self.disconnect()
            Notifier.shared.notifyOwnConnectionUnusable()
        }
    }

    /// Exit protection holds what it cannot verify: silence there is no
    /// reason to go back to the direct network by itself.
    private static var protectsExit: Bool { ProfileStore.loadAppSettings().egressProtection?.isActive == true }

    /// Follows the connection and the proxies. `unproven`: a session that
    /// has not worked yet (§26.11); one that comes back after a drop, a wake
    /// or a service restart was proven before, and 30 quiet seconds there
    /// must not turn the VPN off (§30.4).
    func updateReachability(unproven: Bool = false) {
        guard !AppRole.isSettings else { return }
        guard showsConnected || (state == .disconnected && proxyOnlyRunning) else { reachability.gone(); return }
        guard !reachability.watching else { return }
        reachability.up(unproven: unproven && showsConnected && !Self.protectsExit)
        egressRPC({ $0.watchNames(withReply: $1) }) { (_: Bool?) in }
    }

    /// Service -> App, only after `watchNames`.
    func namesUnanswered() {
        DispatchQueue.main.async { [weak self] in self?.reachability.namesWentUnanswered() }
    }
}
