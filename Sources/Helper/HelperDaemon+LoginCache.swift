import Foundation

/// Tracks whether the running login reached its gateway so a dead cached peer
/// does not monopolise future logins, and records every TLS-verified address
/// of the gateway once a session establishes (DESIGN.md §137, F-08).
struct ActiveLoginTracker {
    var target: GatewayAddress?
    var gateways: [String] = []
    var primaryPeer: String?
    var usedCache = false
    var attempted = false
    var reachedGateway = false

    mutating func begin(target: GatewayAddress?, gateways: [String], primaryPeer: String?, usedCache: Bool) {
        self.target = target
        self.gateways = gateways
        self.primaryPeer = primaryPeer ?? gateways.first
        self.usedCache = usedCache
        attempted = false
        reachedGateway = false
    }

    mutating func observe(state: SessionDriverClient.State, detail: String) {
        if state != .disconnected && detail != "等待网络恢复" {
            attempted = true
        }
        if state == .connected || state == .awaitingApproval
            || detail == "网关要求输入验证码"
            || detail == "approval answered"
            || detail == "challenge answered"
            || detail == "隧道协商完成，正在配置 Cisco 网络"
        {
            reachedGateway = true
        }
    }

    mutating func observeTerminal(_ reason: CLIOrchestrator.TerminalReason) {
        if reason == .authFailure || reason == .approvalDeclined
            || reason == .credentialsRejected || reason == .serverDisconnected
        {
            reachedGateway = true
        }
    }

    mutating func recordConnectedPeers(in supportDir: URL, connectedPeer: String?) {
        guard let target else { return }
        var ordered: [String] = []
        if let connectedPeer, !connectedPeer.isEmpty { ordered.append(connectedPeer) }
        for peer in gateways where !peer.isEmpty && !ordered.contains(peer) {
            ordered.append(peer)
        }
        guard !ordered.isEmpty else { return }
        _ = LoginGatewayCache.rememberConnected(in: supportDir, target: target, peers: ordered)
    }

    mutating func forgetUnreachableCachedPeer(in supportDir: URL) {
        guard usedCache, attempted, !reachedGateway,
              let target, let peer = primaryPeer, !peer.isEmpty else {
            reset()
            return
        }
        if LoginGatewayCache.forget(in: supportDir, target: target, peer: peer) {
            HelperSession.log("login gateway cache: dropped unreachable cached peer")
        }
        reset()
    }

    mutating func reset() {
        target = nil
        gateways = []
        primaryPeer = nil
        usedCache = false
        attempted = false
        reachedGateway = false
    }
}

extension HelperSession {
    func loginAddresses(for target: GatewayAddress, candidate: String = "") -> [String] {
        var addresses = LoginGatewayCache.lookup(in: CLIOrchestrator.defaultSupportDir, target: target)
        let extras = candidate.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }
        for item in extras.reversed() where !item.isEmpty && !addresses.contains(item) { addresses.insert(item, at: 0) }
        return Array(addresses.filter(isValidIPv4).prefix(8))
    }

    func hasTrustedLoginGateway(_ server: String, withReply reply: @escaping (Bool) -> Void) {
        getLoginGatewayReadiness(server) { reply($0 == 1) }
    }

    func savedGatewayReadiness(_ target: GatewayAddress) -> Int {
        guard let peers = LoginGatewayCache.read(in: CLIOrchestrator.defaultSupportDir, target: target) else { return -1 }
        return peers.contains(where: isValidIPv4) ? 1 : 0
    }

    func getLoginGatewayReadiness(_ server: String, withReply reply: @escaping (Int) -> Void) {
        queue.async {
            guard let target = GatewayAddress(server) else { reply(-1); return }
            reply(self.savedGatewayReadiness(target))
        }
    }

    func noteRelayKeyPermission(_ serverPin: String, waiting: Bool, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            reply(self.activeRelayEngine(serverPin)?.setKeyPermissionWaiting(waiting) ?? false)
        }
    }

    func forgetLoginGatewayAddress(_ server: String, address: String,
                                   withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            guard let target = GatewayAddress(server), !address.isEmpty else {
                reply(false)
                return
            }
            let removed = LoginGatewayCache.forget(in: CLIOrchestrator.defaultSupportDir,
                                                   target: target, peer: address)
            if removed {
                HelperSession.log("login gateway cache: forgot unreachable address reported by App")
            }
            reply(removed)
        }
    }
}
