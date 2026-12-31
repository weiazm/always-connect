import SwiftUI

/// Settings → 连接 (DESIGN.md §69.14, user 2026-11-26: "可以优化成7页"):
/// when the VPN connects and what happens when it drops, in one place.
/// They were split between 通用 and the old 连接 tab, which also held the
/// live connection list (now 流量).
struct ConnectPage: View {
    @ObservedObject private var manager = HelperClient.shared
    @State private var autoConnect = ProfileStore.loadProfile().autoConnectOnLaunch
    @State private var settings = ProfileStore.loadAppSettings()
    @State private var egressDisabledWithDrop = false

    var body: some View {
        Form {
            Section {
                Toggle(isOn: Binding(
                    get: { autoConnect },
                    set: { on in
                        ActionDispatcher.uiConfig("general.auto_connect_on_launch", on)
                    })) {
                    IconLabel(title: "打开 App 时自动连接", symbol: "bolt.fill", color: SettingsTone.vpn)
                }
            } header: {
                TimelineView(.periodic(from: .now, by: 30)) { _ in
                    let look = Self.statusLook(for: manager, serverName: serverName)
                    PageHeader(symbol: "power", color: look.color, title: "连接", status: look.line, dot: look.dot) {
                        if Self.showsConnectButton(for: manager) {
                            Button("连接") { ActionDispatcher.ui("connect") }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                }
            }

            OnDemandSettings()
            TunnelDNSSection()

            Section {
                // The pf set and held routes of a drop (DESIGN.md §26.19).
                Toggle(isOn: Binding(
                    get: { settings.isDropProtectionOn },
                    set: { on in
                        ActionDispatcher.ui("drop-protection.set", ["on": on]) { reply in
                            egressDisabledWithDrop = reply.result["egress_disabled"] as? Bool == true
                        }
                    })) {
                    IconLabel(title: "断线保护", subtitle: dropLine, symbol: "lock.fill", color: SettingsTone.vpn)
                }
                lastDrop
            } header: {
                Text("断线了怎么办")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    if egressDisabledWithDrop {
                        Footnote("出口保护已关闭。Cisco 需要重新连接一次才能生效。")
                    }
                    Footnote("开机后、首次打开 AlwaysConnect 之前已建好的少数 QUIC 连接不受断线保护约束；在「通用」打开「开机时自动打开」能减少这种情况。")
                }
            }
        }
        .formStyle(.grouped)
        .onReceive(ActionDispatcher.preferencesChanged) { _ in refreshPreferences() }
        .onAppear(perform: refreshPreferences)
    }

    private func refreshPreferences() {
        autoConnect = ProfileStore.loadProfile().autoConnectOnLaunch
        settings = ProfileStore.loadAppSettings()
    }

    /// Whether Settings → 连接 offers the primary Connect button.
    static func showsConnectButton(for manager: HelperClient) -> Bool {
        manager.panelConnectionState == .disconnected
            && !manager.networkHeld
            && !manager.rejectedLoginHeld
            && !manager.helperUpdatePending
            && manager.hasCredentials
    }

    /// The card's colour and line stay consistent with the menu icon, panel
    /// and CLI status (DESIGN §146.5): green only when actually reachable,
    /// red when cut off / held / reconnecting / certificate-rejected, orange
    /// when preparing / logging in / updating / stopped, neutral only when idle.
    static func statusLook(for manager: HelperClient, serverName: String) -> (line: String, color: Color, dot: Color?) {
        let p = StatusLook.presentation(for: manager)
        if manager.showsConnected {
            if manager.cutOff {
                return ("Cisco 连着，但上不了网 · 请重新连接", .red, .red)
            }
            let since = manager.connectedSince.map { " · " + PanelView.duration(Date().timeIntervalSince($0)) } ?? ""
            return ("已连接 \(serverName)\(since)", SettingsTone.vpn, .green)
        }
        if manager.gatewayTrustFailed || manager.panelConnectionState == .reconnecting
            || p.holding || manager.localNetworkRecoveryUnconfirmed {
            return (p.stateLine, .red, .red)
        }
        if manager.helperUpdatePending {
            let line = manager.helperUpdateWaiting ? "等待登录完成后更新后台服务…" : "正在更新后台服务…"
            return (line, .orange, .orange)
        }
        if manager.loginStopped || manager.stoppedLogin != nil || manager.serverDisconnectedStop
            || manager.authRefused || manager.terminalReasonCode == 7 {
            return (p.stateLine, .orange, .orange)
        }
        if manager.panelConnectionState == .disconnected {
            if manager.isDisconnecting {
                return ("正在断开…", SettingsTone.neutral, nil)
            }
            if manager.proxyOnlyRunning {
                return manager.cutOff
                    ? ("只开分流代理 · 上不了网", .red, .red)
                    : ("只开分流代理 · 未连接 Cisco", SettingsTone.vpn, .green)
            }
            return (manager.hasCredentials ? "没有连接 · 正在用本地网络上网" : "先在「账号」页填服务器、账号和密码",
                    SettingsTone.neutral, nil)
        }
        return (p.stateLine, .orange, .orange)
    }

    private var serverName: String {
        let profile = ProfileStore.loadProfile()
        return profile.servers.first { $0.target == profile.server }?.name ?? profile.server
    }

    private var dropLine: String {
        guard settings.isDropProtectionOn else { return "关：Cisco 断开后直接用本地网络上网，后台照常重连" }
        return "Cisco 断开时暂停上网（分流直连的网站照常），直到重新连上或你手动断开"
    }

    /// The newest drop, with the way to all of them (诊断).
    @ViewBuilder private var lastDrop: some View {
        if let drop = manager.dropHistory.last {
            LabeledContent {
                Button("全部记录") { UserDefaults.standard.set("diagnostics", forKey: "settingsTab") }
                    .buttonStyle(.borderless)
            } label: {
                IconLabel(title: "上次掉线 " + Self.when(drop.droppedAt), subtitle: drop.summary,
                          symbol: "clock.arrow.circlepath", color: SettingsTone.neutral)
            }
        } else {
            IconLabel(title: "还没有掉线记录", symbol: "clock.arrow.circlepath", color: SettingsTone.neutral)
        }
    }

    /// "今天 10:03", "昨天 23:40", "11月20日 08:15".
    static func when(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm"
        let time = formatter.string(from: date)
        if Calendar.current.isDateInToday(date) { return "今天 " + time }
        if Calendar.current.isDateInYesterday(date) { return "昨天 " + time }
        formatter.dateFormat = "M月d日 HH:mm"
        return formatter.string(from: date)
    }
}
