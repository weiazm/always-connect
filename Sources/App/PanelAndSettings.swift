import SwiftUI

/// Menu-bar popover: one control card with Cisco and the split's proxies,
/// each with its own switch (design C, user 2026-11-26), Cisco's three
/// options as a list, the speed, last error. The red recovery button stays
/// whenever the network is held. The old small switch read the same
/// on and off inside a popover (user, 2026-11-03), so the state is now
/// spelled out and the button says what it will do (UI-DESIGN.md §四).
/// Disconnecting a working connection goes through an inline confirm
/// row; from a red state (dropped, held) the button restores the
/// direct network at once, so the user is never trapped.
/// The panel is lazily created and released on close to keep the App's
/// footprint minimal.
struct PanelView: View {
    @ObservedObject var manager: HelperClient
    var profile: Profile
    var onStart: () -> Void
    var onStop: () -> Void
    /// Close the popover, then open Settings (optionally on a tab).
    var onOpenSettings: (String?) -> Void = { SettingsWindow.shared.show(tab: $0) }
    /// Close the panel (a link opened in the browser).
    var onClose: () -> Void = {}
    /// Sample data only (the README picture): nothing of this Mac is read,
    /// no network, keychain or connection state.
    var preview: PanelPreview?
    @State private var showConfirmDisconnect = false
    private static let disconnectQuestion = "disconnect"
    @State private var servers = ProfileStore.loadServers()
    @State private var selectedServer = ProfileStore.loadProfile().server
    @State private var protectionOn = ProfileStore.loadAppSettings().isDropProtectionOn
    @State private var egressDisabledWithDrop = false
    @State private var egressActionError: String?
    @State private var egressStopConfirmation: UInt32?
    @State private var egressRechecking = false
    @State private var showConfirmQuit = false
    /// The way of connecting changed under this user (§124), until closed.
    @AppStorage(ProfileStore.connectionMovedNoteKey) private var connectionMoved = false
    @State private var siteCount = DirectSites.sites(ProfileStore.loadAppSettings()).count
    /// Other VPNs / proxies seen at panel open (§27.2).
    @State private var neighbors: [NeighborNotice] = []
    private let activityTimer = Timer.publish(every: 2, tolerance: 0.4, on: .main, in: .common).autoconnect()
    /// Latencies only while the panel shows them: at once, then every 2 s.
    private let healthTimer = Timer.publish(every: 1, tolerance: 0.2, on: .main, in: .common).autoconnect()
    @State private var showConfirmReset = false
    @State private var resettingNetwork = false
    @State private var resetMessage: String?
    /// Read once per panel open (it compares two binaries).
    @State private var helperOutdated = HelperInstaller.installedHelperOutdated
    @State private var appMoved = !HelperInstaller.isAppBundlePresent
    @State private var installMessage: String?
    /// The 网速 card's reader, only while the panel is open (§45.4).
    @StateObject private var speed = PanelSpeed()
    /// Which part of the network is at fault, while open (§一百一十二).
    @StateObject private var quality = NetworkQuality()
    @ObservedObject private var proxyHealth = ProxyHealth.shared
    @State private var settings = ProfileStore.loadAppSettings()
    /// The 出口保护 switch asked for a reconnect: the change waits here.
    @State private var egressSwitch: (change: EgressRuleChange, on: Bool)?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // On a small screen only what lies between the switches and the
            // toolbar scrolls: the ways out are always in reach (§24.6).
            controlCard
            ScrollViewReader { scroll in
                ScrollView(.vertical) {
                    details.frame(maxWidth: .infinity, alignment: .leading)
                }
                // With a mouse macOS always shows scroll bars: one stood here even
                // when everything fitted, and pushed the right edge out of the panel.
                .scrollIndicators(.never)
                .scrollBounceBehavior(.basedOnSize)
                .onChange(of: showConfirmDisconnect) {
                    if showConfirmDisconnect { scroll.scrollTo(Self.disconnectQuestion, anchor: .center) }
                }
            }
            networkResetConfirm
            quitConfirm
            Divider()
            // One quiet toolbar row: Settings (server, account, network),
            // diagnostics, the way back to the direct network (always
            // there, §24.6), quit.
            HStack(spacing: 0) {
                PanelToolButton(title: "设置", symbol: "gearshape") {
                    onOpenSettings(nil)
                }
                .help("服务器地址、账号、断线保护等")
                PanelToolButton(title: "诊断包", symbol: "square.and.arrow.down") {
                    DiagnosticsExporter.export(manager: manager)
                }
                .help("导出诊断信息（不含密码与账号）")
                PanelToolButton(title: (resettingNetwork || manager.resettingNetwork) ? "恢复中…" : "恢复网络",
                                symbol: "arrow.uturn.backward.circle",
                                action: tapReset)
                .background(track("tool.恢复网络"))
                .disabled(resettingNetwork || manager.resettingNetwork)
                .help("上不了网、被 AlwaysConnect 卡住时：断开 Cisco，清掉 AlwaysConnect 改过的路由、DNS 和防火墙设置，回到直连")
                Spacer(minLength: 0)
                // Quit = VPN off, direct network, nothing of ours left
                // running (DESIGN.md §21.5); confirm only when that
                // actually ends a connection.
                PanelToolButton(title: "退出", symbol: "power", action: tapQuit)
                .background(track("tool.退出"))
                .help("断开 Cisco、恢复直连网络，并退出 AlwaysConnect")
            }
            .background(track("toolbar"))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .frame(width: 340, alignment: .leading)
        .coordinateSpace(name: "panel")
        .toggleStyle(.always)
        .onAppear {
            if let preview {
                speed.showPreview(preview.speed)
                if let sample = preview.quality { quality.showPreview(sample) }
                preview.onActions?(["恢复网络": tapReset, "退出": tapQuit,
                                    "取消退出": { showConfirmQuit = false },
                                    "取消恢复": { showConfirmReset = false }])
                return
            }
            settings = ProfileStore.loadAppSettings()
            appMoved = !HelperInstaller.isAppBundlePresent
            proxyHealth.configure(settings.activeProxyRoutes)
            manager.prepareGatewayWhileDirect()
            // Also refreshes the split status (正在直连, proxied totals).
            speed.start()
            manager.refreshEgress()
            quality.load(qualityInput)
            checkHealth()
            let active = manager.state != .disconnected
            let proxyOnlyManagesDNS = manager.proxyOnlyRunning || manager.proxyOnlyWanted
            DispatchQueue.global(qos: .userInitiated).async {
                let found = NetworkNeighbors.notices(NetworkNeighbors.observe(
                    oursActive: active, proxyOnlyManagesDNS: proxyOnlyManagesDNS))
                DispatchQueue.main.async { neighbors = found }
            }
        }
        .onReceive(proxyHealth.$keys.dropFirst()) { _ in
            if preview == nil { settings = ProfileStore.loadAppSettings() }
        }
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            guard preview == nil else { return }
            settings = ProfileStore.loadAppSettings()
            appMoved = !HelperInstaller.isAppBundlePresent
            protectionOn = settings.isDropProtectionOn
            siteCount = DirectSites.sites(settings).count
            let profile = ProfileStore.loadProfile()
            servers = profile.servers
            selectedServer = profile.server
        }
        .onReceive(activityTimer) { _ in manager.expireGatewayPreparation() }
        .onReceive(healthTimer) { _ in if preview == nil { checkHealth() } }
        .onChange(of: manager.showsConnected) { quality.reset(); checkHealth() }
        .onDisappear { speed.stop() }
    }

    /// Everything between the switches and the toolbar.
    private var details: some View {
        VStack(alignment: .leading, spacing: 12) {
            if appMoved, preview == nil {
                Label("AlwaysConnect 已被移动或改名，请退出后从新位置重新打开（仍可直接点「恢复网络」回到直连）",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if manager.loginPausesNetwork {
                loginPause
            } else if !manager.gatewayTrustFailed, manager.state != .disconnected, let notice = manager.loginProtectionNotice {
                Label(notice, systemImage: "lock.shield").font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let change = manager.routingChange, let notice = change.notice {
                Label(notice, systemImage: change.isWarning ? "exclamationmark.triangle.fill" : "arrow.triangle.2.circlepath")
                    .font(.caption)
                    .foregroundStyle(change.isWarning ? Color.orange : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let notice = manager.unreadableSettingsNotice, preview == nil {
                Label(notice, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(Color.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if connectionMoved, preview == nil || preview?.connectionMoved == true {
                VStack(alignment: .leading, spacing: 6) {
                    Text("不再支持经 Cisco Secure Client 连接，现在由 AlwaysConnect 直接连。第一次连接请允许使用钥匙串证书，并在手机上确认登录。原来由公司名单直连的网站现在也走 Cisco。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("知道了") { connectionMoved = false }
                        .controlSize(.small)
                }
            }
            if primaryButtonNeeded { primaryButton }
            options
            if showConfirmDisconnect {
                HStack {
                    Text("断开后网络恢复直连")
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("确认断开") {
                        showConfirmDisconnect = false
                        onStop()
                    }
                    Button("取消") {
                        showConfirmDisconnect = false
                    }
                }
                .id(Self.disconnectQuestion)
            }
            egressFollowUps
            if manager.showsConnected || manager.proxyOnlyRunning {
                // Health and speed of every way out in one picture
                // (§一百二十七; the DNS line is its quiet note).
                PanelPathCard(verdict: quality.verdict, totals: speed.totals,
                              vpn: manager.showsConnected, proxy: proxyColumnShown,
                              openDetails: { onOpenSettings("diagnostics") },
                              openTraffic: { onOpenSettings("traffic") },
                              openProxySettings: { onOpenSettings("proxy") })
            }
            ForEach(neighbors.filter { $0.level == .warning || manager.state == .disconnected }, id: \.text) { notice in
                Label(notice.text, systemImage: notice.level == .warning ? "exclamationmark.triangle.fill" : "info.circle")
                    .font(.caption)
                    .foregroundStyle(notice.level == .warning ? Color.orange : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let drop = manager.lastDrop {
                Label("上次掉线 \(dropTime(drop.latestDropAt)) · \(drop.panelSummary)",
                      systemImage: "clock.arrow.circlepath")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let error = manager.lastError, manager.stoppedLogin == nil {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            } else if (manager.serverDisconnectedStop || manager.localNetworkRecoveryUnconfirmed), !manager.detail.isEmpty {
                Text(manager.detail)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let notice = manager.autoStopNotice, manager.state == .disconnected {
                Text(notice)
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if manager.authRefused, manager.state == .disconnected {
                Text("上次账号或密码被拒绝，已暂停自动连接。更新密码或手动连接后恢复")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if manager.helperUnresponsive, !manager.resettingNetwork, !resettingNetwork {
                // The restore got no answer (DESIGN.md §25.5): the way
                // out that needs no background service at all.
                VStack(alignment: .leading, spacing: 6) {
                    Text(manager.networkHeld
                         ? "后台服务没有响应，网络仍被暂停"
                         : "后台服务状态未确认，可尝试恢复网络")
                        .font(.caption)
                        .foregroundStyle(.red)
                    Button("强制恢复网络（需电脑密码）") {
                        ActionDispatcher.ui("recover.force") { reply in
                            installMessage = reply.result["message"] as? String ?? reply.message
                        }
                    }
                    if let installMessage {
                        Text(installMessage)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if let warning = manager.pfWarning, manager.state != .disconnected {
                Text(warning)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            if let notice = manager.oldStateNotice, manager.state != .disconnected {
                Text(notice)
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let warning = manager.splitWarning, manager.showsConnected {
                Text(warning)
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !manager.helperAvailable, preview == nil {
                if manager.resettingNetwork || resettingNetwork {
                    Label("正在恢复网络…", systemImage: "arrow.uturn.backward.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                } else if manager.helperUnavailableReason == .disabledInLoginItems {
                    HStack {
                        Text("后台服务已在系统设置的「登录项与扩展」中被关闭，系统不让启动")
                            .font(.caption)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("打开登录项设置") {
                            HelperInstaller.openLoginItemsSettings()
                        }
                    }
                } else if manager.helperUnavailableReason == .usedByAnotherAccount {
                    Text("另一个账号正在使用后台服务，请先在那个账号退出 AlwaysConnect，再回到这里操作。")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    // "Helper" is our word, not the user's: say what it is
                    // for (UI-DESIGN.md §四).
                    HStack {
                        Text("后台服务未运行：断线时无法封网")
                            .font(.caption)
                            .foregroundStyle(.red)
                        Spacer()
                        Button("安装后台服务") {
                            ActionDispatcher.ui("helper.install") { reply in
                                installMessage = reply.ok ? "后台服务已安装" : reply.message
                            }
                        }
                    }
                    if let installMessage {
                        Text(installMessage)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if manager.helperAvailable, helperOutdated {
                // A rebuilt local App carries a newer service than the
                // one installed (DESIGN.md §21.8).
                HStack {
                    Text(manager.helperUpdateWaiting ? "等这次登录完成后再更新…"
                         : manager.helperUpdatePending ? "正在更新后台服务…"
                         : manager.switchIsOn ? "后台服务有新版本（更新时连接会断几秒，自动接上）" : "后台服务有新版本")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("更新") {
                        ActionDispatcher.ui("helper.install") { reply in
                            if reply.ok { helperOutdated = false }
                            installMessage = reply.ok ? "后台服务已更新" : reply.message
                        }
                    }
                    .disabled(manager.helperUpdatePending)
                }
                if let installMessage {
                    Text(installMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            UpdateBanner(onOpen: onClose,
                         previewUpdate: preview?.update,
                         previewInstalling: preview?.updateInstalling,
                         previewInstallStep: preview?.updateInstallStep)
        }
    }

    /// The 代理 column: proxies are on for this connection, or (a change
    /// the service has not applied yet) proxied bytes are still moving.
    private var proxyColumnShown: Bool {
        !settings.activeProxyRoutes.isEmpty
            || (speed.totals?.proxy.map { $0 != [0, 0] } ?? false)
    }

    /// What the network health round needs from the panel (§一百一十二).
    private var qualityInput: NetQualityInput {
        var input = NetQualityInput()
        input.vpn = manager.showsConnected
        input.held = manager.networkHeld
        input.gateway = manager.showsConnected ? manager.vpnGatewayEndpoint(server: profile.server) : nil
        input.hosts = NetworkQuality.hosts
        input.dns = manager.dnsNotice
        if proxyColumnShown {
            let routes = settings.activeProxyRoutes
            let summary = proxyHealth.summary(routes)
            let checks = routes.compactMap { proxyHealth.checks[$0.id] }
            input.proxy = .init(level: summary.level?.rawValue ?? "pending", millis: checks.compactMap(\.millis).min(),
                                text: checks.first { $0.level == .warn || $0.level == .fail }?.text ?? "")
        }
        return input
    }

    /// The sites the split is sending direct right now, on hover.
    private var splitHelp: String {
        guard let activity = manager.splitActivity, !activity.entries.isEmpty else { return "" }
        return "正在直连：" + activity.entries.joined(separator: "、")
    }

    private func tapReset() { showConfirmReset = true }
    private func tapQuit() {
        if manager.switchIsOn { showConfirmQuit = true } else { ActionDispatcher.ui("app.quit") }
    }

    @ViewBuilder private func track(_ id: String) -> some View {
        if let onLayout = preview?.onLayout {
            GeometryReader { proxy in
                let rect = proxy.frame(in: .named("panel"))
                Color.clear
                    .onAppear { onLayout(id, rect) }
                    .onChange(of: rect) { _, newRect in onLayout(id, newRect) }
            }
        }
    }

    /// The way back when the Mac has no network because of us (DESIGN.md
    /// §24.6): always there, works offline, asks once for the Mac password.
    /// The button itself is in the bottom toolbar (§45.4); its confirm
    /// and its outcome show here.
    @ViewBuilder private var networkResetConfirm: some View {
        if showConfirmReset {
            VStack(alignment: .leading, spacing: 6) {
                Text("会断开 Cisco，并清掉 AlwaysConnect 改过的路由、DNS 和防火墙设置，回到直连。需要输入一次开机密码。")
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                    .background(track("reset.text"))
                HStack {
                    Spacer()
                    Button("取消") { showConfirmReset = false }
                        .background(track("reset.取消"))
                    Button("恢复网络") {
                        showConfirmReset = false
                        resettingNetwork = true
                        resetMessage = nil
                        ActionDispatcher.ui("recover") { reply in
                            resettingNetwork = false
                            resetMessage = reply.result["message"] as? String
                                ?? (reply.code == "needs_human" ? nil : reply.message)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .background(track("reset.恢复网络"))
                }
            }
        }
        if let resetMessage {
            Text(resetMessage)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Inline quit confirmation above the bottom divider so clicking 退出
    /// while the toolbar height is locked never pushes the toolbar up or
    /// places confirmation buttons under the cursor (DESIGN §152.3).
    @ViewBuilder private var quitConfirm: some View {
        if showConfirmQuit {
            VStack(alignment: .leading, spacing: 6) {
                Text("退出会断开 Cisco，网络恢复直连")
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                    .background(track("quit.text"))
                HStack {
                    Spacer()
                    Button("取消") { showConfirmQuit = false }
                        .background(track("quit.取消"))
                    Button("断开并退出") {
                        showConfirmQuit = false
                        ActionDispatcher.ui("app.quit")
                    }
                    .background(track("quit.断开并退出"))
                }
            }
        }
    }

    // MARK: - The four switches (layout B, UI-DESIGN.md 面板)

    /// The everyday button is the VPN tile; the big button stays only where
    /// it says more than a switch can: the red way back to the direct
    /// network (never trapped, §24.6), missing credentials, and cancelling
    /// a protected login.
    private var primaryButtonNeeded: Bool {
        // Those carry their own way back to the direct network (§132, §136.4).
        guard !manager.loginPausesNetwork, manager.stoppedLogin == nil, !manager.serverDisconnectedStop else { return false }
        return manager.gatewayTrustFailed || manager.state == .reconnecting || manager.networkHeld
            || manager.localNetworkRecoveryUnconfirmed
            || !manager.hasCredentials
            || (manager.state == .disconnected && manager.loginProtectionNotice != nil)
    }

    /// The network is paused only for the login: one quiet line, with the way
    /// back to the direct network one click away and no confirm (§24.6, §132).
    private var loginPause: some View {
        HStack(spacing: 6) {
            Image(systemName: "lock.shield").foregroundStyle(.secondary)
            Text("登录期间暂停上网").foregroundStyle(.secondary)
            Spacer(minLength: 6)
            Button {
                showConfirmDisconnect = false
                onStop()
            } label: {
                Text("取消并恢复直连").fontWeight(.medium).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .font(.system(size: 12))
        .padding(.horizontal, 4)
    }

    /// What the login needs from the user, under the row it belongs to (§132).
    @ViewBuilder private var loginAction: some View {
        if manager.loginChallengePending {
            let since = manager.loginChallengeSince ?? Date()
            ChallengeForm(question: manager.loginChallengeQuestion, since: since,
                          submitting: manager.loginChallengeSubmitting, error: manager.loginChallengeError,
                          held: manager.networkHeld, ink: .primary, width: 340 - 2 * 16 - 2 * 14,
                          autoFocus: preview == nil, alwaysShowsQuestion: true,
                          onSubmit: { ActionDispatcher.ui("login.answer", ["code": $0]) })
                .id(since)
                .padding([.horizontal, .bottom], 14)
        } else if manager.stoppedLogin != nil {
            StoppedLoginButtons(held: manager.networkHeld, onLogin: onStart, onRestore: onStop)
                .padding(.leading, 57)
                .padding(.bottom, 12)
        } else if manager.serverDisconnectedStop {
            StoppedLoginButtons(held: manager.networkHeld, loginTitle: "重新连接", onLogin: onStart, onRestore: onStop)
                .padding(.leading, 57)
                .padding(.bottom, 12)
        } else if manager.showsConnected && manager.cutOff {
            ReconnectButton()
                .padding(.leading, 57)
                .padding(.bottom, 12)
        }
    }

    /// Options list under the control card (panel A chosen 2026-11-27, DESIGN §71):
    /// 出口保护 sits on top and stays active even when Cisco is off; 分流直连 and
    /// 断线保护 rest while Cisco is off.
    private var options: some View {
        let ciscoOn = manager.switchIsOn
        return VStack(alignment: .leading, spacing: 5) {
            VStack(spacing: 0) {
                egressRow
                Divider().padding(.leading, 41)
                directRow(resting: !ciscoOn)
                Divider().padding(.leading, 41)
                dropRow(resting: !ciscoOn)
            }
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.045)))
            if !ciscoOn {
                Text("分流直连和断线保护跟着 Cisco，连上后生效")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                    .padding(.leading, 4)
            }
        }
    }

    /// Cisco and the split's proxies, one card, two rows, two switches
    /// (design C, user 2026-11-26: "c"; line version: "线条版"). Neutral
    /// card; the state lines carry the colour.
    private var controlCard: some View {
        VStack(alignment: .leading, spacing: 0) {
            ciscoRow
            loginAction
            Divider().padding(.leading, 57)
            proxyRow
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(Color.primary.opacity(0.06)))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous)
            .stroke(cardAlarm ? Color.red.opacity(0.45) : Color.primary.opacity(0.10), lineWidth: 1))
    }

    /// Held, dropped or refused: the card's edge says it too.
    private var cardAlarm: Bool {
        manager.gatewayTrustFailed || manager.cutOff || manager.panelConnectionState == .reconnecting
            || ((manager.networkHeld || manager.localNetworkRecoveryUnconfirmed) && manager.panelConnectionState == .disconnected)
    }

    /// Cisco: the globe and the server menu on the left, the state under
    /// the server's name, the switch on the right (§69.9).
    private var ciscoRow: some View {
        let header = PanelStatusHeader(client: manager, subtitle: subtitle)
        let red = cardAlarm
        let (caption, tint): (String, Color) = {
            if manager.showsConnected && manager.cutOff { return (header.look.headline, .red) }
            if manager.showsConnected {
                // The numbers live in the speed card; the row only says
                // when the tunnel itself is the part that is down.
                return quality.verdict?.tunnelDown == true ? ("Cisco 已连接 · 隧道不通", .red) : ("Cisco 已连接", .green)
            }
            if let stopped = manager.stoppedLogin { return (stopped + (manager.networkHeld ? " · 网络仍暂停" : ""), .red) }
            if manager.serverDisconnectedStop { return ("网关连续断开" + (manager.networkHeld ? " · 网络仍暂停" : ""), .red) }
            if manager.loginStopped { return (header.subtitle, .orange) }
            let tint: Color = red && manager.panelConnectionState != .connecting ? .red : (manager.panelConnectionState == .disconnected ? .secondary : .orange)
            if manager.state == .disconnected && !red && manager.panelConnectionState == .disconnected && manager.loginProtectionNotice == nil {
                return (manager.isDisconnecting ? "正在断开…" : (manager.hasCredentials ? "Cisco 未连接" : header.subtitle), tint)
            }
            return (StatusLook.line(header.look.headline, header.subtitle), tint)
        }()
        let serverName = servers.first { $0.target == selectedServer }?.name ?? (selectedServer.isEmpty ? "服务器" : selectedServer)
        let since = manager.connectedSince.map { "已连接 " + Self.duration(Date().timeIntervalSince($0)) }
        return HStack(spacing: 11) {
            Image(nsImage: GlobeIcon.image(header.badge, size: 30))
                .frame(width: 32, height: 32)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Menu {
                    ForEach(servers) { entry in
                        Button {
                            ActionDispatcher.ui("server.switch", ["name": entry.target])
                        } label: {
                            if entry.target == selectedServer {
                                Label(entry.name, systemImage: "checkmark")
                            } else {
                                Text(entry.name)
                            }
                        }
                    }
                    Divider()
                    Button("管理服务器…") { onOpenSettings("credentials") }
                } label: {
                    // Keep the native borderless indicator and allow horizontal truncation:
                    // .fixedSize() on a long hostname overflowed the 340 pt panel and shifted
                    // every row below the card past the left edge (DESIGN §一百一十八).
                    Text(serverName)
                        .font(.system(size: 16, weight: .semibold))
                        .lineLimit(1)
                }
                .menuStyle(.borderlessButton)
                .fixedSize(horizontal: false, vertical: true)
                .help("\(serverName) · 切换服务器")
                Group {
                    if manager.yourTurn == .phone, let asked = manager.approvalSince {
                        TimelineView(.periodic(from: asked, by: 1)) { context in
                            stateLine(caption + " · " + ApprovalPromptTracker.Card.clock(context.date.timeIntervalSince(asked)),
                                      tint, lines: 1).monospacedDigit()
                        }
                    } else {
                        stateLine(caption, tint, lines: manager.gatewayTrustFailed ? 4 : 2)
                    }
                }
                    .help(manager.showsConnected ? (since ?? "") + "\n上网检测：面板开着时每 2 秒试着打开几个常用网址，取最快的应答" : "")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            AlwaysSwitchTrack(isOn: Binding(get: { manager.switchIsOn && !manager.loginStopped && manager.stoppedLogin == nil && !manager.serverDisconnectedStop }, set: { on in
                if on {
                    showConfirmDisconnect = false
                    if manager.hasCredentials { onStart() } else { onOpenSettings("credentials") }
                } else if manager.networkHeld || manager.state == .reconnecting || manager.gatewayTrustFailed {
                    onStop()  // never trapped: no confirm (§24.6)
                } else {
                    showConfirmDisconnect = true
                }
            }), width: 42, height: 25)
            .accessibilityLabel("Cisco")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    /// The split's proxies, on whether Cisco is connected or not (§69.20).
    private var proxyRow: some View {
        let all = (settings.proxyRoutes ?? []).filter { $0.enabled && !$0.sites.isEmpty }
        let on = settings.proxiesOn && !all.isEmpty
        let (caption, tint): (String, Color) = {
            if all.isEmpty { return ((settings.proxyRoutes ?? []).isEmpty ? "未添加，点这里添加" : "未启用", .secondary) }
            if !settings.proxiesOn { return ("关", .secondary) }
            if let error = manager.proxyOnlyStartupWarning { return (error, .orange) }
            guard manager.proxyOnlyRunning || manager.showsConnected else {
                return (manager.state == .disconnected ? "正在启用…" : "Cisco 连上后接着用", .secondary)
            }
            let summary = proxyHealth.summary(all, millis: false)
            let color: Color = summary.level == .ok ? .green : summary.level == .warn ? .orange : summary.level == .fail ? .red : .secondary
            return (summary.text, color)
        }()
        return HStack(spacing: 11) {
            ProxyMark(on: on)
                .frame(width: 32, height: 32)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Menu {
                    ForEach(all) { route in
                        Button("\(route.name)：" + (proxyHealth.checks[route.id].map { $0.level == .ok ? $0.short : $0.text } ?? "未检测")) {
                            onOpenSettings("proxy")
                        }
                    }
                    if !all.isEmpty { Divider() }
                    Button("管理代理…") { onOpenSettings("proxy") }
                } label: {
                    Text("分流代理")
                        .font(.system(size: 16, weight: .semibold))
                        .lineLimit(1)
                }
                .menuStyle(.borderlessButton)
                .fixedSize(horizontal: false, vertical: true)
                .help("哪些网站经代理、每个代理现在怎样")
                stateLine(caption, tint, lines: 2)
                    .help(proxyHelp(all))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            AlwaysSwitchTrack(isOn: Binding(get: { on }, set: { turnOn in
                if all.isEmpty { onOpenSettings("proxy"); return }
                ActionDispatcher.ui("split.proxy.set", ["on": turnOn])
            }), width: 42, height: 25)
            .accessibilityLabel("分流代理")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    private func stateLine(_ caption: String, _ tint: Color, lines: Int) -> some View {
        let neutral = tint == .secondary
        return HStack(alignment: .firstTextBaseline, spacing: 5) {
            Circle().fill(neutral ? Color.secondary.opacity(0.6) : tint).frame(width: 6, height: 6)
            Text(caption)
                .font(.system(size: 11.5))
                .foregroundStyle(neutral ? Color.secondary : tint)
                .lineLimit(lines)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// 分流直连: the 不走 Cisco list on or resting, live (§69.9).
    private func directRow(resting: Bool) -> some View {
        let on = settings.directOn
        let (caption, tint): (String, Color) = {
            if !on { return ("关 · 都走 Cisco", .secondary) }
            if siteCount == 0 { return ("名单是空的", .secondary) }
            if manager.showsConnected, let activity = manager.splitActivity, !activity.entries.isEmpty {
                return ("\(activity.entries.count) 个网站正在直连", .green)
            }
            return ("\(siteCount) 条不走 Cisco", .secondary)
        }()
        return PanelOptionRow(symbol: "arrow.turn.up.right", title: "分流直连", caption: caption, tint: tint, isOn: on,
                              resting: resting, help: splitHelp) { turnOn in
            ActionDispatcher.ui("split.direct.set", ["on": turnOn])
        } open: { onOpenSettings("split") }
    }

    /// Each proxy and its state, on hover.
    private func proxyHelp(_ routes: [ProxyRoute]) -> String {
        routes.map { route in
            let check = proxyHealth.checks[route.id]
            return "\(route.name)：" + (check.map { $0.level == .ok ? $0.short : $0.text } ?? "未检测")
        }.joined(separator: "\n")
    }

    private var egressRow: some View {
        let config = settings.egressProtection ?? EgressProtection()
        let available = protectionOn
        let activeCount = config.groups.filter(\.enabled).count
        let (caption, tint): (String, Color) = {
            if config.groups.isEmpty { return ("未设置", .secondary) }
            if !protectionOn { return ("要先开断线保护", .secondary) }
            guard config.isActive else { return (config.enabled ? "关" : "已暂停", .secondary) }
            // Say 保护中 only while the service is enforcing it (§94.4): a
            // switch that is on is not proof.
            if let inactive = manager.egressInactive { return (inactive.text, inactive.warning ? .orange : .secondary) }
            guard let line = manager.egressLine, !manager.gatewayTrustFailed else {
                return (activeCount > 0 ? "\(activeCount) 组保护中" : "开", .secondary)
            }
            switch manager.egressLevel {
            case .ok: return (line, .green)
            case .partial: return (line, .orange)
            case .unknown: return (line, .secondary)
            }
        }()
        return PanelOptionRow(symbol: "checkmark.shield.fill", title: "出口保护", caption: caption, tint: tint,
                              activeColor: SettingsTone.shield,
                              isOn: config.isActive && available, enabled: available || config.groups.isEmpty,
                              help: (manager.egressLine ?? "Cisco 关闭时也保护")) { on in
            if config.groups.isEmpty { onOpenSettings("egress"); return }
            setEgress(on: on)
        } open: { onOpenSettings("egress") }
    }

    private func dropRow(resting: Bool) -> some View {
        PanelOptionRow(symbol: protectionOn ? "lock.fill" : "lock.open.fill", title: "断线保护",
                       caption: protectionOn ? "掉线时暂停上网" : "关 · 掉线走本地网络",
                       tint: .secondary, isOn: protectionOn, resting: resting,
                       help: protectionOn ? "掉线时暂停上网，不漏走直连" : "掉线时改走本地网络") { on in
            ActionDispatcher.ui("drop-protection.set", ["on": on]) { reply in
                egressDisabledWithDrop = reply.result["egress_disabled"] as? Bool == true
            }
        } open: { onOpenSettings("connect") }
    }

    /// While the panel is open: the network's health and each proxy's, at
    /// once and then every 2 s (§69.8, §69.16, §一百一十二). Nothing runs
    /// once it closes.
    private func checkHealth() {
        if manager.showsConnected || manager.proxyOnlyRunning { quality.checkIfDue(qualityInput) }
        let proxiesActive = manager.proxyOnlyRunning || manager.showsConnected
        if proxiesActive, settings.proxiesOn {
            proxyHealth.check(settings.activeProxyRoutes)
        }
    }

    /// The 出口保护 switch: off pauses every protection that is on and
    /// remembers which; on brings those back (or, if none were noted,
    /// every protection that has sites and countries).
    private func setEgress(on: Bool) {
        guard let change = ActionDispatcher.egressSwitch(on: on, settings: ProfileStore.loadAppSettings()) else {
            egressActionError = "没有能打开的保护（要有网站和允许的国家）。"
            onOpenSettings("egress")
            return
        }
        if change.needsReconnect(connected: manager.showsConnected) {
            egressSwitch = (change, on)
        } else {
            applyEgressSwitch(on: on, expected: change.before)
        }
    }

    private func applyEgressSwitch(on: Bool, expected: EgressProtection) {
        ActionDispatcher.ui("egress.set", ["on": on, "expected": ActionDispatcher.encodedSetting(expected) ?? ""]) {
            egressActionError = $0.message
        }
    }

    /// Under the tiles: what 出口保护 needs from the user right now.
    @ViewBuilder private var egressFollowUps: some View {
        if let pending = egressSwitch {
            VStack(alignment: .leading, spacing: 6) {
                Text(EgressRuleChange.reconnectCaption).font(.caption).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("取消") { egressSwitch = nil }
                    Button(pending.change.confirmationTitle) {
                        egressSwitch = nil
                        applyEgressSwitch(on: pending.on, expected: pending.change.before)
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        if !manager.gatewayTrustFailed, manager.egressLine != nil,
           !manager.egressNotices.isEmpty || manager.egressRecheckRule != nil {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.shield.fill").foregroundStyle(.orange)
                if let id = manager.egressRecheckRule {
                    Button(egressRechecking ? "正在重新检查…" : "重新检查出口") {
                        egressRechecking = true
                        ActionDispatcher.ui("egress.recheck", ["rule": String(id)]) { reply in
                            egressRechecking = false
                            egressActionError = reply.ok ? "重新检查已完成，请查看当前状态。" : "这次未完成重新检查。"
                        }
                    }.disabled(egressRechecking)
                }
                if let notice = manager.egressNotices.first, manager.egressNotices.count == 1 {
                    Button("暂停这个保护", role: .destructive) { askToDisableEgressGroup(notice.id) }
                } else if !manager.egressNotices.isEmpty {
                    Menu("暂停保护") {
                        ForEach(manager.egressNotices) { notice in
                            Button(notice.name, role: .destructive) { askToDisableEgressGroup(notice.id) }
                        }
                    }
                    .fixedSize()
                }
                Spacer()
            }
            .buttonStyle(.borderless)
            .font(.caption)
        }
        if let id = egressStopConfirmation {
            VStack(alignment: .leading, spacing: 6) {
                Text(EgressRuleChange.reconnectCaption).font(.caption).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("取消") { egressStopConfirmation = nil }
                    Button("关闭并重连") { egressStopConfirmation = nil; disableEgressGroup(id) }
                }
            }
        }
        if let egressActionError {
            Text(egressActionError).font(.caption).foregroundStyle(.secondary)
        }
        if egressDisabledWithDrop {
            Text("出口保护已关闭。Cisco 需要重新连接一次才能生效。")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func disableEgressGroup(_ id: UInt32) {
        ActionDispatcher.ui("egress.rule.set", ["rule": String(id), "on": false]) { reply in
            egressActionError = reply.ok ? nil : "这组未停用。请在分流设置重试。"
        }
    }

    private func askToDisableEgressGroup(_ id: UInt32) {
        let config = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
        let change = EgressRuleChange(config: config) { $0.disableGroup(id) }
        if change.needsReconnect(connected: manager.showsConnected) { egressStopConfirmation = id }
        else { disableEgressGroup(id) }
    }

    /// The engine's own words under the headline (retry count, last
    /// notice); for a plain disconnect, what "未连接" means.
    private var subtitle: String {
        if manager.state == .disconnected, let notice = manager.loginProtectionNotice { return notice }
        if manager.state == .disconnected && !manager.hasCredentials {
            // Servers usually come from the Mac's Cisco (§三十八).
            return ProfileStore.loadProfile().servers.isEmpty ? "先填服务器、账号和密码" : "先填账号和密码"
        }
        if manager.state == .disconnected, !manager.networkHeld, manager.protectsDrops,
           let preparation = manager.loginGatewayReadiness.caption { return preparation }
        if manager.onDemandPaused, manager.state == .disconnected, !manager.networkHeld { return manager.stateLine }
        if manager.state == .disconnected, !manager.networkHeld { return "Cisco 已关，正在用本地网络上网" }
        if manager.state == .reconnecting { return manager.stateLine }
        if manager.showsConnected {
            // Which server and for how long (§45.4), not the engine's words.
            let server = servers.first { $0.target == selectedServer }?.name ?? selectedServer
            guard let since = manager.connectedSince else { return server }
            return "\(server) · 已连接 \(Self.duration(Date().timeIntervalSince(since)))"
        }
        if let progress = manager.ownLoginProgressText { return progress }
        // The engine's own notes ("spawning openconnect …") are for the logs.
        let forUser = manager.detail.unicodeScalars.contains { $0.value >= 0x2E80 }
        return forUser ? manager.detail : manager.stateLine
    }

    /// "不到 1 分钟", "12 分钟", "2 小时 13 分", "3 天 4 小时".
    static func duration(_ seconds: TimeInterval) -> String {
        let minutes = Int(seconds) / 60
        if minutes < 1 { return "不到 1 分钟" }
        if minutes < 60 { return "\(minutes) 分钟" }
        let hours = minutes / 60
        if hours < 24 { return "\(hours) 小时 \(minutes % 60) 分" }
        return "\(hours / 24) 天 \(hours % 24) 小时"
    }

    /// One button, labelled with what it does next.
    @ViewBuilder private var primaryButton: some View {
        let red = manager.gatewayTrustFailed || manager.state == .reconnecting || manager.networkHeld
        if manager.localNetworkRecoveryUnconfirmed
            || (manager.state == .disconnected && manager.loginProtectionNotice == ProtectedLoginNotice.previousSessionDidNotStop) {
            // Recovery after disconnect was not confirmed (or previous stop timed out):
            // keep a prominent red escape hatch matching the "可点「恢复网络」" notice.
            Button { showConfirmReset = true } label: {
                Text("恢复网络").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.large)
        } else if red {
            // Never trapped behind drop protection: one click, no
            // confirm, back to the direct network.
            Button { showConfirmDisconnect = false; onStop() } label: {
                Text("断开 Cisco，恢复直连网络").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.large)
        } else if !manager.hasCredentials {
            Button(ProfileStore.loadProfile().servers.isEmpty ? "填写服务器与账号" : "填写账号与密码") {
                onOpenSettings("credentials")
            }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .frame(maxWidth: .infinity)
        } else if manager.state == .disconnected, let notice = manager.loginProtectionNotice {
            let preparing = notice == ProtectedLoginNotice.preparingGateway
                || notice == ProtectedLoginNotice.previousSessionStopping
            Button(preparing ? "取消连接" : "取消连接并恢复直连") {
                showConfirmDisconnect = false
                onStop()
            }
                .buttonStyle(.borderedProminent).controlSize(.large)
        } else if manager.state == .disconnected, !manager.networkHeld {
            Button { showConfirmDisconnect = false; onStart() } label: {
                Text(manager.onDemandPaused ? "仍然连接" : "连接 Cisco").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        } else {
            Button { showConfirmDisconnect = true } label: {
                Text(manager.showsConnected ? "断开 Cisco" : "取消连接").frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
        }
    }

    private func dropTime(_ date: Date) -> String {
        let formatter = DateFormatter()
        if Calendar.current.isDateInToday(date) {
            formatter.dateFormat = "今天 HH:mm"
        } else {
            formatter.dateFormat = "MM-dd HH:mm"
        }
        return formatter.string(from: date)
    }
}

/// The menu-bar panel's window (DESIGN.md §32.16): a borderless panel
/// with the popover material under the icon, not an NSPopover. Measured
/// with the same SwiftUI content: an NSPopover costs ~130 MB of graphics
/// memory for as long as it shows (animated or not), this ~7 MB.
final class MenuPanel: NSPanel {
    init() {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 340, height: 200),
                   styleMask: [.borderless], backing: .buffered, defer: true)
        isFloatingPanel = true
        level = .statusBar
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        backgroundColor = .clear
        isOpaque = false
        hasShadow = true
        isReleasedWhenClosed = false
        hidesOnDeactivate = false
        animationBehavior = .utilityWindow
    }

    // Key, so native controls draw active (an inactive window draws them
    // grey, which read as "off", §21.14).
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    override func cancelOperation(_ sender: Any?) { close() }
}

/// Tells the panel when its SwiftUI content wants another size (a
/// confirm row appeared), so the window follows with its top fixed.
/// Also tracks when the pointer rests over the bottom toolbar band so
/// async card/banner/error growth does not move the buttons under the cursor
/// (DESIGN §152.3; zero timers).
final class PanelHostingView<Content: View>: NSHostingView<Content> {
    var onResize: (() -> Void)?
    var onToolbarHoverExit: (() -> Void)?
    /// Test seam: overrides `window.mouseLocationOutsideOfEventStream` when set.
    var mouseLocationOverride: (() -> NSPoint?)?
    private var pending = false
    private var toolbarTracking: NSTrackingArea?
    private(set) var pointerInToolbar = false

    override func invalidateIntrinsicContentSize() {
        super.invalidateIntrinsicContentSize()
        guard !pending else { return }
        pending = true
        DispatchQueue.main.async { [weak self] in
            self?.pending = false
            self?.onResize?()
        }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        updateTrackingAreas()
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        let wasInside = pointerInToolbar
        if let toolbarTracking { removeTrackingArea(toolbarTracking) }
        toolbarTracking = nil
        guard bounds.width > 0, bounds.height > 0 else {
            pointerInToolbar = false
            if wasInside { onToolbarHoverExit?() }
            return
        }
        let rect = PanelController.toolbarTrackingRect(in: bounds, isFlipped: isFlipped)
        let windowPoint = mouseLocationOverride?() ?? window?.mouseLocationOutsideOfEventStream
        let inside = windowPoint.map { rect.contains(convert($0, from: nil)) } ?? false
        pointerInToolbar = inside
        var options: NSTrackingArea.Options = [.mouseEnteredAndExited, .activeAlways]
        if inside { options.insert(.assumeInside) }
        let area = NSTrackingArea(rect: rect, options: options, owner: self, userInfo: nil)
        addTrackingArea(area)
        toolbarTracking = area
        if wasInside && !inside {
            onToolbarHoverExit?()
        }
    }

    override func mouseEntered(with event: NSEvent) {
        super.mouseEntered(with: event)
        guard event.trackingArea === toolbarTracking else { return }
        pointerInToolbar = true
    }

    override func mouseExited(with event: NSEvent) {
        super.mouseExited(with: event)
        guard event.trackingArea === toolbarTracking else { return }
        pointerInToolbar = false
        onToolbarHoverExit?()
    }
}

final class PanelController: NSObject, NSWindowDelegate {
    /// Height from the bottom edge of the panel covering the toolbar buttons
    /// and bottom padding (16 pt padding + ~28 pt button row + 12 pt spacing).
    static let toolbarBandHeight: CGFloat = 56

    private var panel: MenuPanel?
    private weak var anchor: NSStatusBarButton?
    private var outsideClicks: Any?
    private var placed = false
    private var deferredResize = false
    /// When a click elsewhere last closed the panel. A click on the icon counts
    /// as elsewhere and closes it first; the icon's own action follows within
    /// a moment and opened it again (§132).
    private var clickedAwayAt = -TimeInterval.infinity
    private let manager: HelperClient

    init(manager: HelperClient) {
        self.manager = manager
    }

    var isShown: Bool { panel?.isVisible ?? false }

    func toggle(relativeTo button: NSStatusBarButton) {
        if isShown {
            panel?.close()
            return
        }
        let clickedAway = ProcessInfo.processInfo.systemUptime - clickedAwayAt
        clickedAwayAt = -.infinity
        if clickedAway < 0.3 { return }
        ApprovalPrompt.shared.panelOpened()
        // Fresh profile on every open: Settings may have changed it
        // since launch, and the panel must not show stale values.
        // Re-attach too: re-registers for pushes after a Helper
        // restart and corrects availability.
        manager.refreshStatus()
        UpdateChecker.shared.checkOnPanelOpen()
        GeoUpdater.shared.checkIfDue()
        let view = PanelView(
            manager: manager,
            profile: ProfileStore.loadProfile(),
            onStart: { [weak self] in self?.startTapped() },
            onStop: { ActionDispatcher.ui("disconnect") },
            onOpenSettings: { [weak self] tab in
                self?.panel?.close()
                SettingsWindow.shared.show(tab: tab)
            },
            onClose: { [weak self] in self?.panel?.close() }
        )
        let panel = MenuPanel()
        let effect = NSVisualEffectView()
        effect.material = .popover
        effect.state = .active
        effect.blendingMode = .behindWindow
        effect.wantsLayer = true
        effect.layer?.cornerRadius = 12
        effect.layer?.masksToBounds = true
        let host = PanelHostingView(rootView: view)
        host.sizingOptions = .intrinsicContentSize
        host.onResize = { [weak self, weak host] in
            guard let self, let host, let panel = self.panel else { return }
            let hovering = host.pointerInToolbar || Self.toolbarFrame(in: panel.frame).contains(NSEvent.mouseLocation)
            self.place(panel, size: host.fittingSize, pointerOverToolbar: hovering)
        }
        host.onToolbarHoverExit = { [weak self, weak host] in
            guard let self, let host, let panel = self.panel, self.deferredResize else { return }
            self.deferredResize = false
            self.place(panel, size: host.fittingSize, pointerOverToolbar: false)
        }
        // A window kept inside the screen wins over the content's height.
        host.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(100), for: .vertical)
        host.translatesAutoresizingMaskIntoConstraints = false
        effect.addSubview(host)
        NSLayoutConstraint.activate([
            host.leadingAnchor.constraint(equalTo: effect.leadingAnchor),
            host.trailingAnchor.constraint(equalTo: effect.trailingAnchor),
            host.topAnchor.constraint(equalTo: effect.topAnchor),
            host.bottomAnchor.constraint(equalTo: effect.bottomAnchor),
        ])
        panel.contentView = effect
        panel.delegate = self
        self.panel = panel
        anchor = button
        placed = false
        deferredResize = false
        effect.layoutSubtreeIfNeeded()
        place(panel, size: host.fittingSize, pointerOverToolbar: false)
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
        // A click anywhere else closes it, as a popover's would.
        outsideClicks = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            self?.closeForClickElsewhere()
        }
    }

    private func closeForClickElsewhere() {
        guard isShown else { return }
        clickedAwayAt = ProcessInfo.processInfo.systemUptime
        panel?.close()
    }

    private func place(_ panel: NSPanel, size: NSSize, pointerOverToolbar: Bool? = nil) {
        guard let button = anchor, let window = button.window else { return }
        let icon = window.convertToScreen(button.convert(button.bounds, to: nil))
        let bounds = (window.screen ?? NSScreen.main)?.visibleFrame ?? icon
        let hovering = placed && (pointerOverToolbar ?? Self.toolbarFrame(in: panel.frame).contains(NSEvent.mouseLocation))
        if hovering {
            deferredResize = true
            return
        }
        deferredResize = false
        let next = Self.nextFrame(size: size, current: panel.frame, placed: placed,
                                  under: icon, in: bounds, pointerOverToolbar: false)
        placed = true
        if let next { panel.setFrame(next, display: true) }
    }

    /// Screen-space rectangle of the bottom toolbar band (bottom-left origin).
    static func toolbarFrame(in panelFrame: NSRect) -> NSRect {
        NSRect(x: panelFrame.minX,
               y: panelFrame.minY,
               width: panelFrame.width,
               height: min(toolbarBandHeight, panelFrame.height))
    }

    /// View-space rectangle of the bottom toolbar band for `NSTrackingArea`.
    static func toolbarTrackingRect(in bounds: NSRect, isFlipped: Bool) -> NSRect {
        let band = min(toolbarBandHeight, bounds.height)
        return isFlipped
            ? NSRect(x: 0, y: bounds.height - band, width: bounds.width, height: band)
            : NSRect(x: 0, y: 0, width: bounds.width, height: band)
    }

    /// Computes the next window frame, or nil when unchanged or deferred while
    /// the pointer rests on the bottom toolbar (§152.3).
    static func nextFrame(size: NSSize, current: NSRect, placed: Bool,
                          under icon: NSRect, in bounds: NSRect,
                          pointerOverToolbar: Bool) -> NSRect? {
        if placed && pointerOverToolbar { return nil }
        let frame = Self.frame(size: size, under: icon, in: bounds)
        guard abs(frame.minX - current.minX) > 0.5 || abs(frame.minY - current.minY) > 0.5
                || abs(frame.width - current.width) > 0.5 || abs(frame.height - current.height) > 0.5 else {
            return nil
        }
        return frame
    }

    /// Under the menu-bar icon, top edge fixed (the panel grows and shrinks
    /// downwards as rows appear) and never past the screen: what does not fit
    /// scrolls inside.
    static func frame(size: NSSize, under icon: NSRect, in bounds: NSRect) -> NSRect {
        let x = min(max(icon.midX - size.width / 2, bounds.minX + 6), bounds.maxX - size.width - 6)
        let top = min(icon.minY - 4, bounds.maxY)
        let height = min(size.height, top - bounds.minY - 6)
        return NSRect(x: x.rounded(), y: (top - height).rounded(), width: size.width, height: height)
    }

    func windowDidResignKey(_ notification: Notification) {
        // A menu or sheet of the panel itself takes key briefly; anything
        // else (another app, the desktop) closes it.
        DispatchQueue.main.async { [weak self] in
            guard let self, let panel = self.panel, panel.isVisible, !panel.isKeyWindow else { return }
            if NSApp.keyWindow == nil || NSApp.keyWindow?.parent === panel { return }
            self.closeForClickElsewhere()
        }
    }

    /// Closed = gone (DESIGN.md §32.1): its SwiftUI tree, timers and
    /// polls go with it; the next open builds a fresh one.
    func windowWillClose(_ notification: Notification) {
        guard let closing = notification.object as? MenuPanel, closing === panel else { return }
        if let outsideClicks { NSEvent.removeMonitor(outsideClicks) }
        outsideClicks = nil
        placed = false
        deferredResize = false
        closing.delegate = nil
        DispatchQueue.main.async { [weak self] in
            closing.contentView = nil
            if self?.panel === closing { self?.panel = nil }
            ApprovalPrompt.shared.panelClosed()
            MemoryRelief.soon()  // what the panel used goes back (§45.5)
        }
    }

    private func startTapped() {
        // Credentials come from the Keychain; without them the panel
        // switch is disabled, so this guard is a second line only.
        ActionDispatcher.ui("connect")
    }
}

/// What the README picture shows (offscreen render, sample data only).
struct PanelPreview {
    var speed: PanelSpeed.Totals
    var quality: NetVerdict?
    var connectionMoved = false
    var update: UpdateChecker.Available? = nil
    var updateInstalling: Bool? = nil
    var updateInstallStep: UpdateChecker.InstallStep? = nil
    var onLayout: ((String, CGRect) -> Void)? = nil
    var onActions: (([String: () -> Void]) -> Void)? = nil
}

/// One of Cisco's options in the panel's list (design C): icon, name, the
/// state, the switch. Resting (Cisco off): the name only, greyed; the list
/// says once that these come with Cisco. Clicking the words opens that
/// page of Settings.
struct PanelOptionRow: View {
    var symbol: String
    var title: String
    var caption: String
    var tint: Color = .secondary
    var activeColor: Color = .accentColor
    var isOn: Bool
    var enabled = true
    var resting = false
    var help = ""
    var toggle: (Bool) -> Void
    var open: () -> Void

    var body: some View {
        let lit = isOn && !resting
        HStack(spacing: 9) {
            Button(action: open) {
                HStack(spacing: 9) {
                    ZStack {
                        Circle().fill(lit ? activeColor : Color.primary.opacity(0.10))
                        Image(systemName: symbol)
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(lit ? Color.white : Color.secondary)
                    }
                    .frame(width: 22, height: 22)
                    Text(title).font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(resting ? Color.secondary : Color.primary)
                        .lineLimit(1).fixedSize()
                    Spacer(minLength: 6)
                    if !resting {
                        HStack(spacing: 4) {
                            if tint != .secondary { Circle().fill(tint).frame(width: 5, height: 5) }
                            Text(caption)
                                .font(.system(size: 11))
                                .foregroundStyle(tint == .secondary ? Color.secondary : tint)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if !resting {
                // The App's own switch (§21.14): the system one turns grey
                // whenever the panel is not the active window.
                AlwaysSwitchTrack(isOn: Binding(get: { isOn }, set: toggle), width: 32, height: 19)
                    .disabled(!enabled)
                    .accessibilityLabel(title)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .frame(minHeight: 35)
        .help(help)
    }
}

/// The proxies' mark, drawn like the globe (user, 2026-11-26: "线条版"):
/// label-coloured line art, half strength while off.
struct ProxyMark: View {
    var on: Bool
    var body: some View {
        ZStack {
            Circle().stroke(Color.primary.opacity(on ? 0.85 : 0.45), lineWidth: 1.6)
            Image(systemName: "arrow.triangle.swap")
                .font(.system(size: 12.8, weight: .regular))
                .foregroundStyle(Color.primary.opacity(on ? 0.9 : 0.45))
        }
        .frame(width: 28, height: 28)
    }
}

/// Small icon + label button for the panel's bottom row.
private struct PanelToolButton: View {
    var title: String
    var symbol: String
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            Label(title, systemImage: symbol)
                .font(.callout)
                .padding(.horizontal, 6)
                .padding(.vertical, 4)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .foregroundStyle(.secondary)
    }
}
