import AppKit
import SwiftUI

// MARK: - Network

/// Home LAN access while connected (DESIGN.md §21.7, §21.9): with the
/// Cisco engine it is Cisco's own "Allow local (LAN) access" option,
/// read here and switched once in Cisco's window.
struct LocalLanStatus: View {
    @State private var enabled = CiscoProfiles.localLanAccessEnabled()

    var body: some View {
        if HelperClient.shared.usesCisco {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: enabled == true ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.title2)
                    .foregroundStyle(enabled == true ? Color.green : Color.orange)
                VStack(alignment: .leading, spacing: 4) {
                    Text(enabled == true ? "已允许访问家里的设备" : "未允许访问家里的设备")
                        .font(.body.weight(.medium))
                    Text(enabled == true
                         ? "连着 Cisco 也能打开家里的路由器、NAS、打印机等设备。"
                         : "在 Cisco 的设置里勾选 “Allow local (LAN) access when using VPN”，然后退出 Cisco。只需做一次。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if enabled != true {
                        HStack {
                            Button("打开 Cisco") {
                                NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications/Cisco/Cisco Secure Client.app"))
                            }
                            Button("重新检查") { enabled = CiscoProfiles.localLanAccessEnabled() }
                        }
                        .padding(.top, 2)
                    }
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 2)
            .onReceive(NotificationCenter.default.publisher(
                for: NSApplication.didBecomeActiveNotification)) { _ in
                enabled = CiscoProfiles.localLanAccessEnabled()
            }
        } else {
            Label("本地局域网由上面的开关决定", systemImage: "checkmark.circle.fill")
        }
    }
}

// MARK: - Split

/// 按网站分流 (DESIGN.md §26.12, UI-DESIGN.md): one switch that also
/// picks the connection (on = AlwaysConnect connects itself with the
/// keychain certificate, off = through Cisco), the certificate, and the
/// user's own list of sites that skip the VPN.
/// Saving the "不走 VPN" list and making it take effect, for the 分流
/// page and the 连接 page alike (DESIGN.md §26.12, §四十四): stored,
/// networks to the drop-protection allowlist in either mode, names to
/// the split forwarder unless Cisco carries the traffic.
/// Fixed data instead of the live state (offscreen screenshots).
struct SplitPagePreview {
    var ownConnection = true
    var sites: [DirectSite] = []
    var routes: [ProxyRoute] = []
    var directExceptions: [String] = []
}

struct SplitPage: View {
    var preview: SplitPagePreview? = nil
    var visible = true
    /// 分流直连, 分流代理 or 局域网 (§69.9).
    @Binding var section: String
    @ObservedObject private var manager = HelperClient.shared
    @ObservedObject private var window = SettingsWindow.shared
    @State private var settings = ProfileStore.loadAppSettings()
    @State private var sites = DirectSites.sites(ProfileStore.loadAppSettings())
    @State private var certificates: [CertificateRelay.ClientIdentity] = []
    @State private var newSite = ""
    @State private var exceptions = ""
    @State private var siteNote: String?
    @State private var confirmSwitch: Bool?
    @State private var localNetworks: [String] = []
    private var own: Bool { preview?.ownConnection ?? manager.ownConnection }
    private var proxyCount: Int { preview.map { $0.routes.count } ?? (settings.proxyRoutes ?? []).count }

    var body: some View {
        Form {
            // The master switch in the page's status card (§69.14): what on
            // and off mean, in the card itself.
            Section {
                if let on = confirmSwitch {
                    HStack {
                        Text(on ? "要用证书重新连接一次，手机需要再批准。" : "要改回经 Cisco 重新连接一次。")
                            .font(.callout)
                        Spacer()
                        Button("取消") { confirmSwitch = nil }
                        Button("重新连接") {
                            confirmSwitch = nil
                            ActionDispatcher.ui("mode.set", ["mode": on ? "own" : "cisco"])
                        }
                    }
                }
                if own, preview == nil,
                   let problem = LoginCertificate.problem(settings.clientCertificate, certificates) {
                    EgressCallout(icon: "exclamationmark.triangle.fill", tint: .red, text: problem) {
                        Button("去「账号」") { UserDefaults.standard.set("credentials", forKey: "settingsTab") }
                    }
                }
                SettingsSegments(items: [("direct", "分流直连 · \(sites.count) 条"),
                                         ("proxy", "分流代理 · \(proxyCount) 个"),
                                         ("lan", "局域网")], selection: $section)
            } header: {
                PageHeader(symbol: "arrow.triangle.branch", color: SettingsTone.direct, title: "按网站分流",
                         status: own
                            ? "开 · \(sites.count) 条直连，\(proxyCount) 个代理，其余走 Cisco"
                            : "关 · 经 Cisco 连接，按公司的规则分流",
                         dot: own ? .green : nil) {
                    AlwaysSwitchTrack(isOn: Binding(
                        get: { own },
                        set: { on in
                            guard preview == nil else { return }
                            if manager.switchIsOn { confirmSwitch = on }
                            else { ActionDispatcher.ui("mode.set", ["mode": on ? "own" : "cisco"]) }
                        }))
                        .disabled(manager.splitSwitchPending)
                        .accessibilityLabel("按网站分流")
                }
            } footer: {
                SplitOrderStrip()
            }

            switch section {
            case "proxy":
                ProxySections(splitOn: own, previewRoutes: preview?.routes, visible: visible && window.contentVisible) { settings = $0 }
            case "lan":
                Section {
                Toggle(isOn: Binding(
                    get: { settings.isAutoLANOn },
                    set: { on in
                        ActionDispatcher.uiConfig("general.auto_lan", on)
                    })) {
                    IconLabel(title: "本地局域网直连",
                              subtitle: localNetworks.isEmpty ? "自动识别你当前连着的网段（现在没有）"
                                : "自动识别，现在是 " + localNetworks.joined(separator: "、"),
                              symbol: "house.fill", color: SettingsTone.direct)
                }
                } footer: {
                    Footnote("你现在连着的局域网（家里的 NAS、打印机）不走 Cisco；Cisco 掉线时也照常可用。")
                }
                if manager.usesCisco {
                    Section("Cisco 的局域网访问") {
                        LocalLanStatus()
                    }
                }
            default:
                if !settings.directOn {
                    Section {
                        EgressCallout(icon: "pause.circle.fill", tint: .orange,
                                      text: "分流直连已在菜单栏面板上关闭。",
                                      caption: "关闭期间这些网站走 Cisco。") {
                            Button("打开") { setDirect(on: true) }
                        }
                    }
                }
                Section {
                if sites.isEmpty {
                    EmptyGuide(symbol: "arrow.uturn.right", color: SettingsTone.direct, title: "还没有不走 Cisco 的网站",
                               text: "在下面输入一个网站、网段或清单名，例如 example.com、10.1.0.0/16、geosite:apple。") {
                        EmptyView()
                    }
                }
                ForEach(sites) { site in
                    HStack(spacing: 10) {
                        IconTile(symbol: icon(site), color: SettingsTone.direct)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(site.name)
                            Text(caption(site))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                        Spacer()
                        Button {
                            sites.removeAll { $0 == site }
                            saveSites()
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.borderless)
                        .help("从名单删除")
                    }
                }
                HStack(spacing: 8) {
                    AlwaysTextField("例如 example.com、geosite:apple、10.1.0.0/16", text: $newSite, onSubmit: addSite)
                    Button("添加", action: addSite)
                        .disabled(ListRule.parse(newSite) == nil)
                    // Examples the moment the pointer is on the question
                    // mark, the list names one click away (§26.16, §26.18).
                    HoverHelp(action: { NSWorkspace.shared.open(Self.referenceURL) }) {
                        RuleExamples()
                    }
                }
                if let problem = ListRule.problem(newSite) {
                    Text(problem).font(.caption).foregroundStyle(.orange)
                }
                let excluded = EgressRuleInput(exceptions, limit: EgressRuleInput.siteLimit)
                EgressRuleExceptions(input: $exceptions, parsed: excluded,
                                     explanation: "命中例外的网站跳过分流直连，连着 Cisco 时按默认路线走。") {
                    Button("保存例外") {
                        ActionDispatcher.uiConfig("split.direct.exceptions", excluded.sites) { siteNote = $0.message }
                        exceptions = excluded.sites.joined(separator: "\n")
                    }
                    .disabled(preview != nil || !excluded.issues.isEmpty || excluded.sites == (settings.directExceptions ?? []))
                }
            } header: {
                Text("不走 Cisco 的网站")
            } footer: {
                Footnote(siteNote ?? (own
                    ? "改动立即生效，不用重新连接。写法示例：鼠标停在输入框旁的问号上；点问号打开全部清单名。"
                    : "分流关闭（经 Cisco）时，只有网段和本地局域网起作用：断线保护期间照常可用。网址和清单在分流开启后生效。"))
            }


                SiteListsSection()
            }
        }
        .formStyle(.grouped)
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            guard preview == nil else { return }
            let latest = ProfileStore.loadAppSettings()
            if settings.directExceptions != latest.directExceptions {
                exceptions = (latest.directExceptions ?? []).joined(separator: "\n")
            }
            settings = latest
            sites = DirectSites.sites(latest)
        }
        .onAppear {
            if let preview {
                sites = preview.sites
                exceptions = preview.directExceptions.joined(separator: "\n")
                return
            }
            certificates = CertificateRelay.loginCandidates()
            localNetworks = LocalNetwork.current()
            // The 连接 page may have changed the list meanwhile (§四十四).
            settings = ProfileStore.loadAppSettings()
            sites = DirectSites.sites(settings)
            exceptions = (settings.directExceptions ?? []).joined(separator: "\n")
            if settings.directSites == nil { saveSites() }  // migrate once
        }
    }

    /// Neutral, work-flavoured samples (DESIGN.md §34.3): the list is for
    /// traffic that need not cross the employer's network, so the card
    /// shows no region or streaming examples. geoip:cn still parses.
    static let examples: [(rule: String, meaning: String)] = [
        ("example.com", "这个网站和它所有子域名"),
        ("full:www.example.com", "只这一个域名"),
        ("keyword:example", "域名里含这个词"),
        ("10.0.0.5", "单个地址"),
        ("192.168.50.0/24", "一个网段"),
        ("geosite:apple", "苹果相关域名（系统更新、App Store 等）"),
        ("geosite:microsoft", "微软相关域名"),
        ("geosite:github", "GitHub 相关域名"),
        ("geosite:apple@cn", "只取清单里标了 @cn 的条目"),
        ("geosite:apple@!cn", "只取清单里没标 @cn 的条目"),
    ]

    /// The full list of geosite names (domain-list-community's data).
    static let referenceURL = URL(string: "https://github.com/v2fly/domain-list-community/tree/master/data")!


    private func icon(_ site: DirectSite) -> String {
        guard site.domains.count == 1, let rule = ListRule.parse(site.domains[0]) else { return "globe" }
        switch rule {
        case .domain, .full: return "globe"
        case .keyword, .regexp: return "text.magnifyingglass"
        case .geosite: return "list.bullet"
        case .geoip: return "flag.fill"
        case .network: return "point.3.connected.trianglepath.dotted"
        }
    }

    private func caption(_ site: DirectSite) -> String {
        if site.domains.count == 1, let rule = ListRule.parse(site.domains[0]) { return rule.kind }
        return site.domains.joined(separator: "、")
    }

    private func addSite() {
        guard let rule = ListRule.parse(newSite) else { return }
        if !sites.contains(where: { $0.domains == [rule.text] || (rule.isNetwork == false && $0.domains.contains(rule.text)) }) {
            sites.append(DirectSite(name: rule.text, domains: [rule.text]))
        }
        newSite = ""
        saveSites()
    }

    /// The 分流直连 switch (also on the panel): the list rests or applies,
    /// live, without reconnecting (§69.9).
    private func setDirect(on: Bool) {
        ActionDispatcher.ui("split.direct.set", ["on": on])
    }

    private func saveSites() {
        ActionDispatcher.uiConfig("local.direct_sites", sites) { siteNote = $0.message }
    }

}

/// The site lists' version and updates (DESIGN.md §66.30), shared by the
/// split list and exit protection.
struct SiteListsSection: View {
    @ObservedObject private var updater = GeoUpdater.shared
    @State private var autoUpdate = ProfileStore.loadAppSettings().isSiteListsAutoUpdateOn
    @State private var result: String?

    var body: some View {
        Section {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(updater.version == nil ? "还没下载" : "现用 \(updater.versionText)")
                    if updater.checking {
                        Text(updater.version == nil ? "正在下载…" : "正在检查…").font(.caption).foregroundStyle(.secondary)
                    } else if let error = updater.lastError {
                        Text((updater.version == nil ? "还没下载成功：" : "上次更新没成功：") + error
                             + (error == GeoUpdater.unreachable ? "（Cisco 连上后会自动再试）" : ""))
                            .font(.caption).foregroundStyle(.orange)
                    } else if let result {
                        Text(result).font(.caption).foregroundStyle(.secondary)
                    } else if let when = updater.lastSuccess {
                        Text("上次检查 \(when.formatted(date: .abbreviated, time: .shortened))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Button(updater.version == nil ? "立即下载" : "立即更新") {
                    let before = updater.version
                    result = nil
                    ActionDispatcher.ui("geo.update") { reply in
                        updater.reload()
                        guard reply.ok else { result = reply.message; return }
                        result = updater.version == before ? "已经是最新" : "已更新，规则已按新清单生效"
                    }
                }
                .disabled(updater.checking)
            }
            Toggle("每天自动更新", isOn: Binding(get: { autoUpdate },
                                          set: { ActionDispatcher.uiConfig("general.site_lists_auto_update", $0) }))
        } header: {
            Text("网站清单（geosite）")
        } footer: {
            Footnote("分流名单和出口保护里的 geosite: 都按这份清单展开。清单来自 v2fly/domain-list-community，第一次启动时自动下载、存在本机；开着自动更新时每天看一次有没有新版，内容变了才下载，校验通过才换上。")
        }
        .onAppear { updater.reload() }
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            autoUpdate = ProfileStore.loadAppSettings().isSiteListsAutoUpdateOn
            updater.reload()
        }
    }
}

/// The hover card on the split page: the rules in one column, what they
/// mean in the other (§26.16, §26.18).
struct RuleExamples: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("写法示例（每次添加一条）").font(.headline)
            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 4) {
                ForEach(SplitPage.examples, id: \.rule) { example in
                    GridRow {
                        Text(example.rule).font(.system(.body, design: .monospaced))
                        Text(example.meaning).foregroundStyle(.secondary)
                    }
                }
            }
            Text("geosite 后面填清单名，来自开源的 v2fly/domain-list-community（现用 \(GeoUpdater.shared.versionText)）。出口保护用同一种写法。\n点这个问号打开全部清单名：github.com/v2fly/domain-list-community")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}
