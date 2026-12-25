import SwiftUI

/// 分流代理 on its own (offscreen screenshots); in the App it is a part
/// of the 分流 page (§69.9).
struct ProxyPage: View {
    var previewRoutes: [ProxyRoute]? = nil

    var body: some View {
        Form { ProxySections(previewRoutes: previewRoutes) }
            .formStyle(.grouped)
    }
}

/// 分流代理 (DESIGN.md §六十九, UI-DESIGN.md): sites that go through the
/// user's own SOCKS5 or HTTP proxy. Each proxy is an address and a rule
/// box in the split list's syntax; the first proxy whose rules match a
/// site takes it, before 分流直连. Sections of the 分流 page.
struct ProxySections: View {
    @ObservedObject private var health = ProxyHealth.shared
    @State private var routes: [ProxyRoute]
    @State private var paused: Bool
    @State private var editing: ProxyRoute?
    @State private var note: String?
    /// The row a dragged proxy would land on (DESIGN §一百二十二).
    @State private var dropTarget: UUID?
    private static let dragPrefix = "alwaysconnect-proxy:"
    private let preview: Bool
    private let visible: Bool
    private let onSave: (AppSettings) -> Void
    /// Read once (it hashes two binaries): an older service ignores proxies.
    @State private var serviceTooOld: Bool

    init(previewRoutes: [ProxyRoute]? = nil, visible: Bool = true, onSave: @escaping (AppSettings) -> Void = { _ in }) {
        let settings = previewRoutes == nil ? ProfileStore.loadAppSettings() : AppSettings()
        _routes = State(initialValue: previewRoutes ?? settings.proxyRoutes ?? [])
        preview = previewRoutes != nil
        _paused = State(initialValue: previewRoutes == nil && !settings.proxiesOn)
        self.visible = visible
        self.onSave = onSave
        _serviceTooOld = State(initialValue: previewRoutes == nil && HelperInstaller.installedHelperOutdated)
    }


    var body: some View {
        Group {
            Section {
                if paused {
                    EgressCallout(icon: "pause.circle.fill", tint: .orange,
                                  text: "分流代理已在菜单栏面板上关闭。",
                                  caption: "关闭期间这些网站照常按分流名单走 Cisco 或直连。") {
                        Button("打开") {
                            ActionDispatcher.ui("split.proxy.set", ["on": true])
                        }
                    }
                }
                if serviceTooOld && routes.contains(where: \.enabled) {
                    EgressCallout(icon: "exclamationmark.triangle.fill", tint: .orange,
                                  text: "后台服务需要更新，代理才会生效。",
                                  caption: "更新之前，这些网站照常走 Cisco，不会走直连。") { EmptyView() }
                }
                if let note {
                    EgressCallout(icon: "exclamationmark.triangle.fill", tint: .orange, text: note) {
                        Button("知道了") { self.note = nil }
                    }
                }
                if routes.isEmpty {
                    EmptyGuide(symbol: "server.rack", color: SettingsTone.proxy, title: "还没有代理",
                               text: "粘贴一行代理地址，再写上哪些网站经它访问。") {
                        Button("添加第一个代理") { addProxy() }
                            .buttonStyle(.borderedProminent)
                    }
                } else {
                    ForEach(Array(routes.enumerated()), id: \.element.id) { index, route in row(route, index: index) }
                }
            } header: {
                HStack(spacing: 6) {
                    Text("经代理访问的网站")
                    HoverHelp(action: {}) { explanation }
                    Spacer()
                    Button(action: addProxy) { Label("添加代理", systemImage: "plus") }
                        .buttonStyle(.borderless)
                }
            } footer: {
                Footnote("命中规则的网站按列表顺序优先走代理（SOCKS5 / HTTP / Trojan / Hysteria2 / VLESS-Reality / AnyTLS / SS2022 / TUIC / VMess-WS）：先本地直连，连不上且开启「经 Cisco」的 TCP 代理会改经公司 VPN 连服务器"
                         + (routes.count > 1 ? "，仍不通再依次切到排在后面、规则也命中该网站的代理（拖动左侧把手调整顺序）" : "")
                         + "；都不通就打不开，不会改走直连或 Cisco 裸出口。")
            }
        }
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            guard !preview else { return }
            let latest = ProfileStore.loadAppSettings()
            routes = latest.proxyRoutes ?? []
            paused = !latest.proxiesOn
        }
        .task(id: visible) {
            guard visible, !preview else { return }
            SettingsLink.shared.send("watchProxyHealth", "1")
            defer { SettingsLink.shared.send("watchProxyHealth", "0") }
            while !Task.isCancelled {
                let settings = ProfileStore.loadAppSettings()
                if paused == settings.proxiesOn { paused = !settings.proxiesOn }
                if !paused { health.check(routes) }
                do { try await Task.sleep(for: .seconds(2), tolerance: .milliseconds(300)) }
                catch { break }
            }
        }
        .sheet(item: $editing) { route in
            ProxyEditor(route: route, isNew: !routes.contains(where: { $0.id == route.id }),
                        others: routes.filter { $0.id != route.id },
                        cancel: { editing = nil }) { saved in
                editing = nil
                if let index = routes.firstIndex(where: { $0.id == saved.id }) { routes[index] = saved } else { routes.append(saved) }
                save()
                // Its server's way around Cisco is pushed with the save:
                // checked once that is in place (§69.21).
                if saved.enabled, !preview {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { health.check([saved], force: true) }
                }
            }
        }
    }

    private func addProxy() {
        editing = ProxyRoute(name: "", kind: .socks5, host: "", port: 0, sites: [])
    }

    private var explanation: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach([
                "域名、网站清单规则：查 DNS 之前就交给代理，域名由代理解析，排在「不走 Cisco 的网站」之前；如果同时受出口保护，会先经此代理核实出口。",
                "geoip、网段规则：按 DNS 答复的地址判断（连着 Cisco 时问 Cisco 的 DNS，否则问本地网络的）；直接写的网段，连 IP 也走代理。",
                "TCP 全部代理都转发；UDP（如 QUIC / HTTP/3）经 SOCKS5 及支持 UDP 的托管协议转发，HTTP 与 VMess-WS 代理的网站浏览器会自动改用 TCP。",
                "代理服务器默认走本地网络，不经 Cisco。TCP 类代理（VLESS-Reality / SS2022 / Trojan / AnyTLS / VMess-WS / SOCKS5 / HTTP）可单独开启「直连不通时经 Cisco 连接」；Hysteria2 和 TUIC 基于 QUIC，受公司 VPN 隧道数据包大小限制无法经 Cisco 连接。",
                "按顺序自动切换：代理 1 直连 → 代理 1 经公司 VPN（若开启）→ 代理 2 直连 → 代理 2 经公司 VPN → … 失败的路线按 1 → 2 → 5 → 10 分钟递增冷却，换网立即重探；到期后后台静默复测成功才切回高优先级，不打断正在用的连接。",
                "Cisco 没连时代理照样生效（只开代理）：跳过经 Cisco 的步骤，依次尝试各代理直连；所有命中的代理都不通时网站打不开，不会改走直连或 Cisco 裸出口。",
            ], id: \.self) { line in
                Text("• " + line).fixedSize(horizontal: false, vertical: true)
            }
        }
        .font(.callout)
        .frame(width: 380, alignment: .leading)
        .padding(12)
    }

    private func iconSymbol(for kind: ProxyRoute.Kind) -> String {
        switch kind {
        case .socks5: return "point.3.connected.trianglepath.dotted"
        case .http: return "globe"
        case .hysteria2: return "bolt.fill"
        case .trojan: return "lock.shield"
        case .vless: return "sparkles"
        case .anytls: return "lock.rectangle.stack"
        case .ss2022: return "key.fill"
        case .tuic: return "wind"
        case .vmess: return "arrow.left.arrow.right.circle"
        }
    }

    private func row(_ route: ProxyRoute, index: Int) -> some View {
        HStack(spacing: 12) {
            if routes.count > 1 {
                HStack(spacing: 4) {
                    Image(systemName: "line.3.horizontal")
                        .foregroundStyle(.tertiary)
                    Text("\(index + 1)")
                        .font(.caption.monospacedDigit().weight(.medium))
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 14, alignment: .center)
                }
                .help("拖动调整优先级：排在前面的先用，直连不通先试经 Cisco（若开启），再切下一个")
                .accessibilityHidden(true)
            }
            IconTile(symbol: iconSymbol(for: route.kind),
                     color: route.enabled ? SettingsTone.proxy : SettingsTone.neutral)
            VStack(alignment: .leading, spacing: 2) {
                Text(route.name).font(.body.weight(.medium)).lineLimit(1)
                Text(route.rowSubtitle)
                    .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).lineLimit(1)
                ProxyStatusLine(route: route, check: health.checks[route.id], checking: health.checking.contains(route.id))
                if let backup = route.fallbackID.flatMap({ id in routes.first { $0.id == id } }) {
                    if !backup.enabled {
                        Text("连不上时改用「\(backup.name)」（已关闭，不会生效）")
                            .font(.caption).foregroundStyle(.orange).lineLimit(1)
                    } else {
                        Text("连不上时改用「\(backup.name)」").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
            }
            Spacer(minLength: 8)
            Text(route.sites.isEmpty ? "只作备用" : "\(route.sites.count) 条规则")
                .font(.caption).foregroundStyle(.secondary)
                .padding(.horizontal, 8).padding(.vertical, 3)
                .background(Capsule().fill(Color.secondary.opacity(0.12)))
            Toggle("", isOn: Binding(
                get: { route.enabled },
                set: { on in
                    guard let i = routes.firstIndex(where: { $0.id == route.id }) else { return }
                    routes[i].enabled = on
                    save()
                    if on && !preview { health.check([routes[i]], force: true) }
                }))
                .labelsHidden()
                .fixedSize()
                .accessibilityLabel("启用 \(route.name)")
            Menu {
                Button("编辑…") { editing = route }
                if route.enabled { Button("重新检测") { health.check([route], force: true) } }
                if index > 0 { Button("排到前面") { move(route, by: -1) } }
                if index < routes.count - 1 { Button("排到后面") { move(route, by: 1) } }
                Divider()
                Button("删除", role: .destructive) {
                    routes.removeAll { $0.id == route.id }
                    for i in routes.indices where routes[i].fallbackID == route.id { routes[i].fallbackID = nil }
                    if !preview { ProxyPasswords.delete(for: route) }
                    save()
                }
            } label: { Image(systemName: "ellipsis.circle") }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
        }
        .padding(.vertical, 4)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) { editing = route }
        .overlay(alignment: .top) {
            if dropTarget == route.id {
                Rectangle().fill(Color.accentColor).frame(height: 2).offset(y: -3)
            }
        }
        .draggable(Self.dragPrefix + route.id.uuidString) {
            Label(route.name.isEmpty ? route.kind.label : route.name, systemImage: iconSymbol(for: route.kind))
                .padding(6)
        }
        .dropDestination(for: String.self) { items, _ in
            drop(items, onto: route)
        } isTargeted: { targeted in
            if targeted && routes.count > 1 { dropTarget = route.id } else if dropTarget == route.id { dropTarget = nil }
        }
    }

    /// A proxy dragged onto another row takes that row's place; the rows
    /// in between move down or up by one (DESIGN §一百二十二).
    private func drop(_ items: [String], onto target: ProxyRoute) -> Bool {
        dropTarget = nil
        guard let item = items.first, item.hasPrefix(Self.dragPrefix),
              let id = UUID(uuidString: String(item.dropFirst(Self.dragPrefix.count))),
              let from = routes.firstIndex(where: { $0.id == id }),
              let to = routes.firstIndex(where: { $0.id == target.id }), from != to else { return false }
        routes = routes.movingProxy(from: from, to: to)
        save()
        return true
    }

    private func move(_ route: ProxyRoute, by offset: Int) {
        guard let index = routes.firstIndex(where: { $0.id == route.id }) else { return }
        let target = index + offset
        guard routes.indices.contains(target) else { return }
        routes.swapAt(index, target)
        save()
    }

    private func save() {
        guard !preview else { return }
        ActionDispatcher.uiConfig("local.proxy_routes", routes) { reply in
            onSave(ProfileStore.loadAppSettings())
            if let message = reply.message { note = message }
        }
    }
}

/// One proxy: its address as one line (parsed here, ProxyLink), an
/// optional name and its rule box, saved on 完成.
struct ProxyEditor: View {
    let isNew: Bool
    let cancel: () -> Void
    let done: (ProxyRoute) -> Void
    private let original: ProxyRoute
    /// The other proxies, for 连不上时改用 (spec/trojan-proxy.md §4.2).
    private let others: [ProxyRoute]
    @State private var fallbackID: UUID?
    @State private var viaCisco: Bool
    @State private var link: String
    @State private var name: String
    @State private var rules: String
    @State private var exceptions: String
    @State private var dns: RouteDNSDraft
    @State private var dnsNotice: String?
    @State private var commitError: String?
    /// The check made on 完成, for the address and rules it was made with.
    @State private var result: (key: String, check: ProxyCheck)?
    @State private var checkingNow = false
    @ObservedObject private var health = ProxyHealth.shared

    private let previewSavesFirst: Bool?
    private let previewProtectedSites: [String]?

    /// `previewCheck`: a check result shown as if just made (screenshots).
    init(route: ProxyRoute, isNew: Bool, others: [ProxyRoute] = [], previewCheck: ProxyCheck? = nil, previewSavesFirst: Bool? = nil,
         previewProtectedSites: [String]? = nil,
         cancel: @escaping () -> Void, done: @escaping (ProxyRoute) -> Void) {
        self.isNew = isNew
        self.others = others
        _fallbackID = State(initialValue: route.fallbackID.flatMap { id in others.contains { $0.id == id } ? id : nil })
        _viaCisco = State(initialValue: route.viaCisco == true)
        self.cancel = cancel
        self.done = done
        self.previewSavesFirst = previewSavesFirst
        self.previewProtectedSites = previewProtectedSites
        original = route
        // A proxy imported without a link (§七十五) has no address yet.
        let link = isNew || route.host.isEmpty ? "" : ProxyLink.display(route)
        let rules = route.sites.joined(separator: "\n")
        _link = State(initialValue: link)
        _name = State(initialValue: isNew ? "" : route.name)
        _rules = State(initialValue: rules)
        let exceptions = (route.exceptions ?? []).joined(separator: "\n")
        _exceptions = State(initialValue: exceptions)
        _dns = State(initialValue: RouteDNSDraft(route.dns))
        _result = State(initialValue: previewCheck.map { (link + "\u{0}" + rules + "\u{0}" + exceptions, $0) })
    }

    private var matchesSaved: Bool {
        !isNew && link == ProxyLink.display(original) && rules == original.sites.joined(separator: "\n")
            && exceptions == (original.exceptions ?? []).joined(separator: "\n")
    }

    private var parsed: ProxyLink.Parsed { ProxyLink.parse(link) }
    private var rulesParsed: ProxyRuleInput { ProxyRuleInput(rules) }
    private var exceptionsParsed: ProxyRuleInput { ProxyRuleInput(exceptions) }
    /// Sites in this proxy's rule box that also fall under an enabled exit
    /// protection rule (§71): shown as a quiet note below the box.
    private var overlappingProtectedSites: [String] {
        if let forced = previewProtectedSites { return forced }
        guard let egress = ProfileStore.loadAppSettings().egressProtection, egress.isActive else { return [] }
        let protectedRules = Set(egress.groups.filter(\.enabled).flatMap(\.sites).map { $0.lowercased() })
        let domainMatchers: [String] = egress.groups.filter(\.enabled).flatMap(\.sites).compactMap { entry in
            let s = entry.lowercased()
            if s.hasPrefix("domain:") { return String(s.dropFirst(7)) }
            if !s.contains(":") && s.contains(".") && !s.contains("/") { return s }
            return nil
        }
        return rulesParsed.sites.filter { site in
            let s = site.lowercased()
            if protectedRules.contains(s) { return true }
            let host: String? = s.hasPrefix("domain:") ? String(s.dropFirst(7))
                : s.hasPrefix("full:") ? String(s.dropFirst(5))
                : (!s.contains(":") && s.contains(".") && !s.contains("/")) ? s : nil
            guard let host else { return false }
            return domainMatchers.contains { m in host == m || host.hasSuffix("." + m) }
        }
    }
    /// A saved password is kept only for the same entry & same protocol.
    private var keepsPassword: Bool {
        guard let l = parsed.link, l.kind.usesPassword, l.password == nil,
              original.unsupportedKind == nil, original.kind == l.kind, original.passwordStamp != nil else { return false }
        if l.kind.isManaged { return true }
        guard let user = l.username else { return false }
        return original.username == user
    }
    /// A saved Hysteria2 obfs-password is kept when obfs type is unchanged.
    private var keepsObfsPassword: Bool {
        guard let l = parsed.link, l.kind == .hysteria2, let obfs = l.obfs, l.obfsPassword == nil else { return false }
        return original.kind == .hysteria2 && original.obfs == obfs && original.obfsPasswordStamp != nil
    }
    /// A saved UUID (VLESS / TUIC / VMess) is kept only for the same protocol.
    private var keepsUUID: Bool {
        guard let l = parsed.link, l.kind.usesUUID, l.uuid == nil else { return false }
        return original.unsupportedKind == nil && original.kind == l.kind && original.uuidStamp != nil
    }
    /// A saved tokenized VMess WebSocket path is kept when editing non-secret fields.
    private var keepsWsPath: Bool {
        guard let l = parsed.link, l.kind == .vmess, l.wsPath == nil else { return false }
        return original.kind == .vmess && original.wsPathStamp != nil
    }
    private var missingPassword: Bool {
        guard let l = parsed.link, l.kind.usesPassword else { return false }
        if l.kind.isManaged { return l.password == nil && !keepsPassword }
        return l.username != nil && l.password == nil && !keepsPassword
    }
    private var missingUUID: Bool {
        guard let l = parsed.link, l.kind.usesUUID else { return false }
        return l.uuid == nil && !keepsUUID
    }
    private var missingObfsPassword: Bool {
        guard let l = parsed.link, l.kind == .hysteria2, l.obfs != nil else { return false }
        return l.obfsPassword == nil && !keepsObfsPassword
    }
    /// A proxy server not yet going around Cisco while the connection
    /// is up (§69.21): a check now would take the tunnel, not the way the
    /// proxy will use (for Hysteria2 it cannot even fit, §70.6). 完成 saves
    /// first (the server then goes the local network) and the list checks
    /// it right after.
    private var savesBeforeChecking: Bool {
        if let forced = previewSavesFirst { return forced }
        guard let l = parsed.link else { return false }
        guard HelperClient.shared.state != .disconnected else { return false }
        return ProxyLink.serverStillThroughCisco(host: l.host, settings: ProfileStore.loadAppSettings())
    }
    private var checkKey: String { link + "\u{0}" + rules + "\u{0}" + exceptions }
    /// A failed check shown for what is typed now: 完成 saves anyway.
    private var overriding: Bool { result.map { $0.key == checkKey && $0.check.level != .ok } ?? false }
    private var canSave: Bool {
        // No sites: the proxy is only another one's backup (§4.2).
        guard parsed.link != nil, rulesParsed.issues.isEmpty,
              exceptionsParsed.issues.isEmpty, dns.valid else { return false }
        return !missingPassword && !missingUUID && !missingObfsPassword
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(isNew ? "添加代理" : "编辑代理").font(.title3.weight(.semibold))

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("代理地址").font(.callout.weight(.medium))
                        AlwaysTextField("socks5://、http://、hy2://、trojan://、vless://、anytls://、ss://、tuic:// 或 vmess:// 链接", text: $link, monospaced: true)
                        status
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("名称").font(.callout.weight(.medium))
                        AlwaysTextField(parsed.link.map { l in
                            l.name ?? (l.kind.isManaged ? l.host : "\(l.host):\(l.port)")
                        } ?? "可不填", text: $name)
                    }

                    fallbackFields

                    VStack(alignment: .leading, spacing: 6) {
                        Text("经这个代理访问的网站").font(.callout.weight(.medium))
                        EgressRuleText(input: $rules, height: 140)
                        EgressRuleIssues(issues: rulesParsed.issues)
                        let guarded = overlappingProtectedSites
                        if !guarded.isEmpty {
                            let previewNames = guarded.prefix(3).joined(separator: "、")
                                + (guarded.count > 3 ? " 等 \(guarded.count) 条" : "")
                            HStack(alignment: .firstTextBaseline, spacing: 6) {
                                Image(systemName: "checkmark.shield").foregroundStyle(SettingsTone.shield)
                                Text("规则里的 \(previewNames) 与出口保护有重叠，命中相应规则时会先检查出口。")
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        EgressRuleExceptions(input: $exceptions, parsed: exceptionsParsed.rules,
                                             explanation: "命中例外的网站跳过这个代理，继续匹配后面的规则。") { EmptyView() }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        RouteDNSFields(draft: $dns, automatic: "代理端解析", allowsTunnelFallback: true,
                                       probeRoute: matchesSaved ? original.healthKey.uuidString : "unsaved")
                        if let dnsNotice { Text(dnsNotice).font(.caption).foregroundStyle(.orange) }
                    }

                    if savesBeforeChecking {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Image(systemName: "info.circle")
                            Text("代理服务器自动走本地网络，不经 Cisco。保存后再检测。")
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }

                    checkView
                }
            }
            .frame(height: 430)

            if let commitError {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                    Text(commitError).fixedSize(horizontal: false, vertical: true)
                }
                .font(.caption)
                .foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("取消", action: cancel).keyboardShortcut(.cancelAction)
                Button(overriding ? "仍然保存" : "完成", action: save)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .tint(overriding ? .orange : nil)
                    .disabled(!canSave || checkingNow)
            }
        }
        .padding(24)
        .frame(width: 520)
    }

    @ViewBuilder private var status: some View {
        switch parsed {
        case .link(let l):
            let warn = missingPassword || missingUUID || missingObfsPassword
            let text: String = {
                if missingUUID {
                    return l.kind == .vmess
                        ? "\(l.summary)，请粘贴完整的 vmess:// 链接（含 UUID）"
                        : "\(l.summary)，还缺 UUID：粘贴含 UUID 的完整链接"
                }
                if missingPassword {
                    if l.kind == .ss2022 { return "\(l.summary)，还缺密钥：粘贴含方法与密钥的完整 ss:// 链接" }
                    if l.kind == .tuic { return "\(l.summary)，还缺密码：写成 uuid:密码@地址" }
                    return l.kind.passwordOnly
                        ? "\(l.summary)，还缺密码：写成 密码@地址"
                        : "\(l.summary)，还缺密码：写成 用户名:密码@地址"
                }
                if missingObfsPassword {
                    return "\(l.summary)，还缺混淆密码：加上 obfs-password=密码"
                }
                var note = ""
                if keepsUUID { note += "，沿用已存的 UUID" }
                if keepsPassword { note += l.kind == .ss2022 ? "，沿用已存的密钥" : "，沿用已存的密码" }
                if keepsObfsPassword { note += "，沿用已存的混淆密码" }
                if keepsWsPath { note += "，沿用已存的路径" }
                return l.summary + note
            }()
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Image(systemName: warn ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                    Text(text).fixedSize(horizontal: false, vertical: true)
                }
                .font(.caption)
                .foregroundStyle(warn ? Color.orange : Color.green)
                if !warn && l.kind == .vmess && l.tls != true {
                    let scy = (l.security ?? "auto").lowercased()
                    let noInnerCipher = (scy == "none" || scy == "zero")
                    Text(noInnerCipher
                         ? "提示：该链接为明文 WebSocket（无外层 TLS 且 scy=\(scy)），流量全程无加密，建议改用 WSS 或开启内层加密。"
                         : "提示：该链接为明文 WebSocket（无外层 TLS），仅依靠 VMess 内层加密（\(scy)），如服务端支持建议优先用 WSS。")
                        .font(.caption)
                        .foregroundStyle(noInnerCipher ? Color.orange : Color.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        case .problem(let problem):
            if link.trimmingCharacters(in: .whitespaces).isEmpty {
                Text("支持 socks5://、http://、hy2://（hysteria2://）、trojan://、vless://、anytls://、ss://、tuic://、vmess://、主机:端口，也可粘贴逗号写法")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Image(systemName: "exclamationmark.triangle.fill")
                    Text(problem).fixedSize(horizontal: false, vertical: true)
                }
                .font(.caption).foregroundStyle(.orange)
            }
        }
    }

    /// 连不上时改用, and for Trojan the way around a local network that
    /// cannot reach the server (spec/trojan-proxy.md §4.2, §4.3).
    @ViewBuilder private var fallbackFields: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("连不上时改用").font(.callout.weight(.medium))
            Picker("连不上时改用", selection: $fallbackID) {
                Text("不改用").tag(UUID?.none)
                ForEach(others) { other in Text(other.name.isEmpty ? other.kind.label : other.name).tag(UUID?.some(other.id)) }
            }
            .labelsHidden()
            .frame(maxWidth: 260, alignment: .leading)
            .disabled(others.isEmpty)
            Text(others.isEmpty
                 ? "再添加一个代理后，可以选它做备用：这个代理连不上时，它的网站自动改经备用代理。"
                 : "这个代理连不上时，它的网站自动改经所选代理，恢复后切回；两个都连不上才打不开，不会改走直连或 Cisco。")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if rulesParsed.sites.isEmpty && rulesParsed.issues.isEmpty {
                Text("没写网站时，这个代理只作为别的代理的备用。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        if let l = parsed.link {
            if l.kind.supportsViaCisco {
                VStack(alignment: .leading, spacing: 4) {
                    Toggle("直连不通时经 Cisco 连接", isOn: $viaCisco)
                    Text("本地网络连不上这台服务器时，改经公司 VPN 连它，恢复后自动改回本地网络。公司能看到你在连这台服务器，看不到网站内容。只在 Cisco 连着时生效；优先推荐 VLESS-Reality 或 SS2022。")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if viaCisco && l.kind.isPlaintextOverTunnel(vmessTLS: l.tls) {
                        Text("提示：该协议未加密，经 Cisco 连接时公司网络能看到你访问的网站名，建议改用 VLESS-Reality 或 SS2022。")
                            .font(.caption).foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            } else {
                Text("\(l.kind.label) 基于 QUIC，受公司 VPN 隧道数据包大小限制无法经 Cisco 连接；可把支持 TCP 的代理（如 VLESS-Reality、SS2022）排在它后面作兜底。")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// Under the rules: the check 完成 runs before saving (§69.8).
    @ViewBuilder private var checkView: some View {
        if matchesSaved, result?.key != checkKey {
            ProxyStatusLine(route: original, check: health.checks[original.id], checking: health.checking.contains(original.id))
        } else if checkingNow {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(parsed.link?.kind.isManaged == true
                     ? "正在检测：连上服务器、核对凭据与证书、试着经它打开规则里的网站…"
                     : "正在检测：连代理、核对密码、试着经它打开规则里的网站…")
                    .font(.caption).foregroundStyle(.secondary)
            }
        } else if let result, result.key == checkKey {
            let check = result.check
            let tint: Color = check.level == .ok ? .green : (check.level == .warn ? .orange : .red)
            VStack(alignment: .leading, spacing: 3) {
                Label("本次编辑检测 · " + check.short, systemImage: check.level == .ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.callout.weight(.medium)).foregroundStyle(tint)
                Text(check.text).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if check.level == .pending {
                    Text("保存后会继续检测。").font(.caption).foregroundStyle(.secondary)
                } else if check.level != .ok {
                    Text(check.level == .fail
                         ? "这样保存的话，规则里的网站会打不开（不会改走别的路）。改好地址再点「完成」会重新检测。"
                         : "代理本身能用。如果这个网站本来就打不开，可以照样保存。")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func candidate(_ l: ProxyLink) -> ProxyRoute {
        var saved = original
        saved.applyProtocolFields(from: l)
        saved.sites = rulesParsed.sites
        let excluded = exceptionsParsed.sites
        saved.exceptions = excluded.isEmpty ? nil : excluded
        saved.dns = dns.value
        let typedName = name.trimmingCharacters(in: .whitespaces)
        let defaultName = l.kind.isManaged ? l.host : "\(l.host):\(l.port)"
        saved.name = !typedName.isEmpty ? typedName : (l.name ?? defaultName)
        saved.fallbackID = fallbackID == original.id ? nil : fallbackID
        saved.viaCisco = l.kind.supportsViaCisco && viaCisco ? true : nil
        if !keepsPassword && l.password == nil { saved.passwordStamp = nil }
        if !keepsObfsPassword && l.obfsPassword == nil { saved.obfsPasswordStamp = nil }
        if !keepsUUID && l.uuid == nil { saved.uuidStamp = nil }
        if !keepsWsPath && !(l.wsPath?.contains("?") ?? false) { saved.wsPathStamp = nil }
        return saved
    }

    /// 完成 checks first; saves at once when the proxy works, otherwise
    /// shows why and turns into 仍然保存.
    private func save() {
        guard let l = parsed.link, canSave, !checkingNow else { return }
        guard dns.value == nil || HelperInstaller.installedHelperMatchesBundle else {
            dnsNotice = RouteDNSDraft.updateMessage
            return
        }
        commitError = nil
        if matchesSaved { commit(l); return }
        if overriding || savesBeforeChecking { commit(l); return }
        let route = candidate(l)
        let password = l.password ?? (keepsPassword ? ProxyPasswords.password(for: original) : nil)
        let obfsPassword = l.obfsPassword ?? (keepsObfsPassword ? ProxyPasswords.obfsPassword(for: original) : nil)
        let uuid = l.uuid ?? (keepsUUID ? ProxyPasswords.uuid(for: original) : nil)
        let wsPath = l.wsPath ?? (keepsWsPath ? ProxyPasswords.wsPath(for: original) : route.wsPath)
        let key = checkKey
        checkingNow = true
        ProxyCheck.runAsync(route, password: password, obfsPassword: obfsPassword, uuid: uuid, wsPath: wsPath) { check in
            checkingNow = false
            result = (key, check)
            if check.level == .ok, key == checkKey { commit(l) }
        }
    }

    private func commit(_ l: ProxyLink) {
        var saved = candidate(l)
        guard ProxyPasswords.commitSecrets(
            for: &saved,
            link: l,
            keepsPassword: keepsPassword,
            keepsObfsPassword: keepsObfsPassword,
            keepsUUID: keepsUUID,
            keepsWsPath: keepsWsPath
        ) else {
            commitError = "保存凭据到钥匙串失败，已保留原有设置。请重试或检查钥匙串权限。"
            return
        }
        commitError = nil
        if !matchesSaved || original.dns != saved.dns { saved.healthRevision = UUID() }
        done(saved)
    }
}

/// A proxy's rule box, read like the exit protection's (one rule per
/// line, comments allowed, pasted Clash lines normalized).
struct ProxyRuleInput {
    static let siteLimit = 512
    let rules: EgressRuleInput
    var sites: [String] { rules.sites }
    var issues: [EgressRuleInput.Issue] { rules.issues }

    init(_ input: String) {
        rules = EgressRuleInput(input, limit: Self.siteLimit)
    }
}

/// A proxy's state under its address: a dot and a short line.
struct ProxyStatusLine: View {
    let route: ProxyRoute
    let check: ProxyCheck?
    let checking: Bool

    var body: some View {
        let (text, tint): (String, Color) = {
            if !route.enabled { return ("已停用", .secondary) }
            if checking && check == nil { return ("检测中…", .secondary) }
            guard let check else { return ("未检测", .secondary) }
            switch check.level {
            case .pending: return (check.short, .secondary)
            case .ok: return (check.short, .green)
            case .warn: return (check.short, .orange)
            case .fail: return (check.short, .red)
            }
        }()
        HStack(spacing: 5) {
            Circle().fill(tint).frame(width: 6, height: 6)
            Text(text).font(.caption).foregroundStyle(tint == .secondary ? Color.secondary : tint)
                .lineLimit(1).truncationMode(.tail)
            if checking && check != nil { ProgressView().controlSize(.mini) }
        }
        .help(check.map { $0.text + ($0.fromTraffic ? "（来自实际连接）" : "") } ?? "")
    }
}
