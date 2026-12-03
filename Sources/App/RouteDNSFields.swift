import SwiftUI

@_silgen_name("ac_route_dns_valid")
private func ac_route_dns_valid(_ json: UnsafePointer<CChar>, _ tunnel: UInt32) -> UInt32

struct RouteDNSDraft {
    enum Provider: String, CaseIterable {
        case automatic = "默认"
        case cloudflare = "Cloudflare"
        case google = "Google"
        case quad9 = "Quad9"
        case custom = "自定义"

        func endpoints(doh: Bool) -> (String, String)? {
            switch (self, doh) {
            case (.cloudflare, false): return ("1.1.1.1", "1.0.0.1")
            case (.cloudflare, true): return ("https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query")
            case (.google, false): return ("8.8.8.8", "8.8.4.4")
            case (.google, true): return ("https://dns.google/dns-query", "")
            case (.quad9, false): return ("9.9.9.9", "149.112.112.112")
            case (.quad9, true): return ("https://dns.quad9.net/dns-query", "")
            default: return nil
            }
        }
    }

    var provider = Provider.automatic
    var doh = false
    var fallbackEnabled = false
    var fallbackTarget = DNSOverride.Fallback.Target.routeDefault
    var fallbackServer = ""
    var primary = ""
    var backup = ""
    var httpsPrimary = ""
    var httpsBackup = ""

    init(_ saved: DNSOverride?) {
        guard let saved else { return }
        doh = saved.doh
        if let fallback = saved.fallback {
            fallbackEnabled = true
            fallbackTarget = fallback.target
            fallbackServer = fallback.server ?? ""
        }
        let endpoints = (saved.primary, saved.backup ?? "")
        provider = Provider.allCases.first {
            guard let preset = $0.endpoints(doh: saved.doh) else { return false }
            return preset == endpoints
        } ?? .custom
        if saved.doh { (httpsPrimary, httpsBackup) = endpoints }
        else { (primary, backup) = endpoints }
    }

    var value: DNSOverride? {
        guard provider != .automatic else { return nil }
        let entries = provider.endpoints(doh: doh) ?? (doh ? (httpsPrimary, httpsBackup) : (primary, backup))
        let first = entries.0.trimmingCharacters(in: .whitespacesAndNewlines)
        let second = entries.1.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallback = fallbackEnabled
            ? DNSOverride.Fallback(target: fallbackTarget, server: fallbackTarget == .custom
                ? fallbackServer.trimmingCharacters(in: .whitespacesAndNewlines) : nil)
            : nil
        return DNSOverride(primary: first, backup: second.isEmpty ? nil : second, doh: doh, fallback: fallback)
    }

    var valid: Bool {
        guard let value else { return true }
        return Self.valid(value)
    }

    static func valid(_ dns: DNSOverride) -> Bool {
        dns.wire?.withCString { ac_route_dns_valid($0, 0) == 1 } == true
    }

    static func valid(_ settings: TunnelDNSSettings) -> Bool {
        settings.wire?.withCString { ac_route_dns_valid($0, 1) == 1 } == true
    }

    static let updateMessage = "更新后台服务后可使用自定义 DNS。"
}

struct TunnelDNSSection: View {
    @State private var stored = ProfileStore.loadAppSettings().tunnelDNS
    @State private var draft = RouteDNSDraft(ProfileStore.loadAppSettings().tunnelDNS?.dns)
    @State private var rules = ProfileStore.loadAppSettings().tunnelDNS?.rules.joined(separator: "\n") ?? ""
    @State private var applying = false
    @State private var note: String?

    var body: some View {
        let parsed = EgressRuleInput(rules, limit: 512, domainNamesOnly: true)
        let value = draft.value.map { TunnelDNSSettings(dns: $0, rules: parsed.sites) }
        Section {
            RouteDNSFields(draft: $draft, automatic: "隧道 DNS")
            if draft.provider != .automatic {
                VStack(alignment: .leading, spacing: 6) {
                    Text("走公司 DNS 的网站")
                    Text("每行一条。支持域名及子域名、full:、keyword:、regexp:、geosite:。选 DNS 时还没有 IP，因此这里不填 IP 或网段。")
                        .font(.caption).foregroundStyle(.secondary)
                    EgressRuleText(input: $rules, label: "走公司 DNS 的网站，每行一条", showSyntax: false)
                    if let issue = parsed.issues.first {
                        Text(issue.id == 0 ? issue.message : "第 \(issue.id) 行：\(issue.message)")
                            .font(.caption).foregroundStyle(.orange)
                    } else if parsed.sites.contains(where: { $0.hasPrefix("geosite:") }), !GeoData.available {
                        Text("网站清单就绪前，自建隧道查询先用公司 DNS。")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            if value != stored {
                Button(applying ? "正在应用…" : "应用") { apply(value) }
                    .disabled(applying || (value != nil && (!parsed.issues.isEmpty || value.map(RouteDNSDraft.valid) == false)))
            }
            if let note { Text(note).font(.caption).foregroundStyle(.secondary) }
        } header: {
            Text("自建连接的 DNS")
        } footer: {
            Text("经自建连接访问时，网关下发的后缀、短域名和这里匹配的网站使用公司 DNS。其余符合条件的网站使用上面的自定义 DNS。")
                .font(.caption)
        }
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            let latest = ProfileStore.loadAppSettings().tunnelDNS
            guard stored != latest else { return }
            stored = latest
            draft = RouteDNSDraft(latest?.dns)
            rules = latest?.rules.joined(separator: "\n") ?? ""
        }
    }

    private func apply(_ updated: TunnelDNSSettings?) {
        guard updated == nil || HelperInstaller.installedHelperMatchesBundle else {
            note = RouteDNSDraft.updateMessage
            return
        }
        applying = true
        ActionDispatcher.uiConfig("tunnel_dns", updated) { reply in
            applying = false
            note = reply.ok ? "已应用" : reply.message
        }
    }
}

struct RouteDNSFields: View {
    @Binding var draft: RouteDNSDraft
    let automatic: String
    var allowsTunnelFallback = false

    private var selectedFallback: Binding<DNSOverride.Fallback.Target> {
        Binding(get: {
            !allowsTunnelFallback && draft.fallbackTarget == .tunnel ? .routeDefault : draft.fallbackTarget
        }, set: { draft.fallbackTarget = $0 })
    }

    var body: some View {
        Picker("DNS", selection: $draft.provider) {
            ForEach(RouteDNSDraft.Provider.allCases, id: \.self) { provider in
                Text(provider == .automatic ? automatic : provider.rawValue).tag(provider)
            }
        }
        if draft.provider != .automatic {
            Toggle("使用 DoH", isOn: $draft.doh)
                .help("通过 HTTPS 查询 DNS 并检查服务器证书。")
            if draft.provider == .custom {
                let hint = draft.doh ? "https://dns.example.com/dns-query" : "IPv4 地址"
                LabeledContent("首选") {
                    AlwaysTextField(hint, text: draft.doh ? $draft.httpsPrimary : $draft.primary, monospaced: true)
                }
                LabeledContent("备用") {
                    AlwaysTextField("可不填", text: draft.doh ? $draft.httpsBackup : $draft.backup, monospaced: true)
                }
            }
            Toggle("查不到时回落", isOn: $draft.fallbackEnabled)
                .help("首选和备用 DNS 无法解析出地址时，使用所选目标再试一次。")
            if draft.fallbackEnabled {
                Picker("回落到", selection: selectedFallback) {
                    Text(automatic).tag(DNSOverride.Fallback.Target.routeDefault)
                    if allowsTunnelFallback {
                        Text("隧道 DNS").tag(DNSOverride.Fallback.Target.tunnel)
                    }
                    Text("指定 DNS").tag(DNSOverride.Fallback.Target.custom)
                }
                if draft.fallbackTarget == .custom {
                    LabeledContent("回落地址") {
                        AlwaysTextField(draft.doh ? "https://dns.example.com/dns-query" : "IPv4 地址",
                                        text: $draft.fallbackServer, monospaced: true)
                    }
                } else if draft.doh {
                    Text("默认 DNS 可能使用普通 DNS。").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }
}
