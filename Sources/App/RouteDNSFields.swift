import SwiftUI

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
            if !draft.automatic {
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
    var probeRoute = "tunnel"

    private var selectedFallback: Binding<DNSOverride.Fallback.Target> {
        Binding(get: {
            !allowsTunnelFallback && draft.fallbackTarget == .tunnel ? .routeDefault : draft.fallbackTarget
        }, set: { draft.fallbackTarget = $0 })
    }

    var body: some View {
        Picker("DNS", selection: $draft.automatic) {
            Text(automatic).tag(true)
            Text("自选服务器").tag(false)
        }
        if !draft.automatic {
            Toggle("使用 DoH", isOn: $draft.doh)
                .help("通过 HTTPS 查询 DNS 并检查服务器证书。")
            DNSCandidateTable(draft: $draft, route: probeRoute)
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
