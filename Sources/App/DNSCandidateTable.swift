import SwiftUI

private struct DNSPickerVisible: EnvironmentKey { static let defaultValue = false }
extension EnvironmentValues {
    var dnsPickerVisible: Bool {
        get { self[DNSPickerVisible.self] }
        set { self[DNSPickerVisible.self] = newValue }
    }
}

private struct DNSProbeRequest: Encodable {
    let address: String
    let doh: Bool
    let proxy: String?
}

struct DNSCandidateTable: View {
    @Binding var draft: RouteDNSDraft
    let route: String
    @Environment(\.dnsPickerVisible) private var visible
    @ObservedObject private var window = SettingsWindow.shared
    @ObservedObject private var manager = HelperClient.shared
    @State private var readings = DNSPickerHistory()
    @State private var input = ""
    @State private var adding = false

    private var available: Bool {
        route == "tunnel" ? (manager.showsConnected && manager.ownConnection)
            : route != "unsaved" && (manager.proxyOnlyRunning || (manager.showsConnected && manager.ownConnection))
    }
    private var waiting: String {
        if route == "unsaved" { return "保存代理后可测" }
        return route == "tunnel" ? "等待 VPN 连接" : "等待代理连接"
    }
    private struct Scope: Equatable {
        let active: Bool
        let route: String
        let since: Date?
        let doh: Bool
        let addresses: [String]
    }
    private var scope: Scope {
        Scope(active: visible && window.contentVisible && available && AppRole.isSettings,
              route: route, since: manager.connectedSince, doh: draft.doh, addresses: draft.candidates.map(\.address))
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text("选择 DNS 服务器").font(.headline)
                Spacer()
                if available {
                    if let lastUpdate = readings.lastUpdate { Text(lastUpdate.formatted(.dateTime.hour().minute().second())).font(.caption2) }
                    Text("约每 10 秒刷新").font(.caption)
                } else { Text(waiting).font(.caption) }
            }.foregroundStyle(.secondary)
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 7) {
                GridRow {
                    Text("服务器"); Text("最近延迟"); Text("最近 10 次"); Text("首选"); Text("备用")
                }.font(.caption).foregroundStyle(.secondary)
                ForEach(draft.candidates) { item in
                    Divider().gridCellUnsizedAxes(.horizontal)
                    GridRow {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.name).fontWeight(.medium)
                            Text(item.address).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }.help(item.address).frame(maxWidth: .infinity, alignment: .leading)
                        let history = readings.rows[item.address] ?? []
                        Text(readings.notices[item.address] ?? history.last?.text ?? "待测")
                            .monospacedDigit().font(.callout)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 2) {
                                ForEach(0..<10, id: \.self) { index in
                                    RoundedRectangle(cornerRadius: 1)
                                        .fill(index >= history.count ? Color.secondary.opacity(0.18)
                                              : history[index].status == "ok" ? Color.teal : Color.orange)
                                        .frame(width: 4, height: 7)
                                }
                            }.accessibilityHidden(true)
                            Text(history.isEmpty ? "—" : "\(history.filter { $0.status == "ok" }.count)/\(history.count) 成功")
                                .monospacedDigit().font(.caption)
                        }
                        choice(item, primary: true)
                        choice(item, primary: false)
                    }
                }
            }
            HStack {
                Button("添加自定义地址") { input = ""; adding.toggle() }
                Spacer()
                Button("清除备用") { draft.pair.second = "" }.disabled(draft.pair.second.isEmpty)
            }.buttonStyle(.link)
            if adding {
                HStack {
                    AlwaysTextField(draft.doh ? "https://dns.example.com/dns-query" : "IPv4 地址", text: $input, monospaced: true)
                    Button("添加") {
                        let address = input.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !draft.candidates.contains(where: { $0.address == address }) { draft.pair.custom.append(address) }
                        adding = false
                    }.disabled(!RouteDNSDraft.valid(DNSOverride(primary: input.trimmingCharacters(in: .whitespacesAndNewlines),
                                                             backup: nil, doh: draft.doh, fallback: nil)))
                }
            }
        }
        .task(id: scope) { await refresh(scope) }
    }

    private func choice(_ item: RouteDNSDraft.Candidate, primary: Bool) -> some View {
        let selected = (primary ? draft.pair.first : draft.pair.second) == item.address
        return Button { draft.select(item.address, primary: primary) } label: {
            Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                .foregroundStyle(selected ? Color.accentColor : .secondary)
                .frame(minWidth: 32, minHeight: 28)
                .contentShape(Rectangle())
        }.buttonStyle(.plain).disabled(!primary && draft.pair.first == item.address)
            .accessibilityLabel("\(primary ? "首选" : "备用") \(item.name) \(item.address)")
            .accessibilityValue(selected ? "已选" : "未选")
    }

    @MainActor private static func sample(_ address: String, _ scope: Scope) async -> DNSProbeSample? {
        let request = DNSProbeRequest(address: address, doh: scope.doh, proxy: scope.route == "tunnel" ? nil : scope.route)
        guard !Task.isCancelled, let data = try? JSONEncoder().encode(request) else { return nil }
        let text: String? = await withCheckedContinuation { continuation in
            HelperClient.shared.sampleDNSCandidate(String(decoding: data, as: UTF8.self)) { continuation.resume(returning: $0) }
        }
        return text.flatMap { try? JSONDecoder().decode(DNSProbeSample.self, from: Data($0.utf8)) }
    }

    @MainActor private func refresh(_ scope: Scope) async {
        guard !Task.isCancelled else { return }
        readings = DNSPickerHistory()
        guard scope.active else { return }
        while !Task.isCancelled {
            let next = ContinuousClock.now.advanced(by: .seconds(10))
            var remaining = scope.addresses[...]
            while !remaining.isEmpty && !Task.isCancelled {
                let batch = remaining.prefix(3)
                remaining = remaining.dropFirst(batch.count)
                await withTaskGroup(of: (String, DNSProbeSample?).self) { group in
                    for address in batch {
                        group.addTask { (address, await Self.sample(address, scope)) }
                    }
                    for await (address, sample) in group {
                        guard !Task.isCancelled else { return }
                        readings.record(sample, for: address)
                    }
                }
            }
            try? await ContinuousClock().sleep(until: next, tolerance: .seconds(1))
        }
    }
}
