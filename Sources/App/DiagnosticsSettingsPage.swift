import AppKit
import SwiftUI

// MARK: - Diagnostics (with the former Statistics page)

struct DiagnosticsPage: View {
    @ObservedObject private var manager = HelperClient.shared
    @State private var stats: (bytesIn: Int64, bytesOut: Int64, tunnelIf: String)?
    @State private var statsMessage: String?
    @State private var statsRunning = false
    @State private var statsRequest = UUID()
    @State private var leakItems: [LeakCheckItem]?
    @State private var checkupMode: String?
    @State private var checking = false
    @State private var confirmClearDrops = false
    @State private var capturingIncident = false
    @State private var captureMessage: String?

    private var currentMode: String {
        if manager.proxyOnlyRunning { return "只开代理" }
        if manager.showsConnected { return manager.usesCisco ? "Cisco" : "自建连接" }
        if manager.state != .disconnected { return "连接中" }
        return "未连接"
    }

    var body: some View {
        Form {
            Section {
                if checking {
                    Text("正在检查当前网络和配置…").foregroundStyle(.secondary)
                } else if let leakItems {
                    Text(DiagnosticCheckupPolicy.summary(leakItems)).foregroundStyle(.secondary)
                }
            } header: {
                PageHeader(symbol: "stethoscope", color: SettingsTone.diagnostics,
                           title: checkupMode.map { "诊断 · \($0)" } ?? "诊断",
                           status: dropLine, dot: lastDropColor) {
                    Button(checking ? "正在体检…" : "一键体检") { runCheckup() }
                        .buttonStyle(.borderedProminent)
                        .disabled(checking)
                }
            }
            ForEach(CheckGroup.allCases, id: \.self) { group in
                let rows = (leakItems ?? []).filter { group.contains($0) }
                if !rows.isEmpty {
                    Section {
                        ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                            checkRow(row, group: group)
                        }
                    } header: {
                        Text(group.rawValue)
                    }
                }
            }

            Section("本次连接") {
                LabeledContent("状态") { Text(manager.stateLine).foregroundStyle(manager.gatewayTrustFailed ? Color.red : Color.secondary) }
                LabeledContent("连接时长") {
                    if manager.showsConnected, let since = manager.connectedSince {
                        TimelineView(.periodic(from: .now, by: 1)) { _ in
                            Text(durationText(Date().timeIntervalSince(since))).monospacedDigit()
                        }
                        .foregroundStyle(.secondary)
                    } else {
                        Text("—").foregroundStyle(.secondary)
                    }
                }
                LabeledContent("流量") {
                    HStack(spacing: 10) {
                        if let stats, !stats.tunnelIf.isEmpty {
                            Text("↓ \(bytes(stats.bytesIn))  ↑ \(bytes(stats.bytesOut))")
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                        } else {
                            Text(statsRunning ? "读取中…" : (statsMessage ?? "未连接"))
                                .foregroundStyle(.secondary)
                        }
                        Button {
                            refreshStats()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .buttonStyle(.borderless)
                        .help("刷新本次 Cisco 流量")
                        .disabled(statsRunning || !manager.showsConnected)
                    }
                }
            }

            Section {
                if manager.dropHistory.isEmpty {
                    Text("暂无掉线").foregroundStyle(.secondary)
                } else {
                    ForEach(manager.dropHistory.reversed()) { drop in
                        HStack(alignment: .center, spacing: 8) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(dropTimeText(drop))
                                    if drop.isSleepRecord {
                                        Text("睡眠中").font(.caption).foregroundStyle(.secondary)
                                    }
                                    if let engine = drop.engineLabel {
                                        Text(engine).font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                                Text(drop.summary)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer()
                            Text(drop.outcomeLabel)
                                .font(.callout)
                                .foregroundStyle(dropOutcomeColor(drop.resolvedOutcome))
                            Button {
                                ActionDispatcher.ui("drops.delete", ["id": drop.id.uuidString])
                            } label: {
                                Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                            }
                            .buttonStyle(.borderless)
                            .help("删除这条记录")
                        }
                    }
                }
            } header: {
                HStack {
                    Text("掉线记录（\(manager.dropHistory.count) 次，最多存 \(ProfileStore.dropHistoryLimit) 次）")
                    Spacer()
                    Button("清空") { confirmClearDrops = true }
                        .buttonStyle(.borderless)
                        .disabled(manager.dropHistory.isEmpty)
                        .confirmationDialog("清空全部掉线记录？", isPresented: $confirmClearDrops) {
                            Button("清空", role: .destructive) { ActionDispatcher.ui("drops.clear") }
                        } message: {
                            Text("只删除这里的记录，不影响连接。")
                        }
                }
            } footer: {
                Footnote("每条写明断了多久、重新登录了几次、最后恢复没有；一次睡眠中的断线合成一条。")
            }

            Section {
                LabeledContent {
                    Button(capturingIncident ? "正在采集…" : "采集现场") {
                        capturingIncident = true
                        manager.fetchObservability("diag.snapshot", args: "{\"redact\":true}") { json in
                            let result = json.flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) } as? [String: Any]
                            captureMessage = result?["id"] is String ? "现场已保存"
                                : result?["error"] as? String ?? "暂时无法读取后台服务"
                            capturingIncident = false
                        }
                    }
                    .disabled(capturingIncident)
                } label: {
                    IconLabel(title: "网络现场", subtitle: captureMessage ?? "保存当前路由、路由器和防火墙状态",
                              symbol: "waveform.path.ecg", color: SettingsTone.neutral)
                }
                LabeledContent {
                    Button("导出…") {
                        DiagnosticsExporter.export(manager: manager, checkup: leakItems)
                    }
                } label: {
                    IconLabel(title: "诊断包", subtitle: "体检结果、现场摘要与近期错误记录", symbol: "archivebox.fill", color: SettingsTone.neutral)
                }
            }
        }
        .formStyle(.grouped)
        .onAppear(perform: refreshStats)
        .onChange(of: manager.showsConnected) { _ in refreshStats() }
        .onChange(of: currentMode) { _ in
            leakItems = nil
            checkupMode = nil
        }
    }

    private enum CheckGroup: String, CaseIterable {
        case connection = "连接与防漏"
        case split = "分流与代理"
        case egress = "出口保护"
        case dns = "DNS"
        case system = "后台服务与版本"

        func contains(_ row: LeakCheckItem) -> Bool {
            switch row.id?.split(separator: ".").first {
            case "split", "proxy": return self == .split
            case "egress": return self == .egress
            case "dns": return self == .dns
            case "helper", "certificate", "geodata": return self == .system
            default: return self == .connection
            }
        }

        var symbol: String {
            switch self {
            case .connection: return "network"
            case .split: return "arrow.triangle.branch"
            case .egress: return "shield"
            case .dns: return "server.rack"
            case .system: return "gearshape"
            }
        }
    }

    private func checkRow(_ row: LeakCheckItem, group: CheckGroup) -> some View {
        let result: (String, String, Color) =
            if row.informational { ("信息", "info.circle", .secondary) }
            else if row.warning == true { ("留意", "exclamationmark.triangle.fill", .orange) }
            else if row.passed { ("通过", "checkmark.circle.fill", .green) }
            else { ("有问题", "xmark.circle.fill", .red) }
        return HStack(alignment: .top, spacing: 10) {
            IconTile(symbol: group.symbol, color: SettingsTone.diagnostics)
            VStack(alignment: .leading, spacing: 3) {
                Text(row.item)
                Text(row.detail).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Label(result.0, systemImage: result.1).font(.callout).foregroundStyle(result.2)
        }
    }

    /// The newest drop, or that there was none.
    private var dropLine: String {
        guard let drop = manager.dropHistory.last else { return "还没有掉线记录" }
        return "上次掉线 \(ConnectPage.when(drop.droppedAt)) · \(drop.outcomeLabel)"
    }

    private var lastDropColor: Color? {
        manager.dropHistory.last.map { dropOutcomeColor($0.resolvedOutcome) }
    }

    private func runCheckup() {
        let mode = currentMode
        checkupMode = mode
        leakItems = nil
        checking = true
        DiagnosticCheckup.run(manager: manager) { rows in
            checking = false
            if checkupMode == mode && currentMode == mode { leakItems = rows }
        }
    }

    private func dropOutcomeColor(_ outcome: DropRecord.Outcome) -> Color {
        switch outcome {
        case .recovered: return .green
        case .failed: return .red
        case .stoppedByUser, .quit: return .secondary
        }
    }

    private func refreshStats() {
        let request = UUID()
        statsRequest = request
        stats = nil
        statsMessage = nil
        statsRunning = manager.showsConnected
        guard statsRunning else { return }
        HelperClient.shared.fetchStats { result in
            guard statsRequest == request else { return }
            statsRunning = false
            if let (bytesIn, bytesOut, tunnelIf) = result, !tunnelIf.isEmpty {
                stats = (bytesIn: bytesIn, bytesOut: bytesOut, tunnelIf: tunnelIf)
            } else {
                statsMessage = manager.usesCisco ? "未读到 Cisco 流量，请刷新重试"
                    : "未读到隧道流量，请检查后台服务"
            }
        }
    }

    private func bytes(_ count: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        formatter.allowsNonnumericFormatting = false
        return formatter.string(fromByteCount: count)
    }

    /// A sleep record spans its first to its newest drop (DESIGN.md §41).
    private func dropTimeText(_ drop: DropRecord) -> String {
        guard drop.sleepDropCount > 1 else { return formatDate(drop.droppedAt) }
        let formatter = DateFormatter()
        formatter.dateFormat = Calendar.current.isDate(drop.droppedAt, inSameDayAs: drop.latestDropAt) ? "HH:mm" : "M月d日 HH:mm"
        return "\(formatDate(drop.droppedAt)) – \(formatter.string(from: drop.latestDropAt))"
    }

    private func formatDate(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "M月d日 HH:mm"
        return formatter.string(from: date)
    }

    private func durationText(_ seconds: TimeInterval) -> String {
        let total = Int(seconds)
        let hours = total / 3600, minutes = total % 3600 / 60, secs = total % 60
        if hours > 0 { return "\(hours) 小时 \(minutes) 分" }
        if minutes > 0 { return "\(minutes) 分 \(secs) 秒" }
        return "\(secs) 秒"
    }
}

/// One on-demand check shared by Settings and the authenticated control channel.
