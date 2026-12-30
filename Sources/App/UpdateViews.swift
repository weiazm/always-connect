import SwiftUI

/// The update notice in the menu-bar panel (UI-DESIGN.md §四, DESIGN.md
/// §三十三, §一百四十二): only while a newer release is known; nothing otherwise.
/// One click on 更新 starts it (user, 2026-11-26: "我点了更新为什么下面
/// 还要再点一遍"); what happens is said before the click, in the tooltip
/// and the line under it.
struct UpdateBanner: View {
    @ObservedObject var updates = UpdateChecker.shared
    /// Close the panel (the browser takes the focus anyway).
    var onOpen: () -> Void = {}
    /// Optional sample overrides for offscreen preview renders only.
    var previewUpdate: UpdateChecker.Available? = nil
    var previewInstalling: Bool? = nil
    var previewInstallStep: UpdateChecker.InstallStep? = nil

    private var shownUpdate: UpdateChecker.Available? { previewUpdate ?? updates.available }
    private var isInstalling: Bool { previewInstalling ?? updates.installing }
    private var shownStep: UpdateChecker.InstallStep? {
        previewInstalling != nil ? previewInstallStep : updates.installStep
    }

    var body: some View {
        if let update = shownUpdate {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Label("有新版本 \(update.version)\(update.prerelease ? "（预发布）" : "")",
                          systemImage: "arrow.down.circle")
                        .font(.caption)
                        .foregroundStyle(Color.accentColor)
                    Spacer()
                    if !isInstalling {
                        Button("跳过") { ActionDispatcher.ui("app.update.skip") }
                            .buttonStyle(.borderless)
                            .font(.caption)
                            .help("这个版本不再提示，更新的版本出来时照常提示")
                        Button("查看") {
                            updates.openReleasePage(update)
                            onOpen()
                        }
                        .buttonStyle(.borderless)
                        .font(.caption)
                        .help(update.isMultiVersion ? "在浏览器里打开全部版本的发布列表" : "在浏览器里打开这个版本的发布页")
                        Button("更新") { ActionDispatcher.ui("app.update.install") }
                            .font(.caption)
                            .help(UpdateSteps.what)
                    }
                }
                if !isInstalling, !update.panelItems.isEmpty {
                    VStack(alignment: .leading, spacing: 2.5) {
                        if let spanLine = Self.spanLine(for: update) {
                            Text(verbatim: spanLine)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .padding(.bottom, 1)
                        }
                        ForEach(Array(update.panelItems.enumerated()), id: \.offset) { _, item in
                            HStack(alignment: .firstTextBaseline, spacing: 5) {
                                Text("•")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary.opacity(0.75))
                                Text(verbatim: item)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                            }
                        }
                        if let moreLine = Self.moreLine(for: update) {
                            Text(verbatim: moreLine)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .padding(.top, 1)
                        }
                    }
                    .padding(.leading, 18)
                }
                UpdateProgress(updates: updates, update: update,
                               previewInstalling: previewInstalling,
                               previewInstallStep: shownStep)
            }
        }
    }

    static func spanLine(for update: UpdateChecker.Available) -> String? {
        guard update.isMultiVersion else { return nil }
        if !update.truncated, let from = update.fromVersion {
            return "包含 \(from)～\(update.version) 共 \(update.versionCount) 个版本的改动"
        }
        return "包含多个版本的改动"
    }

    static func moreLine(for update: UpdateChecker.Available) -> String? {
        if update.truncated {
            return "更早的改动见发布页"
        }
        if update.panelMore > 0 {
            return "另有 \(update.panelMore) 项，点「查看」看全部"
        }
        return nil
    }
}

/// The line under "有新版本": the download, or why it stopped. Shared by
/// the panel and Settings.
struct UpdateProgress: View {
    @ObservedObject var updates = UpdateChecker.shared
    let update: UpdateChecker.Available
    var previewInstalling: Bool? = nil
    var previewInstallStep: UpdateChecker.InstallStep? = nil

    private var isInstalling: Bool { previewInstalling ?? updates.installing }
    private var step: UpdateChecker.InstallStep? {
        previewInstalling != nil ? previewInstallStep : updates.installStep
    }

    var body: some View {
        if isInstalling {
            VStack(alignment: .leading, spacing: 4) {
                if case .downloading(let done, let total) = step, total > 0 {
                    ProgressView(value: Double(min(done, total)), total: Double(total))
                        .progressViewStyle(.linear)
                        .controlSize(.small)
                }
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(Self.stepText(step, version: update.version))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        } else if let error = updates.installError {
            Text("更新没有完成：\(error)。原来的版本没有改动，可以再试一次或打开发布页手动下载。")
                .font(.caption)
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

extension UpdateProgress {
    /// One line per step of a running update (DESIGN.md §38.5).
    static func stepText(_ step: UpdateChecker.InstallStep?, version: String) -> String {
        func mb(_ bytes: Int64) -> String { String(format: "%.1f", Double(bytes) / 1_000_000) }
        switch step {
        case .downloading(let done, let total) where total > 0:
            return "正在下载 \(version)：\(mb(min(done, total))) / \(mb(total)) MB（Cisco 照常可用）"
        case .downloading(let done, _):
            return "正在下载 \(version)：已下载 \(mb(done)) MB（Cisco 照常可用）"
        case .checking:
            return "正在校验新版…"
        case .restarting:
            return "校验通过，正在退出并换上新版，几秒后自动打开…"
        case .finding, .none:
            return "正在查找 \(version) 的安装包…"
        }
    }
}

enum UpdateSteps {
    /// Said before the click, so the click itself needs no confirmation.
    static let what = "下载并校验新版，然后自动退出、换上新版并重新打开；Cisco 断开几秒后自动重连。"
}

/// Settings → 通用 → 关于 AlwaysConnect (UI-DESIGN.md §六, §69.14, §142): this
/// version with a button that checks now, and what it found; 更新 starts
/// at once. Rows only: the card is AboutSection's.
struct UpdateRows: View {
    @ObservedObject private var updates = UpdateChecker.shared
    @State private var message: String?
    @State private var startedFromSettings = false
    /// Optional sample overrides for offscreen preview renders only.
    var previewCurrentVersion: String? = nil
    var previewUpdate: UpdateChecker.Available? = nil

    private var shownUpdate: UpdateChecker.Available? { previewUpdate ?? updates.available }
    private var displayedVersion: String { previewCurrentVersion ?? UpdateChecker.currentVersion }

    var body: some View {
        LabeledContent {
            HStack(spacing: 8) {
                Text(displayedVersion)
                    .foregroundStyle(.secondary)
                Button(updates.checking ? "正在检查…" : "检查更新") { checkNow() }
                    .disabled(updates.checking || updates.installing)
            }
        } label: {
            IconLabel(title: "当前版本", subtitle: schedule, symbol: "arrow.down.circle.fill", color: SettingsTone.account)
        }
        if let update = shownUpdate {
            LabeledContent {
                HStack(spacing: 8) {
                    Menu("更多") {
                        Button("跳过这个版本") {
                            ActionDispatcher.ui("app.update.skip") { reply in
                                updates.reload()
                                message = reply.ok ? "已跳过 \(update.version)，更新的版本出来时会再提示" : reply.message
                            }
                        }
                        Button("打开发布页") { updates.openReleasePage(update) }
                    }
                    .fixedSize()
                    Button("更新到 \(update.version)") { start(update) }
                        .buttonStyle(.borderedProminent)
                        .disabled(updates.installing || startedFromSettings)
                }
                .disabled(updates.installing)
            } label: {
                IconLabel(title: "有新版本 \(update.version)\(update.prerelease ? "（预发布）" : "")",
                          subtitle: UpdateSteps.what, symbol: "sparkles", color: SettingsTone.account)
            }
            if !update.groups.isEmpty {
                UpdateNotesSection(update: update)
            }
            if startedFromSettings && !updates.installing {
                Text("正在更新：下载并校验好后会自动退出并打开新版；出了问题会在菜单栏面板里说明。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                UpdateProgress(update: update)
            }
        }
        if let message {
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// The menu-bar App does it: it is the one that quits and its panel
    /// shows a failure (§32.15).
    private func start(_ update: UpdateChecker.Available) {
        message = nil
        ActionDispatcher.ui("app.update.install") { reply in
            startedFromSettings = AppRole.isSettings && reply.ok
            message = reply.message
        }
    }

    /// When it looks (no notification, no switch: user's choice, §33).
    private var schedule: String {
        guard let last = updates.lastSuccess else { return "打开菜单栏面板时自动检查" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateFormat = "M月d日 HH:mm"
        return "打开菜单栏面板时自动检查 · 上次 \(f.string(from: last))"
    }

    private func checkNow() {
        message = nil
        ActionDispatcher.ui("app.update.check") { reply in
            updates.reload()
            message = reply.result["message"] as? String ?? reply.message
        }
    }
}

/// Release highlights shown inside Settings → 通用 → 关于 AlwaysConnect (§142).
private struct UpdateNotesSection: View {
    let update: UpdateChecker.Available

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let spanLine = UpdateBanner.spanLine(for: update) {
                Text(verbatim: spanLine)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ForEach(Array(update.groups.enumerated()), id: \.offset) { _, group in
                VStack(alignment: .leading, spacing: 3) {
                    if update.isMultiVersion {
                        Text(verbatim: group.version)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.primary)
                    }
                    ForEach(Array(group.items.enumerated()), id: \.offset) { _, item in
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text("•")
                                .font(.caption2)
                                .foregroundStyle(.secondary.opacity(0.75))
                            Text(verbatim: item)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if group.total > group.items.count {
                        Text(verbatim: update.isMultiVersion
                             ? "另有 \(group.total - group.items.count) 项见发布页"
                             : "另有 \(group.total - group.items.count) 项，点「更多 → 打开发布页」看全部")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .padding(.leading, 11)
                    }
                }
            }
            if update.truncated {
                Text("更早的改动见发布页")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else if update.olderVersions > 0 {
                Text("更早的 \(update.olderVersions) 个版本见发布页")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.leading, 32)
        .padding(.vertical, 2)
    }
}
