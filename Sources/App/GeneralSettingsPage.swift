import AppKit
import ServiceManagement
import SwiftUI

// MARK: - General

/// 通用 (§69.14): starting up and notifications, the shortcut, and one
/// card about the App itself (version and update, notices, uninstall).
/// Connecting and drop protection moved to 连接.
struct GeneralPage: View {
    @ObservedObject private var updates = UpdateChecker.shared
    @State private var settings = ProfileStore.loadAppSettings()
    @State private var loginItemOn = SMAppService.mainApp.status == .enabled
    @State private var loginError: String?
    @State private var recording = false

    var body: some View {
        Form {
            Section {
                Toggle(isOn: Binding(
                    get: { loginItemOn },
                    set: { on in
                        ActionDispatcher.uiConfig("local.login_item", on) { reply in
                            if reply.ok { loginItemOn = on }
                            loginError = reply.message
                        }
                    })) {
                    IconLabel(title: "开机时自动打开", symbol: "power", color: SettingsTone.neutral)
                }
                Toggle(isOn: Binding(get: { settings.notificationAggregation },
                                     set: { ActionDispatcher.uiConfig("local.notification_aggregation", $0) })) {
                    IconLabel(title: "掉线和恢复时发通知", symbol: "bell.fill", color: .red)
                }
                Toggle(isOn: Binding(
                    get: { settings.isApprovalCardOn },
                    set: { on in
                        ActionDispatcher.uiConfig("general.approval_card", on)
                    })) {
                    IconLabel(title: "等手机批准时在菜单栏下提醒", symbol: "iphone", color: SettingsTone.account)
                }
                if let loginError {
                    Text(loginError).foregroundStyle(.red)
                }
            } header: {
                PageHeader(symbol: "gearshape.fill", color: SettingsTone.neutral, title: "通用",
                         status: versionLine, dot: updates.available == nil ? nil : .accentColor)
            }

            Section {
                Toggle(isOn: Binding(get: { settings.globalHotkeyEnabled },
                                     set: { ActionDispatcher.uiConfig("local.global_hotkey_enabled", $0) })) {
                    IconLabel(title: "全局快捷键", symbol: "command", color: .indigo)
                }
                LabeledContent {
                    HStack(spacing: 8) {
                        Text(HotkeyManager.describe(settings: settings))
                            .foregroundStyle(.secondary)
                        Button(recording ? "请按下组合键…" : "录制") { toggleRecording() }
                    }
                } label: {
                    IconLabel(title: "连接 / 断开", symbol: "keyboard", color: .indigo)
                }
                .disabled(!settings.globalHotkeyEnabled)
            } header: {
                Text("快捷键")
            } footer: {
                Footnote("需在「系统设置 → 隐私与安全性 → 辅助功能」里允许 AlwaysConnect；只接受带 ⌘/⌥/⌃ 的组合。")
            }

            ShareSection()

            AboutSection()
        }
        .formStyle(.grouped)
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            settings = ProfileStore.loadAppSettings()
            loginItemOn = SMAppService.mainApp.status == .enabled
        }
        .onDisappear { HotkeyManager.shared.stopRecording() }
    }

    private var versionLine: String {
        if let update = updates.available { return "AlwaysConnect \(UpdateChecker.currentVersion) · 有新版本 \(update.version)，在下面更新" }
        return "AlwaysConnect \(UpdateChecker.currentVersion)"
    }

    private func toggleRecording() {
        if recording {
            HotkeyManager.shared.stopRecording()
            recording = false
            return
        }
        recording = true
        HotkeyManager.shared.startRecording { code, mods, chars in
            ActionDispatcher.uiConfig("local.hotkey", ActionDispatcher.Hotkey(code: code, modifiers: mods, characters: chars))
            HotkeyManager.shared.stopRecording()
            recording = false
        }
    }
}

/// One card about the App (§69.14, was three: 版本, 关于, 卸载): the
/// version and its update (UpdateRows), the notices that travel with the
/// App (DESIGN.md §34; files in Resources, opened in the default viewer),
/// and the clean uninstall (§31).
struct AboutSection: View {
    var previewCurrentVersion: String? = nil
    var previewUpdate: UpdateChecker.Available? = nil

    var body: some View {
        Section {
            UpdateRows(previewCurrentVersion: previewCurrentVersion, previewUpdate: previewUpdate)
            LabeledContent {
                HStack(spacing: 8) {
                    Button("使用须知") { open("RESPONSIBLE-USE", "md") }
                    Button("许可证与第三方声明") { open("THIRD_PARTY_NOTICES", "md") }
                }
            } label: {
                IconLabel(title: "说明", symbol: "doc.text.fill", color: SettingsTone.neutral)
            }
            UninstallRows()
        } header: {
            Text("关于 AlwaysConnect")
        } footer: {
            Footnote("只用于连接你所在单位授权你使用的 VPN。Cisco、Cisco Secure Client、AnyConnect 是 Cisco Systems, Inc. 的商标；AlwaysConnect 是独立的个人项目，与 Cisco 没有关联，也未获其认可。")
        }
    }

    private func open(_ name: String, _ ext: String) {
        guard let url = Bundle.main.url(forResource: name, withExtension: ext) else { return }
        NSWorkspace.shared.open(url)
    }
}

/// Clean uninstall (DESIGN.md §31): a row that opens an inline
/// confirmation with two "keep" choices, both off — the default leaves
/// nothing behind.
struct UninstallRows: View {
    @State private var confirming = false
    @State private var keepPassword = false
    @State private var keepSettings = false
    @State private var running = false
    @State private var message: String?

    var body: some View {
        if confirming {
            Text("会断开 Cisco、恢复直连，然后删除后台服务、随附的 openconnect、日志、桌面上的恢复网络脚本和 App 本身。需要输入一次这台电脑的开机密码。Cisco Secure Client 不受影响。默认什么都不留；勾了保留的，以后重新安装会自动带回来。")
                .fixedSize(horizontal: false, vertical: true)
            Toggle("保留账号密码（钥匙串里）", isOn: $keepPassword)
            Toggle("保留设置（服务器、分流名单等）", isOn: $keepSettings)
            HStack {
                Spacer()
                Button("取消") {
                    confirming = false
                    message = nil
                }
                .disabled(running)
                Button(running ? "正在卸载…" : "卸载") { uninstall() }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .disabled(running)
            }
        } else {
            LabeledContent {
                Button("卸载…") {
                    keepPassword = false
                    keepSettings = false
                    message = nil
                    confirming = true
                }
            } label: {
                IconLabel(title: "从这台 Mac 上移除 AlwaysConnect", symbol: "trash.fill", color: .red)
            }
        }
        if let message {
            Text(message)
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func uninstall() {
        running = true
        message = nil
        Uninstaller.start(keepPassword: keepPassword, keepSettings: keepSettings) { outcome in
            switch outcome {
            case .started:
                message = nil  // the App quits now; the script finishes after it
            case .cancelled:
                running = false
            case .failed(let text):
                running = false
                message = "卸载没有开始：\(text)"
            }
        }
    }
}
