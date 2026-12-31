import AppKit
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

// MARK: - First-run wizard logic

/// Account fields validated before advancing past the Account step.
struct WizardAccountDraft: Equatable {
    var server: String
    var username: String
    var password: String
    var group: String
    var hasSavedCredentials: Bool
}

/// Pure decision logic for the three-step first-run wizard (DESIGN.md §一百一十九).
enum WizardLogic {
    /// Existing users with a saved username never see the wizard again;
    /// users who finish or skip Cisco credentials set `wizardCompleted`.
    static func shouldShowWizard(username: String?, wizardCompleted: Bool) -> Bool {
        if wizardCompleted { return false }
        if let username, !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return false
        }
        return true
    }

    /// Returns a user-facing Chinese error if the draft is incomplete, or nil when ready to save.
    static func validateAccount(_ draft: WizardAccountDraft) -> String? {
        let server: String
        switch CredentialInput.sanitizeSingleLine(draft.server, fieldLabel: "服务器地址") {
        case .success(let v): server = v
        case .failure(let msg): return msg
        }
        if server.isEmpty {
            return "请先添加并选择一台服务器"
        }
        let username: String
        switch CredentialInput.sanitizeSingleLine(draft.username, fieldLabel: "用户名") {
        case .success(let v): username = v
        case .failure(let msg): return msg
        }
        if username.isEmpty {
            return "请填写用户名"
        }
        if case .failure(let msg) = CredentialInput.sanitizeSingleLine(draft.group, fieldLabel: "登录组") {
            return msg
        }
        let password: String
        switch CredentialInput.sanitizePassword(draft.password) {
        case .success(let v): password = v
        case .failure(let msg): return msg
        }
        if password.isEmpty && !draft.hasSavedCredentials {
            return ActionDispatcher.missingPassword(for: username)
        }
        return nil
    }

    /// Concise summary of imported/configured split features for the wizard steps.
    static func splitSummary(_ settings: AppSettings) -> String? {
        var parts: [String] = []
        let directCount = DirectSites.sites(settings).count
        let proxyCount = (settings.proxyRoutes ?? []).count
        let egressCount = (settings.egressProtection?.groups ?? []).count
        if directCount > 0 { parts.append("\(directCount) 条分流直连") }
        if proxyCount > 0 { parts.append("\(proxyCount) 个代理") }
        if egressCount > 0 { parts.append("\(egressCount) 条出口保护") }
        if settings.tunnelDNS != nil { parts.append("自定义 DNS") }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// Shorter badge text shown in the Account step header when a config was imported.
    static func compactBadge(_ settings: AppSettings) -> String? {
        var parts: [String] = []
        let directCount = DirectSites.sites(settings).count
        let proxyCount = (settings.proxyRoutes ?? []).count
        let egressCount = (settings.egressProtection?.groups ?? []).count
        if directCount > 0 { parts.append("\(directCount) 条分流") }
        if proxyCount > 0 { parts.append("\(proxyCount) 个代理") }
        if egressCount > 0 && parts.count < 2 { parts.append("\(egressCount) 条出口保护") }
        return parts.isEmpty ? nil : "已导入 " + parts.joined(separator: " · ")
    }
}

/// Fixed sample data for offscreen screenshots and layout verification tests.
/// Never reads real keychain items, Cisco profiles, or live helper state.
struct WizardPreview {
    var step: Int = 0
    var helperReady: Bool = false
    var servers: [ServerEntry] = [
        ServerEntry(name: "VPN-A", address: "vpn-a.example.com", ciscoName: "VPN-A"),
        ServerEntry(name: "VPN-B", address: "vpn-b.example.com"),
    ]
    var selectedServer: String = "VPN-A"
    var importedTargets: Set<String> = ["vpn-b.example.com"]
    var username: String = "alice"
    var password: String = ""
    var group: String = ""
    var hasSavedCredentials: Bool = false
    var importLine: String? = nil
    var splitBadge: String? = "已导入 18 条分流 · 2 个代理"
    var splitSummary: String? = "18 条分流直连 · 2 个代理 · 1 条出口保护"
    var certificateSummary: String = "自动：示例登录证书（到期 2027-06-30）"
    var certificateProblem: String? = nil
    var loginItemOn: Bool = true
    var dropProtection: Bool = true
    var skippedAccount: Bool = false
    /// Optional test hook reporting rendered button frames and enabled state inside the wizard's coordinate space.
    var onButton: ((String, Bool, CGRect) -> Void)? = nil
}

// MARK: - First-run wizard (Plan A: Three-Step Direct Flow, 640 × 540)

/// Three-step first-run wizard (DESIGN.md §一百一十九, UI-DESIGN.md §六):
/// 1. 准备（欢迎 + 安装后台服务 + 可选导入同事分享的 .toml 配置）
/// 2. 账号（服务器与登录凭据，点「下一步」自动保存，无单独保存按钮）
/// 3. 完成（登录证书与分流小结 + 快捷开关，完成并连接或稍后连接）
struct WizardView: View {
    static let windowSize = NSSize(width: 640, height: 540)
    private static let stepTitles = ["准备", "账号", "完成"]

    var preview: WizardPreview? = nil
    var onDone: () -> Void

    @ObservedObject private var helper = HelperClient.shared

    @State private var step: Int
    @State private var installOK: Bool
    @State private var installingHelper = false
    @State private var installMessage: String?

    // Config share import state (Step 0)
    @State private var choosingImport = false
    @State private var importingFile: ShareSection.ImportFile?
    @State private var importMessage: String?
    @State private var importError: String?
    @State private var importUndo: ConfigShare.Undo?
    @State private var undoingImport = false
    @State private var dropTargeted = false
    @State private var importedTargets: Set<String>

    // Account & server state (Step 1)
    @State private var servers: [ServerEntry]
    @State private var selectedServer: String
    @State private var syncNote: String?
    @State private var editingServerID: UUID?
    @State private var addingServer = false
    @State private var draftServerName = ""
    @State private var draftServerAddress = ""
    @State private var username: String
    @State private var password: String
    @State private var group: String
    @State private var hasSavedCredentials: Bool
    @State private var accountError: String?
    @State private var skippedAccount: Bool
    @FocusState private var passwordFocused: Bool

    // Finish state (Step 2)
    @State private var settings: AppSettings
    @State private var certificates: [CertificateRelay.ClientIdentity] = []
    @State private var loginItemOn: Bool
    @State private var loginItemError: String?
    @State private var dropProtection: Bool
    @State private var finishing = false

    private let pollTimer = Timer.publish(every: 2, tolerance: 0.4, on: .main, in: .common).autoconnect()

    init(preview: WizardPreview? = nil, onDone: @escaping () -> Void = {}) {
        self.preview = preview
        self.onDone = onDone
        if let p = preview {
            _step = State(initialValue: p.step)
            _installOK = State(initialValue: p.helperReady)
            _importedTargets = State(initialValue: p.importedTargets)
            _servers = State(initialValue: p.servers)
            _selectedServer = State(initialValue: p.selectedServer)
            _username = State(initialValue: p.username)
            _password = State(initialValue: p.password)
            _group = State(initialValue: p.group)
            _hasSavedCredentials = State(initialValue: p.hasSavedCredentials)
            _skippedAccount = State(initialValue: p.skippedAccount)
            _importMessage = State(initialValue: p.importLine)
            _settings = State(initialValue: AppSettings())
            _loginItemOn = State(initialValue: p.loginItemOn)
            _dropProtection = State(initialValue: p.dropProtection)
        } else {
            let profile = ProfileStore.loadProfile()
            let currentSettings = ProfileStore.loadAppSettings()
            let savedUser = ProfileStore.loadUsername()
            let initialGroup = savedUser == nil && profile.group.isEmpty
                ? CiscoProfiles.lastGroup() : profile.group
            _step = State(initialValue: 0)
            _installOK = State(initialValue: HelperInstaller.status == .enabled)
            _importedTargets = State(initialValue: [])
            _servers = State(initialValue: profile.servers)
            _selectedServer = State(initialValue: profile.server)
            _username = State(initialValue: savedUser ?? CiscoProfiles.lastUser())
            _password = State(initialValue: "")
            _group = State(initialValue: initialGroup)
            _hasSavedCredentials = State(initialValue: HelperClient.shared.hasCredentials)
            _skippedAccount = State(initialValue: false)
            _settings = State(initialValue: currentSettings)
            _loginItemOn = State(initialValue: SMAppService.mainApp.status == .enabled)
            _dropProtection = State(initialValue: currentSettings.isDropProtectionOn)
        }
    }

    private var helperReady: Bool {
        preview?.helperReady ?? (installOK || helper.helperAvailable)
    }

    private var certificateProblem: String? {
        if let preview { return preview.certificateProblem }
        return LoginCertificate.problem(settings.clientCertificate, certificates)
    }

    private var certificateSummary: String {
        if let preview { return preview.certificateSummary }
        return LoginCertificate.summary(settings.clientCertificate, certificates)
    }

    private var splitSummaryText: String? {
        if let preview { return preview.splitSummary }
        return WizardLogic.splitSummary(settings)
    }

    private var splitBadgeText: String? {
        if let preview { return preview.splitBadge }
        return WizardLogic.compactBadge(settings)
    }

    var body: some View {
        VStack(spacing: 0) {
            stepHeaderBar
            Divider()
            Group {
                if step == 0 {
                    prepareStep
                } else if step == 1 {
                    accountStep
                } else {
                    finishStep
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .padding(.horizontal, 24)
            .padding(.top, 16)
            .padding(.bottom, 12)
            Divider()
            footerBar
                .padding(.horizontal, 22)
                .padding(.vertical, 12)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .ignoresSafeArea(.container, edges: .top)
        .coordinateSpace(name: "wizard")
        .toggleStyle(.always)
        .sheet(item: $importingFile) { file in
            ShareImportSheet(text: file.text, preview: file.preview) { outcome in
                handleImportDone(outcome)
            }
        }
        .fileImporter(isPresented: $choosingImport,
                      allowedContentTypes: [ShareFileDocument.type, .json, .plainText]) { result in
            if case .success(let url) = result { loadShareURL(url) }
        }
        .onAppear {
            guard preview == nil else { return }
            refreshAllState()
        }
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            guard preview == nil else { return }
            syncFromStore(preserveTypedAccount: true)
        }
        .onReceive(NotificationCenter.default.publisher(
            for: NSApplication.didBecomeActiveNotification)) { _ in
            guard preview == nil else { return }
            if !installOK, HelperInstaller.status == .enabled {
                installOK = true
                installMessage = nil
            }
            HelperClient.shared.refreshStatus()
        }
        .onReceive(pollTimer) { _ in
            guard preview == nil, step == 0, !helperReady else { return }
            HelperClient.shared.refreshStatus()
        }
    }

    // MARK: - Top Step Bar

    private var stepHeaderBar: some View {
        HStack(spacing: 0) {
            Spacer()
            HStack(spacing: 10) {
                ForEach(0..<Self.stepTitles.count, id: \.self) { i in
                    HStack(spacing: 6) {
                        ZStack {
                            Circle()
                                .fill(i < step ? Color.green
                                      : (i == step ? Color.accentColor : Color.primary.opacity(0.14)))
                                .frame(width: 20, height: 20)
                            if i < step {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 10, weight: .bold))
                                    .foregroundStyle(.white)
                            } else {
                                Text("\(i + 1)")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(i == step ? Color.white : Color.secondary)
                            }
                        }
                        Text(Self.stepTitles[i])
                            .font(.system(size: 12.5, weight: i == step ? .semibold : .regular))
                            .foregroundStyle(i == step ? Color.primary : Color.secondary)
                    }
                    if i < Self.stepTitles.count - 1 {
                        Rectangle()
                            .fill(i < step ? Color.green.opacity(0.55) : Color.primary.opacity(0.14))
                            .frame(width: 26, height: 1.5)
                    }
                }
            }
            Spacer()
        }
        .frame(height: 44)
        .background(WindowDragArea())
    }

    // MARK: - Step 0: Prepare (Welcome + Helper + Optional Config Import)

    private var prepareStep: some View {
        VStack(spacing: 14) {
            HStack(spacing: 14) {
                Image(nsImage: GlobeIcon.image(.lock, size: 54))
                VStack(alignment: .leading, spacing: 3) {
                    Text("欢迎使用 AlwaysConnect")
                        .font(.title2.weight(.semibold))
                    Text("自动登录、自动重连、断线保护、分流与出口保护的菜单栏助手")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }

            HStack(spacing: 8) {
                capabilityPill("lock.fill", "断线保护", SettingsTone.vpn)
                capabilityPill("arrow.triangle.branch", "分流直连", SettingsTone.direct)
                capabilityPill("point.3.connected.trianglepath.dotted", "分流代理", SettingsTone.proxy)
                capabilityPill("checkmark.shield.fill", "出口保护", SettingsTone.shield)
            }

            // Card 1: Background service
            WizardCard(padding: 13) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 12) {
                        if helperReady {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.system(size: 26))
                                .foregroundStyle(.green)
                                .frame(width: 30, height: 30)
                        } else {
                            IconTile(symbol: "shield.lefthalf.filled", color: SettingsTone.vpn, size: 30)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(helperReady ? "后台服务已在运行" : "安装后台服务")
                                    .font(.body.weight(.semibold))
                                WizardPill(text: helperReady ? "已就绪" : "必需",
                                           color: helperReady ? .green : .accentColor)
                            }
                            Text(helperReady
                                 ? "断线保护与分流路由服务已就绪，可以继续下一步。"
                                 : "负责断线封网与路由切换，安装时会请你输一次电脑开机密码。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        if !helperReady {
                            Button(installingHelper ? "正在安装…" : "安装") {
                                installHelper()
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(installingHelper)
                            .modifier(WizardButtonProbe(title: installingHelper ? "正在安装…" : "安装",
                                                        enabled: !installingHelper, hook: preview?.onButton))
                        }
                    }
                    if let installMessage, !helperReady {
                        Text(installMessage)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            // Card 2: Optional config share import (with drag-and-drop)
            WizardCard(selected: dropTargeted, padding: 13) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 12) {
                        if importMessage != nil {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.system(size: 26))
                                .foregroundStyle(.green)
                                .frame(width: 30, height: 30)
                        } else {
                            IconTile(symbol: "square.and.arrow.down.fill", color: SettingsTone.account, size: 30)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(importMessage != nil ? "已导入分享配置" : "导入同事分享的配置")
                                    .font(.body.weight(.semibold))
                                WizardPill(text: importMessage != nil ? "已应用" : "可选",
                                           color: importMessage != nil ? .green : .secondary)
                            }
                            Text(importCardSubtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        HStack(spacing: 6) {
                            if let undo = importUndo {
                                Button(undoingImport ? "撤销中…" : "撤销") {
                                    revertImport(undo)
                                }
                                .disabled(undoingImport)
                            }
                            Button(importMessage != nil ? "重新导入…" : "导入…") {
                                importError = nil
                                choosingImport = true
                            }
                            .disabled(!helperReady)
                            .help(helperReady ? "选择 .toml 分享配置文件" : "先安装后台服务，确保自定义 DNS 等全部配置一次导入成功")
                            .modifier(WizardButtonProbe(title: importMessage != nil ? "重新导入…" : "导入…",
                                                        enabled: helperReady, hook: preview?.onButton))
                        }
                    }
                    if let importError {
                        Text(importError)
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .onDrop(of: [.fileURL], isTargeted: $dropTargeted) { providers in
                guard helperReady else { return false }
                return handleDrop(providers)
            }

            Spacer(minLength: 0)

            // Responsible use (DESIGN.md §34.4)
            Text("请只连接你所在单位授权你使用的 VPN，并遵守单位的 IT 规定。AlwaysConnect 不提供任何代理或线路，是独立的个人项目，与 Cisco 没有关联。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: 500)
        }
    }

    private var importCardSubtitle: String {
        if let importMessage { return importMessage }
        if !helperReady {
            return "安装后台服务后即可导入；支持 .toml 文件，一键带入服务器、分流名单、代理、出口保护和 DNS。"
        }
        return "已有 .toml 配置文件？拖到这里或点右侧导入，带入服务器、分流名单、代理、出口保护和 DNS。"
    }

    private func capabilityPill(_ symbol: String, _ title: String, _ color: Color) -> some View {
        HStack(spacing: 6) {
            Image(systemName: symbol)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(color)
            Text(title)
                .font(.caption.weight(.medium))
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 7)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.045))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                )
        )
    }

    // MARK: - Step 1: Account & Server (No separate Save button; fits without scrolling)

    private var accountStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                IconTile(symbol: "person.crop.circle.fill", color: SettingsTone.account, size: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Cisco 服务器与账号")
                        .font(.system(size: 16, weight: .semibold))
                    Text("已自动读取本机 Cisco 服务器与用户名；点「下一步」时自动保存。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                if let badge = splitBadgeText {
                    WizardPill(text: badge, color: .green)
                }
            }

            // Server selection card (compact; bounds internal scroll only when >3 servers or editing)
            WizardCard(padding: 12) {
                VStack(alignment: .leading, spacing: 8) {
                    if servers.isEmpty && !addingServer {
                        Text("还没有服务器，请点下方「添加服务器」填写网关地址。")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 4)
                    } else if servers.count > 3 || addingServer || editingServerID != nil {
                        ScrollView {
                            serverRowsContent
                        }
                        .frame(maxHeight: 132)
                    } else {
                        serverRowsContent
                    }

                    if !addingServer {
                        Divider().opacity(0.5)
                        HStack {
                            Button {
                                startEditingServer(nil)
                                addingServer = true
                            } label: {
                                Label("添加服务器", systemImage: "plus.circle.fill")
                                    .font(.caption.weight(.medium))
                            }
                            .buttonStyle(.borderless)
                            Spacer()
                            if (preview != nil || CiscoProfiles.isPresent) {
                                Button {
                                    syncServersWithCisco(force: true)
                                } label: {
                                    Label("从 Cisco 同步", systemImage: "arrow.down.circle")
                                        .font(.caption)
                                }
                                .buttonStyle(.borderless)
                                .help("重新读取本机 Cisco 里保存的服务器，删掉过的也会加回来")
                            }
                        }
                    }

                    if let syncNote {
                        Text(syncNote)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            // Login credentials card — no separate Save button; Next validates & saves.
            WizardCard(padding: 12) {
                VStack(spacing: 9) {
                    wizardFieldRow(label: "用户名") {
                        AlwaysTextField("必填", text: $username) { saveAccountAndAdvance() }
                            .onChange(of: username) { accountError = nil }
                    }
                    wizardFieldRow(label: "密码") {
                        SecureField("", text: $password, prompt: Text(passwordPrompt))
                            .textFieldStyle(.plain)
                            .focused($passwordFocused)
                            .modifier(AlwaysInputChrome(focused: passwordFocused))
                            .onChange(of: password) { accountError = nil }
                            .onSubmit { saveAccountAndAdvance() }
                    }
                    wizardFieldRow(label: "Group") {
                        AlwaysTextField("选填，留空使用网关默认组", text: $group) {
                            saveAccountAndAdvance()
                        }
                    }
                }
            }

            HStack(spacing: 8) {
                if let accountError {
                    Label(accountError, systemImage: "exclamationmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                } else {
                    Text("密码只存在本机钥匙串里，所有服务器共用，只能改不能看。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.leading, 2)

            Spacer(minLength: 0)
        }
        .onAppear {
            guard preview == nil else { return }
            syncServersWithCisco(force: false)
        }
    }

    private var serverRowsContent: some View {
        VStack(spacing: 8) {
            ForEach(Array(servers.enumerated()), id: \.element.id) { idx, entry in
                if idx > 0 { Divider().opacity(0.45) }
                if editingServerID == entry.id {
                    serverEditor(save: { updateServer(entry) })
                } else {
                    serverRow(entry)
                }
            }
            if addingServer {
                if !servers.isEmpty { Divider().opacity(0.45) }
                serverEditor(save: addServer)
            }
        }
    }

    private func serverRow(_ entry: ServerEntry) -> some View {
        let isSelected = entry.target == selectedServer
        let isImported = importedTargets.contains(entry.target)
        return HStack(spacing: 10) {
            Button {
                selectServer(entry.target)
            } label: {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 16))
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
            }
            .buttonStyle(.borderless)
            .help("选用这台服务器")

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(entry.name)
                        .font(.callout.weight(isSelected ? .semibold : .regular))
                    if entry.ciscoName != nil {
                        WizardPill(text: "Cisco", color: .secondary)
                    } else if isImported {
                        WizardPill(text: "已导入", color: .green)
                    }
                }
                Text(entry.address)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .contentShape(Rectangle())
            .onTapGesture { selectServer(entry.target) }

            Spacer(minLength: 8)

            Button { startEditingServer(entry) } label: {
                Image(systemName: "pencil").font(.caption)
            }
            .buttonStyle(.borderless)
            .help("修改")

            Button { removeServer(entry) } label: {
                Image(systemName: "minus.circle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
            }
            .buttonStyle(.borderless)
            .disabled(servers.count <= 1)
            .help("删除")
        }
    }

    private func serverEditor(save: @escaping () -> Void) -> some View {
        VStack(spacing: 6) {
            HStack(spacing: 8) {
                AlwaysTextField("名称（如 VPN-A）", text: $draftServerName)
                    .frame(width: 150)
                AlwaysTextField("网关地址（如 vpn.example.com:443）", text: $draftServerAddress)
            }
            HStack {
                Spacer()
                Button("取消") {
                    editingServerID = nil
                    addingServer = false
                }
                .controlSize(.small)
                Button("确定", action: save)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(draftServerAddress.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(.vertical, 2)
    }

    private func wizardFieldRow<Field: View>(label: String, @ViewBuilder field: () -> Field) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.callout)
                .frame(width: 56, alignment: .leading)
            field()
        }
    }

    private var passwordPrompt: String {
        passwordStored ? "已保存，留空则不改" : "必填，存在本机钥匙串"
    }

    /// For the user name in the field, not the one saved (§177).
    private var passwordStored: Bool {
        preview?.hasSavedCredentials ?? ActionDispatcher.passwordStored(username: username, server: selectedServer)
    }

    // MARK: - Step 2: Finish

    private var finishStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                IconTile(symbol: "checkmark", color: SettingsTone.vpn, size: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text("最后看一眼")
                        .font(.system(size: 16, weight: .semibold))
                    Text("AlwaysConnect 自己连 Cisco，不需要打开 Cisco Secure Client。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }

            WizardCard(padding: 13) {
                HStack(alignment: .top, spacing: 12) {
                    IconTile(symbol: "person.badge.key.fill", color: SettingsTone.account, size: 28)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("登录证书")
                            .font(.body.weight(.semibold))
                        HStack(spacing: 5) {
                            Image(systemName: certificateProblem == nil ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            Text(certificateProblem ?? certificateSummary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .font(.caption)
                        .foregroundStyle(certificateProblem == nil ? Color.green : Color.orange)
                        Text("第一次连接时系统会问能不能使用这张证书，点「始终允许」；然后在手机上确认登录。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }
            }

            if let summary = splitSummaryText {
                WizardCard(padding: 13) {
                    HStack(alignment: .top, spacing: 12) {
                        IconTile(symbol: "arrow.triangle.branch", color: SettingsTone.direct, size: 28)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("分流")
                                .font(.body.weight(.semibold))
                            Text("已配置 \(summary)，连上后立即生效。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 0)
                    }
                }
            }

            // Quick preferences card
            WizardCard(padding: 12) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 20) {
                        Toggle("开机时自动打开", isOn: Binding(
                            get: { loginItemOn },
                            set: { on in setLoginItem(on) }
                        ))
                        Divider().frame(height: 18)
                        Toggle("断线保护", isOn: Binding(
                            get: { dropProtection },
                            set: { on in setDropProtection(on) }
                        ))
                    }
                    if let loginItemError {
                        Text(loginItemError)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    if skippedAccount {
                        Text("未填写 Cisco 账号：可稍后在「设置 → 账号」补填；分流代理可在菜单栏直接开启。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Spacer(minLength: 0)
        }
        .onAppear {
            guard preview == nil else { return }
            refreshFinishStepState()
        }
    }

    // MARK: - Footer Bar

    @ViewBuilder
    private var footerBar: some View {
        HStack(spacing: 10) {
            if step == 0 {
                HStack(spacing: 6) {
                    Circle()
                        .fill(helperReady ? Color.green : Color.orange)
                        .frame(width: 6, height: 6)
                    Text(helperReady ? "后台服务已就绪" : "先安装后台服务再继续")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("下一步") { step = 1 }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!helperReady)
                    .modifier(WizardButtonProbe(title: "下一步", enabled: helperReady, hook: preview?.onButton))
            } else if step == 1 {
                Button("暂不填，只用分流代理") {
                    skippedAccount = true
                    accountError = nil
                    step = 2
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
                .modifier(WizardButtonProbe(title: "暂不填，只用分流代理", enabled: true, hook: preview?.onButton))
                Spacer()
                Button("上一步") {
                    accountError = nil
                    step = 0
                }
                Button("下一步") { saveAccountAndAdvance() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .modifier(WizardButtonProbe(title: "下一步", enabled: true, hook: preview?.onButton))
            } else {
                Button("上一步") { step = 1 }
                    .disabled(finishing)
                Spacer()
                if skippedAccount && !hasSavedCredentials {
                    Button("完成") { finishWizard(connect: false) }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(finishing)
                        .modifier(WizardButtonProbe(title: "完成", enabled: !finishing, hook: preview?.onButton))
                } else {
                    Button("稍后连接") { finishWizard(connect: false) }
                        .disabled(finishing)
                        .modifier(WizardButtonProbe(title: "稍后连接", enabled: !finishing, hook: preview?.onButton))
                    Button("完成并连接") { finishWizard(connect: true) }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(finishing)
                        .modifier(WizardButtonProbe(title: "完成并连接", enabled: !finishing, hook: preview?.onButton))
                }
            }
        }
    }

    // MARK: - Actions (all writes routed through ActionDispatcher)

    private func refreshAllState() {
        syncFromStore(preserveTypedAccount: false)
        certificates = CertificateRelay.loginCandidates()
    }

    private func syncFromStore(preserveTypedAccount: Bool) {
        let profile = ProfileStore.loadProfile()
        let currentSettings = ProfileStore.loadAppSettings()
        servers = profile.servers
        selectedServer = profile.server
        settings = currentSettings
        dropProtection = currentSettings.isDropProtectionOn
        loginItemOn = SMAppService.mainApp.status == .enabled
        hasSavedCredentials = HelperClient.shared.hasCredentials
        if !preserveTypedAccount {
            let savedUser = ProfileStore.loadUsername()
            username = savedUser ?? CiscoProfiles.lastUser()
            group = savedUser == nil && profile.group.isEmpty ? CiscoProfiles.lastGroup() : profile.group
        } else if group.isEmpty && !profile.group.isEmpty {
            group = profile.group
        }
    }

    private func installHelper() {
        guard preview == nil else { return }
        installingHelper = true
        installMessage = nil
        ActionDispatcher.ui("helper.install") { reply in
            installingHelper = false
            if reply.ok {
                installOK = true
                installMessage = nil
                HelperClient.shared.refreshStatus()
                certificates = CertificateRelay.loginCandidates()
            } else {
                installMessage = reply.message
            }
        }
    }

    private func loadShareURL(_ url: URL) {
        let opened = url.startAccessingSecurityScopedResource()
        defer { if opened { url.stopAccessingSecurityScopedResource() } }
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= 1 << 20, let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .utf8) else {
            importError = "这个文件读不出来：太大，或者不是文本文件。"
            return
        }
        guard let parsed = ConfigShare.preview(text) else {
            importError = "这个文件读不出来。"
            return
        }
        guard parsed.ok else {
            importError = parsed.error ?? "这个文件读不出来。"
            return
        }
        importError = nil
        importingFile = ShareSection.ImportFile(text: text, preview: parsed)
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            let url: URL?
            if let data = item as? Data {
                url = URL(dataRepresentation: data, relativeTo: nil)
            } else if let direct = item as? URL {
                url = direct
            } else {
                url = nil
            }
            guard let url else { return }
            DispatchQueue.main.async { loadShareURL(url) }
        }
        return true
    }

    private func handleImportDone(_ outcome: ConfigShare.Outcome) {
        let previousTargets = Set(servers.map(\.target))
        importMessage = outcome.line
        importUndo = outcome.undo
        importError = nil
        syncFromStore(preserveTypedAccount: true)
        let addedTargets = Set(servers.map(\.target)).subtracting(previousTargets)
        importedTargets.formUnion(addedTargets)
        refreshFinishStepState()
    }

    private func revertImport(_ undo: ConfigShare.Undo) {
        guard preview == nil else { return }
        undoingImport = true
        ActionDispatcher.undoImportFromUI(undo) { ok in
            undoingImport = false
            if ok {
                importUndo = nil
                importMessage = nil
                importedTargets.removeAll()
                syncFromStore(preserveTypedAccount: true)
                refreshFinishStepState()
            } else {
                importError = "后台服务还没确认恢复，可再试一次撤销。"
            }
        }
    }

    private func syncServersWithCisco(force: Bool) {
        ActionDispatcher.ui("server.sync", ["force": force]) { reply in
            let report = (reply.result["report"] as? String).flatMap {
                ActionDispatcher.decode(ProfileStore.CiscoSync.self, $0)
            }
            let profile = ProfileStore.loadProfile()
            servers = profile.servers
            selectedServer = profile.server
            syncNote = ServerListSection.note(report, asked: force)
        }
    }

    private func selectServer(_ target: String) {
        selectedServer = target
        accountError = nil
        guard preview == nil else { return }
        ActionDispatcher.ui("server.select", ["name": target])
    }

    private func startEditingServer(_ entry: ServerEntry?) {
        addingServer = false
        editingServerID = entry?.id
        draftServerName = entry?.name ?? ""
        draftServerAddress = entry?.address ?? ""
    }

    private func cleanedServerDraft() -> (name: String, address: String) {
        let address = draftServerAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = draftServerName.trimmingCharacters(in: .whitespacesAndNewlines)
        return (name.isEmpty ? address : name, address)
    }

    private func addServer() {
        let (name, address) = cleanedServerDraft()
        guard !address.isEmpty else { return }
        let entry = ServerEntry(name: name, address: address)
        servers.append(entry)
        addingServer = false
        if servers.count == 1 || selectedServer.isEmpty { selectedServer = entry.target }
        saveServerList()
    }

    private func updateServer(_ entry: ServerEntry) {
        guard let idx = servers.firstIndex(where: { $0.id == entry.id }) else { return }
        let (name, address) = cleanedServerDraft()
        guard !address.isEmpty else { return }
        let wasSelected = entry.target == selectedServer
        servers[idx].name = name
        let detached = address != entry.address ? entry.ciscoName : nil
        if address != entry.address {
            servers[idx].address = address
            servers[idx].ciscoName = nil
        }
        if wasSelected { selectedServer = servers[idx].target }
        editingServerID = nil
        saveServerList(dismissing: detached)
    }

    private func removeServer(_ entry: ServerEntry) {
        servers.removeAll { $0.id == entry.id }
        if entry.target == selectedServer { selectedServer = servers.first?.target ?? "" }
        saveServerList(dismissing: entry.ciscoName ?? entry.address)
    }

    private func saveServerList(dismissing entry: String? = nil) {
        guard preview == nil else { return }
        let edit = ActionDispatcher.ServerListEdit(
            entries: servers, selected: selectedServer, dismissed: entry.map { [$0] } ?? []
        )
        ActionDispatcher.uiConfig("local.server_list", edit)
    }

    private func saveAccountAndAdvance() {
        let draft = WizardAccountDraft(
            server: selectedServer, username: username, password: password,
            group: group, hasSavedCredentials: passwordStored
        )
        if let problem = WizardLogic.validateAccount(draft) {
            accountError = problem
            return
        }
        if preview != nil {
            accountError = nil
            skippedAccount = false
            step = 2
            return
        }
        let reply = ActionDispatcher.saveCredentialsFromUI(
            server: selectedServer, group: group, username: username, password: password
        )
        guard reply.ok else {
            accountError = reply.message ?? "保存失败，请重试"
            return
        }
        password = ""
        accountError = nil
        skippedAccount = false
        hasSavedCredentials = true
        step = 2
    }

    private func refreshFinishStepState() {
        settings = ProfileStore.loadAppSettings()
        dropProtection = settings.isDropProtectionOn
        loginItemOn = SMAppService.mainApp.status == .enabled
        certificates = CertificateRelay.loginCandidates()
    }

    private func setLoginItem(_ on: Bool) {
        if preview != nil { loginItemOn = on; return }
        ActionDispatcher.uiConfig("local.login_item", on) { reply in
            if reply.ok { loginItemOn = on }
            loginItemError = reply.message
        }
    }

    private func setDropProtection(_ on: Bool) {
        dropProtection = on
        guard preview == nil else { return }
        ActionDispatcher.ui("drop-protection.set", ["on": on]) { _ in
            dropProtection = ProfileStore.loadAppSettings().isDropProtectionOn
        }
    }

    private func finishWizard(connect: Bool) {
        if preview != nil { onDone(); return }
        finishing = true
        ActionDispatcher.uiConfig("local.wizard_completed", true) { _ in
            if connect { ActionDispatcher.ui("connect") }
            finishing = false
            onDone()
        }
    }
}

// MARK: - Wizard Shared Chrome

private struct WizardCard<Content: View>: View {
    var selected: Bool = false
    var padding: CGFloat = 13
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(padding)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(selected ? Color.accentColor.opacity(0.11) : Color.primary.opacity(0.05))
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(selected ? Color.accentColor.opacity(0.75) : Color.primary.opacity(0.10),
                                      lineWidth: selected ? 1.5 : 1)
                )
        )
    }
}

private struct WizardPill: View {
    var text: String
    var color: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.medium))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
    }
}

private struct WizardButtonProbe: ViewModifier {
    var title: String
    var enabled: Bool
    var hook: ((String, Bool, CGRect) -> Void)?

    func body(content: Content) -> some View {
        if let hook {
            content.background(GeometryReader { proxy in
                let frame = proxy.frame(in: .named("wizard"))
                Color.clear
                    .onAppear { hook(title, enabled, frame) }
                    .onChange(of: frame) { hook(title, enabled, $1) }
            })
        } else {
            content
        }
    }
}
