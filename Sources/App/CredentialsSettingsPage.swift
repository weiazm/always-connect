import AppKit
import SwiftUI

// MARK: - Account

/// The server list (DESIGN.md §21.13): pick the one to use, add, edit,
/// remove. Kept in step with the Mac's Cisco profiles each time it is
/// shown, and on "从 Cisco 重新导入" (§三十八).
struct ServerListSection: View {
    @Binding var selected: String
    @State private var servers = ProfileStore.loadServers()
    @State private var importNote: String?
    @State private var editingID: UUID?
    @State private var adding = false
    @State private var draftName = ""
    @State private var draftAddress = ""

    var body: some View {
        Section {
            ForEach(servers) { entry in
                if editingID == entry.id {
                    editor(save: { update(entry) })
                } else {
                    row(entry)
                }
            }
            if adding {
                editor(save: add)
            } else {
                HStack {
                    Button {
                        startEditing(nil)
                        adding = true
                    } label: {
                        Label("添加服务器", systemImage: "plus.circle.fill")
                    }
                    .buttonStyle(.borderless)
                    Spacer()
                    if CiscoProfiles.isPresent {
                        Button {
                            sync(force: true)
                        } label: {
                            Label("从 Cisco 重新导入", systemImage: "arrow.down.circle")
                        }
                        .buttonStyle(.borderless)
                        .help("重新读取本机 Cisco 里保存的服务器，删掉过的也会加回来")
                    }
                }
            }
            if let importNote {
                Text(importNote)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("服务器")
        } footer: {
            Footnote(footer)
        }
        .onAppear { sync(force: false) }
        .onReceive(ActionDispatcher.preferencesChanged) { _ in
            let profile = ProfileStore.loadProfile()
            servers = profile.servers
            selected = profile.server
        }
    }

    private var footer: String {
        if servers.isEmpty {
            return CiscoProfiles.isPresent
                ? "本机 Cisco 里没有保存的服务器，请点「添加服务器」填网关地址。"
                : "没有找到 Cisco，请点「添加服务器」填网关地址。"
        }
        return servers.contains { $0.ciscoName != nil }
            ? "点圆圈选用；标着 Cisco 的条目从本机 Cisco 自动导入，并随 Cisco 的改动更新，连接时用它的网关地址。"
            : "点圆圈选用。"
    }

    /// Bring the list in step with Cisco (DESIGN.md §三十八). Shown
    /// quietly on appear when something changed; the button always says
    /// what happened.
    private func sync(force: Bool) {
        ActionDispatcher.ui("server.sync", ["force": force]) { reply in
            let report = (reply.result["report"] as? String).flatMap { ActionDispatcher.decode(ProfileStore.CiscoSync.self, $0) }
            let profile = ProfileStore.loadProfile()
            servers = profile.servers
            selected = profile.server
            importNote = Self.note(report, asked: force)
        }
    }

    static func note(_ report: ProfileStore.CiscoSync?, asked: Bool) -> String? {
        guard let report else { return asked ? "读取 Cisco 配置失败" : nil }
        var parts: [String] = []
        if !report.added.isEmpty { parts.append("新增 \(report.added.joined(separator: "、"))") }
        if !report.updated.isEmpty { parts.append("更新 \(report.updated.joined(separator: "、"))") }
        if !report.detached.isEmpty {
            parts.append("\(report.detached.joined(separator: "、")) 已不在 Cisco 里，保留为普通服务器")
        }
        if parts.isEmpty {
            guard asked else { return nil }
            return report.found == 0 ? "本机 Cisco 里没有找到保存的服务器" : "已和 Cisco 一致（\(report.found) 台）"
        }
        return "已从 Cisco 同步：" + parts.joined(separator: "；")
    }

    private func row(_ entry: ServerEntry) -> some View {
        let isSelected = entry.target == selected
        return HStack(spacing: 10) {
            Button {
                ActionDispatcher.ui("server.select", ["name": entry.target])
            } label: {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
            }
            .buttonStyle(.borderless)
            .help("选用这台服务器")
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(entry.name).fontWeight(isSelected ? .semibold : .regular)
                    if entry.ciscoName != nil {
                        Text("Cisco")
                            .font(.caption2)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(Color.secondary.opacity(0.2)))
                            .foregroundStyle(.secondary)
                    }
                }
                Text(entry.address)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer()
            Button { startEditing(entry) } label: { Image(systemName: "pencil") }
                .buttonStyle(.borderless)
                .help("修改")
            Button { remove(entry) } label: {
                Image(systemName: "minus.circle.fill").foregroundStyle(.red)
            }
            .buttonStyle(.borderless)
            .disabled(servers.count <= 1)
            .help("删除")
        }
    }

    private func editor(save: @escaping () -> Void) -> some View {
        VStack(spacing: 8) {
            TextField("名称", text: $draftName, prompt: Text("例如 深圳"))
            TextField("地址", text: $draftAddress, prompt: Text("例如 vpn.example.com:443"))
            HStack {
                Spacer()
                Button("取消") { editingID = nil; adding = false }
                Button("保存", action: save)
                    .buttonStyle(.borderedProminent)
                    .disabled(draftAddress.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(.vertical, 4)
    }

    private func startEditing(_ entry: ServerEntry?) {
        adding = false
        editingID = entry?.id
        draftName = entry?.name ?? ""
        draftAddress = entry?.address ?? ""
    }

    private func cleaned() -> (name: String, address: String) {
        let address = draftAddress.trimmingCharacters(in: .whitespaces)
        let name = draftName.trimmingCharacters(in: .whitespaces)
        return (name.isEmpty ? address : name, address)
    }

    private func add() {
        let (name, address) = cleaned()
        let entry = ServerEntry(name: name, address: address)
        servers.append(entry)
        adding = false
        if servers.count == 1 { selected = entry.target }
        saveList()
    }

    private func update(_ entry: ServerEntry) {
        guard let index = servers.firstIndex(where: { $0.id == entry.id }) else { return }
        let (name, address) = cleaned()
        let wasSelected = entry.target == selected
        servers[index].name = name
        let detached = address != entry.address ? entry.ciscoName : nil
        if address != entry.address {
            // A hand-edited address is ours, no longer Cisco's entry.
            servers[index].address = address
            servers[index].ciscoName = nil
        }
        if wasSelected { selected = servers[index].target }
        editingID = nil
        saveList(dismissing: detached)
    }

    private func remove(_ entry: ServerEntry) {
        // Removed stays removed: the sync with Cisco skips it (§三十八).
        servers.removeAll { $0.id == entry.id }
        if entry.target == selected { selected = servers.first?.target ?? "" }
        saveList(dismissing: entry.ciscoName ?? entry.address)
    }

    private func saveList(dismissing entry: String? = nil) {
        let edit = ActionDispatcher.ServerListEdit(entries: servers, selected: selected, dismissed: entry.map { [$0] } ?? [])
        ActionDispatcher.uiConfig("local.server_list", edit)
    }
}

/// Server list + login, shared by the Account page and the first-run
/// wizard. The password belongs to the account (any server) and is
/// write-only: never read back into the field, no show-password switch.
struct CredentialForm: View {
    var onSaved: (() -> Void)?
    var showsStatus = false
    var certificatePreview = false

    @ObservedObject private var manager = HelperClient.shared
    @State private var server = ProfileStore.loadProfile().server
    // Before the first save, what Cisco last logged in with (§三十八).
    @State private var group = ProfileStore.loadUsername() == nil && ProfileStore.loadProfile().group.isEmpty
        ? CiscoProfiles.lastGroup() : ProfileStore.loadProfile().group
    @State private var username = ProfileStore.loadUsername() ?? CiscoProfiles.lastUser()
    @State private var password = ""
    @State private var message: String?
    @State private var messageIsError = false

    var body: some View {
        Form {
            if showsStatus {
                // Settings → 账号 (§69.14): who logs in first, then where,
                // then the certificate it shows.
                loginSection(hero: true)
                ServerListSection(selected: $server)
                LoginCertificateSection(preview: certificatePreview)
            } else {
                ServerListSection(selected: $server)
                loginSection(hero: false)
            }

            Section {
                HStack {
                    if let message {
                        Label(message, systemImage: messageIsError ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
                            .foregroundStyle(messageIsError ? Color.red : Color.green)
                    }
                    Spacer()
                    if showsStatus {
                        Button("保存并连接") {
                            if save() { ActionDispatcher.ui("connect") }
                        }
                    }
                    Button("保存") { _ = save() }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                }
                if showsStatus {
                    LabeledContent("当前状态") {
                        Text(manager.stateLine).foregroundStyle(manager.gatewayTrustFailed ? Color.red : Color.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private func loginSection(hero: Bool) -> some View {
        Section {
            TextField("用户名", text: $username)
            SecureField("密码", text: $password, prompt: Text(passwordPrompt))
            TextField("Group", text: $group, prompt: Text("一般留空"))
        } header: {
            if hero {
                let name = username.trimmingCharacters(in: .whitespaces)
                PageHeader(symbol: "person.fill", color: SettingsTone.account,
                         title: name.isEmpty ? "还没有填账号" : name,
                         status: accountLine,
                         dot: passwordStored ? .green : .orange,
                         letter: name.first.map { String($0).uppercased() } ?? "?")
            } else {
                Text("登录")
            }
        } footer: {
            Footnote("密码存在钥匙串里，所有服务器共用，只能改不能看。登录时如果公司要求，请在手机上确认。"
                     + "Group 是网关上的登录组，留空就用网关默认的组；只有单位让你选别的组时才填。")
        }
    }

    /// The server in use and whether the password is kept.
    private var accountLine: String {
        let servers = ProfileStore.loadProfile().servers
        let name = servers.first { $0.target == server }?.name ?? (server.isEmpty ? "还没选服务器" : server)
        return name + " · " + (passwordStored ? "密码已存在钥匙串里" : "还没保存密码")
    }

    /// For the user name in the field, not the one saved (§177).
    private var passwordStored: Bool { ActionDispatcher.passwordStored(username: username, server: server) }

    private var passwordPrompt: String {
        passwordStored ? "已保存，留空则不改" : "必填"
    }

    @discardableResult
    private func save() -> Bool {
        let reply = ActionDispatcher.saveCredentialsFromUI(server: server, group: group,
                                                           username: username, password: password)
        message = reply.ok ? "已保存" : reply.message
        messageIsError = !reply.ok
        guard reply.ok else { return false }
        password = ""
        onSaved?()
        return true
    }
}

/// The login certificate (DESIGN.md §23.10), in 账号 since 2026-11-26
/// (user: "证书那个挪走"). One line, automatic by default; the choice is only offered
/// on demand, login certificates only.
struct LoginCertificateSection: View {
    var preview = false
    @State private var settings = ProfileStore.loadAppSettings()
    @State private var certificates: [CertificateRelay.ClientIdentity] = []
    @State private var expiredCertificate: CertificateRelay.ClientIdentity?

    var body: some View {
        Section {
            LabeledContent {
                HStack(spacing: 8) {
                    Text(preview ? "自动：示例证书（到期 2027-06-30）"
                         : LoginCertificate.summary(settings.clientCertificate, certificates, expired: expiredCertificate))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Menu("更改") {
                        Button("自动选择") { set(nil) }
                        Divider()
                        ForEach(certificates, id: \.digest) { item in
                            Button(LoginCertificate.label(item)) { set(item.digest) }
                        }
                        Divider()
                        Button("不使用证书") { set("none") }
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }
            } label: {
                Text("登录证书")
            }
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Footnote("登录时出示这张证书；私钥不离开钥匙串。")
                if !preview, let problem = LoginCertificate.problem(settings.clientCertificate, certificates, expired: expiredCertificate) {
                    Text(problem).font(.caption).foregroundStyle(.red)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear {
            guard !preview else { return }
            settings = ProfileStore.loadAppSettings()
            let server = CiscoProfiles.resolve(ProfileStore.loadProfile().server)
            let exactPrevious = GatewayAddress(server).flatMap { CertificateMemory.loadExact($0.host) }
            let preferred = exactPrevious ?? GatewayAddress(server).flatMap { CertificateMemory.load($0.host) }
            certificates = CertificateRelay.loginCandidates(preferring: preferred)
            expiredCertificate = certificates.isEmpty && exactPrevious != nil
                ? CertificateRelay.expiredLoginCandidates().first : nil
        }
    }

    private func set(_ value: String?) {
        guard !preview else { return }
        ActionDispatcher.uiConfig("local.login_certificate", value) { _ in
            settings = ProfileStore.loadAppSettings()
        }
    }
}

/// What the account and 分流 pages say about the login certificate.
enum LoginCertificate {
    /// The automatic pick, the manual one, or that none is used.
    static func summary(_ choice: String?, _ certificates: [CertificateRelay.ClientIdentity],
                        expired: CertificateRelay.ClientIdentity? = nil) -> String {
        switch choice {
        case nil:
            guard let pick = certificates.first else {
                if let expired, let date = expired.expires {
                    let formatter = DateFormatter()
                    formatter.locale = Locale(identifier: "en_US_POSIX")
                    formatter.dateFormat = "yyyy-MM-dd"
                    return "已过期（\(formatter.string(from: date))）"
                }
                return "自动（未找到）"
            }
            return "自动：" + label(pick, short: true)
        case "none":
            return "不使用"
        case let digest?:
            guard let pick = certificates.first(where: { $0.digest == digest }) else {
                return "所选证书已不在钥匙串"
            }
            return "手动：" + label(pick, short: true)
        }
    }

    /// Renewed certificates share a name: tell them apart by expiry and
    /// the start of their fingerprint.
    static func label(_ item: CertificateRelay.ClientIdentity, short: Bool = false) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd"
        let expiry = item.expires.map { "到期 " + formatter.string(from: $0) } ?? ""
        if short { return "\(item.name)（\(expiry)）" }
        return "\(item.name)（\(expiry)，\(item.digest.prefix(4))…）"
    }

    /// What connecting still needs on this Mac, if anything.
    static func problem(_ choice: String?, _ certificates: [CertificateRelay.ClientIdentity],
                        serviceInstalled: Bool = HelperInstaller.isInstalled,
                        expired: CertificateRelay.ClientIdentity? = nil) -> String? {
        // One install puts in the service and its openconnect, in a folder
        // only root can read: looking for the file here reported it missing
        // forever (§124.7). The service itself checks it when connecting.
        if !serviceInstalled {
            return "后台服务还没安装：点面板上的「安装后台服务」。"
        }
        if choice == nil, certificates.isEmpty {
            if let expired, let date = expired.expires {
                return CertificateRelay.expiredMessage(expires: date, manual: false)
            }
            return "钥匙串里没有找到公司发的证书。用 Cisco 能连上的话，证书一般就在钥匙串里；也可以在「账号」页手动选择。"
        }
        if let digest = choice, digest != "none", !certificates.contains(where: { $0.digest == digest }) {
            return "设置里选的证书已经不在钥匙串里，请在「账号」页改回自动选择。"
        }
        return nil
    }
}

struct CredentialsPage: View {
    /// Sample data only (offscreen pictures): no keychain certificates.
    var preview = false
    var body: some View {
        CredentialForm(showsStatus: true, certificatePreview: preview)
    }
}
