import AppKit
import Combine
import Foundation

/// The Settings window runs in its own short-lived process (DESIGN.md
/// §32.15, user: "用完后不再用的，及时回收"): the same App binary started
/// with `--settings`. Closing the window ends that process, so every byte
/// its SwiftUI pages used goes back to the system — a window released in
/// the long-running App still left ~15 MB of scattered memory behind.
///
/// The menu-bar App stays the only one that acts: the settings process
/// sends it what the user did (connect, split switch, drop protection,
/// list and network changes, hotkey, reminder setting, drop history) and
/// shows the state the App sends back. Read-only questions to the
/// background service (connections, diagnostics, traffic) it asks
/// directly, disconnecting after each answer. It never quits the VPN: its
/// quit is a plain exit, and it exits when the App does.
enum AppRole {
    static let isSettings = CommandLine.arguments.contains("--settings")

}

final class SettingsLink {
    static let shared = SettingsLink()

    private var transport: SettingsTransport?
    /// Set outside this file only by the tests.
    var process: Process?
    private var healthSubscription: AnyCancellable?
    private var cancellables = Set<AnyCancellable>()
    private var pendingReplies: [String: (String?) -> Void] = [:]

    private init() {}

    // MARK: - Menu-bar App side

    /// The settings process is the app in front (its key presses reach
    /// the App's global hotkey monitor, which must not toggle the VPN
    /// while a new hotkey is being recorded there).
    var settingsInFront: Bool {
        guard let process, process.isRunning else { return false }
        return NSWorkspace.shared.frontmostApplication?.processIdentifier == process.processIdentifier
    }

    /// Opens Settings on `tab`: starts the settings process, or brings the
    /// running one forward.
    func show(tab: String?, egressRule: UInt32? = nil) {
        if let process, process.isRunning {
            // It activates itself; the App in front lets it.
            if let settings = NSRunningApplication(processIdentifier: process.processIdentifier) {
                NSApp.yieldActivation(to: settings)
            }
            transport?.send(["type": "show", "tab": tab ?? "", "egressRule": egressRule.map(String.init) ?? ""])
            return
        }
        if let tab { UserDefaults.standard.set(tab, forKey: "settingsTab") }
        guard HelperInstaller.isAppBundlePresent, let executable = Bundle.main.executableURL else {
            Self.showAppMovedAlert()
            return
        }
        let p = Process()
        p.executableURL = executable
        p.arguments = ["--settings"] + (egressRule.map { ["--egress-rule", String($0)] } ?? [])
            + (tab == "egress" ? ["--focus-egress"] : [])
        guard let pair = PrivateDescriptors.pair(kind: 1) else { return }
        let child = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        p.standardInput = child
        p.standardOutput = child
        p.standardError = FileHandle.nullDevice
        p.terminationHandler = { [weak self] ended in
            DispatchQueue.main.async {
                guard let self, self.process === ended else { return }
                self.healthSubscription = nil
                self.transport?.close()
                self.transport = nil
                self.process = nil
            }
        }
        do {
            try p.run()
            try? child.close()
            process = p
            let output = PrivateDescriptors.duplicate(pair[0])
            guard output >= 0 else { Darwin.close(pair[0]); p.terminate(); return }
            transport = SettingsTransport(input: pair[0], output: output, receive: { [weak self] info in
                guard self?.process === p else { return }
                if info["type"] == "request" { self?.sendState() }
                if info["type"] == "action", let name = info["name"] {
                    self?.perform(name, argument: info["arg"] ?? "", id: info["id"], action: info["action"])
                }
            }, ended: { [weak p] in if let p, p.isRunning { p.terminate() } })
        } catch {
            try? child.close()
            Darwin.close(pair[0])
            NSLog("AlwaysConnect: settings process failed to start")
            if !HelperInstaller.isAppBundlePresent { Self.showAppMovedAlert() }
        }
    }

    /// The App was opened again (Finder, Spotlight). Open Settings come
    /// forward by themselves: the App taking the focus first, with no window
    /// of its own, pulled it off a sheet there (§165).
    func reopen(activate: () -> Void = { NSApp.activate(ignoringOtherApps: true) }) {
        if process?.isRunning != true { activate() }
        show(tab: nil)
    }

    private static func showAppMovedAlert() {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "AlwaysConnect 已被移动或改名"
        alert.informativeText = "请先退出，再从新位置重新打开 AlwaysConnect。如果现在上不了网，可以直接点菜单栏里的「恢复网络」。"
        alert.addButton(withTitle: "好")
        alert.runModal()
    }

    /// The App answers the settings process: state on request and on
    /// every change while it runs, and the actions it forwards.
    func startAppSide() {
        HelperClient.shared.objectWillChange
            .debounce(for: .milliseconds(150), scheduler: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self, let p = self.process, p.isRunning else { return }
                self.sendState()
            }
            .store(in: &cancellables)
    }

    private func sendState() {
        transport?.send(["type": "state", "json": HelperClient.shared.remoteSnapshot()])
    }

    func notifyPreferencesChanged() {
        transport?.send(["type": "preferencesChanged"])
    }

    private func sendProxyHealth() {
        guard let data = try? JSONEncoder().encode(ProxyHealth.shared.snapshot) else { return }
        transport?.send(["type": "proxyHealth", "json": String(decoding: data, as: UTF8.self)])
    }

    private func reply(_ id: String?, _ result: String?) {
        guard let id else { return }
        var info = ["type": "reply", "id": id]
        if let result { info["result"] = result }
        transport?.send(info)
    }

    private func perform(_ name: String, argument: String, id: String?, action: String?) {
        let client = HelperClient.shared
        switch name {
        case "dispatchAction":
            guard let action,
                  let args = (try? JSONSerialization.jsonObject(with: Data(argument.utf8))) as? [String: Any] else {
                reply(id, nil)
                return
            }
            ActionDispatcher.dispatch(action, args: args, source: .ui) { [weak self] response in
                let data = try? JSONSerialization.data(withJSONObject: response.json)
                self?.reply(id, data.map { String(decoding: $0, as: UTF8.self) })
            }
            return
        case "preferencesChanged":
            ActionDispatcher.notifyPreferencesChanged()
        case "watchProxyHealth":
            healthSubscription = nil
            if argument == "1" {
                let health = ProxyHealth.shared
                healthSubscription = health.objectWillChange
                    .debounce(for: .milliseconds(40), scheduler: DispatchQueue.main)
                    .sink { [weak self] _ in self?.sendProxyHealth() }
                sendProxyHealth()
            }
        case "checkProxies", "checkProxy":
            let routes = ProfileStore.loadAppSettings().activeProxyRoutes
            ProxyHealth.shared.configure(routes)
            let selected = name == "checkProxies" ? routes : routes.filter { $0.id.uuidString == argument }
            if client.proxyOnlyRunning || client.showsConnected {
                if name == "checkProxies" { client.refreshSplitActivity() }
                ProxyHealth.shared.check(selected, force: name == "checkProxy")
            }
        case "deleteDrop": if let uuid = UUID(uuidString: argument) { client.deleteDrop(uuid) }
        case "clearDropHistory": client.clearDropHistory()
        case "dropProtectionChanged": client.dropProtectionChanged()
        case "credentialsChanged": client.credentialsChanged()
        case "loginCertificateChanged": client.credentialsChanged(certificateChanged: true)
        case "loginSettingsSaved": client.loginSettingsSaved()
        case "onDemandChanged": client.onDemandSettingsChanged()
        case "connect": reply(id, client.connectWithStoredCredentials(manual: true) ? "1" : "0"); return
        case "refreshStatus": client.refreshStatus()
        case "control.diagnostics":
            Task { @MainActor [weak self] in
                self?.reply(id, ControlWire.text(DiagnosticsExporter.controlFacts()))
            }
            return
        case "diagnosticsSplitStatus":
            client.fetchSplitStatusForDiagnostics { [weak self] json in self?.reply(id, json) }
            return
        case "dnsCandidate":
            client.sampleDNSCandidate(argument) { [weak self] json in self?.reply(id, json) }
            return
        case "observabilitySummary":
            client.fetchObservability("summary") { [weak self] text in
                var result = text.flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) } as? [String: Any] ?? [:]
                result["appEvents"] = Observability.events()
                self?.reply(id, ControlWire.text(result))
            }
            return
        case "observabilityRouter":
            client.fetchObservability("router") { [weak self] json in self?.reply(id, json) }
            return
        case "observabilitySnapshot":
            client.fetchObservability("diag.snapshot", args: "{\"redact\":true}") { [weak self] json in self?.reply(id, json) }
            return
        case "observabilityPreFlows":
            client.fetchObservability("pre-protection-flows") { [weak self] json in self?.reply(id, json) }
            return
        case "observabilityPreCheckup":
            client.fetchObservability("pre-protection-checkup") { [weak self] json in self?.reply(id, json) }
            return
        case "hotkey": HotkeyManager.shared.apply(ProfileStore.loadAppSettings())
        case "approvalCard": ApprovalPrompt.shared.settingsChanged()
        case "quit":
            QuitRecovery.markNonInteractiveQuit()
            AppQuit.request()  // the uninstaller, from Settings (not from this block, §37)
        case "installUpdate": UpdateChecker.shared.installAvailable()  // §35.4
        case "siteListsChanged": client.siteListsChanged()
        case "pushDirectDomains":
            client.pushDirectDomains { [weak self] ok in self?.reply(id, ok.map { $0 ? "1" : "0" }) }
            return
        case "saveEgress":
            guard let update = try? JSONDecoder().decode(EgressConfigUpdate.self, from: Data(argument.utf8)) else {
                reply(id, "0")
                return
            }
            client.saveEgress(update.config, replacing: update.previous) { [weak self] ok in
                if ok { ProfileStore.syncPreferences() }
                self?.reply(id, ok ? "1" : "0")
            }
            return
        case "egressStatus":
            client.fetchEgressJSON { [weak self] json in self?.reply(id, json) }
            return
        case "allowEgressCountry":
            guard let approval = try? JSONDecoder().decode(EgressCountryApproval.self, from: Data(argument.utf8)) else {
                reply(id, "0")
                return
            }
            client.allowEgressCountry(approval) { [weak self] ok in self?.reply(id, ok ? "1" : "0") }
            return
        case "recheckEgressRule":
            guard let group = UInt32(argument) else { reply(id, "0"); return }
            client.recheckEgressRule(group) { [weak self] ok in self?.reply(id, ok ? "1" : "0") }
            return
        case "updateAllowNetworks":
            let networks = argument.split(separator: "\n").map(String.init)
            client.updateAllowNetworks(networks) { [weak self] ok in self?.reply(id, ok.map { $0 ? "1" : "0" }) }
            return
        default: break
        }
        reply(id, "1")
    }

    // MARK: - Settings process side

    /// Mirrors the App's state into this process's HelperClient, and ends
    /// this process when the App goes.
    /// `onReady` runs once the App's state is in (or after 1.5 s without
    /// it): the window must not open on the defaults — a page reading
    /// "disconnected" took our own tunnel and DNS forwarder for another
    /// VPN's (user screenshot, 2026-11-06).
    func startSettingsSide(onReady: @escaping () -> Void) {
        guard AppIdentity.hasAppParent() else { exit(77) }
        var ready = false
        let fire = {
            guard !ready else { return }
            ready = true
            onReady()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { fire() }
        transport = SettingsTransport(input: STDIN_FILENO, output: STDOUT_FILENO, receive: { [weak self] info in
            switch info["type"] {
            case "state":
                guard let json = info["json"] else { return }
                HelperClient.shared.applyRemoteSnapshot(json)
                fire()
            case "proxyHealth":
                if let json = info["json"], let snapshot = try? JSONDecoder().decode(ProxyHealth.Snapshot.self, from: Data(json.utf8)) {
                    ProxyHealth.shared.apply(snapshot)
                }
            case "preferencesChanged":
                ActionDispatcher.notifyPreferencesChanged()
            case "reply":
                guard let id = info["id"], let done = self?.pendingReplies.removeValue(forKey: id) else { return }
                done(info["result"])
            case "show":
                let tab = info["tab"] ?? ""
                SettingsWindow.shared.show(tab: tab.isEmpty ? nil : tab, egressRule: info["egressRule"].flatMap(UInt32.init))
            default: break
            }
        }, ended: { exit(0) })
        transport?.send(["type": "request"])
    }

    /// Forwards one action to the App; `done` gets its answer (nil after 3 s).
    func send(_ name: String, _ argument: String = "", extras: [String: String] = [:],
              timeout: TimeInterval = 3, done: ((String?) -> Void)? = nil) {
        var info = extras
        info["type"] = "action"
        info["name"] = name
        info["arg"] = argument
        if let done {
            let id = UUID().uuidString
            info["id"] = id
            pendingReplies[id] = done
            DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { [weak self] in
                self?.pendingReplies.removeValue(forKey: id)?(nil)
            }
        }
        transport?.send(info)
    }
}
