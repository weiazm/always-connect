import AppKit
import Foundation
import Network

/// App-side client for the privileged Helper (DESIGN.md §16.9).
///
/// The panel's state source is Helper-reported state over XPC, never
/// NEVPNStatus. Credentials come from the Keychain and are sent over
/// XPC once per connect; the Helper holds them in memory only.
///
/// Connection lifecycle: the App attaches at launch and on every panel
/// open (getStatus), so a session the Helper kept running while the
/// App was away shows up immediately. helperAvailable is true only
/// once the Helper has actually answered or pushed, and drops to false
/// on interruption/invalidation (the panel's red "Helper 未运行" line).
/// When launchd restarts a crashed Helper (interruption) while the
/// session was active, the App re-sends the stored credentials ONCE
/// (DESIGN.md §20.9): the restarted daemon reloads the blocking pf set
/// but has no engine, so without this the user would sit blocked with
/// no reconnect. A Helper that is simply missing (invalidation) is
/// never retried, so it cannot spin a silent loop.
final class HelperClient: NSObject, ObservableObject, AlwaysConnectHelperClientProtocol {
    static let shared = HelperClient()

    enum State: Int {
        case disconnected = 0
        case connecting = 1
        case authenticating = 2
        case awaitingApproval = 3
        case connected = 4
        case reconnecting = 5
    }

    @Published private(set) var state: State = .disconnected
    @Published private(set) var detail: String = ""
    @Published private(set) var lastError: String?
    /// The own connection stopped itself after its self-check found no
    /// usable network (§26.11); shown on the panel until the next connect.
    @Published private(set) var autoStopNotice: String?
    @Published private(set) var gatewayTrustFailed = false
    @Published private(set) var rejectedLoginHeld = false
    private var relayIncident: UInt64 = 0
    private var revalidatedRelayPin: String?
    private var pendingRecovery: UInt64?
    private var awaitingCiscoStart = false
    var showsConnected: Bool { state == .connected && !gatewayTrustFailed }
    var certificateProtectionText: String {
        if !protectsDrops { return "断线保护已关闭。请联系 IT 管理员。" }
        if rejectedLoginHeld { return "网络已拦截。可点「恢复网络」回到直连。" }
        return "网络拦截尚未确认，其他应用仍可能走直连。请联系 IT 管理员。"
    }
    @Published private(set) var loginProtectionNotice: String?
    @Published private(set) var loginGatewayReadiness: LoginGatewayReadiness = .idle
    private let loginPreparation = LoginGatewayPreparation()
    private var loginPreparationRequest: UInt64 = 0
    private var loginPreparationForConnection: UInt64?
    private var loginPreparationTarget: GatewayAddress?
    private var loginPreparationProfileName: String?
    @Published private(set) var preparingEngine = false
    private var loginIntentActive = false
    private var pendingProtectedStart: UInt64?
    /// The background service did not answer the protected-login request
    /// in time (it had just started, e.g. after an update): tries again
    /// itself, twice, before saying so (§69.10).
    private var protectedLoginRetries = 0
    private var protectedLoginRetryPending = false
    static let protectedLoginRetryLimit = 2
    /// §69.18: a login that holds the network must reach the engine. Rust
    /// (LoginWatch) decides when it is stuck and when to start it again.
    private let loginWatch = OnDemandMachine("login_watch")
    /// The next protected login is a fresh start made by the watch.
    private var loginWatchRetrying = false
    /// What the stuck login's last failed step said, for the give-up line.
    private var loginStepFailure: String?
    private var endingApp = false
    private let connectionCheck = ConnectionCheck()
    @Published private(set) var helperAvailable = false
    /// When the current connection was established (nil when not connected).
    @Published private(set) var connectedSince: Date?
    /// Most recent completed drop, if any.
    @Published private(set) var lastDrop: DropRecord?
    @Published private(set) var dropHistory: [DropRecord] = []
    /// Terminal reason code from getSessionInfo (DESIGN.md §十九):
    /// 0 = none/ongoing, 1 = manual stop, 2 = credentials rejected,
    /// 3 = attempts exhausted, 4 = component missing, 5 = phone
    /// confirmation failed (§43). 0 also means "old Helper / unknown".
    @Published private(set) var terminalReasonCode = 0
    /// Retries in the current drop episode (0 when connected or
    /// never dropped). Drives the panel's "第 N 次重连" line.
    @Published private(set) var dropRetryCount = 0 {
        didSet { dropTracker.noteRetries(dropRetryCount) }
    }
    /// Disconnected but the local network is still held closed
    /// (DESIGN.md §20.9): credentials rejected mid-drop, or a Helper
    /// restart reloaded the blocking set. The switch stays on so the
    /// user can confirm the manual disconnect that restores it.
    @Published private(set) var networkHeld = false {
        didSet { updateHoldReminder() }
    }
    /// The restore did not get an answer from the background service
    /// in 5 s (DESIGN.md §25.5, F9): the panel then offers the forced
    /// restore behind the administrator password.
    @Published private(set) var helperUnresponsive = false
    /// Kill switch not in force (Cisco engine): shown in red on the
    /// panel. Nil when pf is applied or nothing needs it.
    @Published private(set) var pfWarning: String?
    /// Old connections the pre-login cleanup could not clear; login went
    /// ahead under the strict block (§94.2). Reported by the service.
    @Published private(set) var oldStateNotice: String?
    @Published private(set) var egressLine: String?
    @Published private(set) var egressLevel: EgressProtection.Level = .unknown
    @Published private(set) var egressNotices: [EgressProtection.BlockedGroupNotice] = []
    @Published private(set) var egressRecheckRule: UInt32?
    private var egressTimer: Timer?
    private var egressPollPending = false
    private var egressCheckSeen: Date?
    private var egressNotifications = EgressNoticeLedger()
    private var egressSession = UUID()
    private var egressActiveRules = Set<UInt32>()
    private var egressSavePending = false

    /// Drop episodes → DropRecords (DESIGN.md §21.22).
    private var dropTracker = DropEpisodeTracker()
    /// The record a just-ended episode produced, waiting for the
    /// engine's terminal reason (it arrives after "disconnected"), and
    /// that episode's own retries (a sleep record sums several).
    private var recordAwaitingTerminal: (id: DropRecord.ID, episodeRetries: Int)?
    private var sleepObservers: [NSObjectProtocol] = []

    /// Credentials are complete when a username is stored and the
    /// Keychain holds a password for it. The panel reads this on open
    /// (the popover view is rebuilt on every toggle).
    var hasCredentials: Bool {
        if let preview = Self.previewCredentials { return preview }
        guard let username = ProfileStore.loadUsername(), !username.isEmpty else {
            return false
        }
        return KeychainStore.exists(server: KeychainStore.accountKey, username: username)
            || KeychainStore.exists(server: ProfileStore.loadProfile().server, username: username)
    }

    /// The README picture: credentials "stored" without asking the keychain.
    static var previewCredentials: Bool?

    /// Localized details shared by the panel and the menu tooltip.
    var ownLoginProgressText: String? {
        guard !usesCisco, [.authenticating, .awaitingApproval, .reconnecting].contains(state) else { return nil }
        switch ApprovalPromptTracker.ownLoginSignal(detail) {
        case .gatewayReply: return "网关已回应，等待连接结果"
        case .configuring: return "隧道协商完成，正在配置 Cisco 网络"
        default: return nil
        }
    }

    /// Presentation only. Keep the actual engine state for protection, cancel
    /// and drop history while showing an acknowledged start or a new handshake.
    var panelConnectionState: State {
        if gatewayTrustFailed { return state }
        if ownLoginProgressText != nil { return .connecting }
        if state == .disconnected && (pendingProtectedStart != nil || protectedLoginRetryPending || preparingEngine) {
            return .connecting
        }
        return state
    }

    /// One-line status shared by the panel, Credentials and Diagnostics.
    var stateLine: String {
        if gatewayTrustFailed { return StatusLook.certificateHeadline }
        if let progress = ownLoginProgressText { return progress }
        if state == .disconnected && panelConnectionState == .connecting { return loginProtectionNotice ?? "正在准备 Cisco 连接" }
        switch state {
        case .disconnected:
            if onDemandPaused && !networkHeld { return "已断开 · 按需连接（规则：\(onDemandRuleName ?? "未命名")）" }
            return networkHeld ? "未连接，网络仍处暂停（断开即恢复直连）" : "未连接（直连网络）"
        case .connecting: return "连接中…"
        case .authenticating:
            // The own connection's login waits on the phone silently
            // (no approval line from openconnect yet, §二十三).
            return usesCisco ? "认证中…" : "登录中…（手机收到批准请求时请点批准）"
        case .awaitingApproval: return "等你在手机上确认登录"
        case .connected: return "已连接 · \(ProfileStore.loadProfile().server)"
        case .reconnecting:
            if detail == "等待网络恢复" { return detail }
            let progress = dropRetryCount > 0 ? "连接重试 \(dropRetryCount) 轮" : "正在重连"
            if !protectsDrops {
                return "断线保护已关，流量走本地网络 · " + progress
            }
            return "网络已拦截 · " + progress
        }
    }

    @Published private(set) var onDemandPaused = false
    @Published private(set) var onDemandRuleName: String?
    private let networkFacts = NetworkFacts()
    private let onDemand = OnDemandController()
    private var onDemandProbe: OnDemandNetworkProbe?
    private let onDemandDisconnect = OnDemandDisconnect()
    private let protection = OnDemandProtection()
    private var onDemandDebounce: DispatchWorkItem?
    private var onDemandPathReady = false
    private var pendingOnDemandFacts: (Bool, (OnDemandFacts) -> Void)?

    private func setupOnDemand() {
        onDemand.active = { [weak self] in self?.switchIsOn == true }
        onDemand.autoConnect = { ProfileStore.loadProfile().autoConnectOnLaunch }
        onDemand.collect = { [weak self] ssid, done in
            guard let self else { return }
            if self.onDemandPathReady {
                done(self.networkFacts.collect(path: self.pathMonitor.currentPath, needsSSID: ssid))
            } else {
                self.pendingOnDemandFacts = (ssid, done)
            }
        }
        onDemand.probe = { [weak self] probe, facts, done in
            let task = OnDemandNetworkProbe()
            self?.onDemandProbe = task
            task.run(probe, interface: self?.networkFacts.interface, servers: facts.servers) { result in
                if self?.onDemandProbe === task { self?.onDemandProbe = nil }
                done(result)
                _ = task  // retain until the bounded operation completes
            }
        }
        onDemand.cancelProbe = { [weak self] in
            self?.onDemandDebounce?.cancel()
            self?.onDemandProbe?.cancel()
            self?.onDemandProbe = nil
        }
        setupOnDemandDisconnection()
        onDemand.disconnect = { [weak self] in
            self?.awaitingRestartRecovery = false
            self?.protection.invalidate(.onDemandStop)
            self?.onDemandDisconnect.begin()
        }
        onDemand.holdLaunch()
        onDemand.waiting = { [weak self] in self?.onDemandDisconnect.waiting == true }
        onDemand.connect = { [weak self] in _ = self?.startStoredConnection() }
        onDemand.connectAtLaunch = { [weak self] in _ = self?.startStoredConnection(allowLookup: true) }
        onDemand.stopUser = { [weak self] in self?.disconnect() }
        onDemand.recheck = { [weak self] in self?.onDemandDisconnect.recheck() }
        onDemand.debounce = { [weak self] delay, done in
            let work = DispatchWorkItem(block: done)
            self?.onDemandDebounce = work
            DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
        }
        onDemand.refreshService = { [weak self] in
            self?.awaitingRestartRecovery = false
            self?.markHelperReachable()
            self?.onDemandDisconnect.recover()
            self?.refreshStatus()
        }
        onDemand.changed = { [weak self] in
            guard let self else { return }
            self.onDemandPaused = self.onDemand.state.paused
            self.onDemandRuleName = self.onDemand.ruleName
        }
        networkFacts.networkChanged = { [weak self] in self?.scheduleOnDemandEvaluation() }
        onDemandSettingsChanged()
    }

    /// These callbacks are also exercised by the source-wiring fault harness.
    private func setupOnDemandDisconnection() {
        onDemandDisconnect.stop = { [weak self] token, localStopped, replied in
            guard let self else { return }
            self.disconnect(
                completion: replied,
                onLocalStopped: localStopped,
                isCurrent: { [weak self] in self?.onDemandDisconnect.isCurrent(token) == true })
        }
        onDemandDisconnect.usesCisco = { [weak self] in self?.usesCisco == true }
        onDemandDisconnect.verifyIdle = { [weak self] timeout, done in self?.verifyOnDemandIdle(timeout: timeout, done) }
        onDemandDisconnect.needsAttention = { [weak self] in self?.helperUnresponsive = true }
        onDemandDisconnect.restartRecovery = { [weak self] active in
            self?.scheduleRestartRecovery(wasActive: active)
        }
        onDemandDisconnect.settled = { [weak self] in
            self?.helperUnresponsive = false
            self?.onDemand.disconnectSettled()
        }
    }

    /// Report raw observations. Rust checks the generation, deadline and idle conditions.
    /// Both RPCs use one proxy, fencing the preceding disconnect on the service queue.
    private func verifyOnDemandIdle(timeout: TimeInterval, _ done: @escaping (Int, Bool, String?) -> Void) {
        ensureConnection { proxy in
            proxy.getStatus { code, _ in
                proxy.getNetworkHeld { held in
                    DispatchQueue.main.async {
                        // Keep all reducer calls and App state reads on the main queue.
                        // Only the bounded CLI I/O itself runs on the utility queue.
                        if self.usesCisco {
                            DispatchQueue.global(qos: .utility).async {
                                let result = CiscoEngine.run(["state"], timeout: timeout)
                                let state = result.status == 0 ? CiscoEngine.parseState(result.output) : "Unknown"
                                DispatchQueue.main.async { done(code, held, state) }
                            }
                        } else {
                            done(code, held, nil)
                        }
                    }
                }
            }
        }
    }

    func onDemandSettingsChanged() {
        if AppRole.isSettings {
            SettingsLink.shared.send("onDemandChanged")
            return
        }
        onDemandDebounce?.cancel()
        pendingOnDemandFacts = nil
        let settings = ProfileStore.loadAppSettings()
        networkFacts.watch(enabled: settings.onDemandEnabled == true)
        onDemand.configure(enabled: settings.onDemandEnabled == true, rules: settings.onDemandRules ?? [])
        onDemandDisconnect.recheck()
    }

    private func scheduleOnDemandEvaluation() {
        onDemand.networkWillChange()
    }

    /// The password, read from the Keychain at most once per account per
    /// App run (DESIGN.md §21.12): every read by a rebuilt, ad-hoc
    /// signed App can raise the keychain password prompt, and a drop's
    /// re-login retries would otherwise prompt again and again. Memory
    /// only; dropped when the account is edited.
    private let passwordLock = NSLock()
    private var cachedPassword: (key: String, value: String)?

    func storedPassword(server: String, username: String) -> String? {
        let key = "\(username)@\(server)"
        passwordLock.lock()
        defer { passwordLock.unlock() }
        if let cached = cachedPassword, cached.key == key { return cached.value }
        return ControlPrompt.during("keychain") {
            if let password = KeychainStore.read(server: KeychainStore.accountKey, username: username) {
                cachedPassword = (key, password)
                return password
            }
            // Saved per server by an older build: move it to the account.
            guard let password = KeychainStore.read(server: server, username: username, moveToVault: false) else { return nil }
            _ = KeychainStore.save(server: KeychainStore.accountKey, username: username, password: password)
            cachedPassword = (key, password)
            return password
        }
    }

    /// Panel / Settings server switch (DESIGN.md §21.13): select it, and
    /// when a session is up or being set up, move it to the new server.
    func switchServer(to target: String) {
        var profile = ProfileStore.loadProfile()
        guard profile.server != target else { return }
        profile.server = target
        ProfileStore.saveProfile(profile)
        protection.invalidate(.serverChanged)
        resetGatewayPreparation()
        if !loginIntentActive { prepareGatewayWhileDirect() }
        if pendingProtectedStart != nil && loginIntentActive && state == .disconnected {
            pendingProtectedStart = nil
            loginProtectionNotice = "服务器已切换，本次登录已取消。请先恢复直连。"
            return
        }
        guard state != .disconnected || networkHeld else { return }
        if let cisco {
            cisco.disconnect { [weak self] in
                _ = self?.connectWithStoredCredentials()
            }
        } else {
            disconnect()
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                _ = self?.connectWithStoredCredentials()
            }
        }
    }

    func credentialsChanged() {
        if AppRole.isSettings { SettingsLink.shared.send("credentialsChanged"); return }
        passwordLock.lock()
        cachedPassword = nil
        passwordLock.unlock()
    }

    /// The tunnel engine (DESIGN.md §二十一, §二十三): Cisco Secure
    /// Client via its CLI when it is installed, unless the user chose
    /// the own connection; else the Helper's own openconnect engine,
    /// through the App's certificate relay when a client certificate is
    /// in use. With Cisco, the Helper only runs the pf kill switch and
    /// its own engine state is ignored.
    private let ciscoEngine: CiscoEngine? = CiscoEngine.isAvailable ? CiscoEngine() : nil
    @Published private(set) var ownConnection = ProfileStore.loadAppSettings().usesOwnConnection
    var cisco: CiscoEngine? { ownConnection ? nil : ciscoEngine }
    var usesCisco: Bool { cisco != nil }
    var ciscoInstalled: Bool { ciscoEngine != nil }

    /// Own connection's certificate relay (§二十三): from connect until
    /// the next connect, a disconnect or quit (idle after a rejected
    /// login, it only ever accepts the Helper's certificate). Not
    /// stopped on a pushed "disconnected": a late push from the previous
    /// session could kill the relay a reconnect just started.
    /// relayGeneration makes a relay still being prepared when the user
    /// disconnects give up.
    private var relay: CertificateRelay?
    private var relayGeneration = 0

    private override init() {
        super.init()
        dropHistory = ProfileStore.loadDropHistory()
        lastDrop = dropHistory.last
        // The settings process only mirrors the App (§32.15): no network
        // watch, no engine, nothing that acts.
        if AppRole.isSettings { return }
        ProfileStore.migrateSplitList()
        watchLocalNetwork()
        setupOnDemand()
        watchSleep()
        guard let cisco = ciscoEngine else { return }
        cisco.credentialsProvider = { [weak self] in
            let profile = ProfileStore.loadProfile()
            guard let username = ProfileStore.loadUsername(), !username.isEmpty,
                  let password = self?.storedPassword(server: profile.server, username: username)
            else { return nil }
            return CiscoEngine.Credentials(
                entry: profile.server, username: username, password: password)
        }
        // A Cisco engine still winding down after the switch to the own
        // connection must not speak for the session any more.
        cisco.onStatus = { [weak self] state, detail, rejected in
            guard let self, self.usesCisco else { return }
            self.updateCiscoTrust(rejected: rejected, state: state)
            if state == .reconnecting {
                self.dropRetryCount = cisco.episodeRetries
            }
            self.applyState(stateCode: state.rawValue, detail: detail)
        }
        cisco.onTerminal = { [weak self] reason in
            guard self?.usesCisco == true else { return }
            self?.terminalReasonCode = reason
            self?.applyTerminalToDrop(reason)
            Notifier.shared.notifyTerminal(reasonCode: reason)
        }
        cisco.onProtectionRequest = { [weak self] mode, tun, gateways, completion in
            guard let self, self.usesCisco else { completion(false); return }
            self.setKillSwitch(mode, tunnelIf: tun, gatewayIps: gateways, completion: completion)
        }
    }

    /// The Helper answered or pushed: it is up and talking.
    private func markHelperReachable() {
        helperAvailable = true
        lastError = nil
        helperUnresponsive = false
    }

    /// Cisco engine → Helper pf (DESIGN.md §二十一). A missing or old
    /// Helper means no kill switch: say so on the panel, never hide it.
    private func setKillSwitch(_ mode: Int, tunnelIf: String, gatewayIps: [String],
                               completion: @escaping (Bool) -> Void = { _ in }) {
        guard let ticket = protection.request(mode) else { completion(false); return }
        rejectedLoginHeld = false
        var finished = false
        func finish(_ ok: Bool) {
            guard !finished else { return }
            finished = true
            completion(ok)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            guard !finished else { return }
            if self.protection.isCurrent(ticket) { self.pfWarning = "后台服务未响应，拦截尚未确认" }
            finish(false)
        }
        ensureConnection { proxy in
            let matches = HelperInstaller.installedHelperMatchesBundle
            let apply = {
                guard !finished, self.protection.claim(ticket) else { finish(false); return }
                let enabled = ProfileStore.loadAppSettings().isDropProtectionOn
                let requested = enabled && self.onDemand.permitsConnection() && self.usesCisco ? mode : 0
                proxy.setKillSwitch(requested, tunnelIf: tunnelIf, gatewayIps: gatewayIps) { ok, message in
                    DispatchQueue.main.async {
                        guard !finished, self.protection.isCurrent(ticket) else { finish(false); return }
                        self.markHelperReachable()
                        self.pfWarning = ok || !self.usesCisco ? nil : message
                        self.rejectedLoginHeld = ok && matches && enabled && requested == 2 && self.usesCisco
                        // A legacy session can retain its previous kill switch. A new
                        // protected login requires a matching service and verified rule set.
                        finish(ok && (!enabled || (matches && requested == mode)))
                    }
                }
            }
            if matches { apply() }
            else { proxy.getStatus { _, _ in DispatchQueue.main.async(execute: apply) } }
        }
    }

    private var connection: NSXPCConnection?

    /// The panel switch is "on" for every state except a confirmed
    /// manual disconnect. AwaitingApproval keeps the switch on: the
    /// user is mid-flow, not disconnected.
    var switchIsOn: Bool {
        state != .disconnected || preparingEngine || networkHeld || loginProtectionNotice != nil || gatewayTrustFailed
    }

    /// A protected login that stopped before connecting (its notice says
    /// why) with the network not held: nothing is on, so the panel's VPN
    /// switch shows off and turning it on tries again (user 2026-11-25:
    /// "没连上开关为什么是打开的").
    var loginStopped: Bool {
        state == .disconnected && !preparingEngine && !networkHeld && !gatewayTrustFailed && pendingProtectedStart == nil && !protectedLoginRetryPending
            && loginProtectionNotice != nil && loginProtectionNotice != ProtectedLoginNotice.preparingGateway
    }

    /// §69.18: one event for the login watch, and what its decisions do.
    private func watchLogin(_ kind: String, _ extra: [String: Any] = [:]) {
        guard !AppRole.isSettings else { return }
        // A fresh start that never got its hold must not mark the user's next login as one.
        if kind == "started" || kind == "stopped" { loginWatchRetrying = false }
        var event = extra
        event["kind"] = kind
        loginWatch.send(event) { [weak self] action in
            guard let self else { return }
            switch action["kind"] as? String {
            case "arm":
                let token = action["token"] ?? 0
                let seconds = action["seconds"] as? Double ?? 15
                DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [weak self] in
                    guard let self else { return }
                    self.watchLogin("due", ["token": token, "waiting": self.loginAwaitsEngine])
                }
            case "retry":
                RelayLog.write("login: the engine did not start, starting the login again (\(action["attempt"] ?? 1))")
                // The hold stays: a fresh start, never a direct-network gap.
                loginWatchRetrying = true
                pendingProtectedStart = nil
                _ = startStoredConnection()
            case "give_up":
                RelayLog.write("login: the engine did not start after fresh starts, stopped")
                loginWatchRetrying = false
                loginProtectionNotice = "没能开始登录" + (loginStepFailure.map { "：" + $0 } ?? "：后台服务没有启动 Cisco")
                    + "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」，或关掉开关再打开重试"
            default: break
            }
        }
    }

    /// A login with the network closed for it, still waiting for the engine.
    private var loginAwaitsEngine: Bool {
        state == .disconnected && loginIntentActive && networkHeld && pendingProtectedStart == nil
            && !endingApp && !resettingNetwork && !gatewayTrustFailed && !usesCisco
    }

    private func loginStepFailed(_ reason: String) {
        preparingEngine = false
        loginStepFailure = reason
        RelayLog.write("login: step failed: " + reason)
        watchLogin("failed")
    }

    private func connect(server: String, group: String, username: String, password: String, session: UInt64,
                         onAccepted: (() -> Void)? = nil, onRefused: (() -> Void)? = nil) {
        guard onDemand.permitsConnection() else { return }
        guard protection.isSessionCurrent(session) else { return }
        autoStopNotice = nil
        ensureConnection { proxy in
            guard self.protection.isSessionCurrent(session), self.onDemand.permitsConnection() else { return }
            proxy.connect(
                server: server, group: group, username: username, password: password
            ) { [weak self] accepted in
                DispatchQueue.main.async {
                    guard self?.protection.isSessionCurrent(session) == true else { return }
                    if !accepted {
                        self?.lastError = "Helper 未接受连接请求"
                        onRefused?()
                    } else {
                        onAccepted?()
                    }
                }
            }
        }
    }

    /// A drop pauses the network when 断线保护 is on (DESIGN.md §26.19).
    /// An own connection run by a background service that cannot take
    /// the setting (older version) still pauses: say so, never claim
    /// the local network.
    var protectsDrops: Bool {
        ProfileStore.loadAppSettings().isDropProtectionOn
            || (!usesCisco && helperIgnoresDropSetting)
    }

    /// The background service did not take setDropProtection (older
    /// version, or no answer in 3 s): its own connection keeps the
    /// always-on protection.
    private var helperIgnoresDropSetting = false

    /// 断线保护 for the own connection (DESIGN.md §26.19): sent before
    /// every own connection and on every change. Only to a service
    /// with this App's code: an unknown method drops the whole XPC
    /// connection (§26.14).
    func pushDropProtection(completion: (() -> Void)? = nil) {
        let on = ProfileStore.loadAppSettings().isDropProtectionOn
        guard !HelperInstaller.installedHelperOutdated else {
            helperIgnoresDropSetting = !on
            completion?()
            return
        }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished {
                    finished = true
                    self.helperIgnoresDropSetting = !on
                    completion?()
                }
            }
            proxy.setDropProtection(on) { _ in
                DispatchQueue.main.async {
                    guard !finished else { return }
                    finished = true
                    self.helperIgnoresDropSetting = false
                    completion?()
                }
            }
        }
    }

    /// Network paused by us right now (a drop being retried, or held
    /// after the session ended): remind every 10 minutes, with the
    /// restore action, until it is not (§25.5).
    private var holdReminder: Timer?

    /// The switch changed: the reminder and the status line follow it.
    private func refreshAfterDropSetting() {
        updateHoldReminder()
        objectWillChange.send()
    }

    private func updateHoldReminder() {
        let paused = (state == .reconnecting && protectsDrops) || (state == .disconnected && networkHeld)
        if !paused {
            holdReminder?.invalidate()
            holdReminder = nil
        } else if holdReminder == nil {
            holdReminder = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { _ in
                Notifier.shared.remindHeld()
            }
        }
    }

    /// The restore must visibly do something: no answer from the
    /// background service in 5 s offers the forced restore (F9).
    private func watchRestore(
        managed: Bool = false,
        isCurrent: @escaping () -> Bool = { true },
        _ send: (@escaping () -> Void) -> Void
    ) {
        var answered = false
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            if !managed && !answered && isCurrent() { self?.helperUnresponsive = true }
        }
        send {
            DispatchQueue.main.async {
                answered = true
                if !managed && isCurrent() { self.helperUnresponsive = false }
            }
        }
    }

    /// Panel: the forced restore is about to restart the service. Its
    /// restart must not read as "the service died under a session, so
    /// connect again" — that turned the VPN back on right after the
    /// user asked for the network back (§30.4).
    func prepareForForcedRestore() {
        watchLogin("stopped")
        protection.invalidate(.forcedRestore)
        dropTracker.noteUserStop()
        resettingNetwork = true
        onDemand.cancelResume()
        onDemandDisconnect.suspend()
    }

    /// Panel: the forced restore was cancelled or failed.
    func forcedRestoreAbandoned() {
        resettingNetwork = false
        protection.restoreAbandoned(managing: cisco?.isManaging == true, usesCisco: usesCisco) { [weak self] in
            self?.cisco?.rearm()
        }
        onDemandDisconnect.recover()
    }

    /// Panel: the forced restore went through (or the service is back).
    func forcedRestoreDone() {
        resetGatewayPreparation()
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        preparingEngine = false
        loginIntentActive = false
        loginProtectionNotice = nil
        helperUnresponsive = false
        resettingNetwork = false
        awaitingRestartRecovery = false
        onDemandDisconnect.recover()
        refreshStatus()
    }

    func disconnectByUser() {
        protectedLoginRetries = 0
        protectedLoginRetryPending = false
        protection.invalidate(.manualStop)
        onDemand.userStop()
    }

    func disconnect(
        completion: (() -> Void)? = nil,
        onLocalStopped: (() -> Void)? = nil,
        isCurrent: @escaping () -> Bool = { true }
    ) {
        watchLogin("stopped")
        pendingProtectedStart = nil
        preparingEngine = false
        loginIntentActive = false
        resetGatewayPreparation()
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        loginProtectionNotice = nil
        let protectionSession = protection.invalidate(.disconnect)
        dropTracker.noteUserStop()
        if let cisco {
            // Network first: "断开 VPN，恢复直连网络" must restore the
            // direct network at once, not after Cisco has wound down a
            // login that may still be trying (DESIGN.md §21.10).
            pfWarning = nil
            oldStateNotice = nil
            watchRestore(managed: onLocalStopped != nil, isCurrent: isCurrent) { answered in
                ensureConnection { proxy in
                    proxy.disconnect {
                        answered()
                        DispatchQueue.main.async { self.refreshHeld() }
                    }
                }
            }
            cisco.disconnect { [weak self] in
                guard let self, isCurrent() else { return }
                // A superseding start/mode change owns protection now. Still report
                // local stop completion so the separate disconnect reducer can settle.
                guard self.protection.isSessionCurrent(protectionSession) else {
                    onLocalStopped?()
                    completion?()
                    return
                }
                // Unload again in case the engine re-armed in between. But
                // if the user has meanwhile switched to the own connection
                // (按网站分流 on), a full disconnect would stop the session
                // that just started (2026-11-06, user report): only the
                // Cisco kill switch goes then.
                self.ensureConnection { proxy in
                    if self.usesCisco {
                        proxy.disconnect {
                            DispatchQueue.main.async {
                                guard isCurrent() else { return }
                                self.refreshHeld()
                                completion?()
                            }
                        }
                    } else {
                        proxy.setKillSwitch(0, tunnelIf: "", gatewayIps: []) { _, _ in
                            DispatchQueue.main.async { completion?() }
                        }
                    }
                    onLocalStopped?()
                }
            }
            return
        }
        let relay = takeRelay()
        if onLocalStopped != nil { retire(relay) }
        watchRestore(managed: onLocalStopped != nil, isCurrent: isCurrent) { answered in
            ensureConnection { proxy in
                proxy.disconnect { [weak self] in
                    answered()
                    // An engine-less restore (held network, no session)
                    // pushes nothing; re-read state and the held flag.
                    DispatchQueue.main.async {
                        guard isCurrent() else { return }
                        if onLocalStopped == nil { self?.retire(relay) }
                        self?.refreshStatus()
                        completion?()
                    }
                }
            }
        }
        onLocalStopped?()
    }

    /// Own connection only (§26.11): connected but nothing gets through
    /// for 30 s within the first two minutes -> VPN off, direct network
    /// back, and the panel and a notification say so. The user is never
    /// left to rescue the network by hand.
    private func startConnectionCheck() {
        guard ProfileStore.loadAppSettings().egressProtection?.isActive != true else { return }
        connectionCheck.start { [weak self] in
            guard let self, self.state == .connected, !self.usesCisco,
                  !self.gatewayTrustFailed,
                  ProfileStore.loadAppSettings().egressProtection?.isActive != true else { return }
            self.autoStopNotice = "自建连接连上后 30 秒都上不了网，已自动断开并恢复直连。"
                + "可以先在设置里改用「经 Cisco」连接。"
            self.disconnect()
            Notifier.shared.notifyOwnConnectionUnusable()
        }
    }

    /// openconnect logs the session out on its way down, through the
    /// relay: keep a detached relay a few seconds longer (§23.7). A new
    /// connect stops it at once (same 127.0.0.1 port).
    private var retiringRelay: CertificateRelay?

    private func retire(_ relay: CertificateRelay?) {
        guard let relay else { return }
        retiringRelay?.stop()
        retiringRelay = relay
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self] in
            guard let self, self.retiringRelay === relay else { return }
            relay.stop()
            self.retiringRelay = nil
        }
    }

    /// Detaches the current relay (and cancels one being prepared); the
    /// caller stops it once the Helper has let go of the tunnel.
    private func takeRelay(clearTrustNotice: Bool = true) -> CertificateRelay? {
        relayGeneration += 1
        relayIncident = 0
        revalidatedRelayPin = nil
        pendingRecovery = nil
        if clearTrustNotice { gatewayTrustFailed = false }
        rejectedLoginHeld = false
        let current = relay
        relay = nil
        return current
    }

    /// Switch between Cisco and the own connection. The session, if
    /// any, is disconnected with the engine that runs it.
    func setConnectionMode(own: Bool) {
        guard own != ownConnection else { return }
        if switchIsOn { disconnect() }
        protection.invalidate(.modeChanged)
        resetGatewayPreparation()
        var settings = ProfileStore.loadAppSettings()
        settings.connectionMode = own ? "own" : "cisco"
        ProfileStore.saveAppSettings(settings)
        ownConnection = own
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        pfWarning = nil
        oldStateNotice = nil
        splitActivity = nil
        prepareGatewayWhileDirect()
        syncProxyOnly()
    }

    /// 按网站分流 (DESIGN.md §26.12): one switch for the user; on = the
    /// own connection with the site list, off = Cisco. With a session
    /// up (or coming up) it disconnects, switches once the old engine
    /// has let go, and connects again with the new one.
    func setSplit(on: Bool, completion: ((Bool) -> Void)? = nil) {
        if AppRole.isSettings { SettingsLink.shared.send("setSplit", on ? "1" : "0"); return }
        guard on != ownConnection else { completion?(true); return }
        guard switchIsOn else { setConnectionMode(own: on); completion?(true); return }
        splitSwitchPending = true
        disconnect()
        waitForIdleThenSwitch(on: on, tries: 60, completion: completion)
    }

    /// Set while setSplit is reconnecting, for the panel.
    @Published private(set) var splitSwitchPending = false

    private func waitForIdleThenSwitch(on: Bool, tries: Int, completion: ((Bool) -> Void)?) {
        whenIdle(tries: tries) {
            self.setConnectionMode(own: on)
            self.splitSwitchPending = false
            if self.state == .disconnected { _ = self.connectWithStoredCredentials() }
            completion?(self.ownConnection == on)
        }
    }

    /// Runs `body` on main once the session has wound down (disconnected,
    /// network not held), or after `tries` half-second checks anyway.
    private func whenIdle(tries: Int, _ body: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self else { return }
            if (self.state != .disconnected || self.networkHeld), tries > 0 {
                self.whenIdle(tries: tries - 1, body)
                return
            }
            body()
        }
    }

    /// Set while installHelper winds a session down, replaces the
    /// service and connects again, for the panel.
    @Published private(set) var helperUpdatePending = false

    /// Install or update the background service from any state
    /// (§26.14, user: "程序应该能兼容各种情况"). Replacing the service
    /// restarts it, which would take a running tunnel down uncleanly; so
    /// a session that is up is ended first, the service replaced, and
    /// the session connected again, whether or not the install went
    /// through (a cancelled password prompt must not leave the VPN off).
    func installHelper(waited: Bool = false, completion: @escaping (Result<Void, Error>) -> Void) {
        // A login waiting for the phone is let finish first: replacing
        // the service would throw that approval away (§26.17, the user
        // got two approval pushes). At most 2 minutes, once (§30.4).
        let loggingIn: Set<State> = [.connecting, .authenticating, .awaitingApproval]
        if !waited, !usesCisco, loggingIn.contains(state) {
            helperUpdateWaiting = true
            helperUpdatePending = true
            whenSettled(tries: 240) { self.installHelper(waited: true, completion: completion) }
            return
        }
        helperUpdateWaiting = false
        helperUpdatePending = true
        let wasActive = !usesCisco && state != .disconnected
        // No disconnect: that would log the session off. The old service
        // ends openconnect without logging off (SIGHUP), and the usual
        // recovery after a service restart (recoverAfterInterruption)
        // connects again with the saved cookie, no phone approval. A
        // Cisco session is not inside the service at all; it only gets
        // its drop protection re-sent.
        let prompt = HelperInstaller.installedHelperOutdated
            ? "AlwaysConnect 要更新后台服务（断线时封网用）。" : HelperInstaller.installPrompt
        HelperInstaller.install(prompt: prompt) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                self.helperUpdatePending = false
                if case .success = result, wasActive, !self.awaitingRestartRecovery {
                    // The interruption may not have reached this App (the
                    // replacement fell between two messages): the install
                    // itself starts the recovery (§30.4).
                    self.scheduleRestartRecovery(wasActive: true)
                } else if !self.awaitingRestartRecovery {
                    self.refreshStatus()
                }
                self.cisco?.rearm()
                completion(result)
            }
        }
    }

    /// Launch (§30.5): this App is newer than the background service it
    /// finds. The update goes first — one administrator password, then
    /// the connection — instead of a separate 更新 click later, and never
    /// under a live session. Cancelled: connect with the service as it
    /// is; the panel keeps offering 更新.
    func updateHelperAtLaunch(thenConnect connect: Bool) {
        guard HelperInstaller.installedHelperOutdated else {
            finishLaunchConnection(connect)
            return
        }
        // Only an idle service is replaced here: one that still runs a
        // session (this App was reopened under it) is left to the panel.
        ensureConnection { proxy in
            var finished = false
            let decide: (Int) -> Void = { [weak self] code in
                guard let self, !finished else { return }
                finished = true
                guard code <= State.disconnected.rawValue else {
                    self.finishLaunchConnection(connect)
                    return
                }
                self.helperUpdatePending = true
                HelperInstaller.install(prompt: HelperInstaller.updatePrompt) { [weak self] result in
                    DispatchQueue.main.async {
                        guard let self else { return }
                        self.helperUpdatePending = false
                        self.refreshStatus()
                        guard case .success = result else { self.finishLaunchConnection(connect); return }
                        // Connect only once the new service answers (§69.10).
                        self.waitUntilServiceAnswers(deadline: Date().addingTimeInterval(10)) { [weak self] _ in
                            self?.finishLaunchConnection(connect)
                        }
                    }
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { decide(-1) }
            proxy.getStatus { code, _ in DispatchQueue.main.async { decide(code) } }
        }
    }

    /// §69.11: hands the user's approval to the installed service, which
    /// updates itself. nil = no answer in 3 s (the caller falls back to the
    /// password path); false + reason = refused; true = started.
    func askServiceToUpdate(_ authorization: Data, completion: @escaping (Bool?, String) -> Void) {
        var pending = true
        func finish(_ started: Bool?, _ reason: String) {
            guard pending else { return }
            pending = false
            completion(started, reason)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(nil, "") }
        ensureConnection { proxy in
            proxy.updateService(authorization) { started, reason in
                DispatchQueue.main.async { finish(started, reason) }
            }
        }
    }

    /// After the service was replaced: true once the new one answers
    /// (getStatus), false at `deadline`. Logging in before it is ready
    /// left the first protected login unanswered (§69.10).
    /// `replacing`: the process of the service being replaced (§69.19).
    /// Its answers do not count: during a self-update the new binary is on
    /// disk a few seconds before the swap job ends the old service, and a
    /// login prepared in that gap was lost with it (the new service then
    /// refused the connect: 2026-11-26, twice).
    func waitUntilServiceAnswers(deadline: Date, replacing old: ServiceMark? = nil, completion: @escaping (Bool) -> Void) {
        var answered = false
        ensureConnection { proxy in
            proxy.getStatus { _, _ in
                DispatchQueue.main.async {
                    guard !answered else { return }
                    if let old, !self.serviceMark.replaced(old) { return }  // the old one: ask again
                    answered = true
                    completion(true)
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
            guard let self, !answered else { return }
            answered = true
            if Date() >= deadline { completion(false); return }
            self.waitUntilServiceAnswers(deadline: deadline, replacing: old, completion: completion)
        }
    }

    /// Which background service this App is talking to: the process it
    /// last heard from (0 before any answer) and how many times the
    /// connection to the service was lost.
    struct ServiceMark {
        var process: pid_t
        var losses: Int
        /// Another process answered, or the old one went away since.
        func replaced(_ old: ServiceMark) -> Bool {
            losses > old.losses || (process != 0 && old.process != 0 && process != old.process)
        }
    }
    private var serviceLosses = 0
    var serviceMark: ServiceMark { ServiceMark(process: connection?.processIdentifier ?? 0, losses: serviceLosses) }

    private func finishLaunchConnection(_ automatic: Bool) {
        onDemand.launchFinished(automatic)
        syncProxyOnly()
    }

    // MARK: - Proxies with Cisco off (DESIGN.md §69.20)

    /// The service runs the proxies by themselves (no connection owns them).
    @Published private(set) var proxyOnlyRunning = false
    @Published private var proxyOnlyError: String?
    private var proxyOnlyStatusVersion: UInt64 = 0

    /// A startup failure belongs to the standalone mode displayed now.
    var proxyOnlyStartupWarning: String? {
        guard let warning = proxyOnlyError, panelConnectionState == .disconnected, proxyOnlyWanted else { return nil }
        return warning
    }

    /// Proxies or exit protection on while no connection owns them (§69.20, §71).
    /// Cisco's own client decides while connected; the own connection takes
    /// over both proxies and exit protection while connected and hands back.
    var proxyOnlyWanted: Bool {
        guard !endingApp, !resettingNetwork else { return false }
        let settings = ProfileStore.loadAppSettings()
        let hasProxies = !settings.activeProxyRoutes.isEmpty
        let hasEgress = settings.isDropProtectionOn && settings.egressProtection?.isActive == true
        guard hasProxies || hasEgress else { return false }
        return !usesCisco || state == .disconnected
    }

    /// Exit protection is active now (either on the own connection or in
    /// proxy-only mode while Cisco is off, §71).
    var egressActiveNow: Bool {
        proxyOnlyRunning || (helperAvailable && !usesCisco && showsConnected && protectsDrops)
    }

    /// The rules, then whether the proxies run by themselves.
    func syncProxyOnly() { pushDirectDomains() }

    /// After the rules: XPC keeps the order. Only to a service built from
    /// this App (an unknown method drops the connection, §26.14).
    private func sendProxyOnly() {
        guard !AppRole.isSettings else { return }
        proxyOnlyStatusVersion &+= 1
        let version = proxyOnlyStatusVersion
        let settings = ProfileStore.loadAppSettings()
        guard HelperInstaller.installedHelperMatchesBundle else {
            proxyOnlyRunning = false
            proxyOnlyError = settings.activeProxyRoutes.isEmpty ? nil : "要先更新后台服务"
            updateEgressMonitoring()
            return
        }
        let on = proxyOnlyWanted
        let sendFlag: () -> Void = {
            guard self.proxyOnlyStatusVersion == version else { return }
            self.ensureConnection { proxy in
                var finished = false
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finished = true }
                proxy.setProxyOnly(on) { running, error in
                    DispatchQueue.main.async {
                        guard !finished, self.proxyOnlyStatusVersion == version else { return }
                        finished = true
                        self.proxyOnlyRunning = running
                        self.proxyOnlyError = on && !running && !error.isEmpty ? error : nil
                        self.updateEgressMonitoring()
                    }
                }
            }
        }
        if on, settings.isDropProtectionOn, let egress = settings.egressProtection, egress.isActive {
            sendEgress(egress) { _ in sendFlag() }
        } else {
            sendFlag()
        }
    }

    /// True while installHelper waits for a login to finish.
    @Published private(set) var helperUpdateWaiting = false

    private func whenSettled(tries: Int, _ body: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self else { return }
            let loggingIn: Set<State> = [.connecting, .authenticating, .awaitingApproval]
            if loggingIn.contains(self.state), tries > 0 {
                self.whenSettled(tries: tries - 1, body)
                return
            }
            body()
        }
    }

    /// Hysteria2 pre-save / settings check (§七十): asks a matching background
    /// service to start an async probe and polls its ticket until done. Every
    /// XPC call carries a 3-second timeout and is sent only when
    /// `installedHelperMatchesBundle` holds.
    func probeHysteriaProxy(serverLine: String, rules: String, completion: @escaping (ProxyCheck) -> Void) {
        guard HelperInstaller.installedHelperMatchesBundle else {
            DispatchQueue.main.async {
                completion(ProxyCheck(level: .fail, text: "需要先安装或更新后台服务才能检测 Hysteria2 代理", at: Date()))
            }
            return
        }
        var done = false
        let finish: (ProxyCheck) -> Void = { check in
            DispatchQueue.main.async {
                guard !done else { return }
                done = true
                completion(check)
            }
        }
        ensureConnection { proxy in
            var started = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                guard !started else { return }
                started = true
                finish(ProxyCheck(level: .fail, text: "后台服务没有回应，请检查后台服务状态", at: Date()))
            }
            proxy.startProxyProbe(serverLine, rules: rules) { ticket, errorText in
                DispatchQueue.main.async {
                    guard !started else { return }
                    started = true
                    guard ticket != 0 else {
                        finish(ProxyCheck(level: .fail, text: errorText.isEmpty ? "无法启动检测" : errorText, at: Date()))
                        return
                    }
                    self.pollProxyProbe(ticket: ticket, deadline: Date().addingTimeInterval(18), finish: finish)
                }
            }
        }
    }

    private func pollProxyProbe(ticket: UInt64, deadline: Date, finish: @escaping (ProxyCheck) -> Void) {
        guard Date() < deadline else {
            finish(ProxyCheck(level: .fail, text: "代理检测超时", at: Date()))
            return
        }
        ensureConnection { proxy in
            var answered = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                guard !answered else { return }
                answered = true
                finish(ProxyCheck(level: .fail, text: "后台服务没有回应", at: Date()))
            }
            proxy.getProxyProbeResult(ticket) { ready, json in
                DispatchQueue.main.async {
                    guard !answered else { return }
                    answered = true
                    if !ready {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            self.pollProxyProbe(ticket: ticket, deadline: deadline, finish: finish)
                        }
                        return
                    }
                    finish(ProxyCheck.decode(json: json))
                }
            }
        }
    }

    /// What the split did in this session (§26.12), refreshed by the
    /// open panel: list entries looked up and addresses sent direct.
    @Published private(set) var splitActivity: (entries: [String], addresses: Int)?
    /// The service's running totals of proxied bytes and when they came
    /// (ProxyBytes JSON for the panel's 代理 speed, §69.17); nil without proxies.
    private(set) var proxyBytes: String?
    @Published private(set) var splitWarning: String?
    @Published private(set) var dnsNotice: String?
    @Published private(set) var routingChange: RoutingChange?

    struct RoutingChange: Decodable, Equatable {
        let at: UInt64
        let reasons: [String]
        let dnsFlushed: Bool
        let connectionsChecked: Bool
        let cut: Int
        let failed: Int
        let udpNotified: Int
        let programs: [String]
        let failedPrograms: [String]

        var isWarning: Bool { failed > 0 || !dnsFlushed || !connectionsChecked }

        var notice: String? {
            let age = Date().timeIntervalSince1970 - Double(at)
            guard (0..<60).contains(age) else { return nil }
            if !dnsFlushed { return "DNS 缓存刷新未确认，部分网站可能仍走旧线路" }
            if !connectionsChecked { return "未能核对旧连接，部分程序可能仍走旧线路" }
            if failed > 0 {
                let names = failedPrograms.isEmpty ? "相关程序" : failedPrograms.joined(separator: "、")
                return "有 \(failed) 条旧连接未断开，可重启\(names)"
            }
            if cut == 0 && udpNotified > 0 { return "已通知 \(udpNotified) 条 UDP 连接切换线路" }
            guard cut > 0 else { return nil }
            let names = programs.isEmpty ? "" : "（\(programs.joined(separator: "、"))）"
            return "已断开 \(cut) 条旧连接\(names)，程序可重连"
        }
    }

    private struct DNSHealth: Decodable {
        let route: String
        let proxyKey: String?
        let allFailing: Bool

        static func notice(_ rows: [Self]) -> String? {
            let failed = rows.filter(\.allFailing)
            guard let first = failed.first else { return nil }
            let name: String
            if first.route == "tunnel" {
                name = "自建连接"
            } else if first.route.hasPrefix("proxy:") {
                let proxy = ProfileStore.loadAppSettings().activeProxyRoutes.first {
                    $0.healthKey.uuidString.replacingOccurrences(of: "-", with: "").lowercased() == first.proxyKey
                }
                name = proxy.flatMap { $0.name.isEmpty ? nil : "分流代理「\($0.name)」" } ?? "分流代理"
            } else if first.route.hasPrefix("egress:"), let id = UInt32(first.route.dropFirst("egress:".count)) {
                let rule = ProfileStore.loadAppSettings().egressProtection?.groups.first { $0.id == id }
                name = rule.flatMap { $0.name.isEmpty ? nil : "出口保护「\($0.name)」" } ?? "出口保护"
            } else {
                return nil
            }
            let others = failed.count > 1 ? "等 \(failed.count) 条线路" : ""
            return "自定义 DNS 连不上（\(name)\(others)），这些网站可能打不开"
        }
    }

    /// A one-shot read on the menu-bar App's connection for diagnostics export.
    func fetchSplitStatusForDiagnostics(_ completion: @escaping (String?) -> Void) {
        if AppRole.isSettings { SettingsLink.shared.send("diagnosticsSplitStatus", done: completion); return }
        guard HelperInstaller.installedHelperMatchesBundle else { completion(nil); return }
        var finished = false
        let finish: (String?) -> Void = { result in
            guard !finished else { return }
            finished = true
            completion(result)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(nil) }
        ensureConnection { proxy in
            guard !finished else { return }
            proxy.getSplitStatus { text in DispatchQueue.main.async { finish(text) } }
        }
    }

    /// `then` runs on main once the answer is in (or did not come in 3 s):
    /// the panel's speed card reads right after it, with fresh proxied
    /// totals (§69.18).
    private var lastSplitRead = Date.distantPast

    private var canReadSplitActivity: Bool {
        (!usesCisco && state == .connected) || proxyOnlyRunning || (state == .disconnected && proxyOnlyWanted)
    }

    func refreshSplitActivity(then done: (() -> Void)? = nil) {
        guard canReadSplitActivity || (done != nil && helperAvailable && HelperInstaller.installedHelperMatchesBundle) else {
            routingChange = nil
            splitActivity = nil; proxyBytes = nil; splitWarning = nil; dnsNotice = nil; done?(); return
        }
        // A visible panel already reads this status for its speed card.
        // Settings has no completion to wait for and can reuse that read.
        if done == nil && Date().timeIntervalSince(lastSplitRead) < 1.5 { return }
        lastSplitRead = Date()
        // An older background service does not know this method, and a
        // call to an unknown method drops the whole XPC connection: polled
        // every 3 s, the panel flickered between 后台服务未运行 and 有新版本
        // (2026-11-05). Ask only a service built from this App.
        guard !HelperInstaller.installedHelperOutdated else {
            routingChange = nil
            splitActivity = nil; proxyBytes = nil; splitWarning = nil; dnsNotice = nil; done?(); return
        }
        let sessionStarted = connectedSince
        let standaloneVersion = proxyOnlyStatusVersion
        var answered = false
        let finish = { guard !answered else { return }; answered = true; done?() }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                defer { finish() }
                guard !finished, self.connectedSince == sessionStarted else { return }
                finished = true
                self.splitWarning = nil
                self.dnsNotice = nil
                self.routingChange = nil
            }
            if HelperInstaller.installedHelperMatchesBundle {
                proxy.getSplitStatus { text in
                    DispatchQueue.main.async {
                        defer { finish() }
                        guard !finished, self.connectedSince == sessionStarted else { return }
                        finished = true
                        struct Status: Decodable {
                            var splitHits: [String]?; var splitAddresses: Int?
                            var splitRunning: Bool?; var splitWarning: String?; var pfError: String?; var dnsNotice: String?
                            var oldStateNotice: String?
                            var dnsHealth: [DNSHealth]?
                            struct Reroute: Decodable { let last: RoutingChange? }
                            var reroute: Reroute?
                            var proxyHealth: [ProxyTraffic]?
                            struct Bytes: Codable { var direct: [UInt64]; var vpn: [UInt64]; var local: [UInt64] }
                            var proxyBytes: Bytes?
                            var proxyOnly: Bool?
                        }
                        let status = try? JSONDecoder().decode(Status.self, from: Data(text.utf8))
                        if self.oldStateNotice != status?.oldStateNotice { self.oldStateNotice = status?.oldStateNotice }
                        let change = status?.reroute?.last
                        let visibleChange = change?.notice == nil ? nil : change
                        if self.routingChange != visibleChange { self.routingChange = visibleChange }
                        guard self.canReadSplitActivity else {
                            self.splitActivity = nil
                            self.proxyBytes = nil
                            self.splitWarning = nil
                            self.dnsNotice = nil
                            return
                        }
                        if let rows = status?.proxyHealth, !rows.isEmpty {
                            ProxyHealth.shared.merge(rows, routes: ProfileStore.loadAppSettings().activeProxyRoutes)
                        }
                        if let status, status.splitRunning == true, let hits = status.splitHits, let addresses = status.splitAddresses {
                            self.splitActivity = (hits, addresses)
                        } else {
                            self.splitActivity = nil
                        }
                        if let running = status?.proxyOnly, self.state == .disconnected,
                           self.proxyOnlyWanted, self.proxyOnlyStatusVersion == standaloneVersion {
                            if running {
                                // A successful observation supersedes any earlier startup reply.
                                self.proxyOnlyStatusVersion &+= 1
                                self.proxyOnlyError = nil
                            }
                            if self.proxyOnlyRunning != running {
                                self.proxyOnlyRunning = running
                                self.updateEgressMonitoring()
                            }
                        }
                        self.proxyBytes = status?.proxyBytes.flatMap { bytes in
                            let reading: [String: Any] = ["at": Date().timeIntervalSince1970,
                                                          "direct": bytes.direct, "vpn": bytes.vpn, "local": bytes.local]
                            return (try? JSONSerialization.data(withJSONObject: reading)).map { String(decoding: $0, as: UTF8.self) }
                        }
                        let isCurrentMode = status?.proxyOnly == true
                            ? self.state == .disconnected && self.proxyOnlyWanted && self.proxyOnlyRunning
                            : self.state == .connected && !self.usesCisco
                        let dnsNotice = isCurrentMode ? (status?.dnsNotice ?? DNSHealth.notice(status?.dnsHealth ?? [])) : nil
                        if self.dnsNotice != dnsNotice { self.dnsNotice = dnsNotice }
                        self.splitWarning = status?.splitWarning
                        if let status { self.pfWarning = status.pfError }
                    }
                }
                return
            }
            proxy.getSplitActivity { entries, addresses, running in
                DispatchQueue.main.async {
                    defer { finish() }
                    guard !finished, self.connectedSince == sessionStarted, self.state == .connected, !self.usesCisco else { return }
                    finished = true
                    self.dnsNotice = nil
                    self.splitActivity = running ? (entries, addresses) : nil
                    self.splitWarning = nil
                }
            }
        }
    }

    /// The panel or the General page flipped drop protection: apply it
    /// to the live session at once. Cisco: re-send the current kill
    /// switch, which the setting now maps to the real mode or to off.
    /// Own connection: tell the background service (§26.19).
    func dropProtectionChanged() {
        if AppRole.isSettings { SettingsLink.shared.send("dropProtectionChanged"); return }
        resetGatewayPreparation()
        updateEgressMonitoring()
        if !ProfileStore.loadAppSettings().isDropProtectionOn {
            if pendingProtectedStart != nil { disconnect() }
            rejectedLoginHeld = false
            loginProtectionNotice = nil
            if state == .disconnected { loginIntentActive = false }
        } else if loginIntentActive || state != .disconnected {
            // A previously unprotected login cannot keep running on an unverified path.
            // Applying the common login barrier precedes either engine's next authentication.
            if usesCisco || state != .connected {
                _ = connectWithStoredCredentials()
                return
            }
        }
        if usesCisco {
            cisco?.rearm()
            if !ProfileStore.loadAppSettings().isDropProtectionOn {
                setKillSwitch(0, tunnelIf: "", gatewayIps: [])
            }
            prepareGatewayWhileDirect()
        } else {
            pushDropProtection { [weak self] in self?.refreshAfterDropSetting() }
        }
    }

    /// The panel's "恢复网络" (DESIGN.md §24.6): our own session ends
    /// first, and while the reset runs (it stops the background service)
    /// an interrupted connection is not taken as a reason to reconnect.
    private(set) var resettingNetwork = false

    func prepareForNetworkReset() {
        resettingNetwork = true
        // 恢复网络 turns off everything of ours, the proxies too (§69.20):
        // the switch shows it, the user turns them on again.
        // Exit protection pauses the same way (§94.3): it runs inside the
        // proxy-only session the reset ends, so leaving its switch on made
        // the panel say 保护中 while nothing enforced it.
        var stored = ProfileStore.loadAppSettings()
        let pauseProxies = !stored.activeProxyRoutes.isEmpty
        let pauseEgress = stored.egressProtection?.enabled == true
        if pauseProxies { stored.proxiesPaused = true }
        if pauseEgress { stored.egressProtection?.enabled = false }
        if pauseProxies || pauseEgress {
            ProfileStore.saveAppSettings(stored, updatingEgress: pauseEgress)
        }
        sendProxyOnly()
        resetGatewayPreparation()
        if loginIntentActive || switchIsOn || networkHeld { disconnect() }
    }

    func networkResetFinished() {
        resettingNetwork = false
        gatewayTrustFailed = false
        rejectedLoginHeld = false
        preparingEngine = false
        loginIntentActive = false
        loginProtectionNotice = nil
        refreshStatus()
        refreshHeld()
        // The reset restarted the service: tell it again what should run
        // (§94.3). Recovery after an interruption skips a reset in progress.
        pushDirectDomains()
    }

    /// Quit = VPN off and the plain direct network (DESIGN.md §21.5):
    /// release the network through the Helper FIRST and always — not
    /// only when the cached state says something is up: that cache can
    /// lag (disconnect then quit at once), and a hold left behind would
    /// end up with the gate's grace period instead (§25.4, F10). Then
    /// wind down what the App runs, and drop our XPC connection so the
    /// Helper, with nothing left to do, exits on its own.
    func shutdownForQuit(completion: @escaping () -> Void) {
        endingApp = true
        watchLogin("stopped")
        // Quit = nothing of ours keeps running, the proxies included (§69.20).
        sendProxyOnly()
        protection.invalidate(.manualStop)
        resetGatewayPreparation()
        if let record = dropTracker.finishForQuit() {
            appendDrop(record)
        }
        let finish = { [weak self] in
            self?.connection?.invalidate()
            self?.connection = nil
            completion()
        }
        pfWarning = nil
        oldStateNotice = nil
        if let cisco, cisco.isManaging {
            // A Cisco login still waiting for the phone can take its
            // time to wind down; the network is already direct.
            ensureConnection { proxy in proxy.disconnect {} }
            cisco.disconnect { [weak self] in
                guard let self else { finish(); return }
                self.ensureConnection { proxy in
                    proxy.disconnect { DispatchQueue.main.async { finish() } }
                }
            }
            return
        }
        let relay = takeRelay()
        ensureConnection { proxy in
            proxy.disconnect {
                DispatchQueue.main.async {
                    // openconnect logs out through the relay on its way
                    // down: keep it until the engine has stopped, at
                    // most 6 s (as on disconnect, §23.7; F16).
                    self.whenOwnEngineStopped(timeout: relay == nil ? 0 : 6) {
                        relay?.stop()
                        self.retiringRelay?.stop()
                        self.retiringRelay = nil
                        finish()
                    }
                }
            }
        }
    }

    /// Main thread. Calls `done` once the Helper reports the own
    /// engine's manual stop as finished (terminal reason 1: openconnect
    /// has exited, after logging out through the relay), or after
    /// `timeout`. The pushed "disconnected" state comes at the START of
    /// the stop, so it cannot be the signal.
    private func whenOwnEngineStopped(timeout: TimeInterval, _ done: @escaping () -> Void) {
        let deadline = Date().addingTimeInterval(timeout)
        func poll() {
            guard Date() < deadline else { done(); return }
            fetchSessionInfo { info in
                if let (reason, _) = info, reason == 1 {
                    done()
                } else {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { poll() }
                }
            }
        }
        poll()
    }

    /// Connect with the stored profile + username + Keychain password.
    /// Returns false when credentials are incomplete; the caller shows
    /// the panel's no-credential state in that case.
    @discardableResult
    func connectWithStoredCredentials(manual: Bool = false) -> Bool {
        if AppRole.isSettings {
            guard hasCredentials else { return false }
            SettingsLink.shared.send("connect")
            return true
        }
        if manual { protectedLoginRetries = 0; protectedLoginRetryPending = false }
        onDemand.requestConnection(manual: manual) { [weak self] in _ = self?.startStoredConnection(allowLookup: manual) }
        return hasCredentials
    }

    @discardableResult
    private func startStoredConnection(allowLookup: Bool = false) -> Bool {
        // Include service checks and leave time inside the three-second budget to load PF.
        let deadline = DispatchTime.now() + .milliseconds(2500)
        guard !endingApp, !resettingNetwork else { return false }
        if AppRole.isSettings {
            guard hasCredentials else { return false }
            SettingsLink.shared.send("connect")
            return true
        }
        if let pending = pendingProtectedStart, loginIntentActive, protection.isSessionCurrent(pending) {
            return true
        }
        let profile = ProfileStore.loadProfile()
        guard hasCredentials, let username = ProfileStore.loadUsername() else { return false }
        let allowPreparation = allowLookup && !loginIntentActive && state == .disconnected && !networkHeld && !gatewayTrustFailed
        splitWarning = nil
        loginIntentActive = true
        let native = usesCisco
        awaitingCiscoStart = native
        let session = protection.startSession(usesCisco: native)
        let server = CiscoProfiles.resolve(profile.server)
        let target = GatewayAddress(server)
        guard protectsDrops else {
            resetGatewayPreparation()
            loginProtectionNotice = nil
            return continueStoredConnection(profile, username: username, server: server,
                                            addresses: nil, session: session)
        }
        guard HelperInstaller.installedHelperMatchesBundle else {
            resetGatewayPreparation()
            loginProtectionNotice = "请更新后台服务。网络拦截尚未确认，已停止登录。"
            return false
        }
        pendingProtectedStart = session
        loginProtectionNotice = "正在确认登录前的网络保护"
        let status = target.map { loginPreparation.status(for: $0) }
        var candidate = ""
        var rejected = false
        if status == .ready || status == .certificateRejected || !allowPreparation {
            let result = loginPreparation.takeResultForIntent(target)
            candidate = result.address ?? ""
            rejected = result.certificateRejected
        }
        if rejected { showGatewayRejection() }

        func current() -> Bool {
            pendingProtectedStart == session && loginIntentActive && !endingApp && !resettingNetwork
                && protection.isSessionCurrent(session) && usesCisco == native && protectsDrops
                && ProfileStore.loadProfile().server == profile.server
        }
        func protected(_ result: (Bool, [String], String)?, failure: LoginGatewayReadiness?) {
            guard current() else { return }
            pendingProtectedStart = nil
            resetGatewayPreparation()
            guard let (ok, peers, notice) = result else {
                // No answer in 3 s: nothing was logged in and the network
                // was not cut. A service that just started (an update, a
                // restart) is usually ready a moment later.
                refreshHeld()
                if protectedLoginRetries < Self.protectedLoginRetryLimit {
                    protectedLoginRetries += 1
                    protectedLoginRetryPending = true
                    loginProtectionNotice = ProtectedLoginNotice.serviceSlowRetrying
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                        guard let self, self.protectedLoginRetryPending else { return }
                        self.protectedLoginRetryPending = false
                        guard self.loginIntentActive, self.state == .disconnected, !self.networkHeld,
                              self.pendingProtectedStart == nil, !self.endingApp, !self.resettingNetwork else { return }
                        _ = self.startStoredConnection()
                    }
                    return
                }
                protectedLoginRetries = 0
                loginProtectionNotice = ProtectedLoginNotice.serviceDidNotAnswer
                return
            }
            protectedLoginRetries = 0
            guard ok else {
                loginProtectionNotice = notice
                if [ProtectedLoginNotice.noTrustedAddress, ProtectedLoginNotice.preparationTimedOut,
                    ProtectedLoginNotice.preparationUnavailable].contains(notice) {
                    networkHeld = true
                    switch failure {
                    case .certificateRejected:
                        showGatewayRejection()
                        rejectedLoginHeld = true
                    case .timedOut:
                        loginProtectionNotice = ProtectedLoginNotice.preparationTimedOut
                    case .unavailable:
                        loginProtectionNotice = "没有取得可用的 Cisco 服务器地址。网络已拦截，请恢复直连后重试。"
                    case .dnsFailed:
                        loginProtectionNotice = "无法解析 Cisco 服务器的名称。网络已拦截，请恢复直连后重试。"
                    case .networkUnknown:
                        loginProtectionNotice = ProtectedLoginNotice.preparationUnavailable
                    default: break
                    }
                }
                refreshHeld()
                return
            }
            networkHeld = true
            loginProtectionNotice = "网络已拦截，正在连接 Cisco"
            if !native {
                if !loginWatchRetrying { loginStepFailure = nil }
                RelayLog.write("login: network held, preparing the relay")
                watchLogin("held", ["retry": loginWatchRetrying])
            }
            loginWatchRetrying = false
            _ = continueStoredConnection(profile, username: username, server: server, addresses: peers, session: session)
        }

        typealias Opening = (ticket: UInt64, ok: Bool, peers: [String], notice: String)
        egressRPC({ proxy, done in
            proxy.requestProtectedLogin(server, cisco: native, candidate: candidate, rejected: rejected,
                                        allowPreparation: allowPreparation, deadline: deadline.uptimeNanoseconds) {
                done((ticket: $0, ok: $1, peers: $2, notice: $3))
            }
        }) { [weak self] (opening: Opening?) in
            guard let self, current() else { return }
            guard let opening else { protected(nil, failure: nil); return }
            guard opening.ticket != 0 else {
                protected((opening.ok, opening.peers, opening.notice), failure: rejected ? .certificateRejected : nil)
                return
            }
            var submitted = false
            func finish(_ readiness: LoginGatewayReadiness) {
                guard current(), !submitted else { return }
                submitted = true
                let prep = self.loginPreparation.takeResultForIntent(target)
                let failedTrust = prep.certificateRejected || readiness == .certificateRejected
                if failedTrust { self.showGatewayRejection() }
                let withinBudget = DispatchTime.now() < deadline
                let peer = withinBudget && !failedTrust && readiness == .candidate ? prep.address ?? "" : ""
                let failure: LoginGatewayReadiness
                if failedTrust { failure = .certificateRejected }
                else if !withinBudget { failure = .timedOut }
                else { failure = readiness }
                self.loginProtectionNotice = "正在确认登录前的网络拦截"
                self.egressRPC({ proxy, done in
                    proxy.finishProtectedLogin(opening.ticket, candidate: peer) { done(($0, $1, $2)) }
                }) { protected($0, failure: failure) }
            }
            guard DispatchTime.now() < deadline else { finish(.timedOut); return }
            self.loginProtectionNotice = ProtectedLoginNotice.preparingGateway
            DispatchQueue.main.asyncAfter(deadline: deadline) { finish(.timedOut) }
            self.prepareGatewayForConnection(deadline: deadline, expectedTarget: target,
                                             joinOnly: status == .preparing, completion: finish)
        }
        return true
    }

    private func continueStoredConnection(_ profile: Profile, username: String, server: String,
                                          addresses: [String]?, session: UInt64) -> Bool {
        guard protection.isSessionCurrent(session), onDemand.permitsConnection() else { return false }
        if let cisco {
            // The engine reads the password itself, once, when it logs in.
            // Allowlist first, so the kill switch's first load has it.
            updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
            awaitingCiscoStart = false
            cisco.connect()
            return true
        }
        preparingEngine = true
        let target = profile.server
        watchLogin("keychain_started")
        // A system keychain dialog can block this read; keep the panel and
        // control channel active, and recheck the existing session ticket.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let password = self?.storedPassword(server: target, username: username)
            DispatchQueue.main.async { [weak self] in
                guard let self, self.protection.isSessionCurrent(session), self.onDemand.permitsConnection() else { return }
                self.watchLogin("keychain_finished")
                guard let password else {
                    self.preparingEngine = false
                    self.loginStepFailed("未能读取钥匙串中的登录密码")
                    return
                }
                self.startOwnConnection(profile, username: username, password: password,
                                        server: server, addresses: addresses, session: session)
            }
        }
        return true
    }

    private func startOwnConnection(_ profile: Profile, username: String, password: String,
                                    server: String, addresses: [String]?, session: UInt64) {
        // Keychain stays keyed by the entry name the user typed; only
        // the Helper gets the resolved address (DESIGN.md §20.6).
        prepareRelay(server: server, authorisedAddresses: addresses) { [weak self] error in
            guard let self, self.protection.isSessionCurrent(session) else { return }
            if let error {
                self.lastError = error
                self.detail = error
                self.loginStepFailed(error)
                return
            }
            RelayLog.write("login: relay ready")
            self.watchLogin("progress")
            // The split's list and 断线保护 go first; XPC keeps the
            // order (§26.5, §26.19).
            if !self.usesCisco {
                self.pushDirectDomains()
                self.pushDropProtection()
                // The LAN too: an engine that starts under a held set
                // takes it over at once and must pass the LAN (§30.1).
                self.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
            }
            let begin = {
                guard self.protection.isSessionCurrent(session) else { return }
                RelayLog.write("login: asking the service to start the engine")
                self.watchLogin("progress")
                self.connect(server: server, group: profile.group,
                             username: username, password: password, session: session, onAccepted: {
                    // The connect reply means the engine exists and can take the LAN list.
                    HelperClient.shared.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
                    RelayLog.write("login: the service took the connect")
                    self.watchLogin("progress")
                }, onRefused: {
                    self.loginStepFailed("后台服务没有接受连接请求")
                })
            }
            let settings = ProfileStore.loadAppSettings()
            let egress = settings.egressProtection ?? EgressProtection()
            if egress.isActive && settings.isDropProtectionOn && !self.usesCisco {
                let generation = self.relayGeneration
                self.sendEgress(egress) { ok in
                    guard self.relayGeneration == generation, !self.usesCisco else { return }
                    if ok { begin() }
                    else {
                        self.lastError = "后台服务未接受出口保护设置。请更新后台服务后再连接。"
                        self.detail = self.lastError ?? ""
                        self.loginStepFailed("后台服务没有及时接受出口保护设置")
                    }
                }
            } else if !self.usesCisco, settings.isDropProtectionOn, settings.egressProtection != nil {
                self.sendEgress(egress) { _ in }
                begin()
            } else {
                begin()
            }
        }
    }

    /// nil permits system bootstrap only after a fresh unheld reply; empty
    /// results keep the gateway-memory-only path under protection/unknown state.
    private func resolveGatewayIPv4(_ host: String, completion: @escaping ([String]?) -> Void) {
        if let raw = ac_gateway_literal(host) {
            let address = String(cString: raw)
            ac_string_free(raw)
            completion([address])
            return
        }
        let finish: ([String]) -> Void = { [weak self] addresses in
            guard addresses.isEmpty else { completion(addresses); return }
            guard let self else { completion([]); return }
            self.fetchNetworkHeld { held in
                completion(ac_gateway_system_bootstrap(held.map { $0 ? 1 : 0 } ?? -1) ? nil : [])
            }
        }
        guard HelperInstaller.installedHelperMatchesBundle else { finish([]); return }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; finish([]) }
            }
            proxy.resolveGatewayIPv4(host) { addresses in
                DispatchQueue.main.async {
                    if !finished { finished = true; finish(addresses) }
                }
            }
        }
    }

    /// Own connection (DESIGN.md §二十三): start a certificate relay
    /// for `server` with the chosen keychain certificate and tell the
    /// Helper to go through it; with no certificate in use, tell it to
    /// go straight to the gateway. Completion on main: nil = ready to
    /// connect, else what to show the user.
    private func prepareRelay(server: String, authorisedAddresses: [String]? = nil, completion: @escaping (String?) -> Void) {
        takeRelay(clearTrustNotice: false)?.stop()
        retiringRelay?.stop()
        retiringRelay = nil
        let generation = relayGeneration
        let choice = ProfileStore.loadAppSettings().clientCertificate
        // A disconnect during the preparation wins: nothing to report.
        let finish: (String?) -> Void = { error in
            DispatchQueue.main.async {
                guard generation == self.relayGeneration else { return }
                completion(error)
            }
        }
        DispatchQueue.global(qos: .userInitiated).async {
            // One VPN at a time: Cisco's filter would block this tunnel.
            if CiscoEngine.isAvailable,
               CiscoEngine.parseState(CiscoEngine.run(["state"], timeout: 8).output) == "Connected" {
                _ = CiscoEngine.run(["disconnect"], timeout: 20)
            }
            let identity = choice == "none" ? nil : CertificateRelay.selectedIdentity(digest: choice)
            guard let identity else {
                if choice != nil, choice != "none" {
                    finish("找不到设置里选的证书，请重新选择")
                    return
                }
                DispatchQueue.main.async {
                    guard self.relayGeneration == generation else { return }
                    if self.gatewayTrustFailed { self.revalidatedRelayPin = "" }
                    self.sendPrepareRelay(gatewayIp: "", serverPin: "") { _ in finish(nil) }
                }
                return
            }
            guard let address = GatewayAddress(server) else { finish("服务器地址无效"); return }
            // The automatic choice follows renewals while connected (§45);
            // a manual one stays the user's choice.
            let relay = CertificateRelay(host: address.host, port: address.port,
                                         identity: identity.identity, expires: identity.expires,
                                         renewal: choice == nil ? { CertificateRelay.loginCandidates().first } : nil)
            let memory = GatewayMemory.load(address.host)
            let avoid = DispatchQueue.main.sync { () -> String? in
                defer { self.gatewayToAvoid = nil }
                return self.gatewayToAvoid
            }
            DispatchQueue.main.async {
                guard generation == self.relayGeneration else { return }
                let prepare: ([String]?) -> Void = { addresses in
                    DispatchQueue.global(qos: .userInitiated).async {
                        let prepared: CertificateRelay.Prepared
                        do {
                            prepared = try relay.prepare(prefer: memory.last, avoid: avoid, known: authorisedAddresses ?? memory.addresses, resolved: addresses)
                        } catch {
                            finish(error.localizedDescription)
                            return
                        }
                        GatewayMemory.save(address.host, last: prepared.gatewayIp,
                                           addresses: prepared.addresses.isEmpty ? memory.addresses : prepared.addresses)
                        relay.onDatagramFlow = { [weak self] flow in
                            DispatchQueue.main.async {
                                guard let self, generation == self.relayGeneration, !self.gatewayTrustFailed else { return }
                                self.egressRPC({ $0.noteRelayDatagram(prepared.serverPin, flow: flow, withReply: $1) }) { _ in }
                            }
                        }
                        relay.onGatewayTrustChanged = { [weak self] trusted in
                            DispatchQueue.main.async {
                                self?.observeRelayTrust(trusted, pin: prepared.serverPin, generation: generation)
                            }
                        }
                        relay.onGatewayUnreachable = { [weak self] silent in
                            DispatchQueue.main.async { self?.gatewayUnreachable(silent, host: address.host, generation: generation) }
                        }
                        DispatchQueue.main.async {
                            guard generation == self.relayGeneration else { return }
                            self.sendPrepareRelay(gatewayIp: prepared.gatewayIp,
                                                  serverPin: prepared.serverPin) { pem in
                                guard let pem, let der = Self.certificateDER(pem: pem) else {
                                    finish("后台服务需要更新：在菜单栏面板里点「更新」")
                                    return
                                }
                                relay.start(clientCertificate: der) { error in
                                    DispatchQueue.main.async {
                                        guard generation == self.relayGeneration else {
                                            relay.stop()
                                            return
                                        }
                                        if let error {
                                            relay.stop()
                                            completion(error.localizedDescription)
                                            return
                                        }
                                        self.relay = relay
                                        completion(nil)
                                    }
                                }
                            }
                        }
                    }
                }
                if let authorisedAddresses { prepare(authorisedAddresses) }
                else { self.resolveGatewayIPv4(address.host, completion: prepare) }
            }
        }
    }

    private func showGatewayRejection() {
        guard !gatewayTrustFailed else { return }
        gatewayTrustFailed = true
        Notifier.shared.notifyGatewayCertificateFailure()
    }

    private func updateCiscoTrust(rejected: Bool, state: State) {
        if rejected {
            showGatewayRejection()
            loginProtectionNotice = nil
        } else if state == .connected && gatewayTrustFailed && !awaitingCiscoStart {
            // Cisco sends this clean state only after confirming the current native session.
            gatewayTrustFailed = false
            rejectedLoginHeld = false
        }
    }

    private func observeRelayTrust(_ trusted: Bool, pin: String, generation: Int) {
        guard generation == relayGeneration, !usesCisco else { return }
        if trusted {
            guard gatewayTrustFailed else { return }
            revalidatedRelayPin = pin
            confirmRelayRecovery()
            return
        }
        relayIncident &+= 1
        let incident = relayIncident
        revalidatedRelayPin = nil
        pendingRecovery = nil
        showGatewayRejection()
        rejectedLoginHeld = false
        loginProtectionNotice = nil
        egressRPC({ $0.recordGatewayRejection(pin, incident: incident, withReply: $1) }) { held in
            guard generation == self.relayGeneration, self.relayIncident == incident, self.gatewayTrustFailed else { return }
            self.rejectedLoginHeld = held == true && self.protectsDrops
            self.confirmRelayRecovery()
        }
    }

    private func confirmRelayRecovery() {
        let incident = relayIncident
        guard state == .connected, gatewayTrustFailed, !usesCisco,
              let pin = revalidatedRelayPin, pendingRecovery != incident else { return }
        let generation = relayGeneration
        pendingRecovery = incident
        egressRPC({ $0.hasVerifiedRelayTunnel(pin, incident: incident, withReply: $1) }) { verified in
            guard generation == self.relayGeneration, incident == self.relayIncident else { return }
            self.pendingRecovery = nil
            guard verified == true, self.state == .connected, self.revalidatedRelayPin == pin else { return }
            self.gatewayTrustFailed = false
            self.rejectedLoginHeld = false
            self.revalidatedRelayPin = nil
            self.connectedSince = Date()
            if !self.sessionProven {
                self.sessionProven = true
                self.startConnectionCheck()
            }
        }
    }

    /// The relay's gateway address went silent (§30.6): reconnect through
    /// another address of the same gateway, if it has one. The handover
    /// keeps the network closed and the session's cookie (§30.1).
    private var gatewayToAvoid: String?

    private func gatewayUnreachable(_ silent: String, host: String, generation: Int) {
        guard generation == relayGeneration, !usesCisco, switchIsOn else { return }
        let others = GatewayMemory.load(host).addresses.filter { $0 != silent }
        guard !others.isEmpty else { return }
        RelayLog.write("gateway address silent three times in a row: switching to another address of the gateway")
        gatewayToAvoid = silent
        GatewayMemory.save(host, last: others[0], addresses: GatewayMemory.load(host).addresses)
        _ = connectWithStoredCredentials()
    }

    /// prepareRelay over XPC; nil = no reply in 3 s (an older Helper)
    /// or an invalid request.
    private func sendPrepareRelay(gatewayIp: String, serverPin: String,
                                  completion: @escaping (String?) -> Void) {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.prepareRelay(gatewayIp: gatewayIp, serverPin: serverPin) { pem in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion(pem.isEmpty ? nil : pem) }
                }
            }
        }
    }

    static func certificateDER(pem: String) -> Data? {
        let body = pem.components(separatedBy: "\n")
            .filter { !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: body)
    }

    private var statusReadVersion: UInt64 = 0

    func refreshStatus() {
        if AppRole.isSettings {
            SettingsLink.shared.send("refreshStatus")
            return
        }
        statusReadVersion &+= 1
        let readVersion = statusReadVersion
        ensureConnection { proxy in
            proxy.getStatus { [weak self] stateCode, detail in
                DispatchQueue.main.async {
                    guard let self else { return }
                    guard self.statusReadVersion == readVersion else {
                        if !self.usesCisco { self.resumeOwnSessionIfOrphaned(stateCode: self.state.rawValue) }
                        return
                    }
                    self.markHelperReachable()
                    self.onDemandDisconnect.recheck()
                    if self.usesCisco {
                        self.refreshHeld()
                    } else {
                        self.applyState(stateCode: stateCode, detail: detail)
                        self.resumeOwnSessionIfOrphaned(stateCode: stateCode)
                    }
                }
            }
        }
        cisco?.refresh()
    }

    /// Own connection (§25.5, F12): the background service is still
    /// trying (the App crashed and was reopened, auto-connect off or
    /// not), but its relay died with the old App. Start a new relay and
    /// reconnect once per App run, else it retries forever through a
    /// relay nothing will bring back.
    private var resumedOwnSession = false

    private func resumeOwnSessionIfOrphaned(stateCode: Int) {
        guard !resumedOwnSession, stateCode != State.disconnected.rawValue,
              relay == nil, retiringRelay == nil,
              ProfileStore.loadAppSettings().clientCertificate != "none"
        else { return }
        resumedOwnSession = true
        _ = connectWithStoredCredentials()
    }

    /// Launch: the network gate let go on its own while the App was
    /// gone (§25.2) — tell the user once.
    func checkLastRelease() {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finished = true }
            proxy.getLastRelease { reason, at in
                DispatchQueue.main.async {
                    guard !finished else { return }
                    finished = true
                    let key = "AlwaysConnectLastReleaseShown"
                    guard reason == "app-gone", at > UserDefaults.standard.double(forKey: key) else { return }
                    UserDefaults.standard.set(at, forKey: key)
                    Notifier.shared.notifyReleasedWhileAway()
                }
            }
        }
    }

    private func refreshHeld() {
        guard state == .disconnected else { return }
        fetchNetworkHeld { [weak self] held in
            guard let self, self.state == .disconnected else { return }
            self.networkHeld = held ?? false
            if held == true { self.resetGatewayPreparation() }
            if held == false { self.prepareGatewayWhileDirect() }
        }
    }

    private var mayPrepareLoginGateway: Bool {
        protectsDrops && !AppRole.isSettings && !endingApp && !resettingNetwork && !loginIntentActive
            && state == .disconnected && !networkHeld && !gatewayTrustFailed && loginProtectionNotice == nil
    }

    private func resetGatewayPreparation(cancelTransport: Bool = true) {
        loginPreparationRequest &+= 1
        loginPreparationForConnection = nil
        if cancelTransport { loginPreparation.cancel() }
        loginPreparationTarget = nil
        loginPreparationProfileName = nil
        if loginGatewayReadiness != .idle { loginGatewayReadiness = .idle }
    }

    func expireGatewayPreparation() {
        guard loginGatewayReadiness == .candidate, let target = loginPreparationTarget,
              loginPreparation.status(for: target) != .ready else { return }
        loginGatewayReadiness = .idle
    }

    /// Called by the shared connection entry after it has checked the cache,
    /// confirmed direct networking, and fixed the absolute protection deadline.
    func prepareGatewayForConnection(deadline: DispatchTime, expectedTarget: GatewayAddress? = nil, joinOnly: Bool = false,
                                     completion: @escaping (LoginGatewayReadiness) -> Void) {
        guard loginPreparationForConnection == nil, !endingApp, !resettingNetwork else { return }
        guard loginIntentActive, state == .disconnected, protectsDrops, !networkHeld else {
            completion(.networkUnknown)
            return
        }
        guard DispatchTime.now() < deadline else {
            resetGatewayPreparation()
            completion(.timedOut)
            return
        }
        let name = ProfileStore.loadProfile().server
        guard let target = GatewayAddress(CiscoProfiles.resolve(name)) else {
            completion(.unavailable)
            return
        }
        guard expectedTarget == nil || target == expectedTarget else {
            completion(.networkUnknown)
            return
        }
        if loginPreparationProfileName != name || loginPreparationTarget != target {
            resetGatewayPreparation()
        }
        let native = usesCisco
        loginPreparationRequest &+= 1
        let request = loginPreparationRequest
        loginPreparationForConnection = request
        loginPreparationTarget = target
        loginPreparationProfileName = name
        let finish = { [weak self] in
            guard let self, self.loginPreparationForConnection == request,
                  self.loginIntentActive, self.usesCisco == native,
                  ProfileStore.loadProfile().server == name else { return }
            self.loginPreparationForConnection = nil
            let result: LoginGatewayReadiness
            if DispatchTime.now() >= deadline {
                result = .timedOut
            } else if self.networkHeld {
                result = .networkUnknown
            } else {
                result = LoginGatewayReadiness(preparation: self.loginPreparation.status(for: target))
            }
            self.loginGatewayReadiness = result
            completion(result)
        }
        loginPreparation.confirmDirect()
        let status = loginPreparation.prepareWhileDirect(target, ipv4Only: !native, deadline: deadline,
                                                        joinOnly: joinOnly, completion: finish)
        if status == .preparing { loginGatewayReadiness = .preparing }
        else { finish() }
    }

    func prepareGatewayWhileDirect(retry: Bool = false) {
        guard mayPrepareLoginGateway else { return }
        let name = ProfileStore.loadProfile().server
        let server = CiscoProfiles.resolve(name)
        guard let target = GatewayAddress(server) else {
            resetGatewayPreparation()
            loginGatewayReadiness = .unavailable
            return
        }
        if let previous = loginPreparationProfileName, previous != name || loginPreparationTarget != target {
            resetGatewayPreparation()
        }
        guard !loginGatewayReadiness.isBusy else { return }
        let native = usesCisco
        loginPreparationRequest &+= 1
        let request = loginPreparationRequest
        loginPreparationTarget = target
        loginPreparationProfileName = name
        loginGatewayReadiness = .checking
        fetchTrustedLoginGateway(server, cisco: native) { [weak self] cached in
            guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
            let candidate = self.loginPreparation.status(for: target)
            if let readiness = LoginGatewayReadiness.afterCacheCheck(cached, candidate: candidate) {
                self.loginGatewayReadiness = readiness
            } else if !retry && [.unavailable, .certificateRejected, .dnsFailed, .timedOut].contains(candidate) {
                self.loginGatewayReadiness = LoginGatewayReadiness(preparation: candidate)
            } else {
                self.prepareUncachedGateway(target, request: request, name: name, native: native)
            }
        }
    }

    private func isGatewayPreparationCurrent(_ request: UInt64, name: String, native: Bool) -> Bool {
        request == loginPreparationRequest && mayPrepareLoginGateway && usesCisco == native
            && ProfileStore.loadProfile().server == name
    }

    private func prepareUncachedGateway(_ target: GatewayAddress, request: UInt64, name: String, native: Bool) {
        fetchNetworkHeld { [weak self] held in
            guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
            guard held == false else {
                if held == true { self.networkHeld = true }
                self.loginGatewayReadiness = .networkUnknown
                return
            }
            DispatchQueue.global(qos: .utility).async { [weak self] in
                let direct = ac_login_direct_route()
                DispatchQueue.main.async {
                    guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
                    guard direct else {
                        self.loginGatewayReadiness = .networkUnknown
                        return
                    }
                    self.loginPreparation.confirmDirect()
                    let status = self.loginPreparation.prepareWhileDirect(target, ipv4Only: !native) { [weak self] in
                        guard let self, self.isGatewayPreparationCurrent(request, name: name, native: native) else { return }
                        self.loginGatewayReadiness = LoginGatewayReadiness(preparation: self.loginPreparation.status(for: target))
                    }
                    self.loginGatewayReadiness = LoginGatewayReadiness(preparation: status)
                }
            }
        }
    }

    // MARK: - Drop history (Diagnostics page, DESIGN.md §21.21)

    /// Deletes one drop record. The panel's "上次掉线" follows the list,
    /// so deleting the newest one shows the one before it (or nothing).
    func deleteDrop(_ id: DropRecord.ID) {
        if AppRole.isSettings { SettingsLink.shared.send("deleteDrop", id.uuidString); return }
        dropHistory.removeAll { $0.id == id }
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = dropHistory.last
    }

    func clearDropHistory() {
        if AppRole.isSettings { SettingsLink.shared.send("clearDropHistory"); return }
        dropHistory = []
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = nil
    }

    /// Adds a finished episode; a drop of the same sleep folds into
    /// the sleep's record (DESIGN.md §41). Returns the record it is in.
    @discardableResult
    private func appendDrop(_ record: DropRecord) -> DropRecord.ID? {
        dropHistory = ProfileStore.trimmedDropHistory(DropRecord.appending(record, to: dropHistory))
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = dropHistory.last
        return dropHistory.last?.id
    }

    /// Sleep windows for the drop history (DESIGN.md §41): "will sleep"
    /// opens one, the screens waking closes it (dark wakes wake none).
    private func watchSleep() {
        let center = NSWorkspace.shared.notificationCenter
        sleepObservers = [
            center.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
                self?.dropTracker.noteSleep()
            },
            center.addObserver(forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main) { [weak self] _ in
                self?.dropTracker.noteWake()
            },
        ]
    }

    /// Refines the record of an episode that just ended in
    /// "disconnected" with the engine's terminal reason.
    /// The own connection's final retry count comes with it.
    private func applyTerminalToDrop(_ reason: Int, retries: Int? = nil) {
        guard let pending = recordAwaitingTerminal else { return }
        recordAwaitingTerminal = nil
        guard let index = dropHistory.firstIndex(where: { $0.id == pending.id }) else { return }
        var record = dropHistory[index].applyingTerminal(reason)
        if let retries, retries > pending.episodeRetries {
            record.retries = (record.retries ?? 0) + retries - pending.episodeRetries
        }
        dropHistory[index] = record
        ProfileStore.saveDropHistory(dropHistory)
        lastDrop = dropHistory.last
    }

    private static func dropEvent(_ state: State) -> DropEpisodeTracker.Event {
        switch state {
        case .connected: return .connected
        case .reconnecting: return .reconnecting
        case .awaitingApproval: return .awaitingApproval
        case .connecting, .authenticating: return .connecting
        case .disconnected: return .disconnected
        }
    }

    // MARK: - AlwaysConnectHelperClientProtocol (Helper -> App pushes)

    func statusChanged(state: Int, detail: String) {
        // The settings process takes its state from the App only.
        if AppRole.isSettings { return }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.statusReadVersion &+= 1
            self.markHelperReachable()
            self.onDemandDisconnect.recheck()
            // With the Cisco engine the Helper's own (idle) engine is
            // not the tunnel; its pushes only prove the Helper is up.
            if !self.usesCisco {
                self.applyState(stateCode: state, detail: detail)
            }
        }
    }

    /// Single funnel for every state update (push or poll): records
    /// drop history and drives notifications from transitions, so a
    /// repeated push of the same state never double-counts.
    /// The own connection's self-check already ran for this session.
    private var sessionProven = false

    private func applyState(stateCode: Int, detail: String) {
        let old = state
        guard let parsed = State(rawValue: stateCode) else {
            self.detail = detail
            return
        }
        if awaitingRestartRecovery, parsed == .disconnected {
            // A restarted service says "disconnected" when the App
            // attaches, before the recovery has asked: not the end of
            // the drop (it read as 断了 2 秒，没恢复, §30.4).
            return
        }
        let rejectedWithHold = detail == "Cisco 网关证书校验失败，网络已拦截"
        if !usesCisco && relay == nil && (detail == StatusLook.certificateHeadline || rejectedWithHold) {
            showGatewayRejection()
            rejectedLoginHeld = rejectedWithHold && protectsDrops
            revalidatedRelayPin = ""
            loginProtectionNotice = nil
        }
        if parsed != .disconnected && preparingEngine { preparingEngine = false }
        state = parsed
        if parsed != .disconnected && old == .disconnected { watchLogin("started") }
        // Cisco on or off: the proxies run by themselves or not (§69.20).
        if (parsed == .disconnected) != (old == .disconnected), !AppRole.isSettings {
            proxyOnlyRunning = false
            proxyOnlyError = nil
            syncProxyOnly()
        }
        if parsed != .disconnected && loginGatewayReadiness != .idle { resetGatewayPreparation() }
        if parsed != old { updateEgressMonitoring() }
        if !AppRole.isSettings && (parsed == .connected) != (old == .connected) { ProxyHealth.shared.invalidate() }
        if parsed == .connected && old != .connected && !AppRole.isSettings {
            // The network is usable now: a site-list check that found none
            // (launch while connecting) runs again (§66.30).
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { GeoUpdater.shared.checkIfDue(networkReady: true) }
        }
        self.detail = detail
        if parsed != .connected { splitWarning = nil }
        if parsed != old || !canReadSplitActivity, dnsNotice != nil { dnsNotice = nil }
        if parsed != old, !usesCisco {
            // Next to the relay's login trace (§30.9): what the App showed
            // and when, readable without administrator rights.
            RelayLog.write("app state: \(old) -> \(parsed)")
        }
        if parsed == .reconnecting, old == .connected, !usesCisco {
            // The own connection's count arrives later from the Helper;
            // don't carry the previous episode's into this one.
            dropRetryCount = 0
        }
        if parsed != .disconnected {
            // A terminal reason only belongs to the episode that just
            // ended; once anything else happens, a later one is unrelated.
            recordAwaitingTerminal = nil
        }
        if let record = dropTracker.handle(
            Self.dropEvent(parsed), previous: Self.dropEvent(old),
            engine: usesCisco ? "cisco" : "own", retries: dropRetryCount) {
            let id = appendDrop(record)
            recordAwaitingTerminal = parsed == .disconnected ? id.map { ($0, record.retries ?? 0) } : nil
        }
        if parsed == .connected {
            confirmRelayRecovery()
            loginProtectionNotice = nil
            if old != .connected {
                connectedSince = Date()
                // Only a session that has not worked yet (§26.11): one
                // that comes back after a drop, a wake or a service
                // restart was proven before, and 30 quiet seconds there
                // must not turn the VPN off (§30.4).
                if !usesCisco, !sessionProven, !gatewayTrustFailed {
                    sessionProven = true
                    startConnectionCheck()
                }
            }
        } else {
            connectionCheck.stop()
        }
        if parsed == .disconnected { sessionProven = false }
        if parsed == .disconnected {
            connectedSince = nil
            fetchNetworkHeld { [weak self] held in
                guard let self, self.state == .disconnected else { return }
                self.networkHeld = held ?? false
                if held == true && self.loginGatewayReadiness != .idle { self.resetGatewayPreparation() }
                if held == false && self.loginGatewayReadiness == .idle { self.prepareGatewayWhileDirect() }
            }
        } else {
            networkHeld = false
        }
        if !gatewayTrustFailed {
            Notifier.shared.handleTransition(from: old, to: parsed, blocking: protectsDrops)
        }
        updateHoldReminder()
        // Session info (DESIGN.md §十九): the retry count is live
        // during a drop episode; the terminal reason is fetched once
        // per real terminal transition (not on poll repeats, where
        // old is already .disconnected). A timeout means an old
        // Helper: counts stay 0 and no terminal notification fires,
        // exactly the pre-§十九 behavior.
        if usesCisco {
            // Retries and terminal reasons come from the Cisco engine
            // (onState / onTerminal), not from the Helper's idle engine.
            return
        }
        if parsed == .reconnecting {
            fetchSessionInfo { [weak self] info in
                guard let self, let (reason, retries) = info else { return }
                self.terminalReasonCode = reason
                if reason == 4 { self.lastError = "内置连接组件缺失或不可信，请重新安装后台服务" }
                self.dropRetryCount = retries
            }
        }
        if parsed == .disconnected, old != .disconnected {
            fetchSessionInfo { [weak self] info in
                guard let self, let (reason, retries) = info else { return }
                self.terminalReasonCode = reason
                if reason == 4 { self.lastError = "内置连接组件缺失或不可信，请重新安装后台服务" }
                self.dropRetryCount = retries
                self.applyTerminalToDrop(reason, retries: retries)
                Notifier.shared.notifyTerminal(reasonCode: reason)
            }
        }
    }

    // MARK: - Diagnostics XPC (additive methods, timeout-guarded)

    /// Every call below may target an old Helper that never replies;
    /// the 3-second timeout turns that into a nil fallback instead
    /// of a hang (see HelperXPC.swift upgrade-safety note).
    func evaluateRule(
        app: String,
        domain: String,
        ip: String,
        rules: [Rule],
        defaultMode: DefaultMode,
        completion: @escaping ((Int, String)?) -> Void
    ) {
        let rulesJSON = String(
            data: (try? JSONEncoder().encode(rules)) ?? Data("[]".utf8),
            encoding: .utf8) ?? "[]"
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.evaluateRule(
                app: app, domain: domain, ip: ip,
                rulesJSON: rulesJSON, defaultMode: defaultMode == .secure ? 0 : 1
            ) { direction, reason in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion((direction, reason)) }
                }
            }
        }
    }

    func fetchStats(completion: @escaping ((Int64, Int64, String)?) -> Void) {
        let done: ((Int64, Int64, String)?) -> Void = { [weak self] result in
            self?.endReadOnlyConnection()
            completion(result)
        }
        if usesCisco {
            guard state == .connected else { done((0, 0, "")); return }
            // Read-only and independent of the pf switch / Helper version.
            // Keep the CLI off the main thread and away from login's queue.
            DispatchQueue.global(qos: .utility).async {
                // The real CLI takes about 3 seconds even on a live session.
                let result = CiscoEngine.run(["stats"], timeout: 8)
                let counters = result.status == 0 ? CiscoTrafficStats.parse(result.output) : nil
                let tunnel = counters != nil ? CiscoEngine.defaultRouteInterface() : nil
                DispatchQueue.main.async {
                    guard self.state == .connected else { done((0, 0, "")); return }
                    if let counters, let tunnel {
                        done((counters.bytesIn, counters.bytesOut, tunnel))
                    } else {
                        done(nil)
                    }
                }
            }
            return
        }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; done(nil) }
            }
            proxy.getStats { bytesIn, bytesOut, tunnelIf in
                DispatchQueue.main.async {
                    if !finished { finished = true; done((bytesIn, bytesOut, tunnelIf)) }
                }
            }
        }
    }

    /// Live connections for the 连接 page (§28.7). nil = no answer in
    /// 3 s, or a background service that does not have the method yet
    /// (never asked: an unknown method drops the XPC connection).
    func fetchConnections(completion: @escaping ([ConnectionRow]?) -> Void) {
        let done: ([ConnectionRow]?) -> Void = { [weak self] result in
            self?.endReadOnlyConnection()
            completion(result)
        }
        guard !HelperInstaller.installedHelperOutdated else { done(nil); return }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; done(nil) }
            }
            proxy.getConnections { json in
                let rows = try? JSONDecoder().decode([ConnectionRow].self, from: Data(json.utf8))
                DispatchQueue.main.async {
                    if !finished { finished = true; done(rows) }
                }
            }
        }
    }

    /// §89.2. Call from the main App on its main queue.
    func armNetworkFallback(_ deadline: Int64, completion: @escaping (Bool, String) -> Void) {
        networkFallbackRPC({ $0.armNetworkFallback(deadline, withReply: $1) }, completion: completion)
    }

    func disarmNetworkFallback(completion: @escaping (Bool, String) -> Void) {
        networkFallbackRPC({ $0.disarmNetworkFallback(withReply: $1) }, completion: completion)
    }

    private func networkFallbackRPC(
        _ call: @escaping (AlwaysConnectHelperProtocol, @escaping (Bool, String) -> Void) -> Void,
        completion: @escaping (Bool, String) -> Void
    ) {
        guard !helperUpdatePending else {
            completion(false, "后台服务正在更新，请稍后再运行测试")
            return
        }
        guard HelperInstaller.installedHelperMatchesBundle else {
            completion(false, "要先安装或更新后台服务")
            return
        }
        var pending = true
        func finish(_ ok: Bool, _ message: String) {
            guard pending else { return }
            pending = false
            completion(ok, message)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            finish(false, "后台服务 3 秒内没有确认断网兜底")
        }
        ensureConnection { proxy in
            call(proxy) { ok, message in DispatchQueue.main.async { finish(ok, message) } }
        }
    }

    private func egressRPC<Value>(_ call: @escaping (AlwaysConnectHelperProtocol, @escaping (Value) -> Void) -> Void,
                                  completion: @escaping (Value?) -> Void) {
        guard !HelperInstaller.installedHelperOutdated, HelperInstaller.installedHelperMatchesBundle else {
            completion(nil)
            return
        }
        var pending = true
        func finish(_ result: Value?) {
            guard pending else { return }
            pending = false
            completion(result)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(nil) }
        ensureConnection { proxy in
            call(proxy) { result in DispatchQueue.main.async { finish(result) } }
        }
    }

    private func sendEgress(_ config: EgressProtection, completion: @escaping (Bool) -> Void) {
        guard let json = config.backgroundServiceJSON, json.utf8.count <= 524_288 else {
            completion(false)
            return
        }
        egressRPC({ $0.setEgressProtection(json, withReply: $1) }) { completion($0 == true) }
    }

    /// New site lists are in place (GeoUpdater, §66.30): the split list
    /// and exit protection are expanded again and sent, when they name one.
    func siteListsChanged() {
        if AppRole.isSettings {
            SettingsLink.shared.send("siteListsChanged") { _ in }
            return
        }
        let settings = ProfileStore.loadAppSettings()
        let usesLists = { (lines: [String]) in lines.contains { $0.lowercased().hasPrefix("geosite:") } }
        let direct = DirectSites.sites(settings).flatMap(\.domains) + (settings.directExceptions ?? [])
        let proxies = settings.activeProxyRoutes.flatMap { $0.sites + ($0.exceptions ?? []) }
        if (settings.splitOn && usesLists(direct)) || usesLists(proxies) {
            pushDirectDomains()
        }
        if let egress = settings.egressProtection, egress.isActive,
           (!usesCisco && settings.isDropProtectionOn) || state == .disconnected,
           usesLists(egress.groups.filter(\.enabled).flatMap { $0.sites + ($0.exceptions ?? []) }) {
            sendEgress(egress) { _ in }
        }
    }

    func saveEgress(_ config: EgressProtection, replacing previous: EgressProtection? = nil,
                    completion: @escaping (Bool) -> Void) {
        if AppRole.isSettings {
            let update = EgressConfigUpdate(config: config, previous: previous)
            guard let data = try? JSONEncoder().encode(update) else { completion(false); return }
            SettingsLink.shared.send("saveEgress", String(decoding: data, as: UTF8.self)) {
                completion($0 == "1")
            }
            return
        }
        applyEgress(config, replacing: previous, completion: completion)
    }

    /// A rollback snapshot can predate the first exit-protection rule.
    func restoreEgress(_ desired: EgressProtection?, replacing previous: EgressProtection,
                       completion: @escaping (Bool) -> Void) {
        guard !AppRole.isSettings else { completion(false); return }
        applyEgress(desired, replacing: previous, completion: completion)
    }

    private func applyEgress(_ desired: EgressProtection?, replacing previous: EgressProtection?,
                             completion: @escaping (Bool) -> Void) {
        let config = desired ?? EgressProtection()
        let settings = ProfileStore.loadAppSettings()
        let stored = settings.egressProtection ?? EgressProtection()
        let allowed = !config.enabled || (settings.isDropProtectionOn && (!usesCisco || state == .disconnected))
        guard !egressSavePending, previous == nil || previous == stored,
              config.permitsActivation(comparedTo: stored), allowed else { completion(false); return }
        egressSavePending = true
        sendEgress(config) { ok in
            self.egressSavePending = false
            if ok {
                var latest = ProfileStore.loadAppSettings()
                let stillAllowed = !config.enabled || (latest.isDropProtectionOn && (!self.usesCisco || self.state == .disconnected))
                if !stillAllowed {
                    completion(false)
                    return
                }
                latest.egressProtection = desired
                ProfileStore.saveAppSettings(latest, updatingEgress: true)
                if self.state == .disconnected { self.syncProxyOnly() }
                self.updateEgressMonitoring()
            }
            completion(ok)
        }
    }

    func fetchEgressJSON(_ completion: @escaping (String?) -> Void) {
        if AppRole.isSettings { SettingsLink.shared.send("egressStatus", done: completion); return }
        guard !usesCisco || proxyOnlyRunning else { completion(nil); return }
        egressRPC({ $0.getEgressStatus(withReply: $1) }, completion: completion)
    }

    func connectForEgressSetup() {
        if AppRole.isSettings { SettingsLink.shared.send("connect"); return }
        _ = connectWithStoredCredentials(manual: true)
    }

    func allowEgressCountry(_ approval: EgressCountryApproval, completion: @escaping (Bool) -> Void) {
        if AppRole.isSettings {
            guard let json = try? JSONEncoder().encode(approval) else { completion(false); return }
            SettingsLink.shared.send("allowEgressCountry", String(decoding: json, as: UTF8.self)) { completion($0 == "1") }
            return
        }
        fetchEgressJSON { json in
            guard let json,
                  let status = try? JSONDecoder().decode(EgressProtection.Status.self, from: Data(json.utf8)),
                  self.egressActiveNow, !self.egressSavePending,
                  let evidence = try? JSONEncoder().encode(approval.observation) else { completion(false); return }
            let stored = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
            guard status.permits(approval, in: stored) else { completion(false); return }
            let session = self.egressSession
            self.egressSavePending = true
            self.egressRPC({ proxy, done in
                proxy.allowEgressCountry(approval.country, group: approval.group, started: approval.started,
                                         evidence: String(decoding: evidence, as: UTF8.self)) { ok, countries in
                    done(ok ? countries : [])
                }
            }) { (countries: [String]?) in
                self.egressSavePending = false
                var latest = ProfileStore.loadAppSettings()
                guard (latest.isDropProtectionOn || self.proxyOnlyRunning), let config = latest.egressProtection,
                      let updated = approval.applying(countries, then: stored, now: config,
                          sameSession: self.egressSession == session) else { completion(false); return }
                latest.egressProtection = updated
                ProfileStore.saveAppSettings(latest, updatingEgress: true)
                self.refreshEgress()
                completion(true)
            }
        }
    }

    /// The approval bubble's 「现在重新发起」: the next login attempt now
    /// instead of after the backoff. Either engine ignores it unless a
    /// retry is waiting, so it never starts a second login.
    func retryLoginNow(completion: @escaping (Bool) -> Void = { _ in }) {
        if let cisco {
            cisco.retryNow()
            completion(true)
            return
        }
        guard !HelperInstaller.installedHelperOutdated, HelperInstaller.installedHelperMatchesBundle else {
            completion(false)
            return
        }
        var pending = true
        func finish(_ taken: Bool) {
            guard pending else { return }
            pending = false
            completion(taken)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(false) }
        ensureConnection { proxy in
            proxy.retryLoginNow { taken in DispatchQueue.main.async { finish(taken) } }
        }
    }

    func recheckEgressRule(_ id: UInt32, completion: @escaping (Bool) -> Void) {
        if AppRole.isSettings {
            SettingsLink.shared.send("recheckEgressRule", String(id)) { completion($0 == "1") }
            return
        }
        guard egressActiveNow else { completion(false); return }
        egressRPC({ $0.recheckEgressFailures(id, withReply: $1) }) { didCheck in
            self.refreshEgress()
            completion(didCheck == true)
        }
    }

    func disableEgressGroup(_ id: UInt32, completion: @escaping (Bool) -> Void) {
        let stored = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
        var config = stored.rulesForEditing
        guard config.disableGroup(id) else {
            completion(false)
            return
        }
        config.updateEnabledFromRules()
        saveEgress(config, replacing: stored, completion: completion)
    }

    private func updateEgressMonitoring() {
        guard !AppRole.isSettings else { return }
        let settings = ProfileStore.loadAppSettings()
        let groups = settings.egressProtection?.groups ?? []
        egressNotifications.retain(Set(groups.map(\.id)))
        egressActiveRules = Set(groups.filter(\.enabled).map(\.id))
        let hasActiveRules = settings.egressProtection?.isActive == true
        let running = (!usesCisco && settings.isDropProtectionOn && state == .connected) || proxyOnlyRunning
        guard hasActiveRules, running else {
            egressTimer?.invalidate()
            egressTimer = nil
            if egressLine != nil { egressLine = nil }
            if egressLevel != .unknown { egressLevel = .unknown }
            if !egressNotices.isEmpty { egressNotices = [] }
            if egressRecheckRule != nil { egressRecheckRule = nil }
            egressCheckSeen = nil
            if state == .disconnected && !proxyOnlyRunning {
                egressNotifications = EgressNoticeLedger()
                egressSession = UUID()
            }
            return
        }
        if egressTimer == nil {
            let timer = Timer(timeInterval: 4, repeats: true) { [weak self] _ in self?.refreshEgress() }
            timer.tolerance = 1
            RunLoop.main.add(timer, forMode: .common)
            egressTimer = timer
        }
        refreshEgress()
    }

    func refreshEgress() {
        guard egressTimer != nil, !egressPollPending else { return }
        egressPollPending = true
        let session = egressSession
        fetchEgressJSON { json in
            self.egressPollPending = false
            guard self.egressTimer != nil, self.egressSession == session else { return }
            let status = json.flatMap { EgressProtection.Status.monitoring(Data($0.utf8)) }
            let notices = status?.blockingNotices ?? []
            let now = Date()
            if status?.checking.isEmpty == false {
                if self.egressCheckSeen == nil { self.egressCheckSeen = now }
            } else { self.egressCheckSeen = nil }
            let line = status?.panelCaption(checkingFor: self.egressCheckSeen.map { now.timeIntervalSince($0) } ?? 0,
                                            expectedRules: self.egressActiveRules)
                ?? "尚未取得保护状态"
            let level = status?.displayLevel(expectedRules: self.egressActiveRules) ?? .unknown
            let recheckRule = notices.first?.id
            if self.egressLine != line { self.egressLine = line }
            if self.egressLevel != level { self.egressLevel = level }
            if self.egressNotices != notices { self.egressNotices = notices }
            if self.egressRecheckRule != recheckRule { self.egressRecheckRule = recheckRule }
            guard let status, status.running else { return }
            for rule in self.egressNotifications.update(status.groups.filter { self.egressActiveRules.contains($0.id) }) {
                Notifier.shared.egressNotice(rule)
            }
        }
    }

    func runLeakCheck(completion: @escaping ([LeakCheckItem]?) -> Void) {
        let done: ([LeakCheckItem]?) -> Void = { [weak self] result in
            self?.endReadOnlyConnection()
            completion(result)
        }
        var finished = false
        // Start the fallback even when the XPC proxy cannot be created.
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) {
            if !finished { finished = true; done(nil) }
        }
        ensureConnection { proxy in
            proxy.runLeakCheck { json in
                DispatchQueue.main.async {
                    if !finished {
                        finished = true
                        let items = json.data(using: .utf8)
                            .flatMap { try? JSONDecoder().decode([LeakCheckItem].self, from: $0) }
                        done(items)
                    }
                }
            }
        }
    }

    /// The domain split's list (DESIGN.md §26.5), sent before every own
    /// connection and on every change. Completion: true = taken, nil =
    /// no reply in 3 s (an older background service).
    func pushDirectDomains(completion: ((Bool?) -> Void)? = nil) {
        if AppRole.isSettings {
            SettingsLink.shared.send("pushDirectDomains") { result in completion?(result.map { $0 == "1" }) }
            return
        }
        let settings = ProfileStore.loadAppSettings()
        ProxyHealth.shared.configure(settings.activeProxyRoutes)
        // Without Cisco on this Mac the own connection runs either way;
        // only the switch decides whether the list applies. Through Cisco's
        // client only the proxies go, for while Cisco is off (§69.20).
        let text = settings.splitOn ? settings.directRuleText : settings.proxyRuleText
        // A background service built before §66.30 only knows the list form.
        let legacy = HelperInstaller.installedHelperOutdated
        defer { sendProxyOnly() }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion?(nil) }
            }
            let reply: (Bool) -> Void = { ok in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion?(ok) }
                }
            }
            if legacy {
                // Older services cannot apply the company DNS rules. Keep
                // their tunnel DNS until the matching service takes over.
                let lines = text.split(separator: "\n").filter { !$0.hasPrefix("tunneldns:") }
                proxy.setDirectDomains(lines.map(String.init), withReply: reply)
            } else {
                proxy.setDirectRuleText(text, withReply: reply)
            }
        }
    }

    /// 本地局域网直连 follows the Mac (§26.13): when the network
    /// changes (home, office, hotspot) during a session or a held
    /// network, the allowlist with the new local network is pushed.
    private let pathMonitor = NWPathMonitor()
    private var lastLocalNetworks: [String] = []

    private func watchLocalNetwork() {
        pathMonitor.pathUpdateHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self else { return }
                ProxyHealth.shared.invalidate()
                self.cisco?.networkChanged()
                self.onDemandPathReady = true
                self.scheduleOnDemandEvaluation()
                if let (ssid, done) = self.pendingOnDemandFacts {
                    self.pendingOnDemandFacts = nil
                    done(self.networkFacts.collect(path: self.pathMonitor.currentPath, needsSSID: ssid))
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                guard let self else { return }
                let now = LocalNetwork.current()
                guard now != self.lastLocalNetworks else { return }
                self.lastLocalNetworks = now
                guard self.switchIsOn || self.networkHeld else { return }
                self.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
            }
        }
        pathMonitor.start(queue: DispatchQueue(label: "com.alwaysconnect.app.path"))
    }

    /// Push the pf allowlist to the Helper (DESIGN.md §十九).
    /// Completion: true = applied, false = no engine running,
    /// nil = Helper did not reply in 3s (version too old).
    func updateAllowNetworks(_ networks: [String], completion: @escaping (Bool?) -> Void) {
        if AppRole.isSettings {
            SettingsLink.shared.send("updateAllowNetworks", networks.joined(separator: "\n")) { result in
                completion(result.map { $0 == "1" })
            }
            return
        }
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.updateAllowNetworks(networks) { applied in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion(applied) }
                }
            }
        }
    }

    /// Read-only panel query. An unavailable or outdated service gives an unknown result.
    func fetchTrustedLoginGateway(_ server: String, cisco: Bool, completion: @escaping (Bool?) -> Void) {
        egressRPC({ $0.getLoginGatewayReadiness(server, cisco: cisco, withReply: $1) }) { state in
            switch state {
            case 1: completion(true)
            case 0: completion(false)
            default: completion(nil)
            }
        }
    }

    /// Held-network flag (DESIGN.md §20.9). Completion nil on 3s
    /// timeout (old Helper): treated as not held, the pre-§20.9 view.
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.getNetworkHeld { held in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion(held) }
                }
            }
        }
    }

    /// Terminal reason + drop-episode retries (DESIGN.md §十九).
    /// Completion nil on 3s timeout (old Helper).
    func fetchSessionInfo(completion: @escaping ((Int, Int)?) -> Void) {
        ensureConnection { proxy in
            var finished = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !finished { finished = true; completion(nil) }
            }
            proxy.getSessionInfo { reason, retries in
                DispatchQueue.main.async {
                    if !finished { finished = true; completion((reason, retries)) }
                }
            }
        }
    }

    // MARK: - Connection management

    /// One reconnect per Helper restart, only if the session was active
    /// and the restarted Helper indeed has none (state 0, no terminal
    /// reason): a manual disconnect before the crash stays disconnected.
    /// The service went away under the App (an update, a crash). The
    /// recovery runs once the new one answers; until then its
    /// "disconnected" is not taken as the session's end. If the first
    /// try gets no answer (the old service was still being replaced),
    /// it is tried again, up to half a minute (§30.4).
    private var awaitingRestartRecovery = false
    private var restartRecoveryGeneration = 0

    private func scheduleRestartRecovery(wasActive: Bool, attempt: Int = 0) {
        if attempt == 0 {
            restartRecoveryGeneration += 1
            awaitingRestartRecovery = wasActive
        }
        let generation = restartRecoveryGeneration
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self, generation == self.restartRecoveryGeneration, !self.resettingNetwork else { return }
            if attempt > 0, !self.awaitingRestartRecovery { return }
            self.recoverAfterInterruption(wasActive: wasActive)
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                guard let self, generation == self.restartRecoveryGeneration,
                      self.awaitingRestartRecovery else { return }
                if attempt < 5 {
                    self.scheduleRestartRecovery(wasActive: wasActive, attempt: attempt + 1)
                } else {
                    // Never answered: stop waiting; the panel shows the
                    // service as not running and the restore button.
                    self.awaitingRestartRecovery = false
                }
            }
        }
    }

    private func recoverAfterInterruption(wasActive: Bool) {
        ensureConnection { proxy in
            proxy.getStatus { [weak self] stateCode, detail in
                DispatchQueue.main.async {
                    guard let self else { return }
                    guard !self.resettingNetwork else { return }
                    self.onDemand.serviceRecovered { [weak self] in
                        guard let self else { return }
                        let awaited = self.awaitingRestartRecovery
                        self.awaitingRestartRecovery = false
                        self.markHelperReachable()
                        // A restarted service starts empty: what should run
                        // (rules, proxies, exit protection) comes from here
                        // again, whatever happens next (§94.3).
                        self.pushDirectDomains()
                        if let cisco = self.cisco {
                            // The tunnel is Cisco's and survived; only the
                            // restarted Helper's kill switch needs re-arming.
                            cisco.rearm()
                            return
                        }
                        if wasActive, awaited, stateCode == State.disconnected.rawValue {
                            // The service restarted under a live session (an
                            // update, a crash): a drop being recovered, not
                            // the end of one. Applied as "disconnected" it
                            // closed the episode at once as 断了 2 秒，停止重试
                            // while the App was already connecting again
                            // (user report, DESIGN.md §27.5).
                            self.applyState(
                                stateCode: State.reconnecting.rawValue,
                                detail: "后台服务重启了，正在重新连接…")
                            _ = self.connectWithStoredCredentials()
                        } else {
                            self.applyState(stateCode: stateCode, detail: detail)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Settings process mirror (§32.15)

    private static func dropSignature(_ record: DropRecord?) -> String {
        guard let record else { return "" }
        return "\(record.recoveredAt.timeIntervalSince1970) \(record.sleepDropCount) \(record.outcomeLabel) \(record.retries ?? 0)"
    }

    /// Fetch only when exporting; keep the timeline out of recurring snapshots.
    func ciscoTimelineForDiagnostics(_ completion: @escaping (String) -> Void) {
        if AppRole.isSettings {
            SettingsLink.shared.send("ciscoTimeline") { result in
                completion(result ?? "未收到菜单栏 App 的时间线回复\n")
            }
            return
        }
        completion(ciscoEngine?.timelineText ?? "Cisco 引擎不可用\n")
    }

    /// What the settings process shows, as JSON.
    func remoteSnapshot() -> String {
        var json: [String: Any] = [
            "state": state.rawValue, "detail": detail, "helperAvailable": helperAvailable,
            "terminalReasonCode": terminalReasonCode, "dropRetryCount": dropRetryCount,
            "preparingEngine": state == .disconnected && panelConnectionState == .connecting,
            "networkHeld": networkHeld, "helperUnresponsive": helperUnresponsive,
            "ownConnection": ownConnection, "splitSwitchPending": splitSwitchPending,
            "onDemandPaused": onDemandPaused, "onDemandRuleName": onDemandRuleName ?? "",
            "helperUpdatePending": helperUpdatePending, "drops": dropHistory.count,
            "proxyOnlyRunning": proxyOnlyRunning,
            "lastDropId": lastDrop?.id.uuidString ?? "", "lastDropSignature": Self.dropSignature(lastDrop),
        ]
        json["gatewayTrustFailed"] = gatewayTrustFailed
        if let loginProtectionNotice { json["loginProtectionNotice"] = loginProtectionNotice }
        json["rejectedLoginHeld"] = rejectedLoginHeld
        if let lastError { json["lastError"] = lastError }
        if let autoStopNotice { json["autoStopNotice"] = autoStopNotice }
        if let pfWarning { json["pfWarning"] = pfWarning }
        if let splitWarning { json["splitWarning"] = splitWarning }
        if let connectedSince { json["connectedSince"] = connectedSince.timeIntervalSince1970 }
        let data = (try? JSONSerialization.data(withJSONObject: json)) ?? Data("{}".utf8)
        return String(decoding: data, as: UTF8.self)
    }

    func applyRemoteSnapshot(_ text: String) {
        guard let json = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] else { return }
        preparingEngine = json["preparingEngine"] as? Bool ?? false
        state = State(rawValue: json["state"] as? Int ?? 0) ?? .disconnected
        detail = json["detail"] as? String ?? ""
        helperAvailable = json["helperAvailable"] as? Bool ?? false
        terminalReasonCode = json["terminalReasonCode"] as? Int ?? 0
        dropRetryCount = json["dropRetryCount"] as? Int ?? 0
        networkHeld = json["networkHeld"] as? Bool ?? false
        helperUnresponsive = json["helperUnresponsive"] as? Bool ?? false
        onDemandPaused = json["onDemandPaused"] as? Bool ?? false
        onDemandRuleName = json["onDemandRuleName"] as? String
        ownConnection = json["ownConnection"] as? Bool ?? ownConnection
        splitSwitchPending = json["splitSwitchPending"] as? Bool ?? false
        helperUpdatePending = json["helperUpdatePending"] as? Bool ?? false
        proxyOnlyRunning = json["proxyOnlyRunning"] as? Bool ?? false
        splitWarning = json["splitWarning"] as? String
        gatewayTrustFailed = json["gatewayTrustFailed"] as? Bool ?? false
        loginProtectionNotice = json["loginProtectionNotice"] as? String
        rejectedLoginHeld = json["rejectedLoginHeld"] as? Bool ?? false
        lastError = json["lastError"] as? String
        autoStopNotice = json["autoStopNotice"] as? String
        pfWarning = json["pfWarning"] as? String
        connectedSince = (json["connectedSince"] as? Double).map(Date.init(timeIntervalSince1970:))
        // The drop list is stored; reload it when the App's changed.
        let drops = json["drops"] as? Int ?? 0
        let last = json["lastDropId"] as? String ?? ""
        // A sleep record changes in place (one more drop folded in, or the
        // terminal reason) without a new id: compare what it shows too.
        let signature = json["lastDropSignature"] as? String ?? ""
        if drops != dropHistory.count || last != (dropHistory.last?.id.uuidString ?? "")
            || signature != Self.dropSignature(dropHistory.last) {
            dropHistory = ProfileStore.loadDropHistory()
            lastDrop = dropHistory.last
        }
    }

    /// The settings process asks the background service read-only
    /// questions directly; it must not stay one of its clients (a crashed
    /// App's hold would then never lose its owner).
    private func endReadOnlyConnection() {
        guard AppRole.isSettings else { return }
        connection?.invalidate()
        connection = nil
    }

    private func helperTransportLost(invalidated: Bool) {
        serviceLosses += 1
        guard !AppRole.isSettings else { return }
        helperAvailable = false
        rejectedLoginHeld = false
        // Pending replies from the stopped service cannot confirm that its
        // replacement is already running the standalone proxy.
        proxyOnlyStatusVersion &+= 1
        if proxyOnlyRunning {
            proxyOnlyRunning = false
            proxyOnlyError = nil
            updateEgressMonitoring()
        }
        onDemandDisconnect.transportLost(active: state != .disconnected, resetting: resettingNetwork,
                                         invalidated: invalidated)
    }

    private func ensureConnection(_ body: @escaping (AlwaysConnectHelperProtocol) -> Void) {
        if let connection,
            let proxy = connection.remoteObjectProxy as? AlwaysConnectHelperProtocol
        {
            body(proxy)
            return
        }
        let connection = NSXPCConnection(
            machServiceName: AlwaysConnectHelperMachService, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(
            with: AlwaysConnectHelperProtocol.self)
        connection.exportedInterface = NSXPCInterface(
            with: AlwaysConnectHelperClientProtocol.self)
        connection.exportedObject = self
        connection.interruptionHandler = { [weak self, weak connection] in
            DispatchQueue.main.async {
                guard let self, self.connection === connection else { return }
                self.helperTransportLost(invalidated: false)
            }
        }
        connection.invalidationHandler = { [weak self, weak connection] in
            DispatchQueue.main.async {
                guard let self, self.connection === connection else { return }
                self.connection = nil
                self.helperTransportLost(invalidated: true)
            }
        }
        connection.resume()
        self.connection = connection
        if let proxy = connection.remoteObjectProxy as? AlwaysConnectHelperProtocol {
            body(proxy)
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.lastError = "Helper 协议不匹配"
            }
        }
    }
}


/// The gateway addresses seen for a server name, and the one the last
/// session used (§30.6): kept on this Mac only (UserDefaults), so a
/// reconnect keeps its address while it works and still has the others
/// when DNS is unreachable during a drop.
enum GatewayMemory {
    private static let key = "AlwaysConnectGatewayAddresses"

    static func load(_ host: String) -> (last: String?, addresses: [String]) {
        let all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        let list = all[host] ?? []
        // First entry: the last used one; then every known address.
        return (list.first, Array(list.dropFirst()))
    }

    static func save(_ host: String, last: String, addresses: [String]) {
        var all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        all[host] = [last] + addresses.filter(isValidIPv4Address)
        UserDefaults.standard.set(all, forKey: key)
    }
}

@_silgen_name("ac_gateway_system_bootstrap")
private func ac_gateway_system_bootstrap(_ held: Int32) -> Bool
@_silgen_name("ac_gateway_literal")
private func ac_gateway_literal(_ host: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?


@_silgen_name("ac_login_direct_route") private func ac_login_direct_route() -> Bool
