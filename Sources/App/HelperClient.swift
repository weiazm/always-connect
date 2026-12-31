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
/// no reconnect. One that went away for good (invalidation) under a
/// session is asked for a few times, too (§175.7), then said to be gone.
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
    @Published var detail: String = ""
    @Published var lastError: String?
    var activeExpiredCertificateNotice: String?
    /// The connection stopped itself after its self-check found no
    /// usable network (§26.11); shown on the panel until the next connect.
    @Published var autoStopNotice: String?
    @Published var gatewayTrustFailed = false { didSet { if gatewayTrustFailed != oldValue { updateReachability() } } }
    @Published var rejectedLoginHeld = false
    var relayIncident: UInt64 = 0
    var revalidatedRelayPin: String?
    var pendingRecovery: UInt64?
    var showsConnected: Bool { state == .connected && !gatewayTrustFailed }
    /// Disconnected, yet the service could not confirm routes/DNS/PF were restored.
    var localNetworkRecoveryUnconfirmed: Bool {
        state == .disconnected && detail.contains("本地网络恢复未确认")
    }
    /// Helper accepted disconnect and released PF while openconnect unwinds
    /// routes/logout (0–5 s, DESIGN §156, R2-9C).
    var isDisconnecting: Bool {
        state == .disconnected && detail == "正在断开…"
    }
    var certificateProtectionText: String {
        if detail.contains("这个 Wi-Fi 要先在网页上登录") { return detail }
        if !protectsDrops { return "断线保护已关闭。请联系 IT 管理员。" }
        if rejectedLoginHeld { return "网络已拦截。可点「恢复网络」回到直连。" }
        return "网络拦截尚未确认，其他应用仍可能走直连。请联系 IT 管理员。"
    }
    @Published var loginProtectionNotice: String?
    /// The gateway asked for an extra answer besides the password (§126):
    /// shown on demand in the panel and the bubble, never stored.
    @Published var loginChallengePending = false {
        didSet { if !loginChallengePending && oldValue { scheduleDeferredHelperUpdateCheck() } }
    }
    @Published var loginChallengeQuestion: String?
    @Published var loginChallengeSubmitting = false
    @Published var loginChallengeError: String?
    @Published var loginChallengeSince: Date?
    /// True while macOS is prompting the user to allow using the client
    /// certificate's private key in the keychain (DESIGN.md §137, F-16).
    @Published var awaitingCertificatePermission = false {
        didSet { if !awaitingCertificatePermission && oldValue { scheduleDeferredHelperUpdateCheck() } }
    }
    /// Since when this login waits for the phone (the panel's clock).
    var approvalSince: Date?
    /// The address of the last login that reached the gateway (§132).
    var reachedGateway = ReachedGateway()
    var loginChallengeGeneration: UInt64 = 0
    @Published var loginGatewayReadiness: LoginGatewayReadiness = .idle
    let loginPreparation = LoginGatewayPreparation()
    var loginPreparationRequest: UInt64 = 0
    var loginPreparationForConnection: UInt64?
    var loginPreparationTarget: GatewayAddress?
    var loginPreparationProfileName: String?
    var activePreparationKey: String?
    @Published var preparingEngine = false {
        didSet {
            if !preparingEngine { activePreparationKey = nil }
            if !preparingEngine && oldValue { scheduleDeferredHelperUpdateCheck() }
        }
    }
    /// The one record of "the user wants to be connected" (§175).
    var loginIntentActive = false
    /// This login ended and said why; it is not repeated by itself.
    var loginSettled = false
    /// The session of the login under way, and how it was asked for.
    var loginSession: UInt64 = 0
    var loginAllowsLookup = false
    var loginStart = ProtectedLoginStart.automatic
    /// The service has not answered this login's first request yet.
    var loginAnswerDue = false
    /// The service may still time out a gateway lookup nobody finished.
    var loginStartUnfinished = false
    var loginLookupEnds = DispatchTime.now()
    /// 正在重连 set by the App for a session that ended with its service.
    var sessionLostWithService = false
    /// The relay the service was last told to run its engine through. While it
    /// is not `relay`, the engine cannot reach the gateway by itself (§175.6).
    var engineRelay: CertificateRelay?
    var engineCutOff: Bool { state != .disconnected && engineRelay != nil && engineRelay !== relay }
    /// The keychain refused the password; only the user's next step reads it again.
    var keychainRefused = false
    /// Connected since the user last asked for it: from then on it is brought
    /// back however long that takes, not given up after a few tries.
    var sessionWasUp = false
    /// Ending one session to start another (`restartSession`).
    var sessionRestarting = false
    /// Switched behind the restore dialog; done when it closes.
    var serverSwitchDeferred = false
    /// The connect of this login: on its way, or taken with no state shown yet.
    enum EngineRequest: Equatable {
        case none, asked(UInt64), taken
        var isAsked: Bool { if case .asked = self { return true } else { return false } }
    }
    var engineRequest = EngineRequest.none
    var pendingProtectedStart: UInt64? {
        didSet { if pendingProtectedStart == nil && oldValue != nil { scheduleDeferredHelperUpdateCheck() } }
    }
    /// Rust owns the retry policy. The App owns the scheduled system work (§106).
    let protectedLoginRetry = ProtectedLoginRetryMachine()
    var protectedLoginRetryTimer: DispatchWorkItem?
    /// Rust owns bounded retries for re-reading `(state, networkHeld)` after a
    /// background service restart or transient XPC miss (§162).
    let serviceSync = ServiceSyncMachine()
    var serviceSyncWorkItem: DispatchWorkItem?
    var serviceSyncInFlight = false
    var wakeProtectedLoginForNetwork: (() -> Void)?
    var wakeProtectedLoginForPreviousStop: (() -> Void)?
    var protectedLoginRetryPending: Bool { protectedLoginRetry.pending }
    /// §69.18: a login that holds the network must reach the engine. Rust
    /// (LoginWatch) decides when it is stuck and when to start it again.
    let loginWatch = OnDemandMachine("login_watch")
    /// The next protected login is a fresh start made by the watch.
    var loginWatchRetrying = false
    /// What the stuck login's last failed step said, for the give-up line.
    var loginStepFailure: String?
    var endingApp = false
    let reachability = Reachability()
    /// Whether sites answer, whatever the login says (§134.5).
    @Published var networkVerdict = Reachability.Verdict.unknown
    @Published private(set) var helperAvailable = false
    /// True only when XPC was invalidated (immediate refusal), not on timeout or crash.
    private(set) var helperConnectionRefused = false
    /// Classified once an XPC call fails or is refused (DESIGN §140.1, §140.4).
    @Published private(set) var helperUnavailableReason: HelperUnavailableReason?
    /// When the current connection was established (nil when not connected).
    @Published var connectedSince: Date?
    /// Most recent completed drop, if any.
    @Published var lastDrop: DropRecord?
    @Published var dropHistory: [DropRecord] = []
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
    /// The service reports an active own-connection block or a hold
    /// remaining after disconnect (DESIGN.md §20.9, §103).
    @Published var networkHeld = false {
        didSet {
            if networkHeld && proxyOnlyRunning { proxyOnlyRunning = false; updateEgressMonitoring() }
            updateHoldReminder()
        }
    }
    /// The restore did not get an answer from the background service
    /// in 5 s (DESIGN.md §25.5, F9): the panel then offers the forced
    /// restore behind the administrator password.
    @Published var helperUnresponsive = false
    /// The protection rules are not in force: shown in red on the
    /// panel. Nil when pf is applied or nothing needs it.
    @Published var pfWarning: String?
    /// False only when a protection hold is recorded while `pfctl -s info`
    /// could not confirm PF status (`PfStatus::Unknown`, §145.3): UI/CLI show
    /// "正在确认" instead of "已拦住", while keeping `networkHeld` and the
    /// restore-direct escape hatch available.
    @Published var pfConfirmed = true
    /// Sanitized snapshot of pre-protection user-space Skywalk connections (§163).
    struct PreProtectionFlows: Decodable, Equatable {
        var status: String
        var filterStateBefore: String
        var userApps: [String]
        var userDisplayApps: [String]?
        var userFlowCount: Int
        var systemProcesses: [String]
        var systemFlowCount: Int
        var unparsedPhysicalRows: Int?
        var bootSession: String?
        var panelNotice: String?
        var noticeProtection: String?
        var noticeVpnAndProtection: String?
        var noticeVpnOnly: String?

        var displayApps: [String] { userDisplayApps ?? userApps }
    }

    /// Old connections the pre-login cleanup could not clear; login went
    /// ahead under the strict block (§94.2). Reported by the service.
    @Published var oldStateNotice: String?
    /// Pre-protection user-space Skywalk connections still alive on physical
    /// interfaces from before AlwaysConnect first touched pf (§163).
    @Published var preProtectionFlows: PreProtectionFlows?
    @Published var preProtectionNotice: String?

    /// Context-matched reminder text: ONLY shown when user-quittable apps have
    /// residual flows (system-only, checking, and unknown stay quiet in panel &
    /// notifications), never mentions 断线保护 when it is off, and stays nil when
    /// both VPN and drop protection are off (§163).
    var activePreProtectionNotice: String? {
        guard let flows = preProtectionFlows,
              flows.status == "detected",
              flows.userFlowCount > 0 else { return nil }
        if showsConnected {
            return protectsDrops ? (flows.noticeVpnAndProtection ?? flows.panelNotice) : flows.noticeVpnOnly
        }
        if protectsDrops || networkHeld {
            return flows.noticeProtection ?? flows.panelNotice
        }
        return nil
    }

    func syncPreProtectionNotice() {
        let next = activePreProtectionNotice
        if preProtectionNotice != next { preProtectionNotice = next }
    }

    /// One-shot 15 s delayed check before notifying on connect/block (§163):
    /// many pre-boot flows drop on their own right after network transition;
    /// re-checking once after 15 s avoids transient notifications without polling.
    var preProtectionNotifyWork: DispatchWorkItem?

    func schedulePreProtectionNotificationCheck() {
        preProtectionNotifyWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.preProtectionNotifyWork = nil
            guard self.showsConnected || self.protectsDrops || self.networkHeld else { return }
            self.refreshPreProtectionFlows(notifyIfNeeded: true)
        }
        preProtectionNotifyWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 15, execute: work)
    }
    @Published var egressLine: String?
    @Published var egressLevel: EgressProtection.Level = .unknown
    @Published var egressNotices: [EgressProtection.BlockedGroupNotice] = []
    @Published var egressRecheckRule: UInt32?
    var egressTimer: Timer?
    var egressPollPending = false
    var egressCheckSeen: Date?
    var egressNotifications = EgressNoticeLedger()
    var egressSession = UUID()
    var egressActiveRules = Set<UInt32>()
    var egressSavePending = false

    /// Drop episodes → DropRecords (DESIGN.md §21.22).
    var dropTracker = DropEpisodeTracker()
    /// The record a just-ended episode produced, waiting for the
    /// engine's terminal reason (it arrives after "disconnected"), and
    /// that episode's own retries (a sleep record sums several).
    var recordAwaitingTerminal: (id: DropRecord.ID, episodeRetries: Int)?
    var sleepObservers: [NSObjectProtocol] = []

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

    /// The gateway still waits for the answer. The service can say something
    /// else in between ("网络已更新…"), which does not answer it (§132).
    var awaitsCode: Bool {
        loginChallengePending || ApprovalPromptTracker.ownLoginSignal(detail) == .challenge
    }

    /// Localized details shared by the panel and the menu tooltip.
    var ownLoginProgressText: String? {
        if awaitingCertificatePermission && state != .connected { return "等你允许使用证书" }
        guard [.authenticating, .awaitingApproval, .reconnecting].contains(state) else { return nil }
        if awaitsCode { return "网关要求输入验证码" }
        switch ApprovalPromptTracker.ownLoginSignal(detail) {
        case .challenge: return "网关要求输入验证码"
        case .gatewayReply: return detail == ApprovalPromptTracker.challengeAnswered
            ? "已提交，等网关确认" : "网关已回应，等待连接结果"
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
        if state == .disconnected && panelConnectionState == .connecting {
            return loginProtectionNotice ?? (detail == "等待网络恢复" ? detail : "正在准备 Cisco 连接")
        }
        switch state {
        case .disconnected:
            if localNetworkRecoveryUnconfirmed { return detail }
            if isDisconnecting { return "正在断开…" }
            if authRefused && !networkHeld { return Self.authRefusedText }
            if onDemandPaused && !networkHeld { return "已断开 · 按需连接（规则：\(onDemandRuleName ?? "未命名")）" }
            if networkHeld {
                return pfConfirmed ? "未连接，网络仍处暂停（断开即恢复直连）" : "未连接，正在确认断线保护（点断开恢复直连）"
            }
            return cutOff ? "代理开着，但上不了网" : "未连接（直连网络）"
        case .connecting: return "连接中…"
        case .authenticating:
            // The phone only comes in once the password
            // reached the gateway, which is .awaitingApproval (§30.9). Until
            // then say what the login is doing, or why the last attempt
            // ended — the router lost, the gateway silent (§116).
            return lastError.flatMap(Self.ownLoginError) ?? "正在连 VPN 网关…"
        case .awaitingApproval: return "等你在手机上确认登录"
        case .connected: return cutOff ? "Cisco 连着，但上不了网" : "已连接 · \(ProfileStore.loadProfile().server)"
        case .reconnecting:
            if detail == "等待网络恢复" { return detail }
            let serverUnavailable = detail == "VPN 服务器暂时不可用，正在重试" || lastError == "VPN 服务器暂时不可用，正在重试"
            let progress = serverUnavailable ? "VPN 服务器暂时不可用，正在重试"
                : (dropRetryCount > 0 ? "连接重试 \(dropRetryCount) 轮" : "正在重连")
            if networkHeld {
                return (pfConfirmed ? "网络已拦截 · " : "正在确认断线保护 · ") + progress
            }
            if !protectsDrops {
                return "断线保护已关，流量走本地网络 · " + progress
            }
            return progress
        }
    }

    @Published var onDemandPaused = false
    @Published var onDemandRuleName: String?
    /// True after the gateway explicitly refused the password (reason 7):
    /// automatic and on-demand connects stay paused until credentials change
    /// or the user connects manually (DESIGN §136.3).
    @Published var authRefused = false
    /// One sentence for the panel, Settings, the icon and `status` (§166).
    static var authRefusedText: String { "上次账号或密码被拒绝，已暂停自动连接。更新密码或手动连接后恢复" }
    var authRefusedNotice: String? { authRefused && state == .disconnected ? Self.authRefusedText : nil }
    let networkFacts = NetworkFacts()
    let onDemand = OnDemandController()
    var onDemandProbe: OnDemandNetworkProbe?
    let onDemandDisconnect = OnDemandDisconnect()
    let sessions = SessionTickets()
    var onDemandDebounce: DispatchWorkItem?
    var onDemandPathReady = false
    var pendingOnDemandFacts: (Bool, (OnDemandFacts) -> Void)?

    /// The password, read from the Keychain at most once per account per
    /// App run (DESIGN.md §21.12): every read by a rebuilt, ad-hoc
    /// signed App can raise the keychain password prompt, and a drop's
    /// re-login retries would otherwise prompt again and again. Memory
    /// only; dropped when the account is edited without blocking on an
    /// open keychain dialog (§125.19).
    private let passwordCache = PasswordCache()

    func storedPassword(server: String, username: String) -> String? {
        let key = "\(username)@\(server)"
        return passwordCache.load(key: key) {
            ControlPrompt.during("keychain") {
                if let password = KeychainStore.read(server: KeychainStore.accountKey, username: username) {
                    return password
                }
                // Refused, not missing: a second look would only ask again.
                if KeychainStore.exists(server: KeychainStore.accountKey, username: username) { return nil }
                // Saved per server by an older build: move it to the account.
                guard let password = KeychainStore.read(server: server, username: username, moveToVault: false) else { return nil }
                _ = KeychainStore.save(server: KeychainStore.accountKey, username: username, password: password)
                return password
            }
        }
    }

    func credentialsChanged(certificateChanged: Bool = false) {
        if AppRole.isSettings {
            SettingsLink.shared.send(certificateChanged ? "loginCertificateChanged" : "credentialsChanged")
            return
        }
        passwordCache.invalidate()
        keychainRefused = false
        onDemand.credentialsChanged()
        applyCredentials(certificateChanged: certificateChanged)
    }

    /// The resolved server string (including any redirect landing) and profile
    /// entry name of the currently active own connection, so in-session
    /// credential updates keep the exact same server for `sameLogin` handover.
    var activeConnectionServer: String?
    var activeConnectionProfileServer: String?
    /// Non-secret fingerprint of the credentials last sent to the running
    /// session, so clicking Save with nothing changed never reconnects (F-09).
    struct AppliedCredentials: Equatable {
        let server: String
        let group: String
        let username: String
        let passwordDigest: String
    }
    var activeConnectionCredentials: AppliedCredentials?

    /// The certificate relay (DESIGN.md §二十三): from connect until
    /// the next connect, a disconnect or quit (idle after a rejected
    /// login, it only ever accepts the Helper's certificate). Not
    /// stopped on a pushed "disconnected": a late push from the previous
    /// session could kill the relay a reconnect just started.
    /// relayGeneration makes a relay still being prepared when the user
    /// disconnects give up.
    var relay: CertificateRelay?
    var relayGeneration = 0
    var restartSessionGeneration: UInt64 = 0

    /// Unreadable stored settings warning; original data was backed up verbatim (§139, F-29).
    @Published var unreadableSettingsNotice: String?

    private override init() {
        super.init()
        dropHistory = ProfileStore.loadDropHistory()
        lastDrop = dropHistory.last
        unreadableSettingsNotice = ProfileStore.unreadableSettingsNotice
        NotificationCenter.default.addObserver(forName: ProfileStore.settingsStateChanged, object: nil, queue: .main) { [weak self] _ in
            self?.unreadableSettingsNotice = ProfileStore.unreadableSettingsNotice
            if !AppRole.isSettings, let failure = ProfileStore.lastSaveFailure {
                Notifier.shared.notifySettingsSaveFailed(failure)
            }
        }
        // The settings process only mirrors the App (§32.15): no network
        // watch, no engine, nothing that acts.
        if AppRole.isSettings { return }
        if let notice = unreadableSettingsNotice {
            Notifier.shared.notifyUnreadableSettings(notice)
        }
        ProfileStore.migrateSplitList()
        if ProfileStore.retireCiscoConnection() { Notifier.shared.notifyConnectionMoved() }
        watchLocalNetwork()
        setupOnDemand()
        watchSleep()
    }

    /// The Helper answered or pushed: it is up and talking.
    func markHelperReachable() {
        helperAvailable = true
        helperConnectionRefused = false
        helperUnavailableReason = nil
        if lastError.flatMap(Self.ownLoginError) == nil { lastError = nil }
        // Its status reads answer even while the disconnect waits (§175.6).
        if !stopUnconfirmed { helperUnresponsive = false }
        serviceAnswered()
    }

    func markHelperUnreachable() {
        helperAvailable = false
    }

    func probeHelperUnavailable(connectionRefused: Bool) {
        guard !AppRole.isSettings, !resettingNetwork else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let reason = HelperInstaller.probeUnavailableReason(connectionRefused: connectionRefused)
            DispatchQueue.main.async {
                guard let self, !self.helperAvailable, !self.resettingNetwork else { return }
                self.helperUnavailableReason = reason
            }
        }
    }

    static func ownLoginError(_ detail: String) -> String? {
        ControlWire.owned(ac_control_status_label("own_login_failure", detail))
    }

    func clearOwnLoginError() {
        activeExpiredCertificateNotice = nil
        if lastError.flatMap(Self.ownLoginError) != nil { lastError = nil }
    }

    private func updateOwnLoginError(state: State, detail: String) {
        if let error = Self.ownLoginError(detail) {
            lastError = error
        } else if state == .connected || state == .disconnected {
            clearOwnLoginError()
        }
    }

    var connection: NSXPCConnection?

    /// The panel switch is "on" for every state except a confirmed
    /// manual disconnect. AwaitingApproval keeps the switch on: the
    /// user is mid-flow, not disconnected.
    var switchIsOn: Bool {
        state != .disconnected || preparingEngine || protectedLoginRetryPending
            || networkHeld || loginProtectionNotice != nil || gatewayTrustFailed
    }

    /// A protected login that stopped before connecting (its notice says
    /// why) with the network not held: nothing is on, so the panel's VPN
    /// switch shows off and turning it on tries again (user 2026-11-25:
    /// "没连上开关为什么是打开的").
    var loginStopped: Bool {
        state == .disconnected && !preparingEngine && !networkHeld && !gatewayTrustFailed && pendingProtectedStart == nil && !protectedLoginRetryPending
            && loginProtectionNotice != nil && loginProtectionNotice != ProtectedLoginNotice.preparingGateway
    }

    /// The login stopped at its second step and nothing newer has happened:
    /// the short reason, for the panel's 「重新登录」 (§132).
    var stoppedLogin: String? {
        guard panelConnectionState == .disconnected, !gatewayTrustFailed,
              loginProtectionNotice == nil || loginProtectionNotice == "网络已拦截，正在连接 Cisco" else { return nil }
        return ApprovalPromptTracker.stoppedLogin(detail)
    }

    /// The gateway repeatedly ended the tunnel and the engine stopped (§136.4).
    /// Driven by the service's numeric terminal reason code (6), never text matching;
    /// `publishManualStop` clears `detail` when the user restores the direct network.
    var serverDisconnectedStop: Bool {
        panelConnectionState == .disconnected && !gatewayTrustFailed && terminalReasonCode == 6 && !detail.isEmpty
    }

    /// The network is closed for a login that is under way: planned, brief,
    /// and nothing to be alarmed about (§132).
    var loginPausesNetwork: Bool {
        networkHeld && !gatewayTrustFailed && state != .reconnecting
            && [.connecting, .authenticating, .awaitingApproval].contains(panelConnectionState)
    }

    /// §69.18: one event for the login watch, and what its decisions do.

    /// A drop pauses the network when 断线保护 is on (DESIGN.md §26.19).
    /// A background service that cannot take
    /// the setting (older version) still pauses: say so, never claim
    /// the local network.
    var protectsDrops: Bool {
        ProfileStore.loadAppSettings().isDropProtectionOn || helperIgnoresDropSetting
    }

    /// The background service did not take setDropProtection (older
    /// version, or no answer in 3 s): it keeps the always-on protection.
    var helperIgnoresDropSetting = false

    /// Network paused by us right now (a drop being retried, or held
    /// after the session ended): remind every 10 minutes, with the
    /// restore action, until it is not (§25.5).
    var holdReminder: Timer?

    /// openconnect logs the session out on its way down, through the
    /// relay: keep a detached relay a few seconds longer (§23.7). A new
    /// connect stops it at once (same 127.0.0.1 port).
    var retiringRelay: CertificateRelay?

    /// Set while installHelper winds a session down, replaces the
    /// service and connects again, for the panel.
    @Published var helperUpdatePending = false
    let helperUpdateCoordinator = HelperUpdateCoordinator()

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

    /// The service runs the proxies by themselves (no connection owns them).
    @Published var proxyOnlyRunning = false { didSet { if proxyOnlyRunning != oldValue { updateReachability() } } }
    let proxyOnlyStartup = ProxyOnlyStartup()
    @Published var proxyOnlyError: String?
    var proxyOnlyStatusVersion: UInt64 = 0

    /// A startup failure belongs to the standalone mode displayed now.
    var proxyOnlyStartupWarning: String? {
        guard let warning = proxyOnlyError, panelConnectionState == .disconnected, proxyOnlyWanted else { return nil }
        return warning
    }

    /// Proxies or exit protection on while no connection owns them (§69.20, §71).
    /// A connection takes over both while it is up and hands them back.
    var proxyOnlyWanted: Bool {
        guard !endingApp, !resettingNetwork else { return false }
        let settings = ProfileStore.loadAppSettings()
        let hasProxies = !settings.activeProxyRoutes.isEmpty
        let hasEgress = settings.isDropProtectionOn && settings.egressProtection?.isActive == true
        return hasProxies || hasEgress
    }

    /// Exit protection is active now (on the connection or in proxy-only
    /// mode while Cisco is off, §71).
    var egressActiveNow: Bool {
        proxyOnlyRunning || (helperAvailable && showsConnected && protectsDrops)
    }

    /// The rules, then whether the proxies run by themselves.

    /// True while installHelper waits for a login to finish.
    @Published var helperUpdateWaiting = false

    /// What the split did in this session (§26.12), refreshed by the
    /// open panel: list entries looked up and addresses sent direct.
    @Published var splitActivity: (entries: [String], addresses: Int)?
    /// The service's running totals of proxied bytes and when they came
    /// (ProxyBytes JSON for the panel's 代理 speed, §69.17); nil without proxies.
    var proxyBytes: String?
    @Published var splitWarning: String?
    @Published var dnsNotice: String?
    @Published var routingChange: RoutingChange?
    var lastSplitRead = Date.distantPast

    /// The panel's "恢复网络" (DESIGN.md §24.6, §153.1): our own session ends
    /// first, and while the reset runs (it unloads the background service)
    /// the panel shows "正在恢复网络" and an interrupted connection is not
    /// taken as a reason to reconnect.
    @Published var resettingNetwork = false

    var gatewayToAvoid: String?
    private var statusReadVersion: UInt64 = 0
    var holdReadVersion: UInt64 = 0

    func updateNetworkHeld(for phase: State) {
        if serviceSyncInFlight { return }
        holdReadVersion &+= 1
        let version = holdReadVersion
        let apply: (Bool?) -> Void = { [weak self] held in
            guard let self, self.holdReadVersion == version, self.state == phase else { return }
            if let held {
                self.applyAuthoritativeNetworkHeld(held, for: phase)
                if phase == .disconnected { self.serviceSync.noteSynced() }
            } else if !AppRole.isSettings && !self.endingApp && !self.resettingNetwork && !self.serviceSync.active {
                self.syncStateAfterServiceRestart(resetConnection: false, pushRules: false, delayed: true)
            }
        }
        if phase == .disconnected {
            if isDisconnecting {
                // During 0-5 s disconnect teardown PF is already released while
                // openconnect finishes unwinding route-ledger: query PF hold only
                // so transient route-ledger does not flip switchIsOn=true (R2-9C).
                if HelperInstaller.installedHelperMatchesBundle {
                    egressRPC({ $0.getOwnProtectionHeld(withReply: $1) }, completion: apply)
                } else {
                    apply(false)
                }
            } else {
                fetchNetworkHeld(completion: apply)
            }
        } else if phase == .connected {
            networkHeld = false
            if !pfConfirmed { pfConfirmed = true }
        } else if HelperInstaller.installedHelperMatchesBundle {
            egressRPC({ $0.getOwnProtectionHeld(withReply: $1) }, completion: apply)
        } else {
            // Outdated Helper (e.g. v0.7.33 during upgrade): fall back to getNetworkHeld
            // so drop protection holds stay truthfully reported in UI and CLI (R2-10A).
            fetchNetworkHeld(completion: apply)
        }
    }

    func refreshStatus() {
        if AppRole.isSettings {
            SettingsLink.shared.send("refreshStatus")
            return
        }
        if resettingNetwork { return }
        statusReadVersion &+= 1
        let readVersion = statusReadVersion
        // Nobody waits for this one, and at launch it may first have to start
        // the service: a late answer still tells of a session to take over.
        ask(within: 15, { proxy, done in proxy.getStatus { done(($0, $1)) } }) { [weak self] (status: (Int, String)?) in
            guard let self else { return }
            guard !self.resettingNetwork else { return }
            guard let (stateCode, detail) = status else {
                // A timeout while the XPC connection is still open means the
                // service hung rather than refused us: clear any stale refusal.
                if self.connection != nil { self.helperConnectionRefused = false }
                if !self.helperAvailable {
                    self.probeHelperUnavailable(connectionRefused: self.helperConnectionRefused)
                }
                return
            }
            guard self.statusReadVersion == readVersion else {
                self.resumeOwnSessionIfOrphaned(stateCode: self.state.rawValue)
                return
            }
            self.markHelperReachable()
            self.onDemandDisconnect.recheck()
            self.applyState(stateCode: stateCode, detail: detail)
            self.resumeOwnSessionIfOrphaned(stateCode: stateCode)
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
            self.applyState(stateCode: state, detail: detail)
        }
    }

    /// Single funnel for every state update (push or poll): records
    /// drop history and drives notifications from transitions, so a
    /// repeated push of the same state never double-counts.
    /// The self-check already ran for this session.
    var sessionProven = false

    func applyState(stateCode: Int, detail: String) {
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
        if relay == nil && (detail == StatusLook.certificateHeadline || rejectedWithHold) {
            showGatewayRejection()
            rejectedLoginHeld = rejectedWithHold && protectsDrops
            revalidatedRelayPin = ""
            loginProtectionNotice = nil
        }
        let wasDisconnecting = isDisconnecting
        updateOwnLoginError(state: parsed, detail: detail)
        // Not on the word of an engine that is about to be replaced (§175.6).
        if parsed != .disconnected && engineRequest != .none { preparingEngine = false }
        // The detail first: "disconnected" next to the previous detail read
        // as a manual end and took the card down before it could say why (§132).
        // A replaced service knows nothing of why the last login ended; the App still does.
        if !(parsed == .disconnected && state == .disconnected && detail.isEmpty && loginSettled) { self.detail = detail }
        if parsed == .awaitingApproval, state != .awaitingApproval { approvalSince = Date() }
        noteLoginReachedGateway(parsed, detail: detail)
        state = parsed
        noteLoginProgress(from: old, wasDisconnecting: wasDisconnecting)
        if parsed != .disconnected && old == .disconnected { watchLogin("started") }
        // Cisco on or off: the proxies run by themselves or not (§69.20).
        // Also re-sync once the 0-5 s disconnecting phase finishes so proxy-only starts right away.
        if ((parsed == .disconnected) != (old == .disconnected) || (wasDisconnecting && !isDisconnecting)), !AppRole.isSettings {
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
        syncLoginChallenge(state: parsed, detail: detail)
        scheduleDeferredHelperUpdateCheck()
        if parsed != .connected { splitWarning = nil }
        if parsed != old || !canReadSplitActivity, dnsNotice != nil { dnsNotice = nil }
        if parsed != old {
            // Next to the relay's login trace (§30.9): what the App showed
            // and when, readable without administrator rights.
            RelayLog.write("app state: \(old) -> \(parsed)")
        }
        if parsed == .reconnecting, old == .connected {
            // The count arrives later from the Helper;
            // don't carry the previous episode's into this one.
            dropRetryCount = 0
        }
        if parsed != .disconnected {
            // A terminal reason only belongs to the episode that just
            // ended; once anything else happens, a later one is unrelated.
            recordAwaitingTerminal = nil
            terminalReasonCode = 0
        } else if old == .disconnected, self.detail.isEmpty, terminalReasonCode == 6 {
            terminalReasonCode = 0
        }
        if let record = dropTracker.handle(
            Self.dropEvent(parsed), previous: Self.dropEvent(old),
            engine: "own", retries: dropRetryCount) {
            let id = appendDrop(record)
            recordAwaitingTerminal = parsed == .disconnected ? id.map { ($0, record.retries ?? 0) } : nil
        }
        if parsed == .connected || parsed == .disconnected {
            setAwaitingCertificatePermission(false)
        }
        if parsed == .connected {
            confirmRelayRecovery()
            loginProtectionNotice = nil
            if !gatewayTrustFailed, let relay, let identity = relay.activeCertificateIdentity {
                CertificateMemory.remember(relay.host, identity: identity)
            }
            if old != .connected {
                connectedSince = Date()
                // Only a session that has not worked yet (§26.11): one
                // that comes back after a drop, a wake or a service
                // restart was proven before, and 30 quiet seconds there
                // must not turn the VPN off (§30.4).
                if !sessionProven, !gatewayTrustFailed {
                    sessionProven = true
                    updateReachability(unproven: true)
                }
            }
        }
        updateReachability()
        if parsed == .disconnected {
            if !isDisconnecting {
                retiringRelay?.stop()
                retiringRelay = nil
            }
            sessionProven = false
            connectedSince = nil
        }
        updateNetworkHeld(for: parsed)
        if parsed == .disconnected && wasDisconnecting && !isDisconnecting {
            protectedLoginPreviousStopFinished()
        }
        if !gatewayTrustFailed {
            Notifier.shared.handleTransition(from: old, to: parsed, blocking: protectsDrops)
        }
        syncPreProtectionNotice()
        if (parsed == .connected && old != .connected) || (networkHeld && old == .disconnected) {
            refreshPreProtectionFlows(notifyIfNeeded: false)
            schedulePreProtectionNotificationCheck()
        } else if parsed == .disconnected && !networkHeld {
            preProtectionNotifyWork?.cancel()
            preProtectionNotifyWork = nil
        }
        updateHoldReminder()
        // Session info (DESIGN.md §十九): the retry count is live
        // during a drop episode; the terminal reason is fetched once
        // per real terminal transition (not on poll repeats, where
        // old is already .disconnected). A timeout means an old
        // Helper: counts stay 0 and no terminal notification fires,
        // exactly the pre-§十九 behavior.
        if parsed == .reconnecting {
            fetchSessionInfo { [weak self] info in
                guard let self, let (reason, retries) = info else { return }
                self.terminalReasonCode = reason
                self.dropRetryCount = retries
            }
        }
        if parsed == .disconnected, !isDisconnecting, (old != .disconnected || wasDisconnecting) {
            if detail == "网关拒绝了客户端证书，请检查证书是否已过期或联系管理员更新",
               let dated = CertificateRelay.expiredDetailAfterGatewayRefusal(choice: ProfileStore.loadAppSettings().clientCertificate) {
                self.detail = dated
                self.lastError = dated
            }
            let ended = loginSession
            fetchSessionInfo { [weak self] info in
                // A login started since is not the one that ended (§175).
                guard let self, let (reason, retries) = info, self.loginSession == ended else { return }
                self.terminalReasonCode = reason
                self.dropRetryCount = retries
                if reason == 7 {
                    self.loginIntentActive = false
                    self.onDemand.credentialsRefused()
                } else if [2, 5].contains(reason), !self.loginSettled, self.engineRequest == .none,
                          self.activeConnectionCredentials != nil,
                          self.activeConnectionProfileServer == ProfileStore.loadProfile().server {
                    // The gateway or the phone said no to this very login while the App
                    // was still trying: that is the answer, not one more reason to ring
                    // (§175.6). Another server chosen since has not been asked yet.
                    self.stopLogin(nil)
                }
                self.applyTerminalToDrop(reason, retries: retries)
                Notifier.shared.notifyTerminal(reasonCode: reason, detail: self.lastError ?? self.detail)
            }
        }
    }

    /// §89.2. Call from the main App on its main queue.

    func egressRPC<Value>(late: (() -> Void)? = nil, _ call: @escaping (AlwaysConnectHelperProtocol, @escaping (Value) -> Void) -> Void,
                          completion: @escaping (Value?) -> Void) {
        guard HelperInstaller.installedHelperMatchesBundle else {
            completion(nil)
            return
        }
        ask(late: late, call, completion: completion)
    }

    /// Distinguishes a live-but-slow background service (`.timedOut`) from a
    /// broken or refused XPC connection (`.transportError`, DESIGN §162).
    /// Callers MUST NOT call `resetConnection()` on `.timedOut`, because
    /// tearing down a live connection fires `removeClient` / `ownerGone()` on
    /// the Helper and drops proxy-only or active DTLS channels.
    enum AskOutcome<Value> {
        case value(Value)
        case timedOut
        case transportError

        var value: Value? {
            if case .value(let v) = self { return v }
            return nil
        }
    }

    /// Every request to the background service ends exactly once, on the
    /// main queue: with its answer, or with nil after `limit` seconds
    /// (§134.4). What has to be cleaned up afterwards goes into `completion`,
    /// never into the reply alone: a stuck service once kept the relay's port
    /// that way, and no later login could start.
    /// `late`: for requests that change the session. The service carries them
    /// out even when it was too busy to answer in time; its answer then says
    /// that what the App shows is old. Never a reason to send it again.
    func ask<Value>(within limit: TimeInterval = 3, late: (() -> Void)? = nil,
                    _ call: @escaping (AlwaysConnectHelperProtocol, @escaping (Value) -> Void) -> Void,
                    completion: @escaping (Value?) -> Void) {
        askDetailed(within: limit, late: late, call) { outcome in
            completion(outcome.value)
        }
    }

    /// A request was carried out after the App had stopped waiting for it.
    func readStateAgain() {
        guard !resettingNetwork, !endingApp else { return }
        refreshStatus()
        refreshHeld()
    }

    func askDetailed<Value>(within limit: TimeInterval = 3, late: (() -> Void)? = nil,
                            _ call: @escaping (AlwaysConnectHelperProtocol, @escaping (Value) -> Void) -> Void,
                            completion: @escaping (AskOutcome<Value>) -> Void) {
        var pending = true
        func finish(_ result: AskOutcome<Value>) {
            guard pending else { return }
            pending = false
            completion(result)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + limit) { finish(.timedOut) }
        ensureConnection(onError: { DispatchQueue.main.async { finish(.transportError) } }) { proxy in
            call(proxy) { result in
                DispatchQueue.main.async { if pending { finish(.value(result)) } else { late?() } }
            }
        }
    }

    /// 本地局域网直连 follows the Mac (§26.13): when the network
    /// changes (home, office, hotspot) during a session or a held
    /// network, the allowlist with the new local network is pushed.
    let pathMonitor = NWPathMonitor()
    var lastLocalNetworks: [String] = []

    // MARK: - Connection management

    /// One reconnect per Helper restart, only if the session was active
    /// and the restarted Helper indeed has none (state 0, no terminal
    /// reason): a manual disconnect before the crash stays disconnected.
    /// The service went away under the App (an update, a crash). The
    /// recovery runs once the new one answers; until then its
    /// "disconnected" is not taken as the session's end. If the first
    /// try gets no answer (the old service was still being replaced),
    /// it is tried again, up to half a minute (§30.4).
    var awaitingRestartRecovery = false
    /// Bounded retry loop in flight after an XPC interruption, for both active
    /// VPN sessions and disconnected states such as proxy-only or held (§153.3).
    var restartRecoveryPending = false
    var restartRecoveryAsking = false
    /// 断线保护 went off and the service running now has not taken it.
    var dropProtectionUntold = false
    /// The user's disconnect, until the service has confirmed it: a service
    /// that went away meanwhile takes the request with it (§134.4).
    var stopUnconfirmed: Bool { stopAsked != nil }
    /// Which service was asked; only another one has to be told again.
    var stopAsked: ServiceMark?
    var restartRecoveryGeneration = 0

    // MARK: - Settings process mirror (§32.15)

    private static func dropSignature(_ record: DropRecord?) -> String {
        guard let record else { return "" }
        return "\(record.recoveredAt.timeIntervalSince1970) \(record.sleepDropCount) \(record.outcomeLabel) \(record.retries ?? 0)"
    }

    /// What the settings process shows, as JSON.
    func remoteSnapshot() -> String {
        var json: [String: Any] = [
            "state": state.rawValue, "detail": detail, "helperAvailable": helperAvailable,
            "terminalReasonCode": terminalReasonCode, "dropRetryCount": dropRetryCount,
            "preparingEngine": state == .disconnected && panelConnectionState == .connecting,
            "networkHeld": networkHeld, "pfConfirmed": pfConfirmed, "helperUnresponsive": helperUnresponsive,
            "resettingNetwork": resettingNetwork,
            "onDemandPaused": onDemandPaused, "onDemandRuleName": onDemandRuleName ?? "",
            "authRefused": authRefused,
            "loginChallengePending": loginChallengePending,
            "awaitingCertificatePermission": awaitingCertificatePermission,
            "helperUpdatePending": helperUpdatePending,
            "helperUpdateWaiting": helperUpdateWaiting,
            "drops": dropHistory.count,
            "proxyOnlyRunning": proxyOnlyRunning, "proxyOnlyError": proxyOnlyError ?? "",
            "lastDropId": lastDrop?.id.uuidString ?? "", "lastDropSignature": Self.dropSignature(lastDrop),
        ]
        json["gatewayTrustFailed"] = gatewayTrustFailed
        json["networkVerdict"] = networkVerdict.rawValue
        if let loginProtectionNotice { json["loginProtectionNotice"] = loginProtectionNotice }
        json["rejectedLoginHeld"] = rejectedLoginHeld
        if let lastError { json["lastError"] = lastError }
        if let helperUnavailableReason { json["helperUnavailableReason"] = helperUnavailableReason.rawValue }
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
        helperUnavailableReason = (json["helperUnavailableReason"] as? String).flatMap(HelperUnavailableReason.init)
        terminalReasonCode = json["terminalReasonCode"] as? Int ?? 0
        dropRetryCount = json["dropRetryCount"] as? Int ?? 0
        networkHeld = json["networkHeld"] as? Bool ?? false
        pfConfirmed = json["pfConfirmed"] as? Bool ?? true
        helperUnresponsive = json["helperUnresponsive"] as? Bool ?? false
        resettingNetwork = json["resettingNetwork"] as? Bool ?? false
        onDemandPaused = json["onDemandPaused"] as? Bool ?? false
        onDemandRuleName = json["onDemandRuleName"] as? String
        authRefused = json["authRefused"] as? Bool ?? false
        loginChallengePending = json["loginChallengePending"] as? Bool ?? false
        awaitingCertificatePermission = json["awaitingCertificatePermission"] as? Bool ?? false
        helperUpdatePending = json["helperUpdatePending"] as? Bool ?? false
        helperUpdateWaiting = json["helperUpdateWaiting"] as? Bool ?? false
        proxyOnlyRunning = json["proxyOnlyRunning"] as? Bool ?? false
        proxyOnlyError = (json["proxyOnlyError"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        splitWarning = json["splitWarning"] as? String
        gatewayTrustFailed = json["gatewayTrustFailed"] as? Bool ?? false
        networkVerdict = (json["networkVerdict"] as? String).flatMap(Reachability.Verdict.init) ?? .unknown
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
    func endReadOnlyConnection() {
        guard AppRole.isSettings else { return }
        let closing = connection
        connection = nil
        closing?.interruptionHandler = nil
        closing?.invalidationHandler = nil
        closing?.invalidate()
    }

    private func helperTransportLost(invalidated: Bool) {
        HelperInstaller.invalidateMatchCache()
        serviceLosses += 1
        guard !AppRole.isSettings else { return }
        Observability.record(.xpcDisconnected)
        helperAvailable = false
        helperConnectionRefused = invalidated
        if !resettingNetwork {
            probeHelperUnavailable(connectionRefused: invalidated)
        }
        holdReadVersion &+= 1
        rejectedLoginHeld = false
        clearLoginChallenge()
        // The engine it started for this login is gone with it (§175).
        if engineRequest == .taken { engineRequest = .none; preparingEngine = false }
        // Only the process that was told of the relay can use it (§175.7).
        if engineRelay != nil, engineRelay === relay { takeRelay(clearTrustNotice: false)?.stop() }
        engineRelay = nil
        // A new process starts with protection on: a hold of the old one stays until it is told.
        dropProtectionUntold = !ProfileStore.loadAppSettings().isDropProtectionOn
        // Nothing is left to log out through a detached relay (§134.4).
        retiringRelay?.stop()
        retiringRelay = nil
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

    /// Tears down the cached XPC connection without firing spurious
    /// `helperTransportLost` callbacks, so the next RPC performs a fresh Mach
    /// lookup against a newly bootstrapped background service (DESIGN §162).
    func resetConnection() {
        guard let closing = connection else { return }
        connection = nil
        closing.interruptionHandler = nil
        closing.invalidationHandler = nil
        closing.invalidate()
    }

    func ensureConnection(onError: (() -> Void)? = nil, _ body: @escaping (AlwaysConnectHelperProtocol) -> Void) {
        let proxyFor: (NSXPCConnection) -> AlwaysConnectHelperProtocol? = { conn in
            if let onError {
                return conn.remoteObjectProxyWithErrorHandler { _ in onError() } as? AlwaysConnectHelperProtocol
            }
            return conn.remoteObjectProxy as? AlwaysConnectHelperProtocol
        }
        if let connection, let proxy = proxyFor(connection) {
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
                guard let self, let connection, self.connection === connection else { return }
                self.helperTransportLost(invalidated: false)
            }
        }
        connection.invalidationHandler = { [weak self, weak connection] in
            DispatchQueue.main.async {
                guard let self, let connection, self.connection === connection else { return }
                self.connection = nil
                self.helperTransportLost(invalidated: true)
            }
        }
        connection.resume()
        self.connection = connection
        if let proxy = proxyFor(connection) {
            body(proxy)
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.lastError = "Helper 协议不匹配"
            }
            onError?()
        }
    }
}
