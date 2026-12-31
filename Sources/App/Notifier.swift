import UserNotifications

/// System notifications for the UI-DESIGN.md §二 classes the App can
/// observe from Helper state transitions: drop, restore,
/// awaiting-approval, plus terminal failures (DESIGN.md §十九):
/// credentials rejected and attempts exhausted now carry a reason
/// code from getSessionInfo, so they are posted reliably instead of
/// being guessed from detail text. The panel error row remains the
/// rejection surface for users who miss the notification.
///
/// Aggregation (AppSettings.notificationAggregation, default on):
/// on = drop/restore notifications are posted; off = only
/// action-required approval and terminal notifications are posted.
///
/// Never a silent dead end (DESIGN.md §25.5): every notice about a
/// paused network says so plainly and carries a 「恢复直连」 action that
/// does what the panel's red button does.
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    static let shared = Notifier()

    private var authRequested = false
    static let heldCategory = "network-held"
    static let restoreAction = "restore-direct"
    static let egressCategory = "egress-rule"
    static let reviewEgressAction = "review-egress"

    private override init() { super.init() }

    func handleTransition(from old: HelperClient.State, to new: HelperClient.State,
                          blocking: Bool = true) {
        let aggregation = ProfileStore.loadAppSettings().notificationAggregation
        switch (old, new) {
        case (.connected, .reconnecting):
            if blocking {
                // Action-required: the network is paused, always say so.
                post(title: "AlwaysConnect：网络已暂停",
                     body: "Cisco 断了，正在重连；为防止流量绕过 Cisco，网络暂时被拦截。点「恢复直连」可立即恢复。",
                     held: true)
            } else if aggregation {
                post(title: "AlwaysConnect", body: "Cisco 断了，正在重连（断线保护已关，流量走本地网络）")
            }
        case (.reconnecting, .connected):
            if aggregation {
                post(title: "AlwaysConnect", body: "已恢复")
            }
        case (_, .awaitingApproval):
            // Action-required: posted every time, regardless of
            // aggregation — unless the approval card says it on screen
            // (DESIGN.md §29); a locked screen still gets the banner.
            if !ApprovalPrompt.shared.takesOverApprovalNotice {
                post(title: "AlwaysConnect", body: "等你在手机上确认登录")
            }
        default:
            break
        }
    }

    /// Terminal failure notification (DESIGN.md §十九), fired once
    /// per terminal transition after getSessionInfo returns.
    /// Action-required like approval: always posted, regardless of
    /// aggregation. Manual stops (1) and ongoing sessions (0) never
    /// notify; an old Helper (timeout) never reaches this method.
    func notifyTerminal(reasonCode: Int, detail: String? = nil) {
        // The bubble or the open panel says it, with the way on (§132).
        if ApprovalPrompt.shared.showsFailure { return }
        switch reasonCode {
        case 7:
            post(title: "AlwaysConnect：账号或密码被拒绝，已停止重连",
                 body: "已暂停自动连接，更新密码或手动连接后恢复。网络如仍暂停，点「恢复直连」恢复。",
                 held: true)
        case 2:
            if let detail, ApprovalPromptTracker.challengeFailed(detail) {
                post(title: "AlwaysConnect：需要重新输入验证码",
                     body: detail + "。网络如仍暂停，点「恢复直连」恢复。",
                     held: true)
            } else if let detail, ApprovalPromptTracker.loginUnsupported(detail) {
                post(title: "AlwaysConnect：登录没有完成，已停止重连",
                     body: detail + "。网络如仍暂停，点「恢复直连」恢复。",
                     held: true)
            } else {
                post(title: "AlwaysConnect：登录被拒，已停止重连",
                     body: "可能是密码错误，或没有在手机上点批准。网络如仍暂停，点「恢复直连」恢复。",
                     held: true)
            }
        case 5:
            post(title: "AlwaysConnect：手机上的登录确认没有通过，已停止重连",
                 body: "确认手机能上网后点「重新连接」。网络如仍暂停，点「恢复直连」恢复。",
                 held: true)
        case 6:
            let reason = detail.flatMap { $0.isEmpty ? nil : $0 + "。" } ?? "可能是账号已在其他设备登录或被管理员下线。"
            post(title: "AlwaysConnect：VPN 网关连续断开连接，已停止重连",
                 body: reason + "网络如仍暂停，点「恢复直连」恢复。",
                 held: true)
        case 3:
            post(title: "AlwaysConnect：多次重连失败",
                 body: "请检查网络或账号。网络如仍暂停，点「恢复直连」恢复。", held: true)
        default:
            break
        }
    }

    /// Asked once at launch: asking only when the first notification
    /// is due races the authorization prompt, and that first one (a
    /// drop, an approval wait) is the one that matters.
    func requestAuthorization() {
        guard !authRequested else { return }
        authRequested = true
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let restore = UNNotificationAction(identifier: Self.restoreAction, title: "恢复直连",
                                           options: [])
        let review = UNNotificationAction(identifier: Self.reviewEgressAction, title: "查看", options: [.foreground])
        center.setNotificationCategories([
            UNNotificationCategory(identifier: Self.heldCategory, actions: [restore],
                                   intentIdentifiers: [], options: []),
            UNNotificationCategory(identifier: Self.egressCategory, actions: [review], intentIdentifiers: [], options: []),
        ])
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// Still paused, as a reminder (HelperClient, every 10 minutes).
    func remindHeld() {
        post(title: "AlwaysConnect：网络仍暂停",
             body: "Cisco 还没连上，网络仍被拦截。点「恢复直连」可立即恢复。", held: true)
    }

    /// The gate let go on its own while the App was gone (§25.2).
    func notifyReleasedWhileAway() {
        post(title: "AlwaysConnect 上次意外退出",
             body: "2 分钟内没有回来，网络已自动恢复直连，Cisco 未连接。")
    }

    /// The self-check of a new connection gave up (§26.11).
    func notifyOwnConnectionUnusable() {
        post(title: "AlwaysConnect：已自动断开 Cisco",
             body: "连上后 30 秒都上不了网，已恢复直连。可以换一个服务器再连。")
    }

    /// First launch after the way through Cisco Secure Client was removed (§124).
    func notifyConnectionMoved() {
        post(title: "AlwaysConnect 换了连接方式",
             body: "不再支持经 Cisco Secure Client 连接，现在由 AlwaysConnect 直接连。第一次连接请允许使用钥匙串证书，并在手机上确认登录。")
    }

    /// Stored settings had an unreadable entry; original raw data was preserved (§139, F-29).
    func notifyUnreadableSettings(_ detail: String) {
        post(title: "AlwaysConnect：部分设置无法读取", body: detail)
    }

    /// Saving edited settings failed because the original unreadable data could not be backed up (§139, F-29).
    func notifySettingsSaveFailed(_ detail: String) {
        post(title: "AlwaysConnect：设置没有保存", body: detail)
    }

    func notifyGatewayCertificateFailure() {
        post(title: "Cisco 网关证书校验失败", body: "打开 AlwaysConnect 查看网络拦截状态，或联系 IT 管理员。")
    }

    /// Pre-protection Skywalk user-space flows detected when blocking starts or
    /// VPN connects (§163): posted at most once per boot (gated by caller), never a modal alert.
    func notifyPreProtectionFlows(_ body: String) {
        post(title: "AlwaysConnect：发现开机前的旧连接", body: body)
    }

    /// The gateway asked for an extra verification code while the screen is
    /// locked (nobody can see the menu-bar bubble or panel there, §126).
    func notifyChallengeRequired() {
        post(title: "AlwaysConnect：输入验证码",
             body: "请解锁后在菜单栏输入网关要求的验证码。")
    }

    /// A rule started blocking connections.
    func egressNotice(_ rule: EgressProtection.GroupState) {
        let title = "已拦截部分连接：\(rule.lastBlockedHost ?? rule.name)"
        let country = rule.lastBlockedCountry.map { "最近拦截涉及 \(egressCountryName($0))。 " } ?? ""
        let body = country + (rule.blockCaption ?? "其他服务器照常逐条检查。")
        post(title: title, body: body, category: Self.egressCategory, info: ["group": rule.id])
    }

    // MARK: - UNUserNotificationCenterDelegate

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        if response.actionIdentifier == Self.restoreAction {
            DispatchQueue.main.async { HelperClient.shared.disconnect() }
        } else if [Self.reviewEgressAction, UNNotificationDefaultActionIdentifier].contains(response.actionIdentifier) {
            let content = response.notification.request.content
            if content.categoryIdentifier == Self.egressCategory,
               let group = content.userInfo["group"] as? NSNumber {
                DispatchQueue.main.async { SettingsWindow.shared.show(tab: "egress", egressRule: group.uint32Value) }
            }
        }
        completionHandler()
    }

    /// Shown while the App is frontmost too (the panel may be open).
    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completionHandler:
                                    @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }

    private func post(title: String, body: String, held: Bool = false, category: String? = nil,
                      info: [AnyHashable: Any] = [:]) {
        let center = UNUserNotificationCenter.current()
        requestAuthorization()
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        if held { content.categoryIdentifier = Self.heldCategory }
        if let category { content.categoryIdentifier = category }
        content.userInfo = info
        let request = UNNotificationRequest(
            identifier: UUID().uuidString,
            content: content,
            trigger: UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false))
        center.add(request, withCompletionHandler: nil)
    }
}
