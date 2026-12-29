import Foundation

/// What the approval card shows, decided from the connection state
/// alone (DESIGN.md §29.1, §120). Foundation only, so the contract runs
/// in scripts/approval-prompt-test.sh without AppKit or a Helper.
///
/// - approval: the engine confirmed a login is waiting on the phone
///   (password sent and the gateway stayed silent past the quiet window,
///   §30.9, §120). Only this (or an expired phone approval) opens a card.
/// - ownLogin: generic authenticating status before phone approval; never
///   opens a card (a VPN that needs no phone approval or fails before the
///   tunnel must not raise a confirmation bubble, §120). Keeps an already
///   visible post-approval/expired card on unrelated status readbacks.
/// - establishing: the login went through, the tunnel is being set up.
/// - connected / ended / other: the wait is over one way or another.
/// - challenge: the gateway asks one more question besides the password
///   (a one-time code, §126). Opens the input card whatever the setting:
///   the login cannot go on without the answer. Never shown otherwise.
///
/// - failed: a login the user was taking part in stopped for good. The same
///   card says so and offers the next login (§132), instead of vanishing.
///
/// - cutOff / sitesAnswer: Cisco is up and no site answers, and the end of
///   that (§134.5). Not a login, but the same place to say it: the card has
///   「重新连接」, and turns into 「恢复了」 by itself.
///
/// Every new wait counts as one request in the series that runs until
/// connected or disconnected; a card closed with × stays hidden for that
/// wait only, the next request shows it again. A card that only made room
/// for the menu-bar panel comes back when the panel closes (§132).
struct ApprovalPromptTracker {
    enum Signal: Equatable {
        case approval, ownLogin, newAttempt, gatewayReply, configuring, establishing, connected, ended, other
        /// The gateway asked one more question besides the password, e.g. a
        /// one-time code (§126). Only this opens the input card.
        case challenge
        /// Nobody approved in time; the engine asks again in this many
        /// seconds (-1: not stated).
        case expired(Int)
        /// The second step failed and the login stopped; the title to show.
        case failed(String)
        case cutOff, sitesAnswer
    }

    enum Kind: Equatable { case approval, ownLogin, challenge, network }
    /// `code`: the card asks for the answer to the gateway's question.
    enum Stage: Equatable { case waiting, gatewayReply, configuring, establishing, connected, expired, code, failed, cutOff }

    struct Card: Equatable {
        var kind: Kind
        /// 1 for the first request since the last connect/disconnect.
        var request: Int
        var since: Date
        var stage: Stage = .waiting
        /// When the engine sends the next request (expired stage).
        var retryAt: Date? = nil
        /// What went wrong (failed stage).
        var failure: String? = nil

        /// The user has something to do; the other stages only report.
        var needsUser: Bool { [.waiting, .code, .expired, .failed, .cutOff].contains(stage) }
    }

    private enum Hidden { case no, byUser, forPanel }

    enum Effect: Equatable {
        case none
        /// Show (or replace) the card.
        case show(Card)
        /// Same wait, new stage: update the card in place.
        case update(Card)
        /// Connected: show the success state briefly, then go.
        case finish(Card)
        case hide
    }

    /// The engine's details for the gateway's extra question (§126).
    static let challengeDetail = "网关要求输入验证码"
    static let challengeAnswered = "challenge answered"

    /// The login ended on that question: refused, or not answered in time.
    static func challengeFailed(_ detail: String) -> Bool {
        ["二次验证没有通过", "密码或验证码没有通过", "没有及时输入验证码"].contains { detail.hasPrefix($0) }
    }

    /// The login stopped at the second step: only the user can start the next
    /// one, and it may well go through. A refused password is not among these
    /// (trying it again locks the account).
    static func stoppedLogin(_ detail: String) -> String? {
        if detail.hasPrefix("二次验证没有通过") { return "验证码没通过" }
        if detail.hasPrefix("密码或验证码没有通过") { return "密码或验证码没通过" }
        if detail.hasPrefix("没有及时输入验证码") { return "没有及时输入验证码" }
        if detail.hasPrefix("手机上的登录确认没有通过，已停止") { return "手机确认没通过" }
        return nil
    }

    /// The login cannot go on as the account is set up, or not at all (§126.4).
    static func loginUnsupported(_ detail: String) -> Bool {
        detail != challengeDetail && ["网关要求", "网关有多个登录组", "网关没有这个登录组", "VPN 网关需要客户端证书"]
            .contains { detail.hasPrefix($0) }
    }

    /// The engine saw the HTTP reply to the credential request. A reply may also reject the login.
    static func ownLoginSignal(_ detail: String) -> Signal {
        if detail.hasPrefix("spawning openconnect (attempt ") { return .newAttempt }
        if detail.hasPrefix(expiredPrefix) { return .expired(retryDelay(detail) ?? -1) }
        if let failure = stoppedLogin(detail) { return .failed(failure) }
        switch detail {
        case challengeDetail: return .challenge
        case "approval answered", challengeAnswered: return .gatewayReply
        case "tunnel negotiation accepted": return .configuring
        case "openconnect exited",
             "连接在隧道建立前中断",
             "无法到达 VPN 网关",
             "VPN 网关拒绝连接",
             "连接 VPN 网关超时",
             "内置连接组件缺失或不可信，请重新安装后台服务":
            return .other
        default:
            if detail.hasPrefix("这台 Mac 找不到路由器")
                || detail.hasPrefix("登录已通过，但配置 Cisco 网络超时")
                || detail.hasPrefix("登录已通过，但连续配置 Cisco 网络失败")
                || loginUnsupported(detail)
                || detail.hasPrefix("登录未通过") {
                return .other
            }
            return .ownLogin
        }
    }

    /// The engine reports an expired approval as
    /// "手机上的批准已超时，N 秒后…" or "…，N 分钟后…" (§21.19, §30.9).
    static let expiredPrefix = "手机上的批准已超时"

    static func retryDelay(_ detail: String) -> Int? {
        for (unit, scale) in [(" 秒后", 1), (" 分钟后", 60)] {
            guard let range = detail.range(of: unit) else { continue }
            let digits = detail[..<range.lowerBound].reversed().prefix { $0.isNumber }
            if let value = Int(String(digits.reversed())) { return value * scale }
        }
        return nil
    }

    private(set) var card: Card?
    private var hiding = Hidden.no
    private var requests = 0

    var hidden: Bool { hiding != .no }
    var isVisible: Bool { card != nil && !hidden }

    mutating func handle(_ signal: Signal, now: Date = Date()) -> Effect {
        switch signal {
        case .newAttempt:
            // Later status readbacks cannot turn an answered request back into a phone prompt.
            // Only a new CLI attempt or a real new approval wait can start one.
            return close(success: false)
        case .cutOff:
            if card?.stage == .cutOff { return .none }
            let next = Card(kind: .network, request: 1, since: now, stage: .cutOff)
            card = next
            hiding = .no
            return .show(next)
        case .sitesAnswer:
            return card?.kind == .network ? close(success: true) : .none
        case .ownLogin:
            // Never open the phone-approval bubble before the engine actually
            // enters awaitingApproval (§120). Keep an active post-approval or
            // expiry card on unrelated status readbacks; if a waiting card was
            // up and the state left awaitingApproval without a reply, close it.
            guard let current = card else { return .none }
            if current.stage == .gatewayReply || current.stage == .configuring || current.stage == .expired
                || current.stage == .code || current.stage == .failed {
                return .none
            }
            return close(success: false)
        case .challenge:
            // Shown whenever the gateway asks, whatever came before: the
            // login cannot go on without the answer (§126).
            if card?.stage == .code { return .none }
            let next = Card(kind: .challenge, request: 1, since: now, stage: .code)
            card = next
            hiding = .no
            return .show(next)
        case .approval:
            if let card, card.kind == .approval, card.stage == .waiting {
                return .none  // the same state pushed again
            }
            requests += 1
            let next = Card(kind: .approval, request: max(requests, 1), since: now)
            card = next
            hiding = .no
            return .show(next)
        case .gatewayReply, .configuring:
            // Only update an existing phone-approval wait; a quick login that
            // needed no phone approval never opens the bubble (§120).
            guard let previous = card else { return .none }
            let stage: Stage = signal == .configuring ? .configuring : .gatewayReply
            guard previous.stage != stage, !(previous.stage == .configuring && stage == .gatewayReply) else { return .none }
            let next = Card(kind: previous.kind, request: previous.request,
                            since: previous.since, stage: stage)
            card = next
            return hidden ? .none : .update(next)
        case .expired(let seconds):
            // The wait is over without an answer: say so and when the next
            // request goes out, instead of "网关已回应" (user, 2026-11-24).
            if card?.stage == .expired { return .none }
            let previous = card
            let next = Card(kind: previous?.kind ?? .approval, request: max(requests, 1), since: now,
                            stage: .expired, retryAt: seconds >= 0 ? now.addingTimeInterval(TimeInterval(seconds)) : nil)
            card = next
            let wasHidden = hidden
            hiding = .no
            return previous == nil || wasHidden ? .show(next) : .update(next)
        case .failed(let reason):
            // Only where the user was already asked for something; any other
            // refusal is the notification's and the panel's to tell.
            guard let previous = card, previous.stage != .failed else { return .none }
            let next = Card(kind: previous.kind, request: previous.request, since: now, stage: .failed, failure: reason)
            card = next
            let wasHidden = hidden
            hiding = .no
            return wasHidden ? .show(next) : .update(next)
        case .establishing:
            guard var current = card, current.stage == .waiting || current.stage == .gatewayReply else { return .none }
            current.stage = .establishing
            card = current
            return hidden ? .none : .update(current)
        case .connected:
            requests = 0
            // Up again after a drop, but no site has answered yet.
            return close(success: card?.kind != .network)
        case .ended:
            requests = 0
            return close(success: false)
        case .other:
            return close(success: false)
        }
    }

    /// The user hid the card: it stays away for this wait only.
    mutating func hide() {
        hiding = .byUser
    }

    /// The menu-bar panel says the same and is open.
    mutating func stepAside() {
        if !hidden { hiding = .forPanel }
    }

    /// The panel closed: bring back a card that stepped aside for it and
    /// still waits for the user (§126, §132).
    mutating func reopen() -> Card? {
        guard let current = card, hiding == .forPanel, current.needsUser else { return nil }
        hiding = .no
        return current
    }

    private mutating func close(success: Bool) -> Effect {
        defer { card = nil; hiding = .no }
        guard var current = card else { return .none }
        if hidden { return .hide }
        if success {
            current.stage = .connected
            return .finish(current)
        }
        return .hide
    }
}

extension ApprovalPromptTracker.Card {
    var title: String {
        switch (stage, kind) {
        case (.cutOff, _), (.waiting, .network): return "上不了网了"
        case (.connected, .network): return "恢复了"
        case (.code, _): return "输入验证码"
        case (.expired, _): return "手机确认已超时"
        case (.failed, _): return failure ?? "登录没有完成"
        case (.gatewayReply, .challenge): return "已提交，等网关确认"
        case (.gatewayReply, _): return "网关已回应"
        case (.configuring, _): return "正在配置 Cisco 网络"
        case (.connected, _): return "已连接"
        case (.establishing, .approval): return "已确认，正在连接…"
        case (.establishing, _): return "正在建立连接…"
        case (.waiting, .approval): return "在手机上点确认"
        case (.waiting, .ownLogin), (.waiting, .challenge): return "正在登录 Cisco"
        }
    }

    /// How long the engine waits for an answer (CHALLENGE_WAIT_SECS in
    /// core/src/oc_engine/challenge.rs; scripts/approval-prompt-test.sh
    /// compares the two).
    static let codeLimit: TimeInterval = 300

    /// Under the field: the time left, and that the Mac is offline until the
    /// login is through, so a code sent to it by mail cannot arrive.
    static func codeNote(waited: TimeInterval, held: Bool) -> String {
        let left = codeLimit - max(0, waited)
        return (left > 0 ? "还剩 " + clock(left) : "时间到了")
            + (held ? " · 登录期间电脑暂停上网，请在手机上看" : " · 只用这一次，不会保存")
    }

    /// The gateway's words fit under the title when they are one short line.
    static func codeSubtitle(_ question: String?) -> String? {
        guard let question else { return "正在读取网关的提示…" }
        let width = question.unicodeScalars.reduce(0) { $0 + ($1.value > 0x2E80 ? 2 : 1) }
        return question.contains("\n") || width > 36 ? nil : question
    }

    func subtitle(now: Date) -> String {
        switch stage {
        case .cutOff: return "Cisco 连着，但网站都没有应答"
        case .connected: return "可以继续工作了"
        case .code: return "按网关的提示填"
        case .failed: return "已停止登录"
        case .expired:
            // Short enough for the bubble's one line.
            let count = request > 1 ? "第 \(request) 次 · " : ""
            let auto = count.isEmpty ? "自动重发" : "重发"
            guard let retryAt else { return count + "稍后" + auto }
            let left = retryAt.timeIntervalSince(now)
            return left > 0.5 ? count + Self.clock(left) + " 后" + auto : "正在重新发起…"
        case .configuring: return "隧道协商完成 · " + Self.clock(now.timeIntervalSince(since))
        // A choice such as "1" can send a request to the phone (§126).
        case .gatewayReply where kind == .challenge:
            return "手机有请求就点确认 · " + Self.clock(now.timeIntervalSince(since))
        case .gatewayReply: return "等待连接结果 · " + Self.clock(now.timeIntervalSince(since))
        case .establishing: return "马上就好"
        case .waiting:
            let waited = Self.clock(now.timeIntervalSince(since))
            switch kind {
            case .approval:
                return request > 1 ? "第 \(request) 次请求 · \(waited)" : "登录请求已发到手机 · \(waited)"
            case .ownLogin, .challenge, .network:
                // No phone yet: the password has not reached the gateway
                // (the real wait is .approval, §30.9, §116).
                return "正在连 VPN 网关 · " + Self.clock(now.timeIntervalSince(since))
            }
        }
    }

    /// m:ss, never negative.
    static func clock(_ seconds: TimeInterval) -> String {
        let s = max(0, Int(seconds))
        return String(format: "%d:%02d", s / 60, s % 60)
    }
}
