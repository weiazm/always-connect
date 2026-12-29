import Foundation

// Approval card contract (DESIGN.md §29): Sources/App/ApprovalPromptTracker.swift
// alone. Which state stream shows, updates, finishes or hides the card.

var failures = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "PASS" : "FAIL", name)
    if !ok { failures += 1 }
}

@main
struct ApprovalPromptTest {
    static func main() {
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        func at(_ s: TimeInterval) -> Date { t0.addingTimeInterval(s) }
        typealias T = ApprovalPromptTracker

        // 1 Cisco: password in -> approval -> approved -> connected
        var t = T()
        check(t.handle(.other, now: at(0)) == .none, "nothing to hide before a wait")
        check(t.handle(.establishing, now: at(0)) == .none, "connecting without a wait shows nothing")
        guard case .show(let c1) = t.handle(.approval, now: at(1)) else {
            check(false, "approval shows the card"); exit(1)
        }
        check(c1.kind == .approval && c1.request == 1 && c1.stage == .waiting, "first request, waiting")
        check(t.handle(.approval, now: at(2)) == .none, "the same state pushed again changes nothing")
        check(c1.title == "在手机上点确认", "title: \(c1.title)")
        check(c1.subtitle(now: at(24)) == "登录请求已发到手机 · 0:23", "subtitle: \(c1.subtitle(now: at(24)))")
        guard case .update(let c2) = t.handle(.establishing, now: at(30)) else {
            check(false, "approved -> establishing updates"); exit(1)
        }
        check(c2.stage == .establishing && c2.title == "已确认，正在连接…", "establishing: \(c2.title)")
        guard case .finish(let c3) = t.handle(.connected, now: at(33)) else {
            check(false, "connected finishes"); exit(1)
        }
        check(c3.stage == .connected && c3.title == "已连接", "connected card")
        check(!t.isVisible && t.handle(.connected, now: at(34)) == .none, "card gone after finishing")

        // 2 approval expired -> retry -> second request; count resets on connect
        _ = t.handle(.approval, now: at(100))
        check(t.handle(.other, now: at(220)) == .hide, "expired approval (retry wait) hides")
        guard case .show(let c4) = t.handle(.approval, now: at(280)) else {
            check(false, "new push shows again"); exit(1)
        }
        check(c4.request == 2 && c4.subtitle(now: at(345)) == "第 2 次请求 · 1:05",
              "second request: \(c4.subtitle(now: at(345)))")
        _ = t.handle(.connected, now: at(300))
        guard case .show(let c5) = t.handle(.approval, now: at(900)) else {
            check(false, "after connect"); exit(1)
        }
        check(c5.request == 1, "request count resets after connecting")

        // 3 hidden by the user: stays hidden for this wait, back next request
        t.hide()
        check(!t.isVisible, "hidden")
        check(t.handle(.approval, now: at(901)) == .none, "repeat push keeps it hidden")
        check(t.handle(.establishing, now: at(902)) == .none, "no update while hidden")
        check(t.handle(.other, now: at(903)) == .hide, "wait ends")
        guard case .show(let c6) = t.handle(.approval, now: at(960)) else {
            check(false, "next request shows again"); exit(1)
        }
        check(c6.request == 2, "hidden wait still counted")
        t.hide()
        check(t.handle(.connected, now: at(970)) == .hide, "connected while hidden: no success flash")

        // 4 manual disconnect during a wait hides and resets the count
        _ = t.handle(.approval, now: at(1000))
        check(t.handle(.ended, now: at(1010)) == .hide, "disconnect hides")
        if case .show(let c7) = t.handle(.approval, now: at(1100)) {
            check(c7.request == 1, "count reset by disconnect")
        } else { check(false, "show after disconnect") }

        // 5 own connection without phone approval: never shows the bubble (§120)
        var o = T()
        check(o.handle(.newAttempt, now: at(0)) == .none, "new attempt does not show the bubble")
        check(o.handle(.ownLogin, now: at(3)) == .none, "authenticating before phone approval shows nothing")
        check(o.handle(.gatewayReply, now: at(4)) == .none, "quick gateway reply without approval shows nothing")
        check(o.handle(.configuring, now: at(5)) == .none, "configuring without approval shows nothing")
        check(o.handle(.establishing, now: at(6)) == .none, "establishing without approval shows nothing")
        check(o.handle(.connected, now: at(7)) == .none && !o.isVisible, "fast connect never flashes the bubble")

        // 5b pre-tunnel failures and retry backoff never pop up the bubble and clear any stale card
        for detail in [
            "连接在隧道建立前中断",
            "无法到达 VPN 网关",
            "VPN 网关拒绝连接",
            "连接 VPN 网关超时",
            "openconnect exited",
            "这台 Mac 找不到路由器，登录发不出去；网络恢复后自动继续，久了可关开一次 Wi-Fi",
            "网关没有这个登录组（Group），请在账号设置里清空或修改 Group",
            "VPN 网关需要客户端证书，请在设置的「账号」页选择证书",
            "网关要求额外验证输入，AlwaysConnect 暂不支持",
            "网关有多个登录组，请在设置的「账号」页填写 Group",
            "网关要求在浏览器里完成单点登录（SAML），AlwaysConnect 暂不支持",
            "网关要求先检查这台 Mac 的安全状态（HostScan），AlwaysConnect 暂不支持",
            "网关要求两张客户端证书，AlwaysConnect 暂不支持",
            "网关要求先修改密码。改好后在设置的「账号」页更新密码，再重新连接",
            "登录未通过（可能是账号密码错误，或网关要求额外验证）",
        ] {
            check(T.ownLoginSignal(detail) == .other, "failure detail closes wait: \(detail)")
        }
        var failLoop = T()
        for attempt in 1...4 {
            check(failLoop.handle(T.ownLoginSignal("spawning openconnect (attempt \(attempt), credential password)"), now: at(Double(attempt * 10))) == .none,
                  "retry attempt \(attempt) never shows")
            check(failLoop.handle(T.ownLoginSignal("连接在隧道建立前中断"), now: at(Double(attempt * 10 + 1))) == .none,
                  "pre-tunnel failure \(attempt) never shows")
            check(!failLoop.isVisible, "card stays invisible during backoff \(attempt)")
        }

        // 6 own connection: authenticating, then the engine confirms a real phone approval wait
        var w = T()
        check(w.handle(.ownLogin, now: at(0)) == .none, "pre-approval authenticating stays silent")
        if case .show(let w1) = w.handle(.approval, now: at(4)) {
            check(w1.kind == .approval && w1.request == 1, "first real approval is request 1 (got \(w1.request))")
        } else { check(false, "real approval shows the approval card") }
        _ = w.handle(.other, now: at(130))
        if case .show(let w2) = w.handle(.approval, now: at(190)) {
            check(w2.request == 2, "re-asked approval is request 2")
        } else { check(false, "re-ask shows") }
        // Dropping back to authenticating without a reply/exit still hides a stale waiting card.
        check(w.handle(.ownLogin, now: at(195)) == .hide && !w.isVisible, "leaving awaitingApproval without reply hides card")

        // The own engine reports an HTTP result after a real phone wait before the tunnel is ready.
        var response = T()
        _ = response.handle(.approval, now: at(23))
        if case .update(let reply) = response.handle(.gatewayReply, now: at(51)) {
            check(reply.title == "网关已回应" && reply.subtitle(now: at(55)) == "等待连接结果 · 0:32",
                  "reply clears the phone instruction and keeps elapsed time")
            check(response.handle(.gatewayReply, now: at(56)) == .none, "repeated reply does not restart the wait")
        } else { check(false, "gateway response updates the visible approval card") }
        if case .update(let configuring) = response.handle(.configuring, now: at(52)) {
            check(configuring.title == "正在配置 Cisco 网络" && configuring.subtitle(now: at(54)).hasSuffix("0:31"),
                  "accepted tunnel changes the stage without reporting a connected VPN")
        } else { check(false, "negotiated tunnel updates the card") }
        check(response.handle(.gatewayReply, now: at(55)) == .none, "late generic reply cannot undo tunnel negotiation")
        check(T.ownLoginSignal("tunnel negotiation accepted") == .configuring, "only complete negotiation selects configuring")
        check(response.handle(.ownLogin, now: at(56)) == .none, "an unrelated status cannot repeat the phone instruction")
        if case .finish = response.handle(.connected, now: at(67)) {} else { check(false, "actual readiness closes response stage") }
        _ = response.handle(.approval, now: at(80))
        response.hide()
        check(response.handle(.gatewayReply, now: at(84)) == .none && !response.isVisible,
              "a hidden wait remains hidden on gateway reply")
        check(response.handle(.ended, now: at(85)) == .hide, "a rejected login ends without success")
        if case .show = response.handle(.approval, now: at(90)) {} else { check(false, "a fresh attempt can prompt again") }
        check(T.ownLoginSignal("approval answered") == .gatewayReply && T.ownLoginSignal("openconnect exited") == .other,
              "only the credential HTTP response selects the response stage; exit closes it")

        _ = response.handle(.gatewayReply, now: at(92))
        check(response.handle(T.ownLoginSignal("连接在隧道建立前中断"), now: at(93)) == .hide && !response.isVisible,
              "pre-tunnel failure closes a post-reply card instead of stranding it")
        _ = response.handle(.approval, now: at(94))
        _ = response.handle(.gatewayReply, now: at(95))
        check(response.handle(.newAttempt, now: at(96)) == .hide, "new attempt retires the old reply")
        if case .show(let retry) = response.handle(.approval, now: at(98)) {
            check(retry.stage == .waiting && retry.since == at(98), "fresh approval gets its own waiting clock")
        } else { check(false, "fresh approval may prompt again") }

        check(T.Card.clock(-3) == "0:00" && T.Card.clock(3600) == "60:00", "clock")

        // An expired request says so and counts down to the next one (2026-11-24).
        check(T.ownLoginSignal("手机上的批准已超时，30 秒后重新发起批准") == .expired(30)
              && T.ownLoginSignal("手机上的批准已超时，5 分钟后重新发起批准") == .expired(300)
              && T.ownLoginSignal("手机上的批准已超时") == .expired(-1), "expiry details parse")
        var expiry = T()
        _ = expiry.handle(.approval, now: at(0))
        _ = expiry.handle(.gatewayReply, now: at(100))
        if case .update(let late) = expiry.handle(.expired(120), now: at(101)) {
            check(late.title == "手机确认已超时" && late.subtitle(now: at(101)) == "2:00 后自动重发"
                  && late.subtitle(now: at(220)) == "0:01 后自动重发"
                  && late.subtitle(now: at(222)) == "正在重新发起…", "expiry replaces the gateway reply and counts down")
        } else { check(false, "expiry updates the card") }
        check(expiry.handle(.expired(120), now: at(110)) == .none, "the same expiry pushed again changes nothing")
        check(expiry.handle(.ownLogin, now: at(111)) == .none, "a status readback keeps the expiry card")
        check(expiry.handle(.newAttempt, now: at(221)) == .hide, "the next attempt retires the expiry card")
        if case .show(let second) = expiry.handle(.approval, now: at(222)) {
            check(second.request == 2 && second.subtitle(now: at(222)).hasPrefix("第 2 次请求"), "the next push counts as request 2")
        } else { check(false, "next push shows") }
        _ = expiry.handle(.expired(60), now: at(322))
        check(expiry.card?.subtitle(now: at(322)) == "第 2 次 · 1:00 后重发", "later expiries name the count")
        var hiddenExpiry = T()
        _ = hiddenExpiry.handle(.approval, now: at(0))
        hiddenExpiry.hide()
        if case .show = hiddenExpiry.handle(.expired(30), now: at(100)) {} else { check(false, "expiry ends a hidden wait and shows") }

        // 7 gateway extra challenge after password (§126): shown strictly on demand
        check(T.ownLoginSignal("网关要求输入验证码") == .challenge, "challenge detail maps to .challenge")
        check(T.ownLoginSignal("challenge answered") == .gatewayReply, "challenge answered maps to .gatewayReply")
        // 8 a second step that failed stays on the card (§132)
        for (detail, title) in [
            ("二次验证没有通过，已停止登录。请重新连接再验证一次", "验证码没通过"),
            ("密码或验证码没有通过，已停止登录。请核对密码后重新连接", "密码或验证码没通过"),
            ("没有及时输入验证码，已停止登录。请重新连接", "没有及时输入验证码"),
            ("手机上的登录确认没有通过，已停止重连。确认手机能上网后点「重新连接」", "手机确认没通过"),
        ] {
            check(T.ownLoginSignal(detail) == .failed(title), "stopped at the second step: \(title)")
        }
        check(T.stoppedLogin("手机上的登录确认没有通过，30 秒后重新发起") == nil, "a login that goes on by itself has not stopped")
        check(T.stoppedLogin("账号或密码被拒绝，请检查凭据") == nil, "a refused password offers no quick retry")
        var silent = T()
        check(silent.handle(.failed("验证码没通过"), now: at(0)) == .none && !silent.isVisible, "a failure alone opens no card")
        // Clicking 连接 leaves the panel open while the phone is asked: the
        // card steps aside and comes back when the panel closes (0.7.22 lost it).
        var aside = T()
        guard case .show(let asked) = aside.handle(.approval, now: at(0)) else { check(false, "phone wait"); exit(1) }
        aside.stepAside()
        check(!aside.isVisible && aside.handle(.approval, now: at(2)) == .none, "the open panel keeps the phone card away")
        check(aside.reopen() == asked && aside.isVisible, "the phone card is back when the panel closes, same clock")
        check(aside.reopen() == nil, "a card on screen is not opened twice")
        aside.hide()
        aside.stepAside()
        check(aside.reopen() == nil && !aside.isVisible, "closed with ×, it stays away for this wait")
        guard case .show = aside.handle(.expired(30), now: at(100)) else { check(false, "expiry shows again"); exit(1) }
        aside.stepAside()
        check(aside.reopen()?.stage == .expired, "an expired request comes back too")
        _ = aside.handle(.newAttempt, now: at(130))
        _ = aside.handle(.approval, now: at(131))
        aside.stepAside()
        _ = aside.handle(.gatewayReply, now: at(140))
        check(aside.reopen() == nil, "nothing to do any more: the card does not come back")
        check(aside.handle(.failed("手机确认没通过"), now: at(141)) == .show(aside.card!), "a failure shows even after stepping aside")
        var ch = T()
        check(ch.handle(.ownLogin, now: at(0)) == .none, "normal login before challenge shows nothing")
        guard case .show(let codeCard) = ch.handle(.challenge, now: at(5)) else {
            check(false, "challenge opens the code card"); exit(1)
        }
        check(codeCard.kind == .challenge && codeCard.stage == .code && codeCard.title == "输入验证码",
              "code card fields: \(codeCard.title)")
        check(T.Card.codeSubtitle("短信已发到尾号 00 的手机") == "短信已发到尾号 00 的手机"
              && T.Card.codeSubtitle("选一种：\n1. 推送\n2. 短信") == nil
              && T.Card.codeSubtitle(String(repeating: "长", count: 19)) == nil, "only one short line stands under the title")
        check(T.Card.codeNote(waited: 48, held: true) == "还剩 4:12 · 登录期间电脑暂停上网，请在手机上看"
              && T.Card.codeNote(waited: 300, held: false).hasPrefix("时间到了"), "the note counts down and says the Mac is offline")
        check(ch.handle(.challenge, now: at(10)) == .none, "duplicate challenge keeps clock")
        check(ch.handle(.ownLogin, now: at(11)) == .none, "unrelated status keeps code card")
        ch.stepAside()
        check(!ch.isVisible, "code card hidden while menu-bar panel is open")
        if let restored = ch.reopen() {
            check(restored == codeCard && ch.isVisible, "reopen restores the same pending code card")
        } else { check(false, "reopen returns pending code card") }
        if case .update(let sent) = ch.handle(.gatewayReply, now: at(20)) {
            check(sent.kind == .challenge && sent.stage == .gatewayReply && sent.title == "已提交，等网关确认"
                  && sent.subtitle(now: at(32)) == "手机有请求就点确认 · 0:27",
                  "submitted code updates title: \(sent.title)")
        } else { check(false, "challenge answered updates code card") }
        if case .update(let conf) = ch.handle(.configuring, now: at(22)) {
            check(conf.stage == .configuring && conf.title == "正在配置 Cisco 网络", "challenge configuring stage")
        } else { check(false, "configuring updates challenge card") }
        if case .finish(let done) = ch.handle(.connected, now: at(24)) {
            check(done.stage == .connected && done.title == "已连接", "connected finishes challenge card")
        } else { check(false, "connected finishes challenge card") }

        // The gateway asks again, or asks something else: a fresh card each time.
        var again = T()
        guard case .show(let first) = again.handle(.challenge, now: at(0)) else { check(false, "first question"); exit(1) }
        _ = again.handle(.gatewayReply, now: at(5))
        if case .show(let second) = again.handle(.challenge, now: at(6)) {
            check(second.stage == .code && second.since != first.since, "a further question opens an empty card")
        } else { check(false, "a further question opens the card again") }

        // A rejected or timed-out code hides cleanly without a success flash.
        var chFail = T()
        _ = chFail.handle(.challenge, now: at(30))
        _ = chFail.handle(.gatewayReply, now: at(35))
        check(chFail.handle(T.ownLoginSignal("二次验证没有通过，已停止登录。请重新连接再验证一次"), now: at(37))
              == .update(chFail.card!) && chFail.card?.stage == .failed && chFail.card?.title == "验证码没通过"
              && chFail.card?.subtitle(now: at(38)) == "已停止登录", "a rejected code stays on the card and says so")
        check(chFail.handle(.ownLogin, now: at(38)) == .none && chFail.isVisible, "a status readback keeps the failure")
        check(chFail.handle(.newAttempt, now: at(39)) == .hide, "the next login takes the failure away")
        _ = chFail.handle(.challenge, now: at(40))
        check(chFail.handle(.ended, now: at(45)) == .hide && !chFail.isVisible, "disconnect hides pending code card")

        // Cisco up and no site answers (§134.5).
        var net = T()
        guard case .show(let cut) = net.handle(.cutOff, now: at(50)) else { check(false, "no site answers: the bubble shows"); exit(1) }
        check(cut.title == "上不了网了" && cut.subtitle(now: at(51)) == "Cisco 连着，但网站都没有应答" && cut.needsUser,
              "no site answers: says so")
        check(net.handle(.cutOff, now: at(55)) == .none, "still cut off: one bubble, not one per check")
        guard case .finish(let back) = net.handle(.sitesAnswer, now: at(60)) else { check(false, "sites answer again"); exit(1) }
        check(back.title == "恢复了" && !net.isVisible, "sites answer again: 恢复了, then gone")
        check(net.handle(.sitesAnswer, now: at(61)) == .none, "a healthy network opens nothing")
        _ = net.handle(.cutOff, now: at(70))
        net.hide()
        check(net.handle(.cutOff, now: at(75)) == .none && net.handle(.sitesAnswer, now: at(80)) == .hide, "× keeps it away until the end of it")
        _ = net.handle(.cutOff, now: at(90))
        check(net.handle(.other, now: at(91)) == .hide, "the connection dropped: the icon and the panel tell the rest")
        _ = net.handle(.cutOff, now: at(92))
        check(net.handle(.connected, now: at(93)) == .hide, "connected again is not yet online again")
        var login = T()
        _ = login.handle(.approval, now: at(100))
        check(login.handle(.sitesAnswer, now: at(101)) == .none && login.isVisible, "a login's card is not the network's to close")

        print(failures == 0 ? "ALL PASS" : "\(failures) FAILED")
        exit(failures == 0 ? 0 : 1)
    }
}
