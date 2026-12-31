import AppKit
import SwiftUI

@main
struct GatewayStatusHarness {
    static func check(_ ok: @autoclosure () -> Bool, _ message: String) {
        guard ok() else {
            FileHandle.standardError.write(Data("FAIL \(message)\n".utf8))
            exit(1)
        }
    }

    static func status(_ client: HelperClient, rejected: Bool, render: Bool = false) {
        let header = PanelStatusHeader(client: client, subtitle: "测试服务器 · 已连接 5 分钟")
        let button = NSButton()
        StatusLook.updateMenuButton(button, client: client)
        check(header.badge == (rejected ? .alert : .lock), "panel badge")
        check(header.look.color == (rejected ? .systemRed : .systemGreen), "panel colour")
        check(header.look.headline == (rejected ? "Cisco 网关证书校验失败" : "Cisco 已连接"), "panel headline")
        check(client.showsConnected == !rejected, "connection duration and traffic visibility")
        if rejected {
            check(!header.subtitle.contains("已连接") && header.subtitle == client.certificateProtectionText, "subtitle")
            check(button.toolTip?.contains("证书校验失败") == true && button.toolTip?.contains("已连接") == false, "menu tooltip")
        }
        let reference = GlobeIcon.image(rejected ? .alert : .lock)
        check(button.image?.tiffRepresentation == reference.tiffRepresentation, "menu image")
        if render {
            let view = NSHostingView(rootView: header.padding().frame(width: 360, height: 110)
                .background(Color.white).environment(\.colorScheme, .light))
            view.frame = NSRect(x: 0, y: 0, width: 360, height: 110)
            let window = NSWindow(contentRect: view.frame, styleMask: .borderless, backing: .buffered, defer: false)
            window.contentView = view
            view.layoutSubtreeIfNeeded()
            guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { exit(1) }
            view.cacheDisplay(in: view.bounds, to: rep)
            var red = 0
            var green = 0
            for x in stride(from: 0, to: rep.pixelsWide, by: 2) {
                for y in stride(from: 0, to: rep.pixelsHigh, by: 2) {
                    guard let c = rep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB), c.alphaComponent > 0.5 else { continue }
                    let (r, g, b) = (c.redComponent, c.greenComponent, c.blueComponent)
                    if r > 0.55 && r > 1.4 * g && r > 1.4 * b { red += 1 }
                    if g > 0.45 && g > 1.3 * r && g > 1.2 * b { green += 1 }
                }
            }
            check(rejected ? (red > 3 && green == 0) : green > 3, "offscreen header pixels red=\(red) green=\(green)")
        }
    }

    static func main() throws {
        _ = NSApplication.shared
        let trace = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
        let events = trace.split(separator: "\n").filter { $0.hasPrefix("GATEWAY_TRUST ") }
        check(events == ["GATEWAY_TRUST accepted", "GATEWAY_TRUST rejected", "GATEWAY_TRUST accepted"], "TLS fixture ordered trust callbacks")
        let retrying = HelperClient()
        retrying.state = .reconnecting
        retrying.dropRetryCount = 29
        check(retrying.stateLine == "连接重试 29 轮", "reconnection alone does not claim the network is blocked")
        retrying.networkHeld = true
        check(retrying.stateLine == "网络已拦截 · 连接重试 29 轮", "reconnection count identifies transport attempts")
        retrying.detail = "等待网络恢复"
        check(retrying.stateLine == "等待网络恢复", "offline waiting does not imply another retry")
        // §116: before the password reaches the gateway, the own login
        // never mentions the phone; a known reason replaces the wait line.
        let logging = HelperClient()
        logging.state = .authenticating
        check(logging.stateLine == "正在连 VPN 网关…" && !logging.stateLine.contains("手机"), "own login before the password: \(logging.stateLine)")
        logging.lastError = "这台 Mac 找不到路由器，登录发不出去；网络恢复后自动继续，久了可关开一次 Wi-Fi"
        check(logging.stateLine == logging.lastError, "own login names the lost router")
        logging.state = .awaitingApproval
        check(logging.stateLine == "等你在手机上确认登录", "the phone appears once the gateway waits on it")
        let own = HelperClient()
        for (phase, state, held) in [("protected_login", HelperClient.State.authenticating, true),
                                     ("reconnecting", .reconnecting, true), ("engine_less_hold", .disconnected, true),
                                     ("connected", .connected, false), ("disconnected", .disconnected, false)] {
            own.state = state
            own.updateNetworkHeld(for: state)
            switch state {
            case .connected: break
            case .disconnected: own.networkHoldReplies.last!(held)
            default: own.service.holds.last!(held)
            }
            check(reportedHolding(own) == held, "\(phase): CLI status matches the service hold")
        }
        own.state = .reconnecting
        own.updateNetworkHeld(for: .reconnecting)
        let lateHold = own.service.holds.last!
        own.state = .connected
        own.updateNetworkHeld(for: .connected)
        lateHold(true)
        check(!reportedHolding(own), "late reconnect reply cannot set holding after connection")
        let login = HelperClient()
        for (state, detail, expected) in [(HelperClient.State.authenticating, "approval answered", "网关已回应，等待连接结果"),
                                          (.awaitingApproval, "tunnel negotiation accepted", "隧道协商完成，正在配置 Cisco 网络")] {
            login.state = state
            login.detail = detail
            let header = PanelStatusHeader(client: login, subtitle: detail)
            check(header.subtitle == expected && header.look.headline == "正在连接…", "panel shows the real login phase")
            check(login.stateLine == expected && !login.showsConnected, "progress does not announce a live VPN")
        }
        // §132: the icon says whose turn it is, and the panel never shows the
        // engine's English.
        for (state, detail, badge, headline) in [(HelperClient.State.awaitingApproval, "awaiting approval", GlobeIcon.Badge.phone, "在手机上点确认"),
                                                 (.authenticating, "网关要求输入验证码", .code, "输入验证码"),
                                                 (.authenticating, "spawning openconnect (attempt 1, credential password)", .busy, "正在连接…"),
                                                 (.awaitingApproval, "tunnel negotiation accepted", .busy, "正在连接…")] {
            login.state = state
            login.detail = detail
            let header = PanelStatusHeader(client: login, subtitle: "")
            let button = NSButton()
            StatusLook.updateMenuButton(button, client: login)
            check(header.badge == badge && header.look.headline == headline, "\(detail): \(header.badge) \(header.look.headline)")
            check(button.image?.tiffRepresentation == GlobeIcon.image(badge).tiffRepresentation, "\(detail): menu image")
        }
        login.state = .authenticating
        login.detail = "网络已更新，等待确认 VPN 接口；断线保护保持"
        login.loginChallengePending = true
        let still = PanelStatusHeader(client: login, subtitle: login.detail)
        check(still.badge == .code && still.look.headline == "输入验证码" && still.subtitle.isEmpty,
              "a word from the service does not take the question away")
        // F-16: waiting for macOS keychain key permission tells the user plainly.
        login.loginChallengePending = false
        login.awaitingCertificatePermission = true
        let keyPrompt = PanelStatusHeader(client: login, subtitle: "")
        check(login.stateLine == "等你允许使用证书"
              && keyPrompt.look.headline == "等你允许使用证书"
              && keyPrompt.badge == .code,
              "key permission prompt shows 等你允许使用证书")
        login.awaitingCertificatePermission = false
        login.loginChallengePending = false
        check(GlobeIcon.image(.phone).tiffRepresentation != GlobeIcon.image(.busy).tiffRepresentation, "the user's turn looks different")
        login.state = .awaitingApproval
        login.gatewayTrustFailed = true
        let rejected = PanelStatusHeader(client: login, subtitle: login.detail)
        check(rejected.look.headline == StatusLook.certificateHeadline && rejected.subtitle == login.certificateProtectionText,
              "certificate failure takes priority over the last progress report")
        let c = HelperClient()
        let pin = "synthetic-session"
        for event in events {
            c.observeRelayTrust(event == "GATEWAY_TRUST accepted", pin: pin, generation: 1)
            if event == "GATEWAY_TRUST rejected" {
                status(c, rejected: true, render: true)
                check(c.certificateProtectionText.contains("尚未确认"), "before protection reply")
                c.service.rejections.last!.1(true)
                check(c.certificateProtectionText.contains("网络已拦截"), "after verified hold")
                check(reportedHolding(c), "certificate rejection hold reaches CLI status")
                for raw in 0...5 {
                    c.state = HelperClient.State(rawValue: raw)!
                    c.confirmRelayRecovery()
                    status(c, rejected: true)
                }
                c.state = .connected
            } else if c.gatewayTrustFailed {
                status(c, rejected: true)
                c.service.recoveries.last!.1(false)
                c.confirmRelayRecovery()
                c.service.recoveries.last!.1(true)
            }
        }
        status(c, rejected: false, render: true)
        check(Notifier.shared.failures == 1, "one notice for repeated certificate failures")

        c.observeRelayTrust(false, pin: pin, generation: 1)
        c.observeRelayTrust(true, pin: pin, generation: 1)
        let oldRecovery = c.service.recoveries.last!
        let oldHold = c.service.rejections.last!
        c.observeRelayTrust(false, pin: pin, generation: 1)
        oldRecovery.1(true)
        oldHold.1(true)
        check(!c.rejectedLoginHeld, "older incident cannot confirm protection")
        status(c, rejected: true)
        c.relayGeneration += 1
        c.observeRelayTrust(true, pin: pin, generation: 1)
        c.protectsDrops = false
        c.service.rejections.last!.1(true)
        check(c.certificateProtectionText.contains("断线保护已关闭"), "protection disabled")
        status(c, rejected: true)

        // §175.4: no answer is not a no; the App asks again by itself, a bounded number of times.
        for answersAt in [2, 99] {
            let slow = HelperClient()
            slow.observeRelayTrust(false, pin: pin, generation: 1)
            slow.silent = true
            slow.observeRelayTrust(true, pin: pin, generation: 1)
            while !slow.later.isEmpty {
                if slow.asked == answersAt { slow.silent = false }
                slow.later.removeFirst()()
                slow.service.recoveries.popLast()?.1(true)
            }
            check(slow.gatewayTrustFailed == (answersAt == 99) && slow.asked == min(answersAt, 6),
                  "an unanswered recovery check is asked again (asked \(slow.asked) times)")
        }

        // Logged in is not enough for the green lock (§134.5).
        let online = HelperClient()
        let button = NSButton()
        func shows(_ badge: GlobeIcon.Badge, _ words: String) -> Bool {
            StatusLook.updateMenuButton(button, client: online)
            return online.statusBadge == badge && button.toolTip?.contains(words) == true
        }
        check(shows(.lock, "已连接"), "connected, nothing known yet: the lock")
        online.networkVerdict = .down
        check(shows(.alert, "上不了网") && PanelStatusHeader(client: online, subtitle: "").look.color == .systemRed,
              "connected and no site answers: red in the menu bar and the panel")
        online.networkVerdict = .ok
        check(shows(.lock, "已连接"), "sites answer again: the lock")
        online.state = .disconnected
        online.networkVerdict = .down
        check(shows(.none, "未连接"), "an old verdict does not outlive the connection")
        online.proxyOnlyRunning = true
        check(shows(.alert, "代理开着，但上不了网"), "the proxies alone, and no site answers")
        online.proxyOnlyRunning = false
        online.networkVerdict = .unknown
        online.detail = "本地网络恢复未确认，可点「恢复网络」"
        check(shows(.alert, "本地网络恢复未确认")
              && PanelStatusHeader(client: online, subtitle: "").look.color == .systemRed
              && PanelStatusHeader(client: online, subtitle: "").look.headline == "本地网络恢复未确认",
              "unconfirmed local network recovery never claims plain disconnected")
        online.detail = ""
        check(shows(.none, "未连接"), "confirmed recovery returns to plain disconnected")

        // Round-2 R2-10A: new App paired with outdated (e.g. v0.7.33) Helper during a drop
        // must fall back to getNetworkHeld instead of returning nil from egressRPC and
        // leaving networkHeld == false while PF is actually blocking.
        let outdated = HelperClient()
        outdated.state = .reconnecting
        outdated.networkHeld = false
        HelperInstaller.installedHelperMatchesBundle = false
        outdated.updateNetworkHeld(for: .reconnecting)
        check(outdated.networkHoldReplies.count == 1, "outdated Helper reconnecting falls back to fetchNetworkHeld")
        outdated.networkHoldReplies.last?(true)
        check(outdated.networkHeld && reportedHolding(outdated),
              "outdated Helper drop hold is truthfully reported in UI and CLI")
        HelperInstaller.installedHelperMatchesBundle = true

        // Round-2 R2-7A: pfConfirmed refreshes when held even while panel is closed,
        // and resets to true once disconnected & no longer held.
        let pfClient = HelperClient()
        pfClient.state = .reconnecting
        pfClient.pfConfirmed = true
        pfClient.updateNetworkHeld(for: .reconnecting)
        pfClient.service.holds.last?(true)
        check(pfClient.pfConfirmedRefreshCount == 1, "held transition refreshes pfConfirmed even when panel is closed")
        pfClient.pfConfirmed = false
        pfClient.state = .disconnected
        pfClient.updateNetworkHeld(for: .disconnected)
        pfClient.networkHoldReplies.last?(false)
        check(pfClient.pfConfirmed, "disconnected + unheld resets stale pfConfirmed=false back to true")

        print("PASS gateway certificate failure presentation, rendered header, menu image, tooltip, stale replies and verified recovery")
    }
}
