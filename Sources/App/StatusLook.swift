import AppKit
import SwiftUI

/// Headline and colour per situation for the panel header (UI-DESIGN.md
/// §三). The icon itself is GlobeIcon (globe + state badge, as the
/// user asked); `symbol` remains an SF Symbol fallback.
struct StatusLook {
    var symbol: String
    var color: NSColor
    var headline: String

    static let certificateHeadline = "Cisco 网关证书校验失败"

    static func of(_ state: HelperClient.State, held: Bool, hasCredentials: Bool, onDemand: Bool = false,
                   certificateRejected: Bool = false, pendingLogin: Bool = false, cutOff: Bool = false) -> StatusLook {
        if certificateRejected {
            return StatusLook(symbol: "exclamationmark.shield.fill", color: .systemRed, headline: certificateHeadline)
        }
        if pendingLogin && state == .disconnected {
            return StatusLook(symbol: "shield.lefthalf.fill", color: .systemYellow, headline: "Cisco 尚未连接")
        }
        switch state {
        case .connected where cutOff:
            return StatusLook(symbol: "exclamationmark.shield.fill", color: .systemRed, headline: "Cisco 连着，但上不了网")
        case .connected:
            return StatusLook(symbol: "checkmark.shield.fill", color: .systemGreen, headline: "Cisco 已连接")
        case .connecting, .authenticating:
            return StatusLook(symbol: "shield.lefthalf.fill", color: .systemYellow, headline: "正在连接…")
        case .awaitingApproval:
            return StatusLook(symbol: "iphone.radiowaves.left.and.right", color: .systemYellow,
                              headline: "在手机上点确认")
        case .reconnecting:
            return StatusLook(symbol: "exclamationmark.shield.fill", color: .systemRed,
                              headline: "Cisco 断了，正在重连")
        case .disconnected where held:
            return StatusLook(symbol: "exclamationmark.shield.fill", color: .systemRed,
                              headline: "未连接，网络仍处暂停")
        case .disconnected:
            return StatusLook(symbol: "shield.slash", color: .secondaryLabelColor,
                              headline: onDemand ? "已断开 · 按需连接" : (hasCredentials ? "未连接（直连网络）" : "还没填账号"))
        }
    }

    /// The Cisco row's one line: the headline, then only what the details add.
    /// With the network held after a crash both said the same sentence.
    static func line(_ headline: String, _ details: String) -> String {
        if details.hasPrefix(headline) { return details }
        let added = details.components(separatedBy: " · ").filter { !$0.isEmpty && !headline.contains($0) }
        return ([headline] + added).joined(separator: " · ")
    }

    static func updateMenuButton(_ button: NSButton, client: HelperClient) {
        var badge = client.statusBadge
        if badge == .none, client.proxyOnlyRunning { badge = .proxy }
        button.image = GlobeIcon.image(badge)
        button.contentTintColor = nil
        button.toolTip = "AlwaysConnect：\(client.stateLine)"
        button.setAccessibilityLabel(button.toolTip)
    }

    var image: NSImage? {
        NSImage(systemSymbolName: symbol, accessibilityDescription: headline)
            ?? NSImage(systemSymbolName: "shield", accessibilityDescription: headline)
    }
}


/// What the login waits for the user to do. Everything else on the way to a
/// connection is the machine's turn (§132).
enum YourTurn { case phone, code, certificate }

extension HelperClient {
    var yourTurn: YourTurn? {
        guard !gatewayTrustFailed, state != .connected else { return nil }
        if awaitingCertificatePermission { return .certificate }
        guard state != .disconnected else { return nil }
        if awaitsCode { return .code }
        return state == .awaitingApproval && ownLoginProgressText == nil ? .phone : nil
    }

    var statusBadge: GlobeIcon.Badge {
        switch yourTurn {
        case .phone: return .phone
        case .code, .certificate: return .code
        // Logged in is not enough for the green lock (§134.5); unconfirmed
        // local-network recovery after disconnect also surfaces the alert badge.
        case nil where cutOff || localNetworkRecoveryUnconfirmed: return .alert
        case nil: return GlobeIcon.badge(for: panelConnectionState, held: networkHeld, certificateRejected: gatewayTrustFailed)
        }
    }
}

/// Shared by the real menu panel and the offscreen status regression.
struct PanelStatusHeader: View {
    let look: StatusLook
    let badge: GlobeIcon.Badge
    let subtitle: String
    let certificateRejected: Bool

    init(client: HelperClient, subtitle: @autoclosure () -> String) {
        certificateRejected = client.gatewayTrustFailed
        let progress = client.ownLoginProgressText
        let displayState = client.panelConnectionState
        let turn = client.yourTurn
        look = turn == .code ? StatusLook(symbol: "key.fill", color: .systemOrange, headline: "输入验证码")
            : turn == .certificate ? StatusLook(symbol: "key.fill", color: .systemOrange, headline: "等你允许使用证书")
            : client.localNetworkRecoveryUnconfirmed
                ? StatusLook(symbol: "exclamationmark.triangle.fill", color: .systemRed, headline: "本地网络恢复未确认")
            : StatusLook.of(displayState, held: client.networkHeld, hasCredentials: displayState != .disconnected || client.hasCredentials,
                             onDemand: client.onDemandPaused, certificateRejected: certificateRejected,
                             pendingLogin: client.loginProtectionNotice != nil, cutOff: client.cutOff)
        badge = client.statusBadge
        self.subtitle = certificateRejected ? client.certificateProtectionText
            : client.localNetworkRecoveryUnconfirmed ? client.detail
            : turn != nil ? "" : (progress ??
            (client.state == .disconnected && displayState == .connecting ? client.stateLine : subtitle()))
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(nsImage: GlobeIcon.image(badge, size: 36))
                .frame(width: 40, height: 40)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(look.headline)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(Color(nsColor: look.color))
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(certificateRejected ? nil : 2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
        }
    }
}
