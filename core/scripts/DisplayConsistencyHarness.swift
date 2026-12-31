import AppKit
import Combine
import SwiftUI

// C-15 Four-surface display consistency matrix (DESIGN §146.5, SHOW-01..SHOW-03):
// Verifies across all 12 connection states + 4 critical substates (16 rows total)
// that (1) Menu bar icon, (2) Panel header (including offscreen NSHostingView render),
// (3) Settings ConnectPage (after remoteSnapshot() round-trip + offscreen render),
// and (4) CLI `status --json` (ControlStatus.snapshot()) strictly agree.
//
// Hard invariants enforced on every single row:
//   - Never "shows connected (green/lock) while cut off (network == down)".
//   - Never "shows disconnected/direct (gray/none) while PF is holding (holding == true)".

@main
struct DisplayConsistencyHarness {
    static var failures = 0

    static func check(_ ok: Bool, _ what: String) {
        print((ok ? "PASS " : "FAIL ") + what)
        if !ok { failures += 1 }
    }

    @MainActor
    static func renderColorCounts<V: View>(
        _ view: V, width: CGFloat = 340, height: CGFloat = 88, savePNG: URL? = nil, lightMode: Bool = false
    ) -> (red: Int, green: Int, orange: Int) {
        let content = Group {
            if savePNG != nil {
                let bg = lightMode
                    ? Color(NSColor(red: 0.95, green: 0.95, blue: 0.96, alpha: 1))
                    : Color(NSColor(red: 0.14, green: 0.14, blue: 0.15, alpha: 1))
                view.frame(width: width, height: height).background(bg)
            } else {
                view.frame(width: width, height: height)
            }
        }
        let host = NSHostingView(rootView: content)
        let window = NSWindow(
            contentRect: NSRect(x: -10_000, y: -10_000, width: width, height: height),
            styleMask: [.borderless], backing: .buffered, defer: false
        )
        window.appearance = NSAppearance(named: lightMode ? .aqua : .darkAqua)
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else {
            return (0, 0, 0)
        }
        host.cacheDisplay(in: host.bounds, to: rep)
        if let url = savePNG, let png = rep.representation(using: .png, properties: [:]) {
            try? png.write(to: url)
        }
        var red = 0, green = 0, orange = 0
        for y in 0..<rep.pixelsHigh {
            for x in 0..<rep.pixelsWide {
                guard let c = rep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB) else { continue }
                let r = c.redComponent, g = c.greenComponent, b = c.blueComponent
                if r > 0.65 && g < 0.35 && b < 0.35 { red += 1 }
                else if g > 0.55 && r < 0.45 && b < 0.45 { green += 1 }
                else if r > 0.70 && g > 0.38 && g < 0.78 && b < 0.30 { orange += 1 }
            }
        }
        window.orderOut(nil)
        return (red, green, orange)
    }

    struct RowSpec {
        let id: String
        let snapshot: [String: Any]
        let expectedBadge: GlobeIcon.Badge
        let expectedCLIState: String
        let expectedPauseReason: String?
        let expectedWaiting: String?
        let expectedHolding: Bool
        let expectedPFConfirmed: Bool
        let expectedProxyRunning: Bool
        let expectedUpdating: Bool
        let expectedNetwork: String
        let expectedSettingsDot: String // "green", "red", "orange", "none"
        let expectedConnectButton: Bool
        let expectPanelRed: Bool?
        let expectPanelGreen: Bool?
    }

    @MainActor
    static func main() {
        _ = NSApplication.shared

        // Seed isolated Profile + credentials so hasCredentials is deterministic.
        var profile = Profile()
        profile.servers = [ServerEntry(name: "VPN-A", address: "vpn-a.example.com")]
        profile.server = "vpn-a.example.com"
        ProfileStore.saveProfile(profile)
        ProfileStore.saveUsername("staff")
        var memVault: [String: String] = ["staff@account": "synthetic-pw"]
        SecretVault.load = { .found(memVault) }
        SecretVault.save = { all, _ in memVault = all; return true }
        SecretVault.names = { Array(memVault.keys) }
        SecretVault.hasLegacy = { _, _ in false }

        let rows: [RowSpec] = [
            // 1. Disconnected (direct)
            RowSpec(
                id: "01-disconnected",
                snapshot: ["state": 0, "detail": "", "helperAvailable": true, "networkHeld": false],
                expectedBadge: .none, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "none",
                expectedConnectButton: true, expectPanelRed: false, expectPanelGreen: false
            ),
            // 1b. Disconnected while PF still holding (must NEVER look direct/gray)
            RowSpec(
                id: "01b-disconnected-held",
                snapshot: ["state": 0, "detail": "", "helperAvailable": true, "networkHeld": true],
                expectedBadge: .alert, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: true, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "red",
                expectedConnectButton: false, expectPanelRed: true, expectPanelGreen: false
            ),
            // 1c. Disconnected while PF holding but confirmation failed (review-a #5)
            RowSpec(
                id: "01c-disconnected-held-unconfirmed",
                snapshot: ["state": 0, "detail": "", "helperAvailable": true, "networkHeld": true, "pfConfirmed": false],
                expectedBadge: .alert, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: true, expectedPFConfirmed: false, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "red",
                expectedConnectButton: false, expectPanelRed: true, expectPanelGreen: false
            ),
            // 1d. Disconnected with unconfirmed local-network recovery (review2-a #5):
            //     PF may already be released while route-ledger/DNS restore was not confirmed.
            RowSpec(
                id: "01d-disconnected-recovery-unconfirmed",
                snapshot: ["state": 0, "detail": "本地网络恢复未确认，可点「恢复网络」", "helperAvailable": true, "networkHeld": false],
                expectedBadge: .alert, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "red",
                expectedConnectButton: true, expectPanelRed: true, expectPanelGreen: false
            ),
            // 1e. Disconnecting (0-5 s teardown after user disconnect, R2-9C):
            //     must NOT show connected/green, switchIsOn must be false so CLI
            //     `connect` is never swallowed, and CLI reports "disconnecting".
            RowSpec(
                id: "01e-disconnecting",
                snapshot: ["state": 0, "detail": "正在断开…", "helperAvailable": true, "networkHeld": false],
                expectedBadge: .none, expectedCLIState: "disconnecting", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "none",
                expectedConnectButton: true, expectPanelRed: false, expectPanelGreen: false
            ),
            // 2. Login preparing (preparingEngine=true while state==0)
            RowSpec(
                id: "02-login-preparing",
                snapshot: ["state": 0, "detail": "", "helperAvailable": true, "preparingEngine": true,
                           "loginProtectionNotice": ProtectedLoginNotice.preparingGateway],
                expectedBadge: .busy, expectedCLIState: "connecting", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: false, expectPanelRed: false, expectPanelGreen: false
            ),
            // 3. Logging in (authenticating)
            RowSpec(
                id: "03-logging-in",
                snapshot: ["state": 2, "detail": "spawning openconnect", "helperAvailable": true, "networkHeld": false],
                expectedBadge: .busy, expectedCLIState: "authenticating", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: false, expectPanelRed: false, expectPanelGreen: false
            ),
            // 3b. Awaiting keychain certificate permission (must survive remoteSnapshot round-trip!)
            RowSpec(
                id: "03b-awaiting-cert-permission",
                snapshot: ["state": 1, "detail": "", "helperAvailable": true,
                           "awaitingCertificatePermission": true, "networkHeld": false],
                expectedBadge: .code, expectedCLIState: "connecting", expectedPauseReason: nil,
                expectedWaiting: "keychain", expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: false, expectPanelRed: false, expectPanelGreen: false
            ),
            // 4. Awaiting phone approval
            RowSpec(
                id: "04-awaiting-phone",
                snapshot: ["state": 3, "detail": "awaiting approval", "helperAvailable": true, "networkHeld": false],
                expectedBadge: .phone, expectedCLIState: "awaiting_approval", expectedPauseReason: nil,
                expectedWaiting: "phone", expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: false, expectPanelRed: false, expectPanelGreen: false
            ),
            // 5. Awaiting verification code (must survive remoteSnapshot round-trip!)
            RowSpec(
                id: "05-awaiting-code",
                snapshot: ["state": 2, "detail": "网关要求输入验证码", "helperAvailable": true,
                           "loginChallengePending": true, "networkHeld": false],
                expectedBadge: .code, expectedCLIState: "connecting", expectedPauseReason: nil,
                expectedWaiting: "code", expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: false, expectPanelRed: false, expectPanelGreen: false
            ),
            // 6. Connected and reachable
            RowSpec(
                id: "06-connected",
                snapshot: ["state": 4, "detail": "tunnel up", "helperAvailable": true,
                           "networkVerdict": "ok", "connectedSince": Date().timeIntervalSince1970 - 120],
                expectedBadge: .lock, expectedCLIState: "connected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "ok", expectedSettingsDot: "green",
                expectedConnectButton: false, expectPanelRed: false, expectPanelGreen: true
            ),
            // 6b. Connected but cut off (network == down): MUST NOT show green/lock anywhere!
            RowSpec(
                id: "06b-connected-cut-off",
                snapshot: ["state": 4, "detail": "tunnel up", "helperAvailable": true,
                           "networkVerdict": "down", "connectedSince": Date().timeIntervalSince1970 - 120],
                expectedBadge: .alert, expectedCLIState: "connected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "down", expectedSettingsDot: "red",
                expectedConnectButton: false, expectPanelRed: true, expectPanelGreen: false
            ),
            // 7. Reconnecting (held)
            RowSpec(
                id: "07-reconnecting-held",
                snapshot: ["state": 5, "detail": "dropped, retrying", "helperAvailable": true,
                           "networkHeld": true, "dropRetryCount": 2],
                expectedBadge: .alert, expectedCLIState: "reconnecting", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: true, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "red",
                expectedConnectButton: false, expectPanelRed: true, expectPanelGreen: false
            ),
            // 7b. Reconnecting while PF holding but confirmation failed (review-a #5)
            RowSpec(
                id: "07b-reconnecting-held-unconfirmed",
                snapshot: ["state": 5, "detail": "dropped, retrying", "helperAvailable": true,
                           "networkHeld": true, "pfConfirmed": false, "dropRetryCount": 2],
                expectedBadge: .alert, expectedCLIState: "reconnecting", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: true, expectedPFConfirmed: false, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "red",
                expectedConnectButton: false, expectPanelRed: true, expectPanelGreen: false
            ),
            // 8. Paused (no network)
            RowSpec(
                id: "08-paused-no-network",
                snapshot: ["state": 5, "detail": "等待网络恢复", "helperAvailable": true, "networkHeld": true],
                expectedBadge: .alert, expectedCLIState: "reconnecting", expectedPauseReason: "no_network",
                expectedWaiting: nil, expectedHolding: true, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "red",
                expectedConnectButton: false, expectPanelRed: true, expectPanelGreen: false
            ),
            // 9a. Stopped rejected (gateway certificate rejected, holding)
            RowSpec(
                id: "09a-stopped-rejected-cert",
                snapshot: ["state": 0, "detail": "Cisco 网关证书校验失败", "helperAvailable": true,
                           "gatewayTrustFailed": true, "rejectedLoginHeld": true, "networkHeld": true],
                expectedBadge: .alert, expectedCLIState: "certificate_rejected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: true, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "red",
                expectedConnectButton: false, expectPanelRed: true, expectPanelGreen: false
            ),
            // 9b. Stopped rejected (password refused, direct)
            RowSpec(
                id: "09b-stopped-rejected-password",
                snapshot: ["state": 0, "detail": "账号或密码被网关拒绝", "helperAvailable": true,
                           "terminalReasonCode": 7, "authRefused": true, "networkHeld": false],
                expectedBadge: .none, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: true, expectPanelRed: false, expectPanelGreen: false
            ),
            // 10. Stopped kicked by server (direct)
            RowSpec(
                id: "10-stopped-kicked",
                snapshot: ["state": 0, "detail": "VPN 网关连续断开连接，已停止重连", "helperAvailable": true,
                           "terminalReasonCode": 6, "networkHeld": false],
                expectedBadge: .none, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: false, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: true, expectPanelRed: false, expectPanelGreen: false
            ),
            // 11a. Proxy-only running and reachable
            RowSpec(
                id: "11a-proxy-only",
                snapshot: ["state": 0, "detail": "", "helperAvailable": true,
                           "proxyOnlyRunning": true, "networkVerdict": "ok"],
                expectedBadge: .proxy, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: true,
                expectedUpdating: false, expectedNetwork: "ok", expectedSettingsDot: "green",
                expectedConnectButton: true, expectPanelRed: false, expectPanelGreen: false
            ),
            // 11b. Proxy-only running but cut off (network == down) -> icon .alert, settings .red!
            RowSpec(
                id: "11b-proxy-only-cut-off",
                snapshot: ["state": 0, "detail": "", "helperAvailable": true,
                           "proxyOnlyRunning": true, "networkVerdict": "down"],
                expectedBadge: .alert, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: true,
                expectedUpdating: false, expectedNetwork: "down", expectedSettingsDot: "red",
                expectedConnectButton: true, expectPanelRed: false, expectPanelGreen: false
            ),
            // 12. Updating background service
            RowSpec(
                id: "12-updating-helper",
                snapshot: ["state": 0, "detail": "", "helperAvailable": true,
                           "helperUpdatePending": true, "helperUpdateWaiting": false],
                expectedBadge: .none, expectedCLIState: "disconnected", expectedPauseReason: nil,
                expectedWaiting: nil, expectedHolding: false, expectedPFConfirmed: true, expectedProxyRunning: false,
                expectedUpdating: true, expectedNetwork: "unknown", expectedSettingsDot: "orange",
                expectedConnectButton: false, expectPanelRed: false, expectPanelGreen: false
            ),
        ]

        let dumpDir: URL? = {
            let args = CommandLine.arguments
            if let idx = args.firstIndex(of: "--dump-screenshots"), idx + 1 < args.count {
                let url = URL(fileURLWithPath: args[idx + 1], isDirectory: true)
                try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
                return url
            }
            return nil
        }()
        let screenshotRows: Set<String> = [
            "02-login-preparing", "03b-awaiting-cert-permission", "06b-connected-cut-off",
        ]

        let client = HelperClient.shared
        let menuButton = NSButton()

        for row in rows {
            let inputData = try! JSONSerialization.data(withJSONObject: row.snapshot)
            client.applyRemoteSnapshot(String(decoding: inputData, as: UTF8.self))
            // Exercise remoteSnapshot() -> applyRemoteSnapshot() cross-process mirror round-trip!
            let mirrored = client.remoteSnapshot()
            client.applyRemoteSnapshot(mirrored)

            // (1) Menu bar icon
            StatusLook.updateMenuButton(menuButton, client: client)
            var effectiveBadge = client.statusBadge
            if effectiveBadge == .none, client.proxyOnlyRunning { effectiveBadge = .proxy }
            check(effectiveBadge == row.expectedBadge,
                  "[\(row.id)] icon badge == \(row.expectedBadge) (got \(effectiveBadge))")
            check(menuButton.image != nil && !(menuButton.toolTip ?? "").isEmpty,
                  "[\(row.id)] menu button image and tooltip populated")

            // (2) Panel header + offscreen render
            let header = PanelStatusHeader(client: client, subtitle: client.stateLine)
            let panelPNG = screenshotRows.contains(row.id) ? dumpDir?.appendingPathComponent("\(row.id)-panel.png") : nil
            let pixels = renderColorCounts(header, savePNG: panelPNG)
            if let wantRed = row.expectPanelRed {
                check((pixels.red > 45) == wantRed,
                      "[\(row.id)] panel offscreen red=\(wantRed) (pixels.red=\(pixels.red))")
            }
            if let wantGreen = row.expectPanelGreen {
                check((pixels.green > 20) == wantGreen,
                      "[\(row.id)] panel offscreen green=\(wantGreen) (pixels.green=\(pixels.green))")
            }

            // (3) Settings ConnectPage statusLook + connect button + offscreen render
            let look = ConnectPage.statusLook(for: client, serverName: "VPN-A")
            let dotLabel: String
            if look.dot == .green { dotLabel = "green" }
            else if look.dot == .red { dotLabel = "red" }
            else if look.dot == .orange { dotLabel = "orange" }
            else { dotLabel = "none" }
            check(dotLabel == row.expectedSettingsDot,
                  "[\(row.id)] settings dot == \(row.expectedSettingsDot) (got \(dotLabel), line=\(look.line))")
            check(ConnectPage.showsConnectButton(for: client) == row.expectedConnectButton,
                  "[\(row.id)] settings connect button == \(row.expectedConnectButton)")
            let settingsPNG = screenshotRows.contains(row.id) ? dumpDir?.appendingPathComponent("\(row.id)-settings.png") : nil
            let _ = renderColorCounts(
                PageHeader(symbol: "power", color: look.color, title: "连接", status: look.line, dot: look.dot) {
                    EmptyView()
                },
                savePNG: settingsPNG
            )

            // (4) CLI `status --json` (ControlStatus.snapshot)
            let cli = ControlStatus.snapshot()
            let conn = cli["connection"] as? [String: Any] ?? [:]
            let dp = cli["drop_protection"] as? [String: Any] ?? [:]
            let split = cli["split"] as? [String: Any] ?? [:]
            let helper = cli["helper"] as? [String: Any] ?? [:]
            let cliState = conn["state"] as? String ?? ""
            let cliPause = conn["pause_reason"] as? String
            let cliWaiting = cli["waiting"] as? String
            let cliHolding = dp["holding"] as? Bool ?? false
            let cliPFConfirmed = dp["confirmed"] as? Bool ?? true
            let cliProxyRunning = split["proxy_running"] as? Bool ?? false
            let cliUpdating = helper["updating"] as? Bool ?? false
            let cliNetwork = cli["network"] as? String ?? ""

            check(cliState == row.expectedCLIState,
                  "[\(row.id)] CLI connection.state == \(row.expectedCLIState) (got \(cliState))")
            check(cliPause == row.expectedPauseReason,
                  "[\(row.id)] CLI pause_reason == \(String(describing: row.expectedPauseReason)) (got \(String(describing: cliPause)))")
            check(cliWaiting == row.expectedWaiting,
                  "[\(row.id)] CLI waiting == \(String(describing: row.expectedWaiting)) (got \(String(describing: cliWaiting)))")
            check(cliHolding == row.expectedHolding,
                  "[\(row.id)] CLI drop_protection.holding == \(row.expectedHolding) (got \(cliHolding))")
            check(cliPFConfirmed == row.expectedPFConfirmed,
                  "[\(row.id)] CLI drop_protection.confirmed == \(row.expectedPFConfirmed) (got \(cliPFConfirmed))")
            check(cliProxyRunning == row.expectedProxyRunning,
                  "[\(row.id)] CLI split.proxy_running == \(row.expectedProxyRunning) (got \(cliProxyRunning))")
            check(cliUpdating == row.expectedUpdating,
                  "[\(row.id)] CLI helper.updating == \(row.expectedUpdating) (got \(cliUpdating))")
            check(cliNetwork == row.expectedNetwork,
                  "[\(row.id)] CLI network == \(row.expectedNetwork) (got \(cliNetwork))")

            // Global hard invariants on every row:
            let egress = cli["egress"] as? [String: Any] ?? [:]
            check(egress["on"] as? Bool == false && egress["active"] as? Bool == false,
                  "[\(row.id)] INVARIANT: exit protection that is off is never reported in force, proxies running or not (§176)")
            if cliNetwork == "down" {
                check(effectiveBadge == .alert && dotLabel == "red",
                      "[\(row.id)] INVARIANT: network=down never shows connected/green on icon or settings")
            }
            if cliHolding && cliState != "connected" {
                check(effectiveBadge != .none && dotLabel == "red" && !look.line.contains("正在用本地网络上网"),
                      "[\(row.id)] INVARIANT: holding=true never shows disconnected/direct on icon or settings")
            }
            if cliHolding && !cliPFConfirmed {
                let tooltip = menuButton.toolTip ?? ""
                check(tooltip.contains("正在确认断线保护") && !tooltip.contains("网络仍处暂停") && !tooltip.contains("网络已拦截"),
                      "[\(row.id)] INVARIANT: unconfirmed PF menu tooltip says 正在确认断线保护 (got \(tooltip))")
                check(header.look.headline.contains("正在确认断线保护") && !header.look.headline.contains("网络仍处暂停") && !header.look.headline.contains("网络已拦截"),
                      "[\(row.id)] INVARIANT: unconfirmed PF panel headline says 正在确认断线保护 (got \(header.look.headline))")
                check(look.line.contains("正在确认断线保护") && !look.line.contains("网络仍处暂停") && !look.line.contains("网络已拦截"),
                      "[\(row.id)] INVARIANT: unconfirmed PF settings line says 正在确认断线保护 (got \(look.line))")
            }
            if row.id == "01d-disconnected-recovery-unconfirmed" {
                let cliLastError = cli["last_error"] as? String ?? ""
                check(cliLastError.contains("本地网络恢复未确认"),
                      "[\(row.id)] INVARIANT: CLI last_error surfaces unconfirmed recovery (got \(cliLastError))")
            }
            if row.id == "09b-stopped-rejected-password" {
                // §166: the command line gives the reason the panel gives.
                let reason = cli["last_error"] as? String ?? ""
                check(!reason.isEmpty && reason == client.stateLine && reason == client.authRefusedNotice && look.line == reason
                      && (menuButton.toolTip ?? "").contains(reason),
                      "[\(row.id)] CLI last_error is the panel's sentence (got '\(reason)', panel '\(client.stateLine)')")
            } else {
                check(client.authRefusedNotice == nil && !(cli["last_error"] as? String ?? "").contains("已暂停自动连接"),
                      "[\(row.id)] no refused-password reason without a refusal")
            }
            if row.id == "01e-disconnecting" {
                let tooltip = menuButton.toolTip ?? ""
                check(!client.switchIsOn && !client.showsConnected,
                      "[\(row.id)] INVARIANT: disconnecting keeps switchIsOn=false and showsConnected=false so CLI connect is never swallowed")
                check(tooltip.contains("正在断开") && header.look.headline.contains("正在断开") && look.line.contains("正在断开"),
                      "[\(row.id)] INVARIANT: all surfaces show 正在断开… (tooltip=\(tooltip), panel=\(header.look.headline), settings=\(look.line))")
            }
        }

        // §166: a new password or a manual connect clears the reason, through the machine that set it.
        client.applyRemoteSnapshot("{\"state\":0,\"detail\":\"\",\"helperAvailable\":true}")
        client.onDemand.changed = { client.authRefused = client.onDemand.authRefused }
        client.onDemand.authRefusedChanged = { _ in }
        client.onDemand.connect = {}
        client.onDemand.connectAtLaunch = {}
        client.onDemand.active = { false }
        client.onDemand.autoConnect = { false }
        let clearings: [(String, () -> Void)] = [
            ("a new password", { client.onDemand.credentialsChanged() }),
            ("a manual connect", { client.onDemand.requestConnection(manual: true) {} }),
        ]
        for (what, clear) in clearings {
            client.onDemand.credentialsRefused()
            check(ControlStatus.snapshot()["last_error"] as? String == HelperClient.authRefusedText,
                  "[authRefused] a refused password reaches CLI last_error")
            clear()
            check(ControlStatus.snapshot()["last_error"] is NSNull, "[authRefused] \(what) clears CLI last_error")
        }

        // §176: on, it is in force while the service runs the proxies; pausing it ends that at once.
        client.applyRemoteSnapshot("{\"state\":0,\"detail\":\"\",\"helperAvailable\":true,\"proxyOnlyRunning\":true}")
        let savedForEgress = ProfileStore.loadAppSettings()
        for on in [true, false] {
            var changed = savedForEgress
            changed.dropProtection = true
            changed.egressProtection = EgressProtection(enabled: on, groups: [
                EgressProtection.Group(id: 7, name: "Example", enabled: on, sites: ["example.com"])])
            ProfileStore.saveAppSettings(changed, updatingEgress: true)
            let egress = ControlStatus.snapshot()["egress"] as? [String: Any] ?? [:]
            check(egress["on"] as? Bool == on && egress["active"] as? Bool == on,
                  "[§176] with the proxies running, exit protection \(on ? "on" : "paused") reports on=\(on) active=\(on) (got \(egress))")
        }
        ProfileStore.saveAppSettings(savedForEgress, updatingEgress: true)

        // Notification:ControlPrompt.changed -> ControlStatus.observe() + snapshot()["waiting"]
        client.applyRemoteSnapshot("{\"state\":0,\"detail\":\"\",\"helperAvailable\":true}")
        var observedChanges = 0
        let cancellable = ControlStatus.observe().sink { _ in observedChanges += 1 }
        var promptNotes = 0
        let noteToken = NotificationCenter.default.addObserver(
            forName: ControlPrompt.changed, object: nil, queue: nil
        ) { _ in promptNotes += 1 }
        let endKeychain = ControlPrompt.begin("keychain")
        check((ControlStatus.snapshot()["waiting"] as? String) == "keychain" && observedChanges == 1 && promptNotes == 1,
              "[ControlPrompt.changed] keychain prompt notifies ControlStatus.observe() and sets waiting=keychain")
        let endAdmin = ControlPrompt.begin("admin")
        check((ControlStatus.snapshot()["waiting"] as? String) == "admin" && observedChanges == 2 && promptNotes == 2,
              "[ControlPrompt.changed] admin prompt takes priority over keychain and notifies observe()")
        endAdmin()
        check((ControlStatus.snapshot()["waiting"] as? String) == "keychain" && observedChanges == 3 && promptNotes == 3,
              "[ControlPrompt.changed] ending admin restores waiting=keychain and notifies observe()")
        endKeychain()
        check(ControlStatus.snapshot()["waiting"] is NSNull && observedChanges == 4 && promptNotes == 4,
              "[ControlPrompt.changed] ending keychain clears waiting to null and notifies observe()")
        let duringWaiting = ControlPrompt.during("keychain") { ControlStatus.snapshot()["waiting"] as? String }
        check(duringWaiting == "keychain" && ControlStatus.snapshot()["waiting"] is NSNull && promptNotes == 6,
              "[ControlPrompt.changed] ControlPrompt.during brackets waiting state and posts start/end notifications")
        NotificationCenter.default.removeObserver(noteToken)
        cancellable.cancel()

        // R4-B2: Unprotected auto-connect offline retry (protectsDrops=false,
        // protectedLoginRetryPending=true, detail="等待网络恢复", loginProtectionNotice=nil)
        // must keep switchIsOn=true (matching panelConnectionState=.connecting and
        // Settings remoteSnapshot) and surface "等待网络恢复" instead of "正在准备 Cisco 连接".
        client.applyRemoteSnapshot("{\"state\":0,\"detail\":\"等待网络恢复\",\"helperAvailable\":true,\"preparingEngine\":false,\"networkHeld\":false}")
        _ = client.protectedLoginRetry.wait(forNetwork: true, start: .automatic)
        check(client.protectedLoginRetryPending && client.panelConnectionState == .connecting,
              "[R4-B2] offline unprotected retry enters panelConnectionState=.connecting")
        check(client.switchIsOn,
              "[R4-B2] offline unprotected retry keeps switchIsOn=true so user can cancel via switch")
        check(client.stateLine == "等待网络恢复",
              "[R4-B2] offline unprotected retry stateLine surfaces 等待网络恢复 (got '\(client.stateLine)')")
        let offlineSnapshot = client.remoteSnapshot()
        client.protectedLoginRetry.reset()
        client.applyRemoteSnapshot(offlineSnapshot)
        check(client.switchIsOn && client.stateLine == "等待网络恢复",
              "[R4-B2] Settings remoteSnapshot round-trip agrees on switchIsOn=\(client.switchIsOn) stateLine='\(client.stateLine)'")

        // §163: Pre-protection Skywalk residual reminder wording matches context
        // (dropProtection × VPN connected), stays silent for system-only and
        // unknown states, reports "checking" before first scan, falls back to
        // cache on timeout, and stays compact inside PanelView (dark + light).
        let samplePre = HelperClient.PreProtectionFlows(
            status: "detected",
            filterStateBefore: "empty",
            userApps: ["Google Chrome Helper", "Microsoft Edge Helper", "Code Helper", "Safari"],
            userDisplayApps: ["Google Chrome", "Microsoft Edge", "Visual Studio Code", "Safari"],
            userFlowCount: 9,
            systemProcesses: ["nsurlsessiond"],
            systemFlowCount: 2,
            unparsedPhysicalRows: 0,
            bootSession: "test-boot",
            panelNotice: "Google Chrome、Microsoft Edge、Visual Studio Code 等 4 个程序还有开 AlwaysConnect 之前的旧连接，断线保护拦不住；退出再打开它们就好",
            noticeProtection: "Google Chrome、Microsoft Edge、Visual Studio Code 等 4 个程序还有开 AlwaysConnect 之前的旧连接，断线保护拦不住；退出再打开它们就好",
            noticeVpnAndProtection: "Google Chrome、Microsoft Edge、Visual Studio Code 等 4 个程序还有开 AlwaysConnect 之前的旧连接，不走 Cisco VPN，断线保护也拦不住；退出再打开它们就好",
            noticeVpnOnly: "Google Chrome、Microsoft Edge、Visual Studio Code 等 4 个程序还有开 AlwaysConnect 之前的旧连接，仍走本地网络，不走 Cisco VPN；退出再打开它们就好"
        )
        var settings = ProfileStore.loadAppSettings()
        // Case 0: Before first scan (preProtectionFlows == nil) -> status --json never claims "clear"
        client.preProtectionFlows = nil
        client.syncPreProtectionNotice()
        let preUnchecked = ControlStatus.snapshot()["pre_protection_flows"] as? [String: Any] ?? [:]
        check((preUnchecked["status"] as? String) != "clear" && client.preProtectionNotice == nil,
              "[§163] unchecked preProtectionFlows never reports clear (got '\(preUnchecked["status"] ?? "nil")')")

        // Case 1: System-only residuals -> panel & notifications stay completely quiet
        client.preProtectionFlows = HelperClient.PreProtectionFlows(
            status: "detected", filterStateBefore: "empty",
            userApps: [], userDisplayApps: [], userFlowCount: 0,
            systemProcesses: ["parsecd", "networkservicepr"], systemFlowCount: 3,
            unparsedPhysicalRows: 0, bootSession: "test-boot",
            panelNotice: nil, noticeProtection: nil, noticeVpnAndProtection: nil, noticeVpnOnly: nil
        )
        settings.dropProtection = true
        ProfileStore.saveAppSettings(settings)
        client.applyRemoteSnapshot("{\"state\":4,\"detail\":\"tunnel up\",\"helperAvailable\":true,\"networkVerdict\":\"ok\"}")
        client.syncPreProtectionNotice()
        let sysSnap = ControlStatus.snapshot()["pre_protection_flows"] as? [String: Any] ?? [:]
        check(client.preProtectionNotice == nil && (sysSnap["notice"] is NSNull)
              && (sysSnap["system_flow_count"] as? Int) == 3,
              "[§163] system-only residuals stay silent in panel/status notice while keeping system_flow_count=3")

        // Case 2: Unknown status -> panel & notifications stay quiet, status --json reports unknown
        client.preProtectionFlows = HelperClient.PreProtectionFlows(
            status: "unknown", filterStateBefore: "empty",
            userApps: [], userDisplayApps: [], userFlowCount: 0,
            systemProcesses: [], systemFlowCount: 0,
            unparsedPhysicalRows: 1, bootSession: "test-boot",
            panelNotice: nil, noticeProtection: nil, noticeVpnAndProtection: nil, noticeVpnOnly: nil
        )
        client.syncPreProtectionNotice()
        let unkSnap = ControlStatus.snapshot()["pre_protection_flows"] as? [String: Any] ?? [:]
        check(client.preProtectionNotice == nil && (unkSnap["status"] as? String) == "unknown"
              && (unkSnap["unparsed_physical_rows"] as? Int) == 1,
              "[§163] unknown status stays silent in panel while status --json reports unknown + unparsed_physical_rows=1")

        // Case 3: Context-matched wording for user apps
        client.preProtectionFlows = samplePre
        // Case A: dropProtection=false, disconnected -> no notice
        settings.dropProtection = false
        ProfileStore.saveAppSettings(settings)
        client.applyRemoteSnapshot("{\"state\":0,\"detail\":\"\",\"helperAvailable\":true,\"networkHeld\":false}")
        client.syncPreProtectionNotice()
        check(client.preProtectionNotice == nil,
              "[§163] dropProtection=off & disconnected hides preProtectionNotice (got '\(client.preProtectionNotice ?? "nil")')")
        // Case B: dropProtection=false, connected -> VPN-only wording, never mentions 断线保护
        client.applyRemoteSnapshot("{\"state\":4,\"detail\":\"tunnel up\",\"helperAvailable\":true,\"networkVerdict\":\"ok\"}")
        client.syncPreProtectionNotice()
        check((client.preProtectionNotice ?? "").contains("不走 Cisco VPN")
              && !(client.preProtectionNotice ?? "").contains("断线保护"),
              "[§163] dropProtection=off & connected uses VPN-only notice without mentioning 断线保护")
        // Case C: dropProtection=true, connected -> mentions both Cisco VPN and 断线保护
        settings.dropProtection = true
        ProfileStore.saveAppSettings(settings)
        client.syncPreProtectionNotice()
        check((client.preProtectionNotice ?? "").contains("不走 Cisco VPN，断线保护也拦不住"),
              "[§163] dropProtection=on & connected mentions both VPN and drop protection")
        // Case D: dropProtection=true, disconnected/blocking -> mentions 断线保护拦不住
        client.applyRemoteSnapshot("{\"state\":5,\"detail\":\"dropped\",\"helperAvailable\":true,\"networkHeld\":true}")
        client.syncPreProtectionNotice()
        check((client.preProtectionNotice ?? "").contains("断线保护拦不住")
              && !(client.preProtectionNotice ?? "").contains("不走 Cisco VPN"),
              "[§163] dropProtection=on & blocking mentions drop protection only")

        // Case 4 (Item 8): Under load, ControlStatus.within(seconds:) times out promptly
        // and serves the cached pre_protection_flows without blocking `status --json`.
        let deadlineStart = Date()
        let sem = DispatchSemaphore(value: 0)
        Task.detached {
            await ControlStatus.within(seconds: 0.2) {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
            }
            sem.signal()
        }
        let pumpUntil = Date().addingTimeInterval(1.0)
        while sem.wait(timeout: .now()) != .success && Date() < pumpUntil {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        let elapsed = Date().timeIntervalSince(deadlineStart)
        let cachedAfterTimeout = ControlStatus.snapshot()["pre_protection_flows"] as? [String: Any] ?? [:]
        check(elapsed < 0.65 && (cachedAfterTimeout["user_flow_count"] as? Int) == 9,
              "[§163] status refresh timeout falls back to cached preProtectionFlows without blocking (elapsed=\(String(format: "%.2f", elapsed))s)")

        // Case 5: Offscreen full PanelView renders (dark + light) stay compact (§152.3)
        let totals = PanelSpeed.Totals(ready: true, total: [180_000, 42_000], vpn: [180_000, 42_000], direct: [0, 0], proxy: [0, 0])
        let previewBlock = PanelView(
            manager: client, profile: profile, onStart: {}, onStop: {},
            preview: PanelPreview(speed: totals, preProtectionNotice: samplePre.noticeProtection)
        )
        let fittedBlock = NSHostingView(rootView: previewBlock.frame(width: 312)).fittingSize.height
        check(fittedBlock > 120 && fittedBlock <= 480,
              "[§163] PanelView with 4-app preProtectionNotice stays compact (height=\(Int(fittedBlock))pt)")
        if let dir = dumpDir {
            let hBlock = max(360, ceil(fittedBlock) + 8)
            _ = renderColorCounts(previewBlock, width: 312, height: hBlock,
                                  savePNG: dir.appendingPathComponent("panel-pre-flows-dark.png"), lightMode: false)
            _ = renderColorCounts(previewBlock, width: 312, height: hBlock,
                                  savePNG: dir.appendingPathComponent("panel-pre-flows-light.png"), lightMode: true)

            // VPN connected + drop protection ON with reminder (dark + light)
            client.applyRemoteSnapshot("{\"state\":4,\"detail\":\"tunnel up\",\"helperAvailable\":true,\"networkVerdict\":\"ok\"}")
            let previewVpn = PanelView(
                manager: client, profile: profile, onStart: {}, onStop: {},
                preview: PanelPreview(speed: totals, preProtectionNotice: samplePre.noticeVpnAndProtection)
            )
            let hVpn = max(360, ceil(NSHostingView(rootView: previewVpn.frame(width: 312)).fittingSize.height) + 8)
            _ = renderColorCounts(previewVpn, width: 312, height: hVpn,
                                  savePNG: dir.appendingPathComponent("panel-pre-flows-vpn-dark.png"), lightMode: false)
            _ = renderColorCounts(previewVpn, width: 312, height: hVpn,
                                  savePNG: dir.appendingPathComponent("panel-pre-flows-vpn-light.png"), lightMode: true)

            // System-only quiet panel (dark + light)
            client.preProtectionFlows = nil
            client.syncPreProtectionNotice()
            let previewQuiet = PanelView(
                manager: client, profile: profile, onStart: {}, onStop: {},
                preview: PanelPreview(speed: totals, preProtectionNotice: nil)
            )
            let hQuiet = max(340, ceil(NSHostingView(rootView: previewQuiet.frame(width: 312)).fittingSize.height) + 8)
            _ = renderColorCounts(previewQuiet, width: 312, height: hQuiet,
                                  savePNG: dir.appendingPathComponent("panel-system-only-dark.png"), lightMode: false)
            _ = renderColorCounts(previewQuiet, width: 312, height: hQuiet,
                                  savePNG: dir.appendingPathComponent("panel-system-only-light.png"), lightMode: true)
        }
        client.preProtectionFlows = nil
        client.syncPreProtectionNotice()

        print("DisplayConsistencyHarness completed \(rows.count) state rows + ControlPrompt.changed + R4-B2 + §163, failures=\(failures)")
        if failures > 0 { exit(1) }
    }
}
