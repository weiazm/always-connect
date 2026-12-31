import AppKit
import SwiftUI

private final class Fixture: ObservableObject {
    @Published var rows = (1...180).map(Fixture.row)

    static func row(_ index: Int) -> ConnectionRow {
        ConnectionRow(process: "Example Browser", pid: 1, proto: "udp",
                      remote: "192.0.2.\(index)", port: index.isMultiple(of: 2) ? 443 : 3478,
                      host: "site-\(index).example.com", via: "vpn", interface: "utun0", reason: "VPN")
    }
}

private struct FixtureSettings: View {
    @ObservedObject var fixture: Fixture
    let defaults: UserDefaults

    var body: some View {
        SettingsView(connectionPreview: fixture.rows)
            .defaultAppStorage(defaults)
    }
}

@main
struct ConnectionsUITest {
    /// The harness runs with --settings and a scratch preference suite.
    /// No live network, administrator dialog, or stored credentials.
    private static func checkActionDispatch() {
        func run(_ action: String, _ args: [String: Any] = [:]) -> ActionDispatcher.Reply {
            var result: ActionDispatcher.Reply?
            ActionDispatcher.dispatch(action, args: args, source: .cli) { result = $0 }
            return result ?? .failure("failed", "unexpected asynchronous action")
        }

        let original = ProfileStore.loadProfile()
        let originalSettings = ProfileStore.loadAppSettings()
        defer {
            ProfileStore.saveProfile(original)
            ProfileStore.saveAppSettings(originalSettings, updatingEgress: true)
        }
        var profile = Profile()
        profile.servers = [ServerEntry(name: "VPN-A", address: "vpn-a.example.com"),
                           ServerEntry(name: "VPN-B", address: "vpn-b.example.com")]
        profile.server = profile.servers[0].target
        ProfileStore.saveProfile(profile)
        check(run("server.select", ["name": "VPN-B"]).ok
              && ProfileStore.loadProfile().server == "vpn-b.example.com", "server select stores the next target")
        check(run("server.switch", ["name": "missing"]).code == "usage", "server switch rejects an unknown target")
        check(run("connect", ["server": "missing"]).code == "usage", "connect cannot select an unknown target")
        check(run("mode.set", ["mode": "own"]).code == "unknown_action", "the retired mode switch is an unknown action")
        check(run("split.direct.set", ["on": 1]).code == "usage", "a JSON number is not a switch")
        check(run("split.direct.set", ["on": false]).ok && !ProfileStore.loadAppSettings().directOn,
              "the direct switch commits through the dispatcher")
        check(run("split.proxy.set", ["on": false]).ok && !ProfileStore.loadAppSettings().proxiesOn,
              "the proxy switch commits through the dispatcher")
        check(run("drop-protection.set", ["on": true]).ok
              && ProfileStore.loadAppSettings().isDropProtectionOn, "drop protection writes the same stored preference")
        check(run("egress.set", ["on": true]).code == "failed", "egress cannot enable an empty configuration")
        check(run("egress.recheck", ["rule": "missing"]).code == "usage", "recheck resolves an existing rule")
        check(run("egress.rule.set", ["rule": "missing", "on": false]).code == "usage",
              "rule switch resolves an existing rule")
        check(run("drops.delete", ["id": "invalid"]).code == "usage", "record deletion validates its identifier")
        check(run("config.set", ["key": "local.password", "value": "unused"]).code == "usage",
              "configuration cannot write a credential key")
        check(run("config.set", ["key": "general.auto_connect_on_launch", "value": "off"]).ok
              && !ProfileStore.loadProfile().autoConnectOnLaunch, "configuration uses the sharing key")
        check(run("config.set", ["key": "split.direct.rules", "value": "[\"example.com\"]"]).ok,
              "configuration accepts the direct-rules JSON list")
        check(DirectSites.sites(ProfileStore.loadAppSettings()).contains { $0.domains == ["example.com"] },
              "configuration saves the rules in the settings model")

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            defer { try? FileManager.default.removeItem(at: directory) }
            let path = directory.appendingPathComponent("snapshot.json").path
            let link = directory.appendingPathComponent("snapshot-link.json").path
            check(ActionDispatcher.exportSnapshot(path: path).ok, "snapshot creates a new file")
            let attributes = try FileManager.default.attributesOfItem(atPath: path)
            check(attributes[.posixPermissions] as? Int == 0o600, "snapshot permissions are private")
            check(!ActionDispatcher.exportSnapshot(path: path).ok, "snapshot never overwrites an existing file")
            try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: path)
            check(run("config.import", ["path": link, "snapshot": true]).code == "failed",
                  "snapshot import rejects a symlink")
            check(run("config.import", ["path": path, "snapshot": true, "replace_dns": true]).code == "usage",
                  "snapshot import rejects the sharing-only DNS option")
            check(run("split.direct.set", ["on": true]).ok, "direct can be enabled again")
            check(run("config.set", ["key": "split.direct.rules", "value": "[\"example.net\"]"]).ok,
                  "replace the saved rules before rollback")
            check(run("config.import", ["path": path, "snapshot": true]).ok, "restore the private snapshot")
            let restored = ProfileStore.loadAppSettings()
            check(!restored.directOn && DirectSites.sites(restored).map(\.name) == ["example.com"],
                  "snapshot replaces changed rules and restores paused state")
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)
            check(run("config.import", ["path": path, "snapshot": true]).code == "failed",
                  "snapshot import rejects shared permissions")

            let share = directory.appendingPathComponent("share.toml")
            let file = """
            [file]
            kind = "alwaysconnect-share"
            format = 2
            [tunnel_dns]
            dns = { primary = "198.51.100.53", doh = false }
            rules = ["example.net"]
            """
            try Data(file.utf8).write(to: share)
            let localDNS = TunnelDNSSettings(
                dns: DNSOverride(primary: "192.0.2.53", backup: nil, doh: false, fallback: nil),
                rules: ["example.org"])
            var settings = ProfileStore.loadAppSettings()
            settings.tunnelDNS = localDNS
            ProfileStore.saveAppSettings(settings)
            let imported = run("config.import", ["path": share.path])
            check(imported.ok && imported.result["tunnel_dns_preserved"] as? Bool == true
                  && ProfileStore.loadAppSettings().tunnelDNS == localDNS,
                  "ordinary CLI import preserves different local DNS and identifies the skipped section")

            // CLI full-link proxy import (DESIGN §130): 0644 refused, 0600 imports
            // credentials into vault, sets viaCisco/fallback, and proxy.cisco/fallback setters work.
            var memVault: [String: String] = [:]
            let oldLoad = SecretVault.load, oldSave = SecretVault.save, oldNames = SecretVault.names
            let oldLegacy = SecretVault.readLegacy, oldHasLegacy = SecretVault.hasLegacy
            SecretVault.load = { memVault.isEmpty ? .missing : .found(memVault) }
            SecretVault.save = { all, _ in memVault = all; return true }
            SecretVault.names = { Array(memVault.keys) }
            SecretVault.readLegacy = { _, _ in nil }
            SecretVault.hasLegacy = { _, _ in false }
            defer {
                SecretVault.load = oldLoad; SecretVault.save = oldSave; SecretVault.names = oldNames
                SecretVault.readLegacy = oldLegacy; SecretVault.hasLegacy = oldHasLegacy
                ProxyPasswords.clearCache()
            }
            let fullShare = directory.appendingPathComponent("full-proxy.toml")
            let fullText = """
            [file]
            kind = "alwaysconnect-share"
            format = 2
            contains_secrets = true

            [[proxy]]
            name = "CLI VLESS"
            link = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:8443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome"
            cisco = true
            fallback = "CLI SS"
            rules = ["full:cli-vless.example"]

            [[proxy]]
            name = "CLI SS"
            link = "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==@203.0.113.10:8388"
            cisco = true
            rules = ["full:cli-vless.example"]
            """
            try Data(fullText.utf8).write(to: fullShare)
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: fullShare.path)
            check(run("config.import", ["path": fullShare.path]).code == "failed",
                  "full-link CLI import rejects world-readable file permissions")
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fullShare.path)
            let fullImported = run("config.import", ["path": fullShare.path])
            let afterRoutes = ProfileStore.loadAppSettings().proxyRoutes ?? []
            let importedVless = afterRoutes.first { $0.name == "CLI VLESS" }
            let importedSS = afterRoutes.first { $0.name == "CLI SS" }
            check(fullImported.ok && importedVless?.enabled == true && importedVless?.viaCisco == true
                  && importedVless?.fallbackID == importedSS?.id
                  && importedSS?.enabled == true && importedSS?.viaCisco == true
                  && memVault.values.contains("11111111-2222-3333-4444-555555555555")
                  && memVault.values.contains("AAAAAAAAAAAAAAAAAAAAAA=="),
                  "0600 full-link CLI import writes credentials to vault and configures viaCisco + fallback")
            check(run("config.set", ["key": "proxy.cisco", "value": #"{"name":"CLI VLESS","value":false}"#]).ok
                  && ProfileStore.loadAppSettings().proxyRoutes?.first(where: { $0.name == "CLI VLESS" })?.viaCisco == nil,
                  "config.set proxy.cisco toggles viaCisco off")
            check(run("config.set", ["key": "proxy.fallback", "value": #"{"name":"CLI VLESS","value":null}"#]).ok
                  && ProfileStore.loadAppSettings().proxyRoutes?.first(where: { $0.name == "CLI VLESS" })?.fallbackID == nil,
                  "config.set proxy.fallback clears fallback with null")
            check(run("config.set", ["key": "proxy.fallback", "value": #"{"name":"CLI VLESS","value":"CLI VLESS"}"#]).code == "usage",
                  "config.set proxy.fallback rejects self-reference")
        } catch {
            check(false, "scratch snapshot fixture")
        }
        check(run("config.import", ["path": "/dev/null"]).code == "failed", "import rejects a non-regular file")
        check(run("unknown").code == "unknown_action", "dispatcher rejects unregistered actions")
    }

    @MainActor static func main() {
        _ = NSApplication.shared
        if let marker = ProcessInfo.processInfo.environment["AC_PROXY_HEALTH_MARKER"] {
            checkProxyProcesses(marker: URL(fileURLWithPath: marker))
            return
        }
        let first = ProxyRoute(name: "A", kind: .hysteria2, host: "192.0.2.1", port: 443, sites: [])
        let second = ProxyRoute(name: "B", kind: .socks5, host: "192.0.2.2", port: 1080, sites: [])
        let livePaths = #"{"running":true,"checking":[1],"groups":[{"id":1,"name":"Test","state":"ok","lastCheck":1,"observed":[],"path":"proxy:1"},{"id":2,"name":"Inactive","state":"ok","lastCheck":1,"observed":[],"path":"proxy:0"}],"records":[]}"#
        let pathStatus = EgressProtection.Status.monitoring(Data(livePaths.utf8))
        for status in ["正常", "部分地址已拦截", "正在核对出口", "尚未核实出口"] {
            check(EgressRouteDisplay.panelCaption(status, status: pathStatus, rules: [1], routes: [first, second])
                  == status + " · B", "panel retains the status and names the active proxy")
        }
        let health = ProxyHealth()
        health.preview([first.id: ProxyCheck(level: .ok, text: "OK", millis: 80, at: Date()),
                        second.id: ProxyCheck(level: .fail, text: "timeout", at: Date())])
        let mixed = health.summary([first, second])
        check(mixed.text == "1 个正常 · 1 个连不上" && mixed.level == .warn, "mixed proxy availability shows both outcomes")
        check(health.summary([first]).text == "正常 · 80 ms", "single proxy retains its latency")
        let connectedOnly = ProxyCheck.decode(json: #"{"level":"ok","text":"代理握手通过，未检测网站","millis":null}"#)
        let measured = ProxyCheck.decode(json: #"{"level":"ok","text":"网站已回应","millis":120}"#)
        check(connectedOnly.short == "已连上，未测网站", "a handshake gives no website latency")
        check(measured.short == "正常 · 120 ms", "a site reply gives website latency")
        health.preview([first.id: connectedOnly, second.id: measured])
        check(health.summary([first]).text == "已连上，未测网站", "panel gives no latency for a handshake")
        check(health.summary([first, second]).text == "1 个正常 · 1 个已连上，未测网站", "panel distinguishes checks with and without a site reply")
        let traffic = ProxyCheck(level: .ok, text: "最近经它的连接正常", at: Date(), fromTraffic: true)
        check(traffic.short == "正常", "successful real traffic gives status without a latency sample")
        let viaTunnelTraffic = ProxyCheck(level: .ok, text: "经 Cisco 隧道正常", at: Date(), fromTraffic: true, viaTunnel: true)
        check(viaTunnelTraffic.short == "经 Cisco", "tunnel traffic displays 经 Cisco")
        let viaTunnelMeasured = ProxyCheck(level: .ok, text: "经 Cisco 测通", millis: 135, at: Date(), viaTunnel: true)
        check(viaTunnelMeasured.short == "经 Cisco · 135 ms", "tunnel measured check displays 经 Cisco with latency")
        health.preview([second.id: viaTunnelTraffic])
        check(health.summary([second]).text == "经 Cisco", "single proxy via tunnel summary shows 经 Cisco")
        let legacyDecoded = try? JSONDecoder().decode(ProxyCheck.self, from: Data(#"{"level":"ok","text":"OK","at":0}"#.utf8))
        check(legacyDecoded?.viaTunnel == false, "ProxyCheck decodes old payloads missing viaTunnel")
        var withDNS = first
        withDNS.sites = ["keyword:x", "s.example"]
        withDNS.dns = DNSOverride(primary: "198.51.100.53", backup: nil, doh: false, fallback: nil)
        let probeLines = withDNS.probeRules.split(separator: "\n").map(String.init)
        check(probeLines.prefix(2) == ["keyword:x", "s.example"] && probeLines.count == 3
              && probeLines[2].hasPrefix("proxydns:0 {") && probeLines[2].contains("198.51.100.53"),
              "a check keeps the site and resolves it with the route's own DNS")
        withDNS.dns = nil
        check(withDNS.probeRules == "keyword:x\ns.example", "without its own DNS the proxy resolves the site")
        checkEgressEditing()
        checkEgressDomainException()
        checkTextTrim()
        checkActionDispatch()
        checkPanelWords(HelperClient.shared)
        checkPanelReopen(HelperClient.shared)
        checkSettingsFocus()
        checkPanelRows(HelperClient.shared)
        checkPanelLayout()
        NetworkCardTest.run()
        UpdatePreviewRender.runChecks()
        checkWizard()
        if let output = ProcessInfo.processInfo.environment["AC_EGRESS_RENDER_DIR"] { renderEgress(to: output); NetworkCardTest.render(to: output) }
        if let output = ProcessInfo.processInfo.environment["AC_UPDATE_RENDER_DIR"] { UpdatePreviewRender.render(to: output) }
        // Use the real settings process' snapshot entry. A late engine state
        // can still say connected while the menu App reports a trust failure.
        let manager = HelperClient.shared
        let componentFailure = "内置连接组件缺失或不可信，请重新安装后台服务"
        manager.lastError = componentFailure
        manager.markHelperReachable()
        check(manager.lastError == componentFailure, "component repair remains visible after a successful status read")
        manager.clearOwnLoginError()
        check(manager.lastError == nil, "a new login clears the old component repair hint")
        manager.applyRemoteSnapshot(#"{"state":0,"preparingEngine":true}"#)
        check(manager.panelConnectionState == .connecting && manager.switchIsOn && !manager.showsConnected,
              "accepted login shows preparation before the engine pushes state")
        manager.applyRemoteSnapshot(#"{"state":5,"detail":"tunnel negotiation accepted"}"#)
        let progressing = PanelStatusHeader(client: manager, subtitle: "重试")
        check(progressing.look.headline == "正在连接…" && progressing.subtitle.contains("隧道协商完成"),
              "negotiated reconnect shows setup progress before confirmed connection")
        // §132: a pause for the login is not an alarm; a stopped second step
        // offers the next login until something newer happens.
        manager.applyRemoteSnapshot(#"{"state":3,"detail":"awaiting approval","networkHeld":true}"#)
        check(manager.loginPausesNetwork && manager.yourTurn == .phone && manager.stoppedLogin == nil, "waiting for the phone pauses the network quietly")
        manager.applyRemoteSnapshot(#"{"state":5,"detail":"awaiting approval","networkHeld":true}"#)
        check(!manager.loginPausesNetwork, "a dropped connection keeps the red way out")
        let refused = "二次验证没有通过，已停止登录。请重新连接再验证一次"
        for (notice, stopped) in [("网络已拦截，正在连接 Cisco", true), ("网络已拦截。暂无可信网关地址，请恢复直连后准备网关地址", false)] {
            manager.applyRemoteSnapshot(#"{"state":0,"detail":"\#(refused)","networkHeld":true,"loginProtectionNotice":"\#(notice)"}"#)
            check((manager.stoppedLogin == "验证码没通过") == stopped && !manager.loginPausesNetwork, "refused code next to: \(notice)")
        }
        var reached = ReachedGateway()
        let asked = Date()
        reached.offer("192.0.2.10", server: "vpn-a.example.com", landing: nil)
        check(reached.recent(for: "vpn-a.example.com", now: asked) == nil, "an address alone proves nothing")
        reached.confirm(now: asked)
        check(reached.recent(for: "vpn-a.example.com", now: asked + 599)?.address == "192.0.2.10"
              && reached.recent(for: "vpn-a.example.com", now: asked + 600) == nil
              && reached.recent(for: "vpn-b.example.com", now: asked) == nil, "the gateway that asked is remembered for ten minutes")
        manager.applyRemoteSnapshot(#"{"state":4,"gatewayTrustFailed":true,"rejectedLoginHeld":true}"#)
        let failed = PanelStatusHeader(client: manager, subtitle: "已连接")
        let menu = NSButton()
        StatusLook.updateMenuButton(menu, client: manager)
        check(!manager.showsConnected && manager.stateLine == "Cisco 网关证书校验失败", "settings copy replaces the old success state")
        check(failed.look.headline == manager.stateLine && failed.badge == .alert
              && !failed.subtitle.contains("已连接") && menu.toolTip?.contains(manager.stateLine) == true,
              "menu, tooltip, panel and settings agree on certificate rejection")
        manager.applyRemoteSnapshot(#"{"state":4,"gatewayTrustFailed":false}"#)
        check(manager.showsConnected && PanelStatusHeader(client: manager, subtitle: "").badge == .lock, "healthy settings snapshot restores the lock")
        manager.applyRemoteSnapshot(#"{"state":0}"#)
        let defaults = UserDefaults(suiteName: AppGroups.suiteName)!
        defaults.set("connections", forKey: "settingsTab")
        defer { defaults.removeObject(forKey: "settingsTab") }
        let fixture = Fixture()
        let controller = NSHostingController(rootView: FixtureSettings(fixture: fixture, defaults: defaults))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: SettingsWindow.size),
                              styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentViewController = controller
        window.setContentSize(SettingsWindow.size)
        let root = controller.view

        func settle() {
            root.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.07))
            root.layoutSubtreeIfNeeded()
        }

        settle()
        guard let table = findTable(in: root), let scroll = table.enclosingScrollView else {
            fail("the connection tab did not create a native scrollable table")
        }
        // The list was the 连接 tab before it became 流量 (§69.14).
        check(defaults.string(forKey: "settingsTab") == "traffic", "an old link to the connection list opens 流量")
        check(SettingsPages.all.map(\.title) == ["通用", "账号", "连接", "分流", "出口保护", "流量", "诊断"]
              && SettingsPages.resolve("proxy") == "split" && SettingsPages.resolve("nonsense") == "general",
              "seven pages in order; 分流代理 opens 分流; an unknown name opens 通用")
        check(table.numberOfRows == 180, "180 sample connections reach the table")
        table.selectRowIndexes(IndexSet([0, 1]), byExtendingSelection: false)
        check(table.allowsMultipleSelection && table.selectedRowIndexes == IndexSet([0, 1]), "connection table selects multiple rows")
        check(table.tableColumns.count == 6, "all six columns exist")
        let protocolFont = NSFont.systemFont(ofSize: NSFont.systemFontSize)
        for port in [443, 3478] {
            let label = ConnectionsPage.protocolName("udp", port)
            let width = (label as NSString).size(withAttributes: [.font: protocolFont]).width
            check(table.tableColumns[2].width >= width, "the protocol column fits \(label)")
        }

        func visible(_ row: Int) -> Bool {
            let rowBounds = table.rect(ofRow: row)
            let viewport = scroll.documentVisibleRect
            return rowBounds.minY >= viewport.minY && rowBounds.maxY <= viewport.maxY
        }

        func wheel(_ lines: Int32) {
            let clip = scroll.contentView
            let point = clip.convert(NSPoint(x: clip.bounds.midX, y: clip.bounds.midY), to: root)
            guard let hit = root.hitTest(root.convert(point, to: root.superview)),
                  hit === scroll || hit.isDescendant(of: scroll),
                  let raw = CGEvent(scrollWheelEvent2Source: nil, units: .line,
                                    wheelCount: 1, wheel1: lines, wheel2: 0, wheel3: 0),
                  let event = NSEvent(cgEvent: raw) else {
                fail("wheel hit testing did not reach the table")
            }
            hit.scrollWheel(with: event)
            settle()
        }

        let defaultViewport = scroll.contentView.bounds.size
        let scopes = DirectSites.choices(host: "a.edge.example.com", address: "192.0.2.9").map(\.rule)
        check(scopes == ["example.com", "edge.example.com", "full:a.edge.example.com", "192.0.2.9/32"],
              "both lists offer the site, its subdomains, the name alone and the address")
        check(table.rect(ofColumn: 5).maxX <= scroll.documentVisibleRect.maxX,
              "all columns fit at the default window size")
        for size in [SettingsWindow.size, SettingsWindow.minimumSize] {
            window.setContentSize(size)
            settle()
            check(visible(0) && !visible(table.numberOfRows - 1), "the list starts at the top and overflows")
            wheel(-16)
            check(!visible(0), "scrolling down moves the table, not the settings page")
            let offset = scroll.contentView.bounds.minY
            for _ in 0..<3 {
                let count = fixture.rows.count
                fixture.rows.append(Fixture.row(count + 1))
                let deadline = Date(timeIntervalSinceNow: 2)
                repeat { settle() } while table.numberOfRows != count + 1 && Date() < deadline
                check(table.numberOfRows == count + 1, "a new sample reaches the same table")
                check(abs(scroll.contentView.bounds.minY - offset) <= 1, "refresh keeps the scroll position")
            }
            for _ in 0..<40 where !visible(table.numberOfRows - 1) { wheel(-32) }
            check(visible(table.numberOfRows - 1), "scrolling reaches the final row")
            for _ in 0..<40 where !visible(0) { wheel(32) }
            check(visible(0), "scrolling back up reaches the first row")
        }
        check(scroll.contentView.bounds.width < defaultViewport.width &&
              scroll.contentView.bounds.height < defaultViewport.height, "the table resizes with the settings window")
        check(scroll.enclosingScrollView == nil, "no enclosing form scrolls around the table")
        var direct = Fixture.row(1)
        direct.via = "direct"
        fixture.rows = [direct, Fixture.row(2)]
        settle()
        check(table.numberOfRows == 2, "ordinary Connections entry shows all routes")
        guard let segments = findSegments(in: root) else { fail("the page has no way filter") }
        segments.selectedSegment = ConnectionsPage.Filter.allCases.firstIndex(of: .vpn)!
        check(segments.sendAction(segments.action, to: segments.target), "the way filter takes a click")
        settle()
        check(table.numberOfRows == 1, "choosing 走 Cisco lists only the connections through it")
        defaults.set("general", forKey: "settingsTab")
        settle()
        check(findTable(in: root) == nil, "a hidden page leaves the settings window")
        defaults.set("traffic", forKey: "settingsTab")
        settle()
        check(findTable(in: root) === table && table.numberOfRows == 1,
              "returning to a tab retains its view and current filter")
        // Proxied connections (§69.12): their own way, by proxy, before VPN.
        var proxied = Fixture.row(3)
        proxied.via = "proxy"; proxied.reason = "分流代理"; proxied.proxy = 0
        let grouped = ConnectionsPage.group([Fixture.row(2), proxied, proxied], proxyNames: [first.name, second.name])
        check(grouped.first?.via == "proxy" && grouped.first?.proxy == 0 && grouped.first?.count == 2
              && grouped.first?.proxyName == first.name && grouped.last?.proxyName == nil
              && ConnectionsPage.wayName("proxy") == "代理" && ConnectionsPage.Filter.allCases.map(\.rawValue).contains("走代理"),
              "proxied connections group by proxy and show as 代理")
        print("PASS connection table scrolls both ways, tracks resizing and keeps position across row updates")
        print("PASS tab navigation hides detached pages and keeps their view state")
    }

    private static func checkEgressEditing() {
        let initial = EgressProtection(enabled: false, groups: [
            .init(id: 1, name: "Retained", enabled: true, sites: ["retained.example.com"], expect: ["ZZ"])
        ])
        let bytes = try! JSONEncoder().encode(initial)
        check(!initial.rulesForEditing.groups[0].enabled
              && (try! JSONDecoder().decode(EgressProtection.self, from: bytes)).groups[0].enabled,
              "old disabled master switch remains disabled and viewing doesn't mutate stored bytes")
        // One parser for both lists (§66.30): the split list's syntax, no Clash lines.
        let input = EgressRuleInput("""
        example.org
        full:exact.test
        keyword:fixture
        domain:example.org
        DOMAIN-SUFFIX,example.org,Office
        PROCESS-NAME,example
        regexp:(
        geosite:nosuchlist
        """.replacingOccurrences(of: "\n", with: "\r\n"))
        check(input.sites == ["example.org", "full:exact.test", "keyword:fixture"]
              && input.issues.map(\.id) == [6, 7, 8] && input.issues[1].message == "正则表达式写得不对"
              && input.issues[2].message == "没有叫这个名字的网站清单",
              "rule lines parse like the split list, pasted Clash lines normalize, CRLF line numbers and reasons")
        check(EgressRuleInput(input.sites.joined(separator: "\n")).sites == input.sites
              && EgressRuleInput("regexp:^node[0-9]{1,3}[.]example$").sites == ["regexp:^node[0-9]{1,3}[.]example$"],
              "stored rules read back unchanged")
        func add(_ text: String, _ countries: [String], _ policy: EgressProtection.Unverified,
                 to config: EgressProtection) -> EgressRuleChange? {
            EgressRuleChange.adding(EgressRuleInput(text), countries: countries, unverified: policy, config: config)
        }
        guard let first = add(input.sites.joined(separator: "\n"), ["ZZ"], .block, to: initial),
              let second = add("192.0.2.0/24\ngeoip:cn", ["ZZ"], .block, to: first.after),
              let third = add("geosite:test\n198.51.100.2", ["ZZ"], .block, to: second.after) else {
            fail("create rules")
        }
        let added = EgressRuleChange(before: initial, after: third.after)
        check(added.after.enabled && !added.after.groups[0].enabled && added.after.groups.count == 4
              && added.after.groups[1].name == "example.org" && added.after.groups[1].expect == ["ZZ"]
              && added.after.groups[1].unverified == .block, "a new rule arms with the selected policy")
        check(added.needsReconnect(connected: true) && !added.needsReconnect(connected: false)
              && added.undo.after == initial, "first rule requires a live reconnect and undo restores the original snapshot")
        check(EgressRuleChange.adding(EgressRuleInput(""), countries: ["ZZ"], unverified: .allow, config: initial) == nil
              && EgressRuleChange.adding(input, countries: [], unverified: .allow, config: initial) == nil,
              "a new rule needs a site and a country")
        let network = EgressProtection.Target(host: nil, address: "192.0.2.10")
        let name = EgressProtection.Target(host: "chat.example.org", address: "192.0.2.10")
        let mismatch = EgressProtection.Target(host: "badexample.org", address: "198.51.100.9")
        let listed = EgressProtection.Target(host: "test.example.com", address: "198.51.100.9")
        let matched = added.after.rules(covering: [network, name, mismatch, listed])
        check(matched[network] == added.after.groups[2].id && matched[name] == added.after.groups[1].id
              && matched[mismatch] == nil && matched[listed] == added.after.groups[3].id,
              "the connections page uses the Rust matcher, with names before ranges")
        check(added.after.groups.allSatisfy { $0.matches == nil }
              && added.after.forBackgroundService.groups[2].matches?.contains(where: { $0.hasPrefix("ipcidr:") }) == true,
              "expansion stays out of the settings model")
        let copied = EgressRuleInput.text(of: added.after)
        check(copied.hasPrefix("# Retained\nretained.example.com\n\n# example.org\nexample.org\n")
              && EgressRuleInput(copied).issues.isEmpty,
              "copied rules are one block per protection and read back without errors")
        // The detail's whole-list edit (§66.29) in the shared syntax (§66.30).
        let old = Data(#"{"enabled":true,"groups":[{"id":7,"name":"Fixture","enabled":true,"expect":["ZZ"],"members":[{"pattern":"*.legacy.example"},{"pattern":"archive.example"}]}]}"#.utf8)
        let legacy = try! JSONDecoder().decode(EgressProtection.self, from: old)
        let original = legacy.groups[0].sites
        check(original.joined(separator: "\n") == "legacy.example\narchive.example",
              "opening an older rule prefills the original entries in order")
        let changed = EgressRuleInput("""
        DOMAIN,EXACT.EXAMPLE.,Ignored group
        192.0.2.4
        domain:legacy.example
        full:exact.example
        """)
        let expected = ["full:exact.example", "192.0.2.4/32", "legacy.example"]
        let originalRules = EgressRuleChange.Rules(legacy.groups[0])
        let excluded = EgressRuleInput(TextTrim.ruleLines("  full:login.legacy.example \n  geosite:test@!cn  "))
        guard let sites = changed.replacementSites,
              let replacement = EgressRuleChange.replacingRules(.init(sites: sites, exceptions: excluded.sites),
                                                                expected: originalRules, group: 7, in: legacy)
        else { fail("make a complete rule replacement") }
        var expectedSettings = legacy
        expectedSettings.groups[0].sites = expected
        expectedSettings.groups[0].exceptions = ["full:login.legacy.example", "geosite:test@!cn"]
        check(replacement.before == legacy && replacement.after == expectedSettings && !replacement.needsReconnect(connected: true),
              "completion deletes omitted entries, normalizes edits and preserves all other settings")
        let update = EgressConfigUpdate(config: replacement.after, previous: replacement.before)
        let reopened = try! JSONDecoder().decode(EgressConfigUpdate.self, from: JSONEncoder().encode(update)).config
        check(EgressRuleInput(reopened.groups[0].sites.joined(separator: "\n")).replacementSites == expected,
              "reopening shows the saved normalized list")
        let invalid = EgressRuleInput("full:valid.example\nPROCESS-NAME,Fixture\n192.0.2.0/33")
        let tooMany = EgressRuleInput((0...EgressRuleInput.siteLimit).map { "example-\($0).test" }.joined(separator: "\n"))
        check(invalid.issues.map(\.id) == [2, 3] && invalid.replacementSites == nil
              && EgressRuleInput("# comment only").replacementSites == nil && tooMany.replacementSites == nil,
              "invalid, empty or oversized drafts do not produce a save payload")
        check(EgressRuleChange.Rules(reopened.groups[0]).exceptions == expectedSettings.groups[0].exceptions
              && originalRules.exceptions.isEmpty, "old rules decode and edited exceptions survive JSON")
        check(EgressRuleChange.replacingRules(.init(sites: sites), expected: originalRules, group: 7, in: reopened) == nil,
              "a stale editor cannot overwrite a rule already changed elsewhere")
        let mixed = ["legacy.example", "full:exact.example", "keyword:fixture", "regexp:^node[0-9]{1,3}[.]example$",
                     "geosite:test", "geoip:cn", "192.0.2.0/24"]
        check(EgressRuleInput(mixed.joined(separator: "\n")).replacementSites == mixed,
              "all existing rule types retain their meaning when reopened")
        print("PASS exit rule detail normalizes a complete edit and rejects an invalid or stale draft")
        print("PASS rule lines parse, expand and copy like the split list")
    }

    @MainActor private static func checkEgressDomainException() {
        func observation(_ host: String) -> EgressProtection.Observation {
            .init(host: host, country: "HK", ip: nil, error: nil, peerAddress: "192.0.2.8")
        }
        let first = EgressProtection.Group(id: 7, name: "First", enabled: true,
            sites: ["example.test"], exceptions: ["full:existing.example.test"], expect: ["SG"])
        let second = EgressProtection.Group(id: 8, name: "Second", enabled: true,
            sites: ["full:cdn.example.test"], expect: ["SG"])
        let before = EgressProtection(enabled: true, groups: [first, second])
        guard let domain = observation("CDN.EXAMPLE.TEST.").exactExceptionDomain,
              let change = EgressRuleChange.excluding(domain, from: first.id, in: before) else {
            fail("prepare an exception from the observed hostname")
        }
        check(["", "192.0.2.8", "::1", "*.example.test", "foo.example.test/path", "foo.example.test:443"]
            .allSatisfy { observation($0).exactExceptionDomain == nil }, "only actual hostnames get an exception action")
        check(change.after.groups[0].exceptions == ["full:existing.example.test", "full:cdn.example.test"]
              && change.after.groups[1] == second && !change.needsReconnect(connected: true),
              "quick exception appends to the indicated rule and keeps protection active")
        let oldSettings = ProfileStore.loadAppSettings()
        var settings = oldSettings
        settings.egressProtection = before
        ProfileStore.saveAppSettings(settings, updatingEgress: true)
        var confirmed: Bool?
        // Settings has no link to the menu-bar app in this harness.
        HelperClient.shared.saveEgress(change.after, replacing: before) { confirmed = $0 }
        let deadline = Date(timeIntervalSinceNow: 4)
        while confirmed == nil && Date() < deadline {
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05))
        }
        check(confirmed == false && ProfileStore.loadAppSettings().egressProtection == before,
              "a save without a backend acknowledgment leaves stored exceptions untouched")
        settings.egressProtection = change.after
        ProfileStore.saveAppSettings(settings, updatingEgress: true)
        let reloaded = ProfileStore.loadAppSettings().egressProtection
        ProfileStore.saveAppSettings(oldSettings, updatingEgress: true)
        check(reloaded == change.after, "the exact exception survives a settings reload")
        let target = EgressProtection.Target(host: domain, address: "192.0.2.8")
        let sibling = EgressProtection.Target(host: "other.example.test", address: target.address)
        let child = EgressProtection.Target(host: "child." + domain, address: target.address)
        check(before.rules(covering: [target])[target] == first.id
              && reloaded?.rules(covering: [target, sibling, child]) == [target: second.id, sibling: first.id, child: first.id],
              "only the named host skips the first rule, even when the other hosts share its IP")
        var single = change.after
        single.groups.removeLast()
        check(single.rules(covering: [target])[target] == nil
              && EgressRuleChange.excluding(domain, from: first.id, in: single)?.after == single,
              "one rule no longer checks this hostname and repeat actions are a no-op")
        single.groups[0].exceptions = (0..<EgressRuleInput.siteLimit).map { "full:node-\($0).example.test" }
        check(EgressRuleChange.excluding(domain, from: first.id, in: single) == nil
              && EgressRuleChange.excluding(domain, from: second.id, in: single) == nil,
              "a full exception list or missing rule cannot produce a save")
        print("PASS scoped quick exception, settings reload, exact matching and duplicate handling")
    }

    private static func checkTextTrim() {
        check(TextTrim.singleLine("  socks5://127.0.0.1:1080 \n") == "socks5://127.0.0.1:1080",
              "singleLine trims outer spaces and trailing newline")
        check(TextTrim.singleLine("  foo\r\nbar  ") == "foo bar",
              "singleLine collapses embedded CRLF")
        check(TextTrim.liveSingleLine(old: "", new: "   ") == "",
              "liveSingleLine strips accidental leading whitespace on empty field")
        check(TextTrim.liveSingleLine(old: "my", new: "my ") == "my ",
              "liveSingleLine keeps a single space while typing")
        check(TextTrim.liveSingleLine(old: "", new: "  socks5://198.51.100.1:1080  ") == "socks5://198.51.100.1:1080",
              "liveSingleLine trims pasted proxy address immediately")
        check(TextTrim.liveSingleLine(old: "a", new: "a\nb") == "a b",
              "liveSingleLine flattens pasted newline")
        check(TextTrim.ruleLines("\n  example.com  \r\n\tfull:exact.example  \n\n") == "example.com\nfull:exact.example",
              "ruleLines trims each line and outer blank lines")
        check(TextTrim.liveRuleLines(old: "example.com", new: "example.com\n") == "example.com\n",
              "liveRuleLines keeps a single Enter key while typing")
        check(TextTrim.liveRuleLines(old: "", new: "  example.com \n  example.org  \n") == "example.com\nexample.org",
              "liveRuleLines cleans pasted multi-line rules immediately")
        print("PASS input auto-trim cleans paste and blur without fighting normal typing")
    }

    /// The panel never leaves the screen: what does not fit scrolls between the
    /// switches and the toolbar, and nothing scrolls while everything fits.
    @MainActor private static func checkPanelOnSmallScreen(_ client: HelperClient) {
        let icon = NSRect(x: 780, y: 744, width: 30, height: 24)
        let screen = NSRect(x: 0, y: 70, width: 1024, height: 674)
        check(PanelController.frame(size: NSSize(width: 340, height: 420), under: icon, in: screen)
                == NSRect(x: 625, y: 320, width: 340, height: 420), "a panel that fits keeps its size under the icon")
        let tall = PanelController.frame(size: NSSize(width: 340, height: 900), under: icon, in: screen)
        check(tall == NSRect(x: 625, y: 76, width: 340, height: 664), "a taller panel stays below the menu bar and above the Dock (got \(tall))")

        client.applyRemoteSnapshot(#"{"state":4,"lastError":"示例错误","pfWarning":"示例警告"}"#)
        let host = PanelHostingView(rootView: PanelView(
            manager: client, profile: Profile(), onStart: {}, onStop: {},
            preview: PanelPreview(speed: PanelSpeed.Totals(ready: true, total: [1, 1], vpn: [1, 1], direct: [0, 0], proxy: [0, 0]))))
        host.sizingOptions = .intrinsicContentSize
        let natural = host.fittingSize
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: natural), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        func scrollArea(_ height: CGFloat) -> (visible: CGFloat, content: CGFloat, above: CGFloat, below: CGFloat, sides: ClosedRange<CGFloat>) {
            host.frame = NSRect(x: 0, y: 0, width: 340, height: height)
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
            host.layoutSubtreeIfNeeded()
            func find(_ view: NSView) -> NSScrollView? { (view as? NSScrollView) ?? view.subviews.lazy.compactMap(find).first }
            guard let scroll = find(host) else { fail("the panel has no scrolling part") }
            let area = scroll.convert(scroll.bounds, to: host)
            let top = host.isFlipped ? area.minY : host.bounds.height - area.maxY
            return (area.height, scroll.documentView?.frame.height ?? 0, top, height - top - area.height, area.minX...area.maxX)
        }
        let roomy = scrollArea(natural.height)
        check(natural.height > 400 && abs(roomy.content - roomy.visible) <= 1,
              "the panel asks for all of its content and does not scroll (\(natural.height): \(roomy))")
        let tight = scrollArea(400)
        check(tight.content > tight.visible + 20 && abs(tight.above - roomy.above) <= 1 && abs(tight.below - roomy.below) <= 1
                && tight.above > 100 && tight.below > 40,
              "on a small screen only the middle scrolls (\(tight), with room \(roomy))")
        // 2026-12-23 in a guest: with scroll bars always shown, as macOS does
        // with a mouse, the panel had one all the time and lost its right margin.
        check(NSScroller.preferredScrollerStyle == .legacy, "the test runs with scroll bars always shown")
        for area in [roomy, tight] {
            check(abs(area.sides.lowerBound - 16) <= 1 && abs(area.sides.upperBound - 324) <= 1,
                  "the scrolling part keeps the panel's margins (\(area.sides))")
        }
        print("PASS the panel stays on a small screen with its switches and toolbar in place")

        // §152.3: when the pointer rests over the bottom toolbar, async growth
        // (network card advice+note, update banner, error text) keeps the panel
        // window height locked so buttons never shift under the cursor; extra
        // content stays in the ScrollView and resizes once the pointer leaves.
        let originalSettings = ProfileStore.loadAppSettings()
        defer {
            ProfileStore.saveAppSettings(originalSettings, updatingEgress: true)
            client.applyRemoteSnapshot(#"{"state":0}"#)
        }
        var cleanSettings = originalSettings
        cleanSettings.proxyRoutes = []
        ProfileStore.saveAppSettings(cleanSettings, updatingEgress: true)
        client.applyRemoteSnapshot(#"{"state":4}"#)

        let seg = { (level: String, name: String, text: String) in NetVerdict.Seg(level: level, name: name, text: text, help: "") }
        let baseTotals = PanelSpeed.Totals(ready: true, total: [1, 1], vpn: [1, 1], direct: [0, 0], proxy: [0, 0])
        let okVerdict = NetVerdict(
            level: "ok", root: nil, headline: "网络良好", advice: nil, action: nil, note: nil,
            local: seg("ok", "有线", "5 ms"), exit: seg("ok", "直连", "6 ms"),
            tunnel: seg("ok", "Cisco", "20 ms"), proxy: nil)
        let longestVerdict = NetVerdict(
            level: "down", root: "exit", headline: "外网不通",
            advice: "Wi-Fi 正常，但出不去外网，不是 VPN 的问题。换个网络（比如手机热点）试试；只有这里不通的话，找网络管理员。",
            action: NetVerdict.Action(kind: "wifi", title: "换个网络"),
            note: "刚才 www.baidu.com 查询失败：VPN DNS 返回域名不存在 (NXDOMAIN)",
            local: seg("ok", "Wi-Fi", "5 ms"), exit: seg("down", "直连", "不通"),
            tunnel: seg("unreached", "Cisco", "到不了"), proxy: nil)
        let sampleUpdate = UpdateChecker.Available(
            version: "0.7.37", tag: "v0.7.37",
            url: URL(string: "https://example.com/releases/v0.7.37")!,
            prerelease: false,
            panelItems: ["网络断线后更快恢复连接", "修复切换代理时偶发卡顿"])

        func makePanelHost(_ preview: PanelPreview) -> PanelHostingView<PanelView> {
            let h = PanelHostingView(rootView: PanelView(
                manager: client, profile: Profile(), onStart: {}, onStop: {}, preview: preview))
            h.sizingOptions = .intrinsicContentSize
            h.layoutSubtreeIfNeeded()
            return h
        }
        func measureScroll(_ h: NSView, at height: CGFloat) -> (visible: CGFloat, content: CGFloat, below: CGFloat) {
            let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 340, height: height),
                               styleMask: [.borderless], backing: .buffered, defer: false)
            win.isReleasedWhenClosed = false
            win.contentView = h
            defer { win.close() }
            h.frame = NSRect(x: 0, y: 0, width: 340, height: height)
            h.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05))
            h.layoutSubtreeIfNeeded()
            func find(_ view: NSView) -> NSScrollView? { (view as? NSScrollView) ?? view.subviews.lazy.compactMap(find).first }
            guard let scroll = find(h) else { fail("panel missing ScrollView") }
            let area = scroll.convert(scroll.bounds, to: h)
            let top = h.isFlipped ? area.minY : h.bounds.height - area.maxY
            return (area.height, scroll.documentView?.frame.height ?? 0, height - top - area.height)
        }

        let pendingHost = makePanelHost(PanelPreview(speed: baseTotals, quality: nil))
        let okHost = makePanelHost(PanelPreview(speed: baseTotals, quality: okVerdict))
        let pendingSize = pendingHost.fittingSize
        let okSize = okHost.fittingSize
        check(abs(pendingSize.height - 502.0) <= 1.0 && abs(okSize.height - pendingSize.height) <= 0.5,
              "normal connected panel must keep pre-change 502 pt height (pending=\(pendingSize.height) ok=\(okSize.height))")

        let normalFrame = PanelController.frame(size: pendingSize, under: icon, in: screen)
        let baselineBelow = measureScroll(pendingHost, at: normalFrame.height).below
        let baselineToolbarY = normalFrame.minY + baselineBelow
        let band = PanelController.toolbarFrame(in: normalFrame)
        check(band.minY == normalFrame.minY && band.height == PanelController.toolbarBandHeight,
              "toolbar hit band covers the bottom of the panel (\(band))")

        let triggers: [(String, () -> PanelPreview)] = [
            ("longest network card", { client.applyRemoteSnapshot(#"{"state":4}"#); return PanelPreview(speed: baseTotals, quality: longestVerdict) }),
            ("update banner", { client.applyRemoteSnapshot(#"{"state":4}"#); return PanelPreview(speed: baseTotals, quality: okVerdict, update: sampleUpdate) }),
            ("error notice", { client.applyRemoteSnapshot(#"{"state":4,"lastError":"网关连接失败，请检查网络或重新连接"}"#); return PanelPreview(speed: baseTotals, quality: okVerdict) }),
        ]
        for (label, buildPreview) in triggers {
            let preview = buildPreview()
            let grownHost = makePanelHost(preview)
            let grownSize = grownHost.fittingSize
            check(grownSize.height > normalFrame.height + 15,
                  "\(label) should want a taller panel (normal=\(normalFrame.height) grown=\(grownSize.height))")
            // While pointer rests on bottom toolbar: window frame stays locked.
            check(PanelController.nextFrame(size: grownSize, current: normalFrame, placed: true,
                                            under: icon, in: screen, pointerOverToolbar: true) == nil,
                  "\(label): panel frame must stay locked while pointer is over toolbar")
            let locked = measureScroll(grownHost, at: normalFrame.height)
            let lockedToolbarY = normalFrame.minY + locked.below
            check(abs(lockedToolbarY - baselineToolbarY) <= 0.5,
                  "\(label): toolbar Y shifted while locked (before=\(baselineToolbarY) after=\(lockedToolbarY))")
            check(locked.content > locked.visible + 10,
                  "\(label): overflow must stay in ScrollView while locked (\(locked))")
            // Once pointer leaves toolbar: window expands to fit full content.
            guard let expanded = PanelController.nextFrame(size: grownSize, current: normalFrame, placed: true,
                                                           under: icon, in: screen, pointerOverToolbar: false) else {
                fail("\(label): panel did not restore height after pointer left toolbar")
            }
            check(abs(expanded.height - grownSize.height) <= 1.0 && abs(expanded.maxY - normalFrame.maxY) <= 0.5,
                  "\(label): restored frame mismatch (got=\(expanded) expectedH=\(grownSize.height))")
            let restored = measureScroll(grownHost, at: expanded.height)
            check(abs(restored.content - restored.visible) <= 1.5,
                  "\(label): restored panel should fit without scrolling (\(restored))")
        }
        client.applyRemoteSnapshot(#"{"state":4}"#)

        // Review fixes (§152.3):
        // (1) Clicking 退出 or 恢复网络 while the pointer rests on the toolbar keeps
        // the toolbar Y stationary, shows the full confirmation text and both
        // buttons above the divider inside the locked panel, and never places a
        // confirmation button under the pointer.
        // (2) updateTrackingAreas() transitioning pointerInToolbar true -> false
        // without mouseExited must still flush the deferred resize.
        do {
            var rects: [String: CGRect] = [:]
            var actions: [String: () -> Void] = [:]
            let livePreview = PanelPreview(
                speed: baseTotals, quality: okVerdict,
                onLayout: { id, rect in rects[id] = rect },
                onActions: { actions = $0 })
            let liveHost = PanelHostingView(rootView: PanelView(
                manager: client, profile: Profile(), onStart: {}, onStop: {},
                preview: livePreview)
                .background(Color(nsColor: .windowBackgroundColor)))
            liveHost.sizingOptions = .intrinsicContentSize
            let liveWin = NSWindow(contentRect: normalFrame, styleMask: [.borderless], backing: .buffered, defer: false)
            liveWin.isReleasedWhenClosed = false
            liveWin.appearance = NSAppearance(named: .aqua)
            liveWin.contentView = liveHost
            defer { liveWin.close() }
            liveHost.frame = NSRect(origin: .zero, size: normalFrame.size)
            func settleLive() {
                liveHost.layoutSubtreeIfNeeded()
                RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.08))
                liveHost.layoutSubtreeIfNeeded()
            }
            settleLive()

            let panelBounds = CGRect(origin: .zero, size: normalFrame.size)
            guard let toolbarBefore = rects["toolbar"],
                  let quitToolBefore = rects["tool.退出"],
                  let resetToolBefore = rects["tool.恢复网络"],
                  let tapQuit = actions["退出"],
                  let tapReset = actions["恢复网络"],
                  let cancelQuit = actions["取消退出"] else {
                fail("live panel did not publish toolbar layout/actions (rects=\(Array(rects.keys)))")
            }
            // SwiftUI "panel" space is top-down; NSWindow mouseLocationOutsideOfEventStream is bottom-up.
            let quitPointerPanel = CGPoint(x: quitToolBefore.midX, y: quitToolBefore.midY)
            let resetPointerPanel = CGPoint(x: resetToolBefore.midX, y: resetToolBefore.midY)
            var currentMouseWindow: NSPoint? = NSPoint(x: quitPointerPanel.x, y: normalFrame.height - quitPointerPanel.y)
            liveHost.mouseLocationOverride = { currentMouseWindow }
            var hoverExitCount = 0
            var deferredResizedFrame: NSRect?
            var deferred = false
            liveHost.onToolbarHoverExit = {
                hoverExitCount += 1
                if deferred {
                    deferred = false
                    deferredResizedFrame = PanelController.nextFrame(
                        size: liveHost.fittingSize, current: liveWin.frame, placed: true,
                        under: icon, in: screen, pointerOverToolbar: false)
                }
            }
            liveHost.updateTrackingAreas()
            check(liveHost.pointerInToolbar && hoverExitCount == 0,
                  "pointer on 退出 button must mark pointerInToolbar=true (pt=\(String(describing: currentMouseWindow)))")

            // Click 退出 while hovered on toolbar -> window stays locked at normalFrame.
            tapQuit()
            settleLive()
            check(PanelController.nextFrame(size: liveHost.fittingSize, current: liveWin.frame, placed: true,
                                            under: icon, in: screen, pointerOverToolbar: liveHost.pointerInToolbar) == nil,
                  "clicking 退出 while hovering toolbar must keep panel frame locked")
            deferred = true
            guard let toolbarAfterQuit = rects["toolbar"],
                  let quitToolAfter = rects["tool.退出"],
                  let resetToolAfterQuit = rects["tool.恢复网络"],
                  let quitTextRect = rects["quit.text"],
                  let confirmQuitRect = rects["quit.断开并退出"],
                  let cancelQuitRect = rects["quit.取消"] else {
                fail("quit confirmation row missing rects after clicking 退出 (rects=\(Array(rects.keys)))")
            }
            check(abs(toolbarAfterQuit.minY - toolbarBefore.minY) <= 0.5
                  && abs(quitToolAfter.minY - quitToolBefore.minY) <= 0.5
                  && abs(resetToolAfterQuit.minY - resetToolBefore.minY) <= 0.5,
                  "clicking 退出 moved toolbar Y (before=\(toolbarBefore.minY) after=\(toolbarAfterQuit.minY))")
            for (desc, rect) in [("quit text", quitTextRect), ("断开并退出", confirmQuitRect), ("取消", cancelQuitRect)] {
                check(rect.width > 10 && rect.height > 10 && panelBounds.insetBy(dx: -1, dy: -1).contains(rect),
                      "\(desc) must be fully visible inside locked panel (\(rect) vs \(panelBounds))")
                check(rect.maxY <= toolbarAfterQuit.minY + 0.5,
                      "\(desc) must sit above the bottom toolbar (\(rect) vs toolbar \(toolbarAfterQuit))")
            }
            check(!confirmQuitRect.contains(quitPointerPanel) && !cancelQuitRect.contains(quitPointerPanel),
                  "quit confirmation buttons must not appear under pointer (\(quitPointerPanel))")
            if let outDir = ProcessInfo.processInfo.environment["AC_UI07_RENDER_DIR"], !outDir.isEmpty {
                try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
                liveHost.displayIfNeeded()
                if let rep = liveHost.bitmapImageRepForCachingDisplay(in: liveHost.bounds) {
                    liveHost.cacheDisplay(in: liveHost.bounds, to: rep)
                    if let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: URL(fileURLWithPath: outDir).appendingPathComponent("quit-confirm.png"))
                    }
                }
            }

            // Dismiss quit confirm, move pointer to 恢复网络 on toolbar, click 恢复网络 -> same invariants.
            cancelQuit()
            settleLive()
            currentMouseWindow = NSPoint(x: resetPointerPanel.x, y: normalFrame.height - resetPointerPanel.y)
            liveHost.updateTrackingAreas()
            check(liveHost.pointerInToolbar && hoverExitCount == 0,
                  "moving across toolbar to 恢复网络 keeps pointerInToolbar=true")
            tapReset()
            settleLive()
            guard let toolbarAfterReset = rects["toolbar"],
                  let resetToolAfter = rects["tool.恢复网络"],
                  let quitToolAfterReset = rects["tool.退出"],
                  let resetTextRect = rects["reset.text"],
                  let confirmResetRect = rects["reset.恢复网络"],
                  let cancelResetRect = rects["reset.取消"] else {
                fail("reset confirmation row missing rects after clicking 恢复网络 (rects=\(Array(rects.keys)))")
            }
            check(abs(toolbarAfterReset.minY - toolbarBefore.minY) <= 0.5
                  && abs(resetToolAfter.minY - resetToolBefore.minY) <= 0.5
                  && abs(quitToolAfterReset.minY - quitToolBefore.minY) <= 0.5,
                  "clicking 恢复网络 moved toolbar Y (before=\(toolbarBefore.minY) after=\(toolbarAfterReset.minY))")
            for (desc, rect) in [("reset text", resetTextRect), ("confirm 恢复网络", confirmResetRect), ("取消", cancelResetRect)] {
                check(rect.width > 10 && rect.height > 10 && panelBounds.insetBy(dx: -1, dy: -1).contains(rect),
                      "\(desc) must be fully visible inside locked panel (\(rect) vs \(panelBounds))")
                check(rect.maxY <= toolbarAfterReset.minY + 0.5,
                      "\(desc) must sit above the bottom toolbar (\(rect) vs toolbar \(toolbarAfterReset))")
            }
            check(!confirmResetRect.contains(resetPointerPanel) && !cancelResetRect.contains(resetPointerPanel),
                  "reset confirmation buttons must not appear under pointer (\(resetPointerPanel))")

            // Review point (2): updateTrackingAreas() flips pointerInToolbar true -> false
            // without mouseExited; must still fire onToolbarHoverExit and flush deferred resize
            // once no confirmation row is active.
            guard let cancelReset = actions["取消恢复"],
                  let tapDisconnect = actions["断开"],
                  let cancelDisconnect = actions["取消断开"],
                  let tapEgressConfirm = actions["出口确认"],
                  let cancelEgressConfirm = actions["取消出口"] else {
                fail("live panel did not publish confirmation actions (keys=\(Array(actions.keys)))")
            }
            cancelReset()
            client.applyRemoteSnapshot(#"{"state":4,"lastError":"网关连接失败，请检查网络或重新连接"}"#)
            settleLive()
            deferred = true
            currentMouseWindow = NSPoint(x: 170, y: normalFrame.height - 80)
            liveHost.updateTrackingAreas()
            check(!liveHost.pointerInToolbar && hoverExitCount == 1,
                  "updateTrackingAreas true->false must fire onToolbarHoverExit once (inside=\(liveHost.pointerInToolbar) count=\(hoverExitCount))")
            guard let flushed = deferredResizedFrame else {
                fail("deferred resize did not run when updateTrackingAreas transitioned true->false")
            }
            check(flushed.height > normalFrame.height + 15,
                  "flushed deferred resize should expand panel for error notice (normal=\(normalFrame.height) flushed=\(flushed.height))")
            client.applyRemoteSnapshot(#"{"state":4}"#)
            liveHost.updateTrackingAreas()
            check(hoverExitCount == 1, "subsequent updateTrackingAreas while outside must not re-fire exit")

            // OWN-TUN-31 regression (§152.3): while ANY inline confirmation row
            // (reset / quit / disconnect / egress) is visible, panel height stays
            // locked regardless of pointer position (e.g. moving off the bottom
            // toolbar toward the confirm button). Async growth (longest network
            // card, update banner, error text) must not shift the confirm button
            // or the toolbar; dismissing the confirmation restores adaptive height.
            var confirmActive = false
            var confirmEvents: [Bool] = []
            func makeConfirmView(quality: NetVerdict?, update: UpdateChecker.Available? = nil) -> AnyView {
                let preview = PanelPreview(
                    speed: baseTotals, quality: quality, update: update,
                    onLayout: { id, rect in rects[id] = rect },
                    onActions: { actions = $0 })
                return AnyView(PanelView(
                    manager: client, profile: Profile(), onStart: {}, onStop: {},
                    onConfirmationChange: { active in
                        confirmActive = active
                        confirmEvents.append(active)
                    },
                    preview: preview)
                    .background(Color(nsColor: .windowBackgroundColor)))
            }
            let confirmHost = PanelHostingView(rootView: makeConfirmView(quality: okVerdict))
            confirmHost.sizingOptions = .intrinsicContentSize
            confirmHost.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(100), for: .vertical)
            confirmHost.translatesAutoresizingMaskIntoConstraints = false
            let confirmContainer = NSView(frame: NSRect(origin: .zero, size: normalFrame.size))
            confirmContainer.addSubview(confirmHost)
            NSLayoutConstraint.activate([
                confirmHost.leadingAnchor.constraint(equalTo: confirmContainer.leadingAnchor),
                confirmHost.trailingAnchor.constraint(equalTo: confirmContainer.trailingAnchor),
                confirmHost.topAnchor.constraint(equalTo: confirmContainer.topAnchor),
                confirmHost.bottomAnchor.constraint(equalTo: confirmContainer.bottomAnchor),
            ])
            let confirmWin = NSWindow(contentRect: normalFrame, styleMask: [.borderless], backing: .buffered, defer: false)
            confirmWin.isReleasedWhenClosed = false
            confirmWin.appearance = NSAppearance(named: .aqua)
            confirmWin.contentView = confirmContainer
            defer { confirmWin.close() }
            func settleConfirm() {
                confirmContainer.layoutSubtreeIfNeeded()
                RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.08))
                confirmContainer.layoutSubtreeIfNeeded()
            }
            settleConfirm()
            let confirmBaseFrame = PanelController.frame(size: confirmHost.fittingSize, under: icon, in: screen)
            let confirmPanelBounds = CGRect(origin: .zero, size: confirmBaseFrame.size)

            let confirmCases: [(String, String, String, String)] = [
                ("恢复网络", "取消恢复", "reset.恢复网络", "reset"),
                ("退出", "取消退出", "quit.断开并退出", "quit"),
                ("断开", "取消断开", "disconnect.确认断开", "disconnect"),
                ("出口确认", "取消出口", "egressStop.关闭并重连", "egress"),
            ]
            for (openKey, closeKey, confirmBtnKey, label) in confirmCases {
                client.applyRemoteSnapshot(#"{"state":4}"#)
                confirmHost.rootView = makeConfirmView(quality: okVerdict)
                confirmWin.setFrame(confirmBaseFrame, display: false)
                settleConfirm()
                guard let baseToolbar = rects["toolbar"],
                      let openAction = actions[openKey],
                      let closeAction = actions[closeKey] else {
                    fail("\(label): missing baseline toolbar or actions")
                }

                // Pointer is outside bottom toolbar (e.g. moving toward the confirm button).
                confirmActive = false
                confirmEvents.removeAll()
                openAction()
                // Synchronously locks before the async onResize tick so the toolbar
                // never jumps when the confirmation row appears.
                check(confirmActive, "\(label): opening confirmation must lock panel height immediately")
                settleConfirm()
                check(PanelController.nextFrame(size: confirmHost.fittingSize, current: confirmWin.frame, placed: true,
                                                under: icon, in: screen, pointerOverToolbar: false,
                                                confirmationActive: confirmActive) == nil,
                      "\(label): panel height must stay locked on appear even when pointer is off toolbar")
                guard let toolbarOnOpen = rects["toolbar"],
                      let confirmBtnOnOpen = rects[confirmBtnKey] else {
                    fail("\(label): missing toolbar or \(confirmBtnKey) rect on open")
                }
                check(abs(toolbarOnOpen.minY - baseToolbar.minY) <= 0.5,
                      "\(label): toolbar Y shifted when confirmation appeared (before=\(baseToolbar.minY) after=\(toolbarOnOpen.minY))")
                check(confirmPanelBounds.insetBy(dx: -1, dy: -1).contains(confirmBtnOnOpen),
                      "\(label): confirm button must be fully visible inside locked panel (\(confirmBtnOnOpen))")
                if label == "disconnect", let outDir = ProcessInfo.processInfo.environment["AC_UI07_RENDER_DIR"], !outDir.isEmpty {
                    try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
                    confirmContainer.displayIfNeeded()
                    if let rep = confirmContainer.bitmapImageRepForCachingDisplay(in: confirmContainer.bounds) {
                        confirmContainer.cacheDisplay(in: confirmContainer.bounds, to: rep)
                        if let png = rep.representation(using: .png, properties: [:]) {
                            try? png.write(to: URL(fileURLWithPath: outDir).appendingPathComponent("disconnect-confirm.png"))
                        }
                    }
                }

                // Trigger all three async growth sources while confirmation is visible and
                // pointer is NOT on the toolbar.
                let growthSteps: [(String, () -> Void)] = [
                    ("longest network card", {
                        client.applyRemoteSnapshot(#"{"state":4}"#)
                        confirmHost.rootView = makeConfirmView(quality: longestVerdict)
                    }),
                    ("update banner", {
                        client.applyRemoteSnapshot(#"{"state":4}"#)
                        confirmHost.rootView = makeConfirmView(quality: okVerdict, update: sampleUpdate)
                    }),
                    ("error notice", {
                        client.applyRemoteSnapshot(#"{"state":4,"lastError":"网关连接失败，请检查网络或重新连接"}"#)
                        confirmHost.rootView = makeConfirmView(quality: okVerdict)
                    }),
                ]
                for (stepName, mutate) in growthSteps {
                    mutate()
                    settleConfirm()
                    check(confirmActive, "\(label)/\(stepName): confirmation lock must remain active")
                    let lockedFrame = PanelController.nextFrame(
                        size: confirmHost.fittingSize, current: confirmWin.frame, placed: true,
                        under: icon, in: screen, pointerOverToolbar: false,
                        confirmationActive: confirmActive)
                    check(lockedFrame == nil,
                          "\(label)/\(stepName): panel resized while confirmation was visible with pointer off toolbar (next=\(String(describing: lockedFrame)))")
                    guard let btnNow = rects[confirmBtnKey], let barNow = rects["toolbar"] else {
                        fail("\(label)/\(stepName): missing button or toolbar rect")
                    }
                    check(abs(btnNow.minY - confirmBtnOnOpen.minY) <= 0.5 && abs(btnNow.minX - confirmBtnOnOpen.minX) <= 0.5,
                          "\(label)/\(stepName): confirm button moved (before=\(confirmBtnOnOpen) after=\(btnNow))")
                    check(abs(barNow.minY - baseToolbar.minY) <= 0.5,
                          "\(label)/\(stepName): toolbar moved (before=\(baseToolbar.minY) after=\(barNow.minY))")
                }

                // Dismiss confirmation while longest network card is active: lock releases
                // and panel restores adaptive height when pointer is off toolbar (or stays
                // locked while pointer is still on toolbar).
                client.applyRemoteSnapshot(#"{"state":4}"#)
                confirmHost.rootView = makeConfirmView(quality: longestVerdict)
                settleConfirm()
                closeAction()
                settleConfirm()
                check(!confirmActive, "\(label): dismissing confirmation must release confirmation lock")
                check(PanelController.nextFrame(size: confirmHost.fittingSize, current: confirmWin.frame, placed: true,
                                                under: icon, in: screen, pointerOverToolbar: true,
                                                confirmationActive: confirmActive) == nil,
                      "\(label): panel stays locked after dismiss if pointer is still over toolbar")
                guard let restoredFrame = PanelController.nextFrame(
                    size: confirmHost.fittingSize, current: confirmWin.frame, placed: true,
                    under: icon, in: screen, pointerOverToolbar: false,
                    confirmationActive: confirmActive) else {
                    fail("\(label): panel did not restore adaptive height after confirmation dismissed")
                }
                check(restoredFrame.height > confirmBaseFrame.height + 20 && abs(restoredFrame.maxY - confirmBaseFrame.maxY) <= 0.5,
                      "\(label): restored height did not expand for longest card (normal=\(confirmBaseFrame.height) restored=\(restoredFrame.height))")

                // Dismiss confirmation with unchanged normal content: toolbar stays put across open & close.
                confirmHost.rootView = makeConfirmView(quality: okVerdict)
                confirmWin.setFrame(confirmBaseFrame, display: false)
                settleConfirm()
                openAction()
                settleConfirm()
                closeAction()
                settleConfirm()
                let afterCloseNext = PanelController.nextFrame(
                    size: confirmHost.fittingSize, current: confirmWin.frame, placed: true,
                    under: icon, in: screen, pointerOverToolbar: false,
                    confirmationActive: confirmActive)
                check(afterCloseNext == nil,
                      "\(label): open+close with unchanged content must not resize panel (fitting=\(confirmHost.fittingSize) current=\(confirmWin.frame) next=\(String(describing: afterCloseNext)))")
                if let barAfterClose = rects["toolbar"] {
                    check(abs(barAfterClose.minY - baseToolbar.minY) <= 0.5,
                          "\(label): toolbar shifted after confirmation closed (before=\(baseToolbar.minY) after=\(barAfterClose.minY))")
                }
            }
            _ = (tapDisconnect, cancelDisconnect, tapEgressConfirm, cancelEgressConfirm)
        }

        if let outDir = ProcessInfo.processInfo.environment["AC_UI07_RENDER_DIR"], !outDir.isEmpty {
            try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
            func savePanel(_ name: String, _ preview: PanelPreview, height: CGFloat) {
                let view = PanelView(manager: client, profile: Profile(), onStart: {}, onStop: {}, preview: preview)
                    .frame(width: 340, height: height)
                let rep = NetworkCardTest.image(view, dark: false)
                let path = URL(fileURLWithPath: outDir).appendingPathComponent(name)
                if let png = rep.representation(using: .png, properties: [:]) {
                    try? png.write(to: path)
                }
            }
            let longestSize = makePanelHost(PanelPreview(speed: baseTotals, quality: longestVerdict)).fittingSize
            savePanel("normal.png", PanelPreview(speed: baseTotals, quality: okVerdict), height: okSize.height)
            savePanel("longest-notice.png", PanelPreview(speed: baseTotals, quality: longestVerdict), height: longestSize.height)
            savePanel("hovered-locked.png", PanelPreview(speed: baseTotals, quality: longestVerdict), height: okSize.height)
        }
        print("PASS toolbar hover keeps panel height locked across card/update/error growth and restores on exit")
    }

    /// The panel closed by a click outside must open on the very next click on
    /// the icon; the click on the icon that closes it must not open it (§164).
    @MainActor private static func checkPanelReopen(_ client: HelperClient) {
        /// Everything but the window: opening one would flash on this Mac's screen and check for updates.
        final class NoWindow: PanelController {
            var shown = false
            override var isShown: Bool { shown }
            override func open(relativeTo button: NSStatusBarButton) { shown = true }
            override func closePanel() { shown = false }
        }
        let button = NSStatusBarButton(frame: NSRect(x: 0, y: 0, width: 22, height: 22))
        var now: TimeInterval = 100, due: [(at: TimeInterval, order: Int, work: () -> Void)] = [], count = 0
        let controller = NoWindow(manager: client)
        /// What reaches the App, in order; `now` is when it gets to it.
        func at(_ time: TimeInterval, _ work: @escaping () -> Void) { count += 1; due.append((time, count, work)) }
        func run(for seconds: TimeInterval) {
            let end = now + seconds
            while let next = due.indices.filter({ due[$0].at <= end }).min(by: { (due[$0].at, due[$0].order) < (due[$1].at, due[$1].order) }) {
                let event = due.remove(at: next)
                now = max(now, event.at)
                event.work()
            }
            now = end
        }
        controller.uptime = { now }
        controller.after = { delay, work in at(now + delay, work) }

        enum First { case focus, press, action }
        /// One click on the icon as macOS 27 delivers it (traced in a guest): the
        /// real press, heard outside, and a copy stamped when it was made.
        /// `busy`: how long the App takes to get to them.
        func click(busy: TimeInterval = 0, held: TimeInterval = 0.003, first: First = .press) {
            let real = now, seen = now + busy + 0.01
            let copy = seen + (first == .action ? 0 : 0.02), acted = max(copy, real + held) + 0.001
            if first == .focus { at(seen) { controller.focusLost(at: now) } }
            at(first == .action ? acted + 0.04 : seen + 0.002) { controller.pressedOutside(real, inMenuBar: true) }
            at(copy) { controller.pressedIcon(copy, copy: true) }
            at(acted) { controller.toggle(relativeTo: button) }
        }
        func outside(inMenuBar: Bool = false) {
            let real = now
            at(now + 0.005) { controller.pressedOutside(real, inMenuBar: inMenuBar) }
        }
        func opened(_ what: String) { check(controller.isShown, what) }
        func reopen() { run(for: 5); if !controller.isShown { click() }; run(for: 5); opened("a click opens the closed panel") }

        for busy in [0, 0.05, 0.5, 0.9, 2.0] {
            for first in [First.focus, .press, .action] {
                for held in [0.003, 0.08, 0.6, 3] {
                    let what = "(the App \(busy) s behind, \(first) first, held \(held) s)"
                    reopen()
                    click(busy: busy, held: held, first: first)
                    run(for: busy + held + 4)
                    check(!controller.isShown, "a click on the icon closes the panel for good \(what)")
                    click(busy: busy, held: held, first: first)
                    run(for: busy + held + 4)
                    opened("the next one opens it, and it stays open \(what)")
                }
            }
        }
        for gap in [0.1, 0.15, 0.272] {
            for first in [First.press, .action] {
                reopen(); outside(); run(for: gap)
                check(!controller.isShown, "a click outside closes the panel")
                click(first: first); run(for: 0.08)
                opened("a click on the icon \(gap) s after one outside opens the panel at once")
                reopen(); outside(inMenuBar: true); run(for: gap)
                click(first: first); run(for: 1)
                opened("and after one elsewhere in the menu bar, or a right click on the icon")
                reopen(); controller.focusLost(at: now); run(for: gap)
                click(first: first); run(for: 1)
                opened("and after a dialog took the focus while the pointer rested on the icon")
                reopen(); click(); run(for: gap)
                click(first: first); run(for: 1)
                opened("and after the click on the icon that closed it")
            }
        }
        // Behind by a second: a click outside, then one on the icon, read together.
        reopen()
        let away = now
        at(now + 1) { controller.pressedOutside(away, inMenuBar: false) }
        now += 0.15
        click(busy: 0.85); run(for: 3)
        opened("a click on the icon queued behind one outside opens the panel")
        // VoiceOver or the keyboard: an action without a press.
        for wait in [0.5, 2.0, 10] {
            reopen(); outside(inMenuBar: true); run(for: wait)
            controller.toggle(relativeTo: button)
            opened("opening it without the mouse works \(wait) s after a click outside")
            controller.toggle(relativeTo: button)
            check(!controller.isShown, "and so does closing it")
            controller.toggle(relativeTo: button)
            opened("and opening it again right away")
        }
        // Pressed on the icon, released elsewhere: that click never acts.
        reopen()
        let dragged = now
        at(now + 0.01) { controller.pressedOutside(dragged, inMenuBar: true) }
        run(for: 1)
        click(); run(for: 1)
        opened("a press dragged off the icon does not cost the next click")
        // The bubble under the icon asks for the panel.
        reopen(); outside(inMenuBar: true); run(for: 0.1)
        controller.toggle(relativeTo: button, byIcon: false)
        opened("a click on the bubble opens the panel at once")
        // Before macOS 27 the icon gets the press itself, and nothing is heard outside.
        for gap in [0.1, 0.272] {
            reopen(); outside(); run(for: gap)
            controller.pressedIcon(now, copy: false); run(for: 0.01)
            controller.toggle(relativeTo: button)
            opened("macOS 15 and 26: a click on the icon \(gap) s after one outside opens the panel")
            let real = now
            now += 0.02
            controller.focusLost(at: now)
            controller.pressedIcon(real, copy: false); now += 2
            controller.toggle(relativeTo: button)
            check(!controller.isShown, "macOS 15 and 26: the click that took the focus does not open it again")
        }

        print("PASS the panel opens on the first click after one outside, and one click never closes and reopens it, however late the App is (§164, §180)")
    }

    /// EGR-16: a second line in the state above pushed the rows 14 pt down
    /// between aiming and clicking, and the click fell between two rows (§174).
    @MainActor private static func checkPanelRows(_ client: HelperClient) {
        var rects: [String: CGRect] = [:], actions: [String: () -> Void] = [:], opened: [String?] = []
        let short = #"{"state":0,"detail":"","helperAvailable":true}"#
        let long = #"{"state":0,"detail":"Cisco 网关证书校验失败","helperAvailable":true,"gatewayTrustFailed":true}"#
        client.applyRemoteSnapshot(short)
        let host = PanelHostingView(rootView: PanelView(
            manager: client, profile: Profile(), onStart: {}, onStop: {}, onOpenSettings: { opened.append($0) },
            preview: PanelPreview(speed: .init(ready: true, total: [1, 1], vpn: [1, 1], direct: [0, 0], proxy: [0, 0]), quality: nil,
                                  onLayout: { id, rect in rects[id] = rect }, onActions: { actions = $0 })))
        host.sizingOptions = .intrinsicContentSize
        let size = NSSize(width: 340, height: 640)
        let window = NSWindow(contentRect: NSRect(origin: NSPoint(x: -4000, y: -4000), size: size),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.alphaValue = 0
        window.contentView = host
        window.orderFrontRegardless()
        defer { window.close(); client.applyRemoteSnapshot(short) }
        func settle() {
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.12))
            host.layoutSubtreeIfNeeded()
        }
        func row() -> CGRect { settle(); return rects["row.出口保护"] ?? .zero }
        func click(_ y: CGFloat) {
            let at = NSPoint(x: 90, y: size.height - y)
            func event(_ type: NSEvent.EventType) -> NSEvent {
                NSEvent.mouseEvent(with: type, location: at, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                   windowNumber: window.windowNumber, context: nil, eventNumber: 1, clickCount: 1, pressure: 1)!
            }
            NSApp.postEvent(event(.leftMouseUp), atStart: false)
            window.sendEvent(event(.leftMouseDown))
            // A busy machine may run the action after the 50 ms without events (§174.4).
            let limit = Date().addingTimeInterval(3)
            func deliver() {
                while let event = NSApp.nextEvent(matching: .any, until: Date().addingTimeInterval(0.05), inMode: .default, dequeue: true) {
                    NSApp.sendEvent(event)
                }
            }
            repeat { deliver() } while opened.isEmpty && Date() < limit
            deliver()
        }
        let before = row()
        check(before.height >= 35, "the exit protection row is laid out (\(before))")
        for y in [before.minY + 2, before.midY, before.maxY - 2] {
            opened = []
            click(y)
            check(opened == ["egress"], "a click \(Int(y - before.minY)) pt into the row opens its page (\(opened))")
        }
        client.applyRemoteSnapshot(long)
        let pushed = row()
        client.applyRemoteSnapshot(short)
        check(pushed.minY > before.minY + 10 && row() == before, "without the pointer the state above takes the lines it needs (\(pushed.minY) from \(before.minY))")
        actions["鼠标移到行上"]?()
        settle()
        client.applyRemoteSnapshot(long)
        check(row() == before, "under the pointer the rows stay where they are when the state above gets longer (\(row().minY) from \(before.minY))")
        actions["鼠标离开行"]?()
        check(row() == pushed, "the whole state shows once the pointer leaves")
        actions["鼠标移到行上"]?()
        settle()
        client.applyRemoteSnapshot(short)
        check(abs(row().minY - pushed.minY) < 1, "and when it gets shorter (\(row().minY) from \(pushed.minY))")
        actions["鼠标离开行"]?()
        print("PASS a click anywhere in a panel row counts, and rows stay under the pointer (§174)")
    }

    /// Brought forward again, Settings keeps an open sheet in focus (§165).
    @MainActor private static func checkSettingsFocus() {
        final class Spy: NSWindow {
            var opened: NSWindow?
            var calls: [String] = []
            override var attachedSheet: NSWindow? { opened }
            override func makeKeyAndOrderFront(_ sender: Any?) { calls.append("key") }
            override func orderFrontRegardless() { calls.append("front") }
        }
        func window() -> Spy {
            let made = Spy(contentRect: NSRect(x: 0, y: 0, width: 80, height: 60), styleMask: [.titled], backing: .buffered, defer: true)
            made.isReleasedWhenClosed = false
            return made
        }
        let settings = window(), sheet = window(), nested = window()
        SettingsWindow.bringForward(settings)
        check(settings.calls == ["key", "front"], "with no sheet the window itself comes forward with the focus")
        settings.calls = []
        settings.opened = sheet
        SettingsWindow.bringForward(settings)
        check(settings.calls == ["front"], "under a sheet the window comes forward without taking the focus: \(settings.calls)")
        check(sheet.calls.last == "key", "the sheet has the focus")
        settings.calls = []; sheet.calls = []
        sheet.opened = nested
        SettingsWindow.bringForward(settings)
        check(!settings.calls.contains("key") && !sheet.calls.contains("key") && nested.calls.last == "key",
              "the innermost sheet has the focus")

        let link = SettingsLink.shared
        let open = Process()
        open.executableURL = URL(fileURLWithPath: "/bin/sleep")
        open.arguments = ["30"]
        try! open.run()
        defer { link.process = nil; open.terminate() }
        link.process = open
        var activated = 0, panelsClosed = 0
        link.beforeShow = { panelsClosed += 1 }
        defer { link.beforeShow = {} }
        link.reopen { activated += 1 }
        check(panelsClosed == 1, "opening the App again closes the panel, which floats above Settings (§174)")
        check(activated == 0, "with Settings open, opening the App again leaves the focus to the settings process")
        print("PASS opening the App again keeps the focus on the sheet in Settings (§165)")
    }

    /// One source for the panel and Settings, and no sentence twice (§94.4).
    @MainActor private static func checkPanelWords(_ client: HelperClient) {
        check(StatusLook.line("未连接，网络仍处暂停", "未连接，网络仍处暂停（断开即恢复直连）") == "未连接，网络仍处暂停（断开即恢复直连）",
              "a held panel after a crash says its sentence once")
        check(StatusLook.line("Cisco 断了，正在重连", "网络已拦截 · 正在重连") == "Cisco 断了，正在重连 · 网络已拦截",
              "details repeat nothing of the headline")
        check(StatusLook.line("正在连接…", "") == "正在连接…" && StatusLook.line("正在连接…", "正在连 VPN 网关…") == "正在连接… · 正在连 VPN 网关…",
              "other details stay")

        let original = ProfileStore.loadAppSettings()
        defer {
            ProfileStore.saveAppSettings(original, updatingEgress: true)
            client.applyRemoteSnapshot(#"{"state":0}"#)
        }
        var settings = original
        settings.dropProtection = true
        settings.egressProtection = EgressProtection(enabled: true, groups: [
            EgressProtection.Group(id: 1, name: "example.com", enabled: true, sites: ["example.com"], expect: ["US"])])
        ProfileStore.saveAppSettings(settings, updatingEgress: true)
        client.applyRemoteSnapshot(#"{"state":0,"proxyOnlyRunning":true}"#)
        check(client.egressInactive == nil, "running exit protection has nothing to explain")
        client.applyRemoteSnapshot(#"{"state":0,"proxyOnlyError":"示例原因"}"#)
        check(client.egressInactive?.text == "未生效：示例原因" && client.egressInactive?.warning == true,
              "Settings gives the panel's own reason")
        client.applyRemoteSnapshot(#"{"state":0}"#)
        check(client.egressInactive?.text == "未生效：后台服务没有在执行", "a stopped service is not called protection")
        client.applyRemoteSnapshot(#"{"state":5,"networkHeld":true}"#)
        check(client.egressInactive?.text == "掉线中，断线保护在拦截" && client.egressInactive?.warning == false, "a drop is held by drop protection")
        print("PASS exit protection and the held panel say what is true, once")
    }

    /// Regression for window & panel layout (DESIGN §一百一十八):
    /// long server hostnames must stay inside the 340 pt panel without shifting
    /// rows past the left edge; grouped Form footers must span full width, or
    /// a Form may trailing-align a single-line footer; and Settings
    /// hosting controllers must leave window sizing to NSWindow.
    @MainActor private static func checkPanelLayout() {
        let client = HelperClient.shared
        let originalProfile = ProfileStore.loadProfile()
        let originalSettings = ProfileStore.loadAppSettings()
        defer {
            ProfileStore.saveProfile(originalProfile)
            ProfileStore.saveAppSettings(originalSettings)
            client.applyRemoteSnapshot(#"{"state":0}"#)
        }
        client.applyRemoteSnapshot(#"{"state":1,"networkHeld":true,"loginProtectionNotice":"网络已拦截。暂无可信网关地址，请恢复直连后准备网关地址","detail":"网络已更新，等待确认 VPN 接口；断线保护已开启","hasCredentials":true}"#)
        var settings = originalSettings
        settings.dropProtection = true
        settings.proxyRoutes = []
        ProfileStore.saveAppSettings(settings)

        for name in ["VPN-A", "dvpn-2.example-abc.com", "vpn-gateway-north-02.corp.example-org.com"] {
            var profile = Profile()
            profile.servers = [ServerEntry(name: name, address: name)]
            profile.server = name
            ProfileStore.saveProfile(profile)
            let host = PanelHostingView(rootView: PanelView(manager: client, profile: profile, onStart: {}, onStop: {}))
            host.sizingOptions = .intrinsicContentSize
            let size = host.fittingSize
            check(abs(size.width - 340) <= 0.5, "panel keeps 340 pt width for server \(name) (got \(size.width))")
            let bounds = NSRect(origin: .zero, size: size)
            let window = NSWindow(contentRect: bounds, styleMask: [.borderless], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = host
            host.frame = bounds
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
            host.layoutSubtreeIfNeeded()
            var overflow: String?
            func walk(_ view: NSView) {
                guard overflow == nil else { return }
                let rect = view.convert(view.bounds, to: host)
                if rect.width > 0 && rect.height > 0 && (rect.minX < -0.5 || rect.maxX > bounds.width + 0.5) {
                    overflow = "\(type(of: view)) \(rect)"
                    return
                }
                for child in view.subviews { walk(child) }
            }
            walk(host)
            window.close()
            check(overflow == nil, "panel subviews stay inside 340 pt for server \(name): \(overflow ?? "")")
        }

        checkPanelOnSmallScreen(client)

        // Emulate a grouped Form that trailing-aligns narrow footers:
        // a full-width leading footer must start at x=0 and fill the 600 pt container.
        func measureInTrailingContainer<V: View>(_ content: V) -> CGRect {
            var measured = CGRect.zero
            let wrapped = ZStack(alignment: .trailing) {
                content.background(GeometryReader { proxy in
                    Color.clear.onAppear { measured = proxy.frame(in: .named("box")) }
                })
            }
            .frame(width: 600, height: 80, alignment: .trailing)
            .coordinateSpace(name: "box")
            let host = NSHostingView(rootView: wrapped)
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 80),
                                  styleMask: [.borderless], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = host
            host.frame = NSRect(x: 0, y: 0, width: 600, height: 80)
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.08))
            host.layoutSubtreeIfNeeded()
            window.close()
            return measured
        }
        let footnoteRect = measureInTrailingContainer(Footnote("点圆圈选用。"))
        check(footnoteRect.minX <= 1 && footnoteRect.width >= 590,
              "Footnote fills width and stays leading-aligned (got \(footnoteRect))")
        let stripRect = measureInTrailingContainer(SplitOrderStrip())
        check(stripRect.minX <= 1 && stripRect.width >= 590,
              "SplitOrderStrip fills width and stays leading-aligned (got \(stripRect))")

        let defaults = UserDefaults(suiteName: AppGroups.suiteName)!
        let settingsWindow = SettingsWindow.makeWindow(AnyView(SettingsView().defaultAppStorage(defaults)))
        settingsWindow.contentView?.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.08))
        settingsWindow.contentView?.layoutSubtreeIfNeeded()
        guard let rootHost = settingsWindow.contentViewController as? NSHostingController<AnyView> else {
            fail("SettingsWindow did not wrap its root view in NSHostingController")
        }
        check(rootHost.sizingOptions.isEmpty, "SettingsWindow root hosting controller clears sizingOptions")
        func findTabController(in view: NSView) -> NSTabViewController? {
            if let tab = view.nextResponder as? NSTabViewController { return tab }
            return view.subviews.lazy.compactMap(findTabController).first
        }
        guard let rootView = settingsWindow.contentView, let tabs = findTabController(in: rootView) else {
            fail("SettingsWindow did not create SettingsPageContainer NSTabViewController")
        }
        check(tabs.children.count == SettingsPages.all.count, "all settings pages are hosted")
        for child in tabs.children {
            guard let hosting = child as? NSHostingController<AnyView> else {
                fail("settings tab child is not an NSHostingController")
            }
            check(hosting.sizingOptions.isEmpty, "settings tab hosting controller clears sizingOptions")
        }
        settingsWindow.close()
        print("PASS panel bounds, grouped Form footers and Settings hosting sizingOptions")
    }

    @MainActor private static func renderEgress(to output: String) {
        let sample = [Fixture.row(1), Fixture.row(2)]
        let now = Date().timeIntervalSince1970
        let proxyRoutes = [
            ProxyRoute(name: "示例节点 A", kind: .hysteria2, host: "198.51.100.10", port: 443,
                       sites: ["example.test", "full:exact.test"]),
            ProxyRoute(name: "备用代理", kind: .socks5, host: "198.51.100.20", port: 1080,
                       sites: ["example.org"]),
        ]
        let group1 = EgressProtection.Group(id: 7, name: "示例保护", enabled: true,
            sites: ["example.test", "full:exact.test", "192.0.2.0/24"], expect: ["ZZ"], unverified: .block)
        let group2 = EgressProtection.Group(id: 8, name: "第二条保护", enabled: true,
            sites: ["example.org", "geosite:test"], expect: ["SG"], unverified: .whenWrong)
        let group3 = EgressProtection.Group(id: 9, name: "本地出口核查", enabled: true,
            sites: ["direct-check.example"], expect: ["YY"], unverified: .whenWrong)
        let config = EgressProtection(enabled: true, groups: [group1, group2, group3])
        let obs1 = EgressProtection.Observation(host: "example.test", country: "ZZ", ip: "198.51.100.50",
            error: nil, peerAddress: nil, path: "proxy:0")
        let obs2 = EgressProtection.Observation(host: "regional-upload.example-cdn.example.org", country: "HK", ip: "203.0.113.44",
            error: nil, peerAddress: nil, path: "proxy:1")
        let obs3 = EgressProtection.Observation(host: "direct-check.example", country: "YY", ip: "203.0.113.12",
            error: nil, peerAddress: "203.0.113.99", path: "local")
        let gs1 = EgressProtection.GroupState(
            id: 7, name: group1.name, state: "ok", lastCheck: now - 45, observed: [obs1],
            blockedCount: 0, lastBlockedHost: nil, lastBlockedCountry: nil, path: "proxy:0",
            paths: [
                EgressProtection.PathState(path: "proxy:0", state: "ok", lastCheck: now - 45,
                                           country: "ZZ", ip: "198.51.100.50", error: nil, blockedCount: 0),
                EgressProtection.PathState(path: "cisco", state: "ok", lastCheck: now - 300,
                                           country: "ZZ", ip: "198.51.100.51", error: nil, blockedCount: 0),
            ])
        let gs2 = EgressProtection.GroupState(
            id: 8, name: group2.name, state: "blocked", lastCheck: now - 15, observed: [obs2],
            blockedCount: 3, lastBlockedHost: obs2.host, lastBlockedCountry: obs2.country, path: "proxy:1",
            paths: [
                EgressProtection.PathState(path: "proxy:1", state: "blocked", lastCheck: now - 15,
                                           country: obs2.country, ip: "203.0.113.44", error: nil, blockedCount: 3),
            ])
        let gs3 = EgressProtection.GroupState(
            id: 9, name: group3.name, state: "ok", lastCheck: now - 80, observed: [obs3],
            blockedCount: 0, lastBlockedHost: nil, lastBlockedCountry: nil, path: "local",
            paths: [
                EgressProtection.PathState(path: "local", state: "ok", lastCheck: now - 80,
                                           country: "YY", ip: "203.0.113.12", error: nil, blockedCount: 0),
            ])
        let rec1 = EgressProtection.BlockRecord(
            started: now - 15, ended: nil, group: 8, name: group2.name, host: obs2.host,
            observed: [obs2], expected: group2.expect, path: "proxy:1")
        let status = EgressProtection.Status(running: true, checking: [], groups: [gs1, gs2, gs3], records: [rec1])
        let render: (String, CGFloat, CGFloat, AnyView) -> Void = { name, width, height, view in
            let bounds = NSRect(x: 0, y: 0, width: width, height: height)
            let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
            let window = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: .aqua)
            window.contentView = host
            host.frame = bounds
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.15))
            host.layoutSubtreeIfNeeded()
            host.displayIfNeeded()
            guard let image = host.bitmapImageRepForCachingDisplay(in: bounds) else { fail("prepare offscreen view") }
            host.cacheDisplay(in: bounds, to: image)
            guard let png = image.representation(using: .png, properties: [:]) else { fail("encode offscreen view") }
            window.close()
            let path = URL(fileURLWithPath: output).appendingPathComponent(name + ".png")
            do { try png.write(to: path) } catch { fail("write offscreen view") }
        }
        render("egress-add", 600, 660, AnyView(EgressSiteSheet(sites: group1.sites, countries: ["ZZ"], preview: sample) { _, _, _, _, _ in }))
        render("egress-detail", 600, 560, AnyView(EgressRuleDetail(rule: group2, config: config, status: status, connected: true,
            refresh: {}, edit: { _ in }, remove: {}, saveRules: { _, _, done in done(nil) })))
        render("egress-page", 760, 860, AnyView(EgressProtectionPage(preview: EgressPagePreview(
            config: config, status: status, connected: true, available: true, proxyRoutes: proxyRoutes))))
        render("proxy-editor", 520, 552, AnyView(ProxyEditor(
            route: proxyRoutes[0], isNew: false, previewSavesFirst: false,
            previewProtectedSites: ["example.test", "full:exact.test"],
            cancel: {}, done: { _ in })))
        var trojanRoute = ProxyRoute(name: "示例 Trojan", kind: .trojan, host: "proxy.example.test", port: 443, sites: [],
                                     sni: "cdn.example.test")
        trojanRoute.viaCisco = true
        var mainRoute = proxyRoutes[0]
        mainRoute.fallbackID = trojanRoute.id
        render("proxy-editor-fallback", 520, 552, AnyView(ProxyEditor(
            route: mainRoute, isNew: false, others: [trojanRoute], previewSavesFirst: false,
            cancel: {}, done: { _ in })))
        render("proxy-editor-trojan", 520, 552, AnyView(ProxyEditor(
            route: trojanRoute, isNew: false, others: [mainRoute], previewSavesFirst: false,
            cancel: {}, done: { _ in })))
        render("split-direct", 760, 730, AnyView(SplitPage(preview: SplitPagePreview(
            sites: [DirectSite(name: "example.test", domains: ["example.test"])],
            directExceptions: ["full:login.example.test"]), section: .constant("direct"))))
        var vlessRoute = ProxyRoute(name: "示例 VLESS", kind: .vless, host: "203.0.113.10", port: 8443,
                                    sites: ["example.test", "example.org"])
        vlessRoute.viaCisco = true
        var disabledBackup = ProxyRoute(name: "示例 SS2022", kind: .ss2022, host: "203.0.113.10", port: 8388,
                                        sites: ["example.test"], enabled: false)
        disabledBackup.method = "2022-blake3-aes-128-gcm"
        disabledBackup.viaCisco = true
        var hyRoute = proxyRoutes[0]
        hyRoute.fallbackID = disabledBackup.id
        ProxyHealth.shared.preview([
            hyRoute.id: ProxyCheck(level: .warn, text: "本地直连丢包", at: Date(), fromTraffic: true, backup: "后面的代理"),
            vlessRoute.id: ProxyCheck(level: .ok, text: "经 Cisco 隧道正常", millis: 148, at: Date(), viaTunnel: true),
        ])
        render("proxy-page", 760, 560, AnyView(ProxyPage(previewRoutes: [hyRoute, vlessRoute, disabledBackup])
            .environment(\.colorScheme, .dark)))
        render("rule-exceptions-expanded", 520, 240, AnyView(Form {
            Section {
                EgressRuleExceptions(input: .constant("full:login.example.test"),
                    parsed: EgressRuleInput("full:login.example.test"),
                    explanation: "命中例外的网站跳过这个代理，继续匹配后面的规则。",
                    footer: { EmptyView() }, expanded: true)
            }
        }.formStyle(.grouped)))
        // Panel A (proxy-only, Cisco off, exit protection active)
        let previewClient = HelperClient.shared
        previewClient.applyRemoteSnapshot(#"{"state":0,"proxyOnlyRunning":true,"egressLine":"正常","egressLevel":"ok"}"#)
        let oldSettings = ProfileStore.loadAppSettings()
        var panelSettings = oldSettings
        panelSettings.dropProtection = true
        panelSettings.proxyRoutes = proxyRoutes
        panelSettings.egressProtection = config
        ProfileStore.saveAppSettings(panelSettings, updatingEgress: true)
        var previewProfile = Profile()
        previewProfile.server = "VPN-A"
        let totals = PanelSpeed.Totals(ready: true, total: [160_400, 17_800], vpn: [0, 0],
                                       direct: [18_400, 2_200], proxy: [142_000, 15_600])
        render("panel-proxy-only", 340, 470, AnyView(PanelView(
            manager: previewClient, profile: previewProfile, onStart: {}, onStop: {},
            preview: PanelPreview(speed: totals))))
        // The one-time note after the native Cisco method was removed (§124).
        UserDefaults.standard.set(true, forKey: ProfileStore.connectionMovedNoteKey)
        previewClient.applyRemoteSnapshot(#"{"state":0}"#)
        render("panel-connection-moved", 340, 420, AnyView(PanelView(
            manager: previewClient, profile: previewProfile, onStart: {}, onStop: {},
            preview: PanelPreview(speed: totals, connectionMoved: true))))
        UserDefaults.standard.removeObject(forKey: ProfileStore.connectionMovedNoteKey)
        // The network card in the panel (§一百二十七): the Wi-Fi at fault,
        // everything behind it only carrying its delay.
        previewClient.applyRemoteSnapshot(#"{"state":4,"egressLine":"正常","egressLevel":"ok"}"#)
        let seg = { (level: String, name: String, text: String) in NetVerdict.Seg(level: level, name: name, text: text, help: "") }
        let wifiSlow = NetVerdict(level: "slow", root: "local", headline: "Wi-Fi 慢",
            advice: "到路由器要 115 ms，正常在 10 ms 内。信号不差，多半是这里人多；插网线或换个 Wi-Fi 会好。",
            action: NetVerdict.Action(kind: "wifi", title: "打开 Wi-Fi 设置"), note: nil,
            local: seg("slow", "Wi-Fi", "115 ms"), exit: seg("ok", "直连", "200 ms"),
            tunnel: seg("ok", "Cisco", "230 ms"), proxy: seg("ok", "代理", "260 ms"))
        let connectedTotals = PanelSpeed.Totals(ready: true, total: [51_000, 24_000], vpn: [29_000, 22_000],
                                                direct: [22_000, 2_000], proxy: [0, 0])
        render("panel-network-quality", 340, 700, AnyView(PanelView(
            manager: previewClient, profile: previewProfile, onStart: {}, onStop: {},
            preview: PanelPreview(speed: connectedTotals, quality: wifiSlow))))
        let healthy = NetVerdict(level: "ok", root: nil, headline: "网络良好", advice: nil, action: nil,
            note: "刚才 example.com 查询失败：自定义 DNS 未返回有效应答",
            local: seg("ok", "Wi-Fi", "4 ms"), exit: seg("ok", "直连", "38 ms"),
            tunnel: seg("ok", "Cisco", "72 ms"), proxy: seg("ok", "代理", "109 ms"))
        render("panel-network-healthy", 340, 660, AnyView(PanelView(
            manager: previewClient, profile: previewProfile, onStart: {}, onStop: {},
            preview: PanelPreview(speed: connectedTotals, quality: healthy))))
        // docs/images/panel.png
        var readmeProfile = Profile()
        readmeProfile.servers = [ServerEntry(name: "VPN-A", address: "vpn-a.example.com")]
        readmeProfile.server = "vpn-a.example.com"
        HelperClient.previewCredentials = true
        previewClient.markHelperReachable()
        let storedProfile = ProfileStore.loadProfile()
        ProfileStore.saveProfile(readmeProfile)
        panelSettings.directSites = [DirectSite(name: "example.org", domains: ["example.org"])]
        ProfileStore.saveAppSettings(panelSettings, updatingEgress: true)
        ProxyHealth.shared.preview(Dictionary(uniqueKeysWithValues: proxyRoutes.map {
            ($0.id, ProxyCheck(level: .ok, text: "正常", millis: 85, at: Date()))
        }))
        let readmeQuality = NetVerdict(level: "ok", root: nil, headline: "网络良好", advice: nil, action: nil, note: nil,
            local: seg("ok", "Wi-Fi", "4 ms"), exit: seg("ok", "直连", "38 ms"),
            tunnel: seg("ok", "Cisco", "72 ms"), proxy: seg("ok", "代理", "85 ms"))
        NetworkCardTest.renderPanel(to: output, AnyView(PanelView(
            manager: previewClient, profile: readmeProfile, onStart: {}, onStop: {},
            preview: PanelPreview(speed: PanelSpeed.Totals(ready: true, total: [0, 0], vpn: [520_000, 31_000],
                                                           direct: [84_000, 12_000], proxy: [6_200_000, 64_000]),
                                  quality: readmeQuality))))
        ProxyHealth.shared.preview([:])
        HelperClient.previewCredentials = nil
        ProfileStore.saveProfile(storedProfile)
        ProfileStore.saveAppSettings(oldSettings, updatingEgress: true)
        previewClient.applyRemoteSnapshot(#"{"state":0}"#)
        print("PASS offscreen add, detail, page, proxy editor, split direct, expanded exceptions and panel views")
    }

    private static func findTable(in view: NSView) -> NSTableView? {
        if let table = view as? NSTableView { return table }
        return view.subviews.lazy.compactMap(findTable).first
    }

    private static func findSegments(in view: NSView) -> NSSegmentedControl? {
        if let segments = view as? NSSegmentedControl,
           segments.segmentCount == ConnectionsPage.Filter.allCases.count { return segments }
        return view.subviews.lazy.compactMap(findSegments).first
    }

    private struct MeasuredButton {
        var title: String
        var enabled: Bool
        var frame: CGRect
    }

    private static func findScrollView(in view: NSView) -> NSScrollView? {
        if let scroll = view as? NSScrollView { return scroll }
        return view.subviews.lazy.compactMap(findScrollView).first
    }

    /// Only the user name changed, the password left empty: saved, that was an
    /// account that can never log in (§177). The keychain here is in memory.
    @MainActor private static func checkUsernameNeedsItsPassword() {
        let load = SecretVault.load, save = SecretVault.save, names = SecretVault.names
        let read = SecretVault.readLegacy, has = SecretVault.hasLegacy
        let account = KeychainStore.accountKey
        var vault = ["alice@\(account)": "pw-a", "carol@\(account)": "pw-c"], old = ["dave@VPN-B"], reads = 0
        SecretVault.load = { reads += 1; return .found(vault) }
        SecretVault.save = { all, _ in vault = all; return true }
        SecretVault.names = { Array(vault.keys) }
        SecretVault.readLegacy = { _, _ in reads += 1; return nil }
        SecretVault.hasLegacy = { old.contains("\($1)@\($0)") }
        defer {
            SecretVault.load = load; SecretVault.save = save; SecretVault.names = names
            SecretVault.readLegacy = read; SecretVault.hasLegacy = has
        }
        func reset() {
            var profile = Profile()
            profile.server = "VPN-A"
            ProfileStore.saveProfile(profile)
            ProfileStore.saveUsername("alice")
        }
        func submit(_ username: String, server: String = "VPN-A", password: String = "") -> ActionDispatcher.Reply {
            reset()
            return ActionDispatcher.saveCredentialsFromUI(server: server, group: "", username: username, password: password)
        }
        for name in ["bob", "Alice", "alice2"] {
            let reply = submit(name, server: "VPN-B")
            check(!reply.ok && reply.message == "换了用户名，请同时填写密码",
                  "another user name without its password is not saved: \(name) (\(reply.message ?? "saved"))")
            check(ProfileStore.loadUsername() == "alice" && ProfileStore.loadProfile().server == "VPN-A" && vault.count == 2,
                  "and nothing else of the form is saved either: \(name)")
        }
        for name in ["carol", "  carol\n"] {
            check(submit(name).ok && ProfileStore.loadUsername() == "carol", "a user name whose password is stored may leave it empty")
        }
        for name in ["alice", " alice "] {
            check(submit(name, server: "VPN-B").ok && ProfileStore.loadUsername() == "alice" && ProfileStore.loadProfile().server == "VPN-B",
                  "the same user name, spaces around it or not, keeps its password")
        }
        check(submit("dave", server: "VPN-B").ok, "a password an older version kept for that server counts")
        let elsewhere = submit("dave")
        check(!elsewhere.ok && ProfileStore.loadUsername() == "alice", "but not for another server")
        check(reads == 0, "asking whether a password is stored never reads one (no keychain question)")
        check(submit("bob", password: "pw-b").ok && ProfileStore.loadUsername() == "bob" && vault["bob@\(account)"] == "pw-b"
              && vault["alice@\(account)"] == "pw-a", "with a password the new user name is saved, the old one's is kept")
        vault["bob@\(account)"] = nil
        reads = 0 // storing a password reads the vault to add to it

        // The field says what is needed for the name typed in it.
        reset()
        let host = NSHostingView(rootView: CredentialForm(showsStatus: true, certificatePreview: true).frame(width: 700, height: 900))
        let window = NSWindow(contentRect: NSRect(x: -4000, y: -4000, width: 700, height: 900), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        func fields(_ view: NSView) -> [NSTextField] { (view as? NSTextField).map { [$0] } ?? view.subviews.flatMap(fields) }
        func prompt(typing name: String) -> String {
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
            guard let field = fields(host).first(where: { $0.isEditable && !($0 is NSSecureTextField) }) else { fail("no user name field") }
            field.stringValue = name
            field.delegate?.controlTextDidChange?(Notification(name: NSControl.textDidChangeNotification, object: field))
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
            host.layoutSubtreeIfNeeded()
            return fields(host).compactMap { $0 as? NSSecureTextField }.first.map { $0.placeholderAttributedString?.string ?? $0.placeholderString ?? "" } ?? "none"
        }
        for (name, expected) in [("alice", "已保存，留空则不改"), ("bob", "必填"), ("carol", "已保存，留空则不改"), ("Alice", "必填")] {
            let shown = prompt(typing: name)
            check(shown == expected, "the password field follows the user name typed: \(name) (\(shown))")
        }
        let wizard = { (name: String) in
            WizardLogic.validateAccount(WizardAccountDraft(server: "VPN-A", username: name, password: "", group: "",
                hasSavedCredentials: ActionDispatcher.passwordStored(username: name, server: "VPN-A")))
        }
        check(wizard("bob") == "换了用户名，请同时填写密码" && wizard("carol") == nil && wizard(" alice ") == nil,
              "the first-run guide asks for it the same way")
        check(reads == 0, "drawing the form never reads a password")
        print("PASS another user name needs its own password, and the field says so (§177)")
    }

    @MainActor private static func checkWizard() {
        // 1. Visibility & completion rules (backward compatible with existing users).
        check(WizardLogic.shouldShowWizard(username: nil, wizardCompleted: false),
              "fresh install with no username shows wizard")
        check(WizardLogic.shouldShowWizard(username: "   ", wizardCompleted: false),
              "whitespace-only username still shows wizard")
        check(!WizardLogic.shouldShowWizard(username: "alice", wizardCompleted: false),
              "existing user with saved username does not see wizard after upgrade")
        check(!WizardLogic.shouldShowWizard(username: nil, wizardCompleted: true),
              "user who completed wizard without Cisco credentials does not see wizard again")

        // 2. Account auto-save validation.
        check(WizardLogic.validateAccount(WizardAccountDraft(
            server: "", username: "alice", password: "pw", group: "", hasSavedCredentials: false)) == "请先添加并选择一台服务器",
            "account validation requires a server")
        check(WizardLogic.validateAccount(WizardAccountDraft(
            server: "VPN-A", username: "  ", password: "pw", group: "", hasSavedCredentials: false)) == "请填写用户名",
            "account validation requires a non-blank username")
        check(WizardLogic.validateAccount(WizardAccountDraft(
            server: "VPN-A", username: "alice", password: "", group: "", hasSavedCredentials: false)) == "请填写密码",
            "account validation requires a password when none is saved")
        check(WizardLogic.validateAccount(WizardAccountDraft(
            server: "VPN-A", username: "alice", password: "", group: "", hasSavedCredentials: true)) == nil,
            "account validation allows empty password when credentials are already saved")
        check(WizardLogic.validateAccount(WizardAccountDraft(
            server: "VPN-A", username: "alice", password: "pw", group: "Staff", hasSavedCredentials: false)) == nil,
            "complete account draft passes validation")

        // What connecting still needs: an installed service is never named
        // as missing, whatever this user can read of its files (§124.7).
        check(LoginCertificate.problem("none", [], serviceInstalled: true) == nil
              && LoginCertificate.problem(nil, [], serviceInstalled: true)?.contains("没有找到公司发的证书") == true
              && LoginCertificate.problem(nil, [], serviceInstalled: false)?.contains("安装后台服务") == true,
              "with the service installed only the certificate can be missing")

        // 3. Split feature summary.
        var splitSettings = AppSettings()
        check(WizardLogic.splitSummary(splitSettings) == nil, "empty settings have no split summary")
        splitSettings.directSites = [DirectSite(name: "example.com", domains: ["example.com"])]
        splitSettings.proxyRoutes = [ProxyRoute(name: "P", kind: .socks5, host: "198.51.100.1", port: 1080, sites: ["example.org"])]
        splitSettings.egressProtection = EgressProtection(enabled: false, groups: [
            EgressProtection.Group(id: 1, name: "G", enabled: false, sites: ["example.net"], expect: ["SG"], unverified: .block),
        ])
        check(WizardLogic.splitSummary(splitSettings) == "1 条分流直连 · 1 个代理 · 1 条出口保护",
              "split summary lists direct, proxy and egress counts")
        check(WizardLogic.compactBadge(splitSettings) == "已导入 1 条分流 · 1 个代理",
              "compact badge stays concise in account header")

        // 4. ActionDispatcher validation & wizardCompleted persistence.
        let savedProfile = ProfileStore.loadProfile()
        let savedSettings = ProfileStore.loadAppSettings()
        let savedUser = ProfileStore.loadUsername()
        defer {
            ProfileStore.saveProfile(savedProfile)
            ProfileStore.saveAppSettings(savedSettings, updatingEgress: true)
            if let savedUser { ProfileStore.saveUsername(savedUser) }
            else { UserDefaults(suiteName: AppGroups.suiteName)?.removeObject(forKey: AppGroups.usernameKey) }
        }
        UserDefaults(suiteName: AppGroups.suiteName)?.removeObject(forKey: AppGroups.usernameKey)
        let missingPass = ActionDispatcher.saveCredentialsFromUI(server: "VPN-A", group: "", username: "alice", password: "")
        check(!missingPass.ok && missingPass.message == "请填写密码" && ProfileStore.loadUsername() == nil,
              "failed credential save rejects missing password without writing username")
        let missingServer = ActionDispatcher.saveCredentialsFromUI(server: " ", group: "", username: "alice", password: "pw")
        check(!missingServer.ok && missingServer.message == "请先添加并选择一台服务器" && ProfileStore.loadUsername() == nil,
              "failed credential save rejects empty server without writing username")

        checkUsernameNeedsItsPassword()

        var cliReply: ActionDispatcher.Reply?
        ActionDispatcher.dispatch("config.set", args: ["key": "local.wizard_completed", "value": "on"], source: .cli) {
            cliReply = $0
        }
        check(cliReply?.code == "usage", "CLI cannot write UI-only local.wizard_completed")
        var uiReply: ActionDispatcher.Reply?
        ActionDispatcher.setConfig("local.wizard_completed", value: "on", source: .ui) { uiReply = $0 }
        check(uiReply?.ok == true && ProfileStore.loadAppSettings().isWizardCompleted,
              "UI marks wizardCompleted in AppSettings")

        // 5. Real SwiftUI WizardView layout & regression assertions (feedback #1 & #2).
        let renderDir = ProcessInfo.processInfo.environment["AC_WIZARD_RENDER_DIR"]
        let windowBounds = CGRect(origin: .zero, size: WizardView.windowSize)
        func mount(_ base: WizardPreview, shot: String?) -> (NSWindow, NSView, [String: MeasuredButton]) {
            var measured: [String: MeasuredButton] = [:]
            var preview = base
            preview.onButton = { title, enabled, frame in
                measured[title] = MeasuredButton(title: title, enabled: enabled, frame: frame)
            }
            let bounds = NSRect(origin: .zero, size: WizardView.windowSize)
            let controller = NSHostingController(rootView: WizardView(preview: preview, onDone: {})
                .background(Color(nsColor: .windowBackgroundColor)))
            controller.sizingOptions = []
            let window = NSWindow(contentRect: bounds,
                                  styleMask: [.titled, .closable, .fullSizeContentView],
                                  backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.titlebarSeparatorStyle = .none
            window.appearance = NSAppearance(named: .darkAqua)
            window.contentViewController = controller
            window.setContentSize(WizardView.windowSize)
            let host = controller.view
            host.frame = bounds
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.12))
            host.layoutSubtreeIfNeeded()
            host.displayIfNeeded()
            check(host.bounds.size == WizardView.windowSize, "wizard window keeps exact 640x540 bounds")
            if let shot, let renderDir {
                let capture = host.bounds
                guard let rep = host.bitmapImageRepForCachingDisplay(in: capture) else { fail("wizard bitmap") }
                host.cacheDisplay(in: capture, to: rep)
                guard let png = rep.representation(using: .png, properties: [:]) else { fail("wizard png") }
                try! png.write(to: URL(fileURLWithPath: renderDir).appendingPathComponent(shot + ".png"))
            }
            return (window, host, measured)
        }

        // Step 0: Prepare (helper install + config import)
        do {
            let (w0, _, buttons) = mount(WizardPreview(step: 0, helperReady: false), shot: "wizard-step0-install")
            check(buttons["安装"]?.enabled == true, "step 0 offers active Install button when helper is missing")
            check(buttons["导入…"]?.enabled == false, "step 0 disables Import until helper is ready")
            check(buttons["下一步"]?.enabled == false, "step 0 disables Next until helper is ready")
            if let nf = buttons["下一步"]?.frame {
                check(windowBounds.insetBy(dx: -1, dy: -1).contains(nf), "step 0 Next button fits inside 640x540 window")
            }
            w0.close()

            let (w0Ready, _, readyButtons) = mount(WizardPreview(
                step: 0, helperReady: true,
                importLine: "已导入：18 条直连规则、2 个代理、1 条出口保护（已暂停）"), shot: "wizard-step0-ready")
            check(readyButtons["重新导入…"]?.enabled == true, "step 0 enables re-import after helper is ready")
            check(readyButtons["下一步"]?.enabled == true, "step 0 enables Next once helper is ready")
            w0Ready.close()
        }

        // Step 1: Account (feedback #1 regression: no separate Save button, fits 640x540 without scrolling, Next enabled)
        do {
            let (w1, v1, buttons) = mount(WizardPreview(step: 1, helperReady: true), shot: "wizard-step1-account")
            check(buttons["保存"] == nil, "wizard account step removes redundant Save button")
            guard let nextBtn = buttons["下一步"] else { fail("wizard account step missing Next button") }
            check(nextBtn.enabled && windowBounds.insetBy(dx: -1, dy: -1).contains(nextBtn.frame),
                  "wizard account Next button is enabled and fully visible inside 640x540 without scrolling")
            check(findScrollView(in: v1) == nil,
                  "two-server wizard account step fits cleanly on one screen without a scroll view")
            check(buttons["暂不填，只用分流代理"]?.enabled == true,
                  "wizard account step offers skip path for proxy-only users")
            w1.close()

            // When >3 servers are present, only the server list scrolls while Next remains visible inside 640x540.
            let manyServers = (1...5).map { ServerEntry(name: "VPN-\($0)", address: "vpn-\($0).example.com") }
            let (w1Many, v1Many, manyButtons) = mount(WizardPreview(
                step: 1, helperReady: true, servers: manyServers, selectedServer: "vpn-1.example.com"), shot: nil)
            check(findScrollView(in: v1Many) != nil, "five-server account step scrolls only inside the server list")
            if let nf = manyButtons["下一步"]?.frame {
                check(windowBounds.insetBy(dx: -1, dy: -1).contains(nf), "Next button stays visible with 5 servers")
            }
            w1Many.close()
        }

        // Step 2: Finish (certificate, imported split rules, quick preferences)
        do {
            let (w2, _, buttons) = mount(WizardPreview(step: 2, helperReady: true), shot: "wizard-step2-finish")
            guard let finishBtn = buttons["完成并连接"] else { fail("step 2 missing Finish & Connect") }
            check(finishBtn.enabled && windowBounds.insetBy(dx: -1, dy: -1).contains(finishBtn.frame),
                  "step 2 Finish & Connect is enabled and fits inside 640x540")
            check(buttons["稍后连接"]?.enabled == true, "step 2 offers Connect Later")
            w2.close()

            let (w2Problem, _, bProblem) = mount(WizardPreview(
                step: 2, helperReady: true, certificateProblem: "钥匙串里没有找到可用的登录证书。"), shot: "wizard-step2-no-certificate")
            check(bProblem["完成并连接"]?.frame.maxY ?? .infinity <= windowBounds.maxY + 1,
                  "a missing certificate still leaves the finish button inside the window")
            w2Problem.close()

            let (w2Skip, _, bSkip) = mount(WizardPreview(
                step: 2, helperReady: true, hasSavedCredentials: false, skippedAccount: true), shot: nil)
            check(bSkip["完成"]?.enabled == true && bSkip["完成并连接"] == nil,
                  "skipped Cisco account finishes without attempting VPN connect")
            w2Skip.close()
        }

        print("PASS wizard logic, account auto-save validation, and 640x540 three-step layout")
    }

    // Run the production SettingsLink on both ends of its inherited socket.
    // The harness's suite is isolated and the test server is loopback only.
    @MainActor private static func checkProxyProcesses(marker: URL) {
        let health = ProxyHealth.shared
        let link = SettingsLink.shared
        let until = Date().addingTimeInterval(12)
        let progress = marker.appendingPathExtension("stage")
        func stage(_ text: String) { try? Data(text.utf8).write(to: progress, options: .atomic) }
        if AppRole.isSettings {
            stage("child started")
            guard let route = ProfileStore.loadAppSettings().activeProxyRoutes.first else { exit(2) }
            stage("read saved route")
            var requested = false
            link.startSettingsSide { stage("connected"); link.send("watchProxyHealth", "1") }
            while Date() < until {
                RunLoop.current.run(until: Date().addingTimeInterval(0.02))
                if !requested, health.checks[route.id]?.millis == 17 {
                    requested = true
                    stage("received initial status")
                    health.check([route], force: true)
                } else if requested, health.checks[route.id]?.level == .fail {
                    try! Data("mirrored".utf8).write(to: marker, options: .atomic)
                    exit(0)
                }
            }
            exit(3)
        }
        var settings = AppSettings()
        let route = ProxyRoute(name: "Loopback", kind: .socks5, host: "127.0.0.1", port: 0, sites: ["example.test"])
        settings.proxyRoutes = [route]
        ProfileStore.saveAppSettings(settings)
        UserDefaults(suiteName: AppGroups.suiteName)?.synchronize()
        defer { UserDefaults.standard.removePersistentDomain(forName: AppGroups.suiteName) }
        // Else HelperClient's own first save puts stale settings back over these.
        check(ProfileStore.loadAppSettings().activeProxyRoutes.map(\.id) == [route.id],
              "the settings just saved read back before the settings process starts")
        HelperClient.shared.applyRemoteSnapshot(#"{"state":4}"#)
        health.configure([route])
        link.startAppSide()
        link.show(tab: nil)
        var seeded = false
        while Date() < until && !FileManager.default.fileExists(atPath: marker.path) {
            if !seeded, (try? String(contentsOf: progress)) == "connected" {
                seeded = true
                health.preview([route.id: ProxyCheck(level: .ok, text: "fixture", millis: 17, at: Date())])
            }
            RunLoop.current.run(until: Date().addingTimeInterval(0.02))
        }
        let step = (try? String(contentsOf: progress)) ?? "launch"
        check(FileManager.default.fileExists(atPath: marker.path) && health.checks[route.id]?.level == .fail,
              "settings receives the menu result, requests a saved proxy check there and receives the failure (\(step))")
    }

    private static func check(_ condition: @autoclosure () -> Bool, _ message: String) {
        if !condition() { fail(message) }
    }

    private static func fail(_ message: String) -> Never {
        fputs("FAIL: \(message)\n", stderr)
        exit(1)
    }
}
