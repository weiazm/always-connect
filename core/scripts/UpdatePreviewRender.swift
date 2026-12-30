import AppKit
import SwiftUI

/// Offscreen preview renders and layout checks for update-notes UI (DESIGN §142).
/// Sample data only: never touches real Keychain, profiles, or network.
enum UpdatePreviewRender {
    static func runChecks() {
        let single = sampleSingle()
        assert(UpdateBanner.spanLine(for: single) == nil, "single version omits span line")
        assert(UpdateBanner.moreLine(for: single) == "另有 4 项，点「查看」看全部", "single more line")

        let multi = sampleMulti3()
        assert(UpdateBanner.spanLine(for: multi) == "包含 0.7.36～0.7.38 共 3 个版本的改动", "multi span line")
        assert(UpdateBanner.moreLine(for: multi) == "另有 6 项，点「查看」看全部", "multi more line")

        var truncated = multi
        truncated.truncated = true
        truncated.fromVersion = nil
        truncated.panelMore = 0
        assert(UpdateBanner.spanLine(for: truncated) == "包含多个版本的改动", "truncated span line")
        assert(UpdateBanner.moreLine(for: truncated) == "更早的改动见发布页", "truncated more line")

        let none = sampleNoNotes()
        assert(none.panelItems.isEmpty && none.groups.isEmpty, "no-notes leaves lists empty")
        assert(UpdateBanner.moreLine(for: none) == nil, "no-notes has no more line")

        // On a short screen, the panel never exceeds visibleFrame; the middle
        // scrolls while the bottom toolbar ("恢复网络") remains reachable.
        let screen = NSRect(x: 0, y: 0, width: 1280, height: 540)
        let icon = NSRect(x: 1000, y: 516, width: 24, height: 24)
        let frame = PanelController.frame(size: NSSize(width: 340, height: 760), under: icon, in: screen)
        assert(frame.minY >= screen.minY && frame.maxY <= screen.maxY, "panel stays inside short screen")
        print("PASS update-notes UI checks")
    }

    static func sampleSingle() -> UpdateChecker.Available {
        UpdateChecker.Available(
            version: "0.7.35",
            tag: "v0.7.35",
            url: URL(string: "https://github.com/example/always-connect/releases/tag/v0.7.35")!,
            prerelease: false,
            versionCount: 1,
            fromVersion: nil,
            truncated: false,
            panelItems: [
                "双网卡和换网更稳",
                "托管代理自己恢复，并发不再撞上限",
                "登录、改密码与证书体验更清楚",
            ],
            panelMore: 4,
            groups: [
                UpdateChecker.ReleaseGroup(
                    version: "0.7.35",
                    items: [
                        "双网卡和换网更稳",
                        "托管代理自己恢复，并发不再撞上限",
                        "登录、改密码与证书体验更清楚",
                        "防火墙、DNS 与局域网共存",
                        "分流规则、出口保护与设置更防误伤",
                    ],
                    total: 7
                )
            ],
            olderVersions: 0
        )
    }

    static func sampleMulti3() -> UpdateChecker.Available {
        UpdateChecker.Available(
            version: "0.7.38",
            tag: "v0.7.38",
            url: URL(string: "https://github.com/example/always-connect/releases")!,
            prerelease: false,
            versionCount: 3,
            fromVersion: "0.7.36",
            truncated: false,
            panelItems: [
                "更新提示显示新版本主要变化",
                "双网卡和换网更稳",
                "托管代理自己恢复，并发不再撞上限",
            ],
            panelMore: 6,
            groups: [
                UpdateChecker.ReleaseGroup(
                    version: "0.7.38",
                    items: ["更新提示显示新版本主要变化"],
                    total: 1
                ),
                UpdateChecker.ReleaseGroup(
                    version: "0.7.37",
                    items: ["双网卡和换网更稳", "托管代理自己恢复，并发不再撞上限", "断开与状态读取更快"],
                    total: 5
                ),
                UpdateChecker.ReleaseGroup(
                    version: "0.7.36",
                    items: ["Wi-Fi 和网线同时在用时，不再整机断网", "菜单栏图标说的是能不能上网", "断开马上生效"],
                    total: 3
                ),
            ],
            olderVersions: 0
        )
    }

    static func sampleMulti5() -> UpdateChecker.Available {
        var multi = sampleMulti3()
        multi.version = "0.7.39"
        multi.tag = "v0.7.39"
        multi.versionCount = 5
        multi.fromVersion = "0.7.35"
        multi.groups = [
            UpdateChecker.ReleaseGroup(
                version: "0.7.39",
                items: ["更新提示显示新版本主要变化", "跨版本更新支持按版本分组预览"],
                total: 2
            ),
            UpdateChecker.ReleaseGroup(
                version: "0.7.38",
                items: [
                    "双网卡和换网更稳",
                    "托管代理自己恢复，并发不再撞上限",
                    "登录、改密码与证书体验更清楚",
                    "防火墙、DNS 与局域网共存",
                    "分流规则、出口保护与设置更防误伤",
                ],
                total: 7
            ),
            UpdateChecker.ReleaseGroup(
                version: "0.7.37",
                items: [
                    "Wi-Fi 和网线同时在用时，不再整机断网",
                    "菜单栏图标说的是能不能上网",
                    "断开马上生效",
                ],
                total: 3
            ),
        ]
        multi.olderVersions = 2
        return multi
    }

    static func sampleNoNotes() -> UpdateChecker.Available {
        UpdateChecker.Available(
            version: "0.7.35",
            tag: "v0.7.35",
            url: URL(string: "https://github.com/example/always-connect/releases/tag/v0.7.35")!,
            prerelease: false
        )
    }

    static func render(to output: String) {
        try? FileManager.default.createDirectory(atPath: output, withIntermediateDirectories: true)

        let previewClient = HelperClient.shared
        let oldSettings = ProfileStore.loadAppSettings()
        let oldProfile = ProfileStore.loadProfile()

        var settings = AppSettings()
        settings.dropProtection = true
        settings.directSites = [DirectSite(name: "example.org", domains: ["example.org"])]
        let proxyRoute = ProxyRoute(name: "示例代理", kind: .socks5, host: "127.0.0.1", port: 1080, sites: ["example.test"])
        settings.proxyRoutes = [proxyRoute]
        ProfileStore.saveAppSettings(settings)

        var profile = Profile()
        profile.servers = [ServerEntry(name: "VPN-A", address: "vpn-a.example.com")]
        profile.server = "vpn-a.example.com"
        ProfileStore.saveProfile(profile)

        HelperClient.previewCredentials = true
        previewClient.markHelperReachable()
        previewClient.applyRemoteSnapshot(#"{"state":4}"#)
        ProxyHealth.shared.preview([proxyRoute.id: ProxyCheck(level: .ok, text: "正常", millis: 68, at: Date())])

        let seg = { (level: String, name: String, text: String) in NetVerdict.Seg(level: level, name: name, text: text, help: "") }
        let quality = NetVerdict(level: "ok", root: nil, headline: "网络良好", advice: nil, action: nil, note: nil,
                                 local: seg("ok", "Wi-Fi", "4 ms"), exit: seg("ok", "直连", "36 ms"),
                                 tunnel: seg("ok", "Cisco", "72 ms"), proxy: seg("ok", "代理", "68 ms"))
        let totals = PanelSpeed.Totals(ready: true, total: [180_000, 24_000], vpn: [120_000, 18_000],
                                       direct: [24_000, 2_000], proxy: [36_000, 4_000])

        let renderOne: (String, CGFloat, CGFloat, NSAppearance.Name, ColorScheme, AnyView) -> Void = {
            name, width, height, appearanceName, scheme, view in
            let bounds = NSRect(x: 0, y: 0, width: width, height: height)
            let root = view
                .environment(\.colorScheme, scheme)
                .background(Color(nsColor: .windowBackgroundColor))
            let host = NSHostingView(rootView: root)
            let window = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: appearanceName)
            window.contentView = host
            host.frame = bounds
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.15))
            host.layoutSubtreeIfNeeded()
            host.displayIfNeeded()
            guard let image = host.bitmapImageRepForCachingDisplay(in: bounds) else {
                fputs("FAIL: prepare offscreen \(name)\n", stderr); exit(1)
            }
            host.cacheDisplay(in: bounds, to: image)
            guard let png = image.representation(using: .png, properties: [:]) else {
                fputs("FAIL: encode offscreen \(name)\n", stderr); exit(1)
            }
            window.close()
            let path = URL(fileURLWithPath: output).appendingPathComponent(name + ".png")
            do { try png.write(to: path) } catch {
                fputs("FAIL: write offscreen \(name): \(error)\n", stderr); exit(1)
            }
        }

        let themes: [(String, NSAppearance.Name, ColorScheme)] = [
            ("light", .aqua, .light),
            ("dark", .darkAqua, .dark),
        ]

        let panelCases: [(String, CGFloat, PanelPreview)] = [
            ("panel-update-single", 620, PanelPreview(speed: totals, quality: quality, update: sampleSingle())),
            ("panel-update-multi", 640, PanelPreview(speed: totals, quality: quality, update: sampleMulti3())),
            ("panel-update-none", 540, PanelPreview(speed: totals, quality: quality, update: sampleNoNotes())),
            ("panel-update-downloading", 590, PanelPreview(
                speed: totals, quality: quality, update: sampleSingle(),
                updateInstalling: true,
                updateInstallStep: .downloading(done: 12_400_000, total: 26_800_000)
            )),
        ]

        for (stem, height, preview) in panelCases {
            for (suffix, appName, scheme) in themes {
                renderOne("\(stem)-\(suffix)", 340, height, appName, scheme, AnyView(
                    PanelView(manager: previewClient, profile: profile, onStart: {}, onStop: {}, preview: preview)
                ))
            }
        }

        let settingsCases: [(String, CGFloat, UpdateChecker.Available)] = [
            ("settings-update-single", 500, sampleSingle()),
            ("settings-update-multi", 760, sampleMulti5()),
        ]

        for (stem, height, update) in settingsCases {
            for (suffix, appName, scheme) in themes {
                renderOne("\(stem)-\(suffix)", 620, height, appName, scheme, AnyView(
                    Form {
                        AboutSection(previewCurrentVersion: "0.7.34", previewUpdate: update)
                    }
                    .formStyle(.grouped)
                ))
            }
        }

        ProxyHealth.shared.preview([:])
        HelperClient.previewCredentials = nil
        ProfileStore.saveProfile(oldProfile)
        ProfileStore.saveAppSettings(oldSettings)
        previewClient.applyRemoteSnapshot(#"{"state":0}"#)
        print("PASS rendered update preview screenshots to \(output)")
    }
}
