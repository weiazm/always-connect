#!/usr/bin/env python3
"""Run the production Swift snapshot and Rust exporter with synthetic inputs."""
import argparse
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
parser.add_argument("--sample", type=Path)
args = parser.parse_args()
root = args.root.resolve()

fixture = r'''
import Foundation

struct ProxyRoute {
    enum Kind: String { case socks5, http, hysteria2 }
    var id = UUID()
    var healthKey = UUID()
    var kind: Kind = .hysteria2
    var name = "PROXY_NAME_CANARY"
    var host = "proxy-canary.example.com"
    var username = "PROXY_USER_CANARY"
    var dns: DNSOverride?
    var enabled = true
}
struct AppSettings {
    var isDropProtectionOn = true
    var isSiteListsAutoUpdateOn = false
    var directExceptions: [String]? = ["exception-canary.example.com"]
    var directPaused: Bool? = true
    var autoLAN: Bool? = false
    var proxiesPaused: Bool? = false
    var onDemandEnabled: Bool? = true
    var onDemandRules: [String]? = ["ON_DEMAND_CANARY"]
    var clientCertificate: String? = "CERTIFICATE_CANARY"
    var tunnelDNS: TunnelDNSSettings?
    var proxyRoutes: [ProxyRoute]?
    var activeProxyRoutes: [ProxyRoute] { proxyRoutes?.filter(\.enabled) ?? [] }
    var egressProtection: EgressProtection?
}
enum DirectSites {
    static func sites(_ settings: AppSettings) -> [String] { ["direct-canary.example.com"] }
}
enum ProfileStore {
    static let dropHistoryLimit = 10
    static func loadAppSettings() -> AppSettings { AppSettings() }
    static func loadProfile() -> Profile { Profile() }
}
enum HelperInstaller {
    static let isInstalled = true
    static let installedHelperMatchesBundle = true
}
enum AppRole { static let isSettings = false }
enum ControlServer {
    static let health = "listening"
    static let lastChangeSource: String? = "cli"
}
final class SettingsLink {
    static let shared = SettingsLink()
    func send(_ action: String, done: (String?) -> Void) { done(nil) }
}

struct TestIdentity { var expires: Date? }
enum CertificateRelay {
    static func selectedIdentity(digest: String?) -> TestIdentity? { nil }
}
struct GeoUpdater {
    static let shared = GeoUpdater()
    let version: String? = "20261124090120"
    func reload() {}
}
struct TestProxyCheck {
    enum Level: String { case ok, warn, fail }
    let level: Level
}
struct ProxyHealth {
    static let shared = ProxyHealth()
    let checks: [UUID: TestProxyCheck] = [:]
}
final class HelperClient {
    enum State: Int { case disconnected = 0, connecting, authenticating, awaitingApproval, connected, reconnecting }
    var state = State.disconnected
    var detail = ""
    var panelConnectionState: State { state }
    var gatewayTrustFailed = false
    var onDemandPaused = true
    var helperAvailable = true
    var showsConnected: Bool { state == .connected }
    var connectedSince: Date? = Date(timeIntervalSince1970: 0)
    var networkHeld = true
    var usesCisco = true
    var proxyOnlyRunning = true
    var dropHistory = [DropRecord(droppedAt: Date(timeIntervalSince1970: 0),
        recoveredAt: Date(timeIntervalSince1970: 60), outcome: .failed, retries: 2,
        approvals: 1, engine: "ENGINE_CANARY", failureReason: "HISTORY_CANARY USER_CANARY 203.0.113.73")]
    func ciscoTimelineForDiagnostics(_ done: @escaping (String) -> Void) { done("") }
    func fetchEgressJSON(_ done: @escaping (String?) -> Void) { done(nil) }
    func fetchSplitStatusForDiagnostics(_ done: @escaping (String?) -> Void) { done(nil) }
    func fetchObservability(_ action: String, completion: @escaping (String?) -> Void) { completion(nil) }
}
enum CiscoProfiles {
    static func resolve(_ value: String) -> String { "" }
    static func hostEntries() -> [String: String] { [:] }
}
@_silgen_name("ac_string_free") func ac_string_free(_ value: UnsafeMutablePointer<CChar>?)

@main struct FullExportTest {
    static func main() {
        var failures = 0
        func check(_ name: String, _ passed: Bool) {
            print("\(passed ? "PASS" : "FAIL") \(name)")
            if !passed { failures += 1 }
        }

        let client = HelperClient()
        var profile = Profile()
        profile.server = "gateway-canary.example.com"
        profile.group = "GROUP_CANARY"
        profile.autoConnectOnLaunch = true
        var settings = AppSettings()
        settings.tunnelDNS = try! JSONDecoder().decode(TunnelDNSSettings.self, from: Data(#"""
        {"dns":{"primary":"https://doh-canary.example.com/dns-query","backup":"https://backup-canary.example.com/dns-query",
        "doh":true,"fallback":{"target":"custom","server":"https://fallback-canary.example.com/dns-query"}},
        "companyDomains":["internal-canary.example.com"]}
        """#.utf8))
        let primary = DNSOverride(primary: "192.0.2.171", backup: "192.0.2.172", doh: false, fallback: nil)
        let proxy = ProxyRoute(dns: primary)
        settings.proxyRoutes = [proxy, ProxyRoute(kind: .http, enabled: false)]
        settings.egressProtection = EgressProtection(enabled: true, groups: [
            .init(id: 72, name: "EGRESS_GROUP_CANARY", enabled: true, sites: ["egress-canary.example.com"], dns: primary),
        ])
        let proxyKey = proxy.healthKey.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let splitJSON = #"""
        {"proxyOnly":true,"helperVersion":"0.6.12","dnsNotice":"DNS_NOTICE_CANARY",
         "reroute":{"recent":[{"at":42,"reasons":["分流规则改变","REASON_CANARY"],"programs":["PROGRAM_CANARY"],
                              "dnsFlushed":true,"connectionsChecked":true,"cut":2,"failed":1,"udpNotified":0}]},
         "proxyHealth":[{"key":"\#(proxyKey)","okAt":2,"reason":"PROXY_ERROR_CANARY"}],
         "dnsHealth":[
            {"route":"tunnel","protocol":"doh","using":"backup","allFailing":false,"lastError":"certificate",
             "primaryOk":0,"primaryFail":2,"backupOk":1,"backupFail":0,"fallbackUsed":1},
            {"route":"proxy:0","proxyKey":"\#(proxyKey)","protocol":"plain","using":"primary","allFailing":true,"lastError":"DNS_ERROR_CANARY"},
            {"route":"egress:72","protocol":"plain","using":"primary","allFailing":false,"lastError":"timeout"}]}
        """#
        let egressJSON = #"""
        {"running":true,"groups":[{"id":72,"name":"EGRESS_GROUP_CANARY","state":"blocked"}],
         "records":[{"started":1,"ended":10,"group":72,"name":"EGRESS_GROUP_CANARY","host":"egress-canary.example.com",
          "observed":[{"host":"egress-canary.example.com","country":"ZZ","ip":"198.51.100.77","peerAddress":"2001:db8:9::7"},
                      {"host":"egress-canary.example.com","country":"ZZ","error":"EGRESS_ERROR_CANARY"}],
          "expected":["YY"]}]}
        """#
        let checkup = [
            LeakCheckItem(id: "connection.default_route", item: "默认路由指向隧道", passed: true, detail: "CHECKUP_DETAIL_CANARY"),
            LeakCheckItem(id: "dns.custom", warning: true, item: "自定义 DNS", passed: false, detail: "CHECKUP_DETAIL_CANARY"),
            LeakCheckItem(id: "CHECKUP_ID_CANARY", item: "CHECKUP_ITEM_CANARY", passed: false, detail: "CHECKUP_DETAIL_CANARY"),
            LeakCheckItem(id: "connection.neighbors", warning: true, item: "其他 VPN 与代理", passed: false, detail: ""),
            LeakCheckItem(id: "connection.lan", item: "访问本地路由器", passed: false, informational: true, detail: ""),
        ]

        CiscoEngine.cliPath = CommandLine.arguments[1]
        CiscoEngine.physicalAvailability = { true }
        CiscoEngine.monitorInterval = 60
        let engine = CiscoEngine()
        engine.credentialsProvider = { .init(entry: profile.server, username: "USER_CANARY", password: "PASSWORD_CANARY") }
        var got = false
        engine.onProtectionRequest = { _, _, _, done in done(true) }
        engine.onState = { state, detail in
            client.state = state
            client.detail = detail
            if detail.contains("RAW_CANARY") { got = true }
        }
        engine.connect()
        let deadline = Date().addingTimeInterval(10)
        while !got && Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.03)) }
        let timeline = engine.timelineText
        func render(_ timeline: String, run: [LeakCheckItem]?) -> String {
            DiagnosticsExporter.fixtureText(client, settings, profile, timeline, egressJSON, splitJSON, run)
        }
        let exported = render(timeline, run: checkup)
        let malformed = render(timeline + "TIMELINE_CANARY\n", run: nil)
        let tokens = ["gateway-canary.example.com", "GROUP_CANARY", "USER_CANARY", "PASSWORD_CANARY", "203.0.113.73",
            "RAW_CANARY", "HISTORY_CANARY", "ENGINE_CANARY", "TIMELINE_CANARY", "direct-canary.example.com",
            "exception-canary.example.com", "proxy-canary.example.com", "PROXY_NAME_CANARY", "PROXY_USER_CANARY",
            "PROXY_ERROR_CANARY", "doh-canary.example.com", "backup-canary.example.com", "fallback-canary.example.com",
            "internal-canary.example.com", "192.0.2.171", "192.0.2.172", "DNS_NOTICE_CANARY", "DNS_ERROR_CANARY",
            "CERTIFICATE_CANARY", "ON_DEMAND_CANARY", "CHECKUP_ID_CANARY", "CHECKUP_ITEM_CANARY", "CHECKUP_DETAIL_CANARY",
            "EGRESS_GROUP_CANARY", "egress-canary.example.com", "198.51.100.77", "2001:db8:9::7",
            "EGRESS_ERROR_CANARY", "PROGRAM_CANARY", "REASON_CANARY", "CONTROL_CANARY", "ZZ", "YY", proxyKey,
            "history-canary.example", "observability-user-canary", "198.51.100.99"]
        let expected = [
            "app": ["系统：macOS", "后台服务版本：0.6.12"],
            "connection": ["经 Cisco", "认证中", "启动自动连接：开"],
            "split": ["直连条目：1", "例外：1", "分流直连已暂停：是", "局域网直连：关"],
            "proxy": ["SOCKS5 0，HTTP 1，Hysteria2 1", "启用 1 个", "代理 1 · Hysteria2 · 开 · 可用", "只开代理：是"],
            "egress": ["规则 1 · 开 · 有拦截", "2 台服务器出口不对"],
            "dns": ["走公司 DNS 的本地规则：1 条", "自建连接：自定义DoH，备用：是，回落：指定 DNS；当前：备用",
                    "最近错误：证书错误", "代理 1：自定义普通 DNS", "代理 2：使用线路默认 DNS",
                    "近期全失败：是，最近错误：未知", "出口保护规则 1：自定义普通 DNS"],
            "routing.changes": ["分流规则改变，DNS 刷新已执行，关闭 2 条，未关闭 1 条，通知 UDP 0 条"],
            "on_demand": ["按需连接：开", "规则：1 条", "按需连接已暂停：是"],
            "geodata": ["网站清单版本：20261124090120", "自动更新：关"],
            "certificate": ["已选登录证书：是", "证书有效期：7–30 天"],
            "checkup": ["connection.default_route：通过", "dns.custom：留意", "unknown：失败",
                        "connection.neighbors：留意", "connection.lan：信息"],
            "control.diagnostics": ["控制通道：可用", "最近记录的命令行修改来源：cli"],
            "drops": ["Cisco 引擎时间线：", "request-connect", "连接重试 2 轮，等待登录确认 1 次"],
            "route.ledger": ["开机标识匹配：是", "隧道默认路由：有", "直连路由条数：3", "代理路由条数：2", "待清理记录：1"],
            "network.incidents": ["router-arp-failure", "vpn-gateway", "blackhole", "resolved"],
            "events": ["gateway-unreachable", "service-started", "attempt=00000017"],
        ]
        for (section, values) in expected.sorted(by: { $0.key < $1.key }) {
            let content = exported.components(separatedBy: "\n[\(section)] ").last?.components(separatedBy: "\n[").first ?? ""
            check("report section \(section)", exported.contains("\n[\(section)] ") && values.allSatisfy { content.contains($0) })
        }
        check("fake CLI error delivered", got)
        check("unknown text excluded from the whole report", tokens.allSatisfy {
            !exported.contains($0) && !malformed.contains($0)
        })
        check("malformed timeline omitted", malformed.contains("时间线不可用或格式未知（已省略）") && !malformed.contains("request-connect"))
        client.usesCisco = false
        let own = render("Cisco 引擎不可用\n", run: nil)
        check("own connection without a Cisco timeline", !own.contains("Cisco 引擎时间线"))
        client.usesCisco = true
        check("panel export without a checkup", malformed.contains("导出时未体检"))
        check("obsolete report sections removed", !exported.contains("默认模式：") && !exported.contains("规则（"))

        let start = Date(timeIntervalSince1970: 0)
        let end = Date(timeIntervalSince1970: 7200)
        client.dropHistory = [DropRecord(droppedAt: start, recoveredAt: end, outcome: .recovered,
            retries: 0, approvals: 0, engine: "cisco", sleepSince: start,
            sleepDrops: 3, lastDroppedAt: end, downSeconds: 7)]
        func historyLine() -> String {
            render(timeline, run: nil).split(separator: "\n")
                .filter { $0.hasPrefix("- ") && $0.contains("已恢复") }.joined(separator: "\n")
        }
        let shortDrop = historyLine()
        client.dropHistory[0].sleepDrops = 30
        client.dropHistory[0].downSeconds = 900
        let longDrop = historyLine()
        check("sleep metadata kept separately from the episode span", shortDrop != longDrop
            && shortDrop.contains("实际掉线 7.0 秒") && shortDrop.contains("睡眠期间：是") && shortDrop.contains("睡眠期间断开 3 次")
            && longDrop.contains("实际掉线 900.0 秒") && longDrop.contains("睡眠期间：是") && longDrop.contains("睡眠期间断开 30 次"))
        client.dropHistory = [DropRecord(droppedAt: start, recoveredAt: start.addingTimeInterval(0.375),
            outcome: .recovered)]
        let ordinary = historyLine()
        check("subsecond duration rounds at display time", ordinary.contains("实际掉线 0.4 秒")
            && ordinary.contains("睡眠期间：否") && !ordinary.contains("睡眠期间断开"))
        client.dropHistory[0].sleepSince = start
        client.dropHistory[0].downSeconds = .infinity
        client.dropHistory[0].sleepDrops = Int.max
        let invalid = historyLine()
        check("invalid history metadata omitted", !invalid.contains("实际掉线")
            && !invalid.contains("睡眠期间断开") && invalid.contains("睡眠期间：是"))
        var done = false
        engine.disconnect { done = true }
        let stopped = Date().addingTimeInterval(10)
        while !done && Date() < stopped { RunLoop.main.run(until: Date().addingTimeInterval(0.03)) }
        check("local fake CLI stopped", done)
        if CommandLine.arguments.count > 2 {
            try! exported.write(toFile: CommandLine.arguments[2], atomically: true, encoding: .utf8)
        }
        exit(failures == 0 ? 0 : 1)
    }
}
'''


def main():
    with tempfile.TemporaryDirectory(prefix="diagnostics-export-") as temporary:
        work = Path(temporary)
        exporter = work / "DiagnosticsExporter.swift"
        source = (root / "Sources/App/DiagnosticsExporter.swift").read_text()
        # A same-file extension uses the production snapshot without opening the save panel.
        exporter.write_text(source + '''
extension DiagnosticsExporter {
    static func fixtureText(_ manager: HelperClient, _ settings: AppSettings, _ profile: Profile,
                            _ timeline: String, _ egress: String, _ split: String, _ checkup: [LeakCheckItem]?) -> String {
        var captured = snapshot(manager: manager, settings: settings, profile: profile,
            at: Date(timeIntervalSince1970: 480), timeline: timeline, egressJSON: egress, splitJSON: split,
            certificate: ["selected": true, "daysRemaining": 15, "name": settings.clientCertificate!],
            checkup: checkup, control: ["state": "listening", "source": "cli", "extra": "CONTROL_CANARY"])
        let now = Int(Date().timeIntervalSince1970) - 60
        let event: [String: Any] = [
            "at": now, "code": "gateway-unreachable", "detail": "host-unreachable", "count": 2, "attempt": 23,
        ]
        var malicious = event
        malicious["detail"] = "history-canary.example"
        malicious["username"] = "observability-user-canary"
        captured["events"] = ["app": [event, malicious],
                              "helper": [["at": now + 1, "code": "service-started", "count": 1]]]
        let incident: [String: Any] = [
            "at": now, "id": "decafbad", "reason": "router-arp-failure", "after_release": true,
            "paths": [["vpn-gateway", "blackhole"]], "arp": "resolved", "firewall": "block", "rules": 9,
        ]
        var raw = incident
        raw["paths"] = [["vpn-gateway", "198.51.100.99"]]
        captured["route.ledger"] = [
            "ledgerPresent": true, "bootMatched": true, "tunnelRoute": true,
            "directRoutes": 3, "proxyRoutes": 2, "pendingCleanup": 1,
        ]
        captured["network.incidents"] = [incident, raw]
        return DiagnosticsRedaction.report(captured) ?? ""
    }
}
''')
        swift = work / "Fixture.swift"
        swift.write_text(fixture)
        cli = work / "vpn"
        cli.write_text("""#!/bin/sh
case "$1" in
state) echo '>> state: Disconnected';;
-s) echo '>> error: RAW_CANARY gateway-canary.example.com USER_CANARY 203.0.113.73 GROUP_CANARY';;
disconnect) echo '>> state: Disconnected';;
esac
""")
        cli.chmod(0o700)
        executable = work / "test"
        sources = [
            "Shared/Models.swift", "Shared/PhysicalConnectivity.swift", "Shared/EgressProtection.swift", "Shared/Observability.swift",
            "App/CiscoEngine.swift", "App/DropHistory.swift", "App/DiagnosticsRedaction.swift",
        ]
        subprocess.run([
            "swiftc", "-O", "-parse-as-library", *(str(root / "Sources" / src) for src in sources),
            str(exporter), str(swift), str(root / "core/target/release/libalwaysconnect_core.a"), "-o", str(executable),
        ], check=True)
        command = [str(executable), str(cli)]
        if args.sample:
            command.append(str(args.sample))
        return subprocess.run(command, timeout=45).returncode


if __name__ == "__main__":
    raise SystemExit(main())
