#!/usr/bin/env python3
"""Extract and compile real production notification & NWPathMonitor callbacks:
  1. OnDemandSettings.test / testDecision / .onDisappear and
     OnDemandRuleEditor.fillCurrentNetwork / stopFill (NWPathMonitor:OnDemandSettings)
  2. AppDelegate's NSWorkspace.willPowerOffNotification observer and
     applicationShouldTerminate shutdown-suppression branch (Notification:NSWorkspace.willPowerOffNotification)

Runs deterministically against real AppKit NSWorkspace.shared.notificationCenter
and DispatchQueue.main without touching XPC, pf, routes, or modal UI.
"""
from pathlib import Path
import sys


def block(text: str, marker: str) -> str:
    start = text.index(marker)
    opening = text.index("{", start)
    if "func " in marker:
        paren = text.index("(", start)
        level = 0
        for at in range(paren, len(text)):
            level += (text[at] == "(") - (text[at] == ")")
            if level == 0:
                opening = text.index("{", at + 1)
                break
    depth = 0
    for end in range(opening, len(text)):
        if text[end] == "{":
            depth += 1
        elif text[end] == "}":
            depth -= 1
            if depth == 0:
                return text[start : end + 1]
    raise ValueError(f"unclosed block for {marker}")


def main() -> None:
    root, output = map(Path, sys.argv[1:])

    on_demand_view = (root / "Sources/App/OnDemandSettings.swift").read_text()
    test_method = block(on_demand_view, "private func test()").replace("private func ", "func ", 1)
    test_decision = block(on_demand_view, "private func testDecision(").replace("private func ", "func ", 1)
    disappear_body = block(on_demand_view, ".onDisappear")[len(".onDisappear") :].replace("{", "{ [self] in", 1)
    action_name = block(on_demand_view, "private func actionName(").replace("private func ", "func ", 1)

    for src_name, old, new in [
        ("test", "monitor.pathUpdateHandler = { path in", "monitor.pathUpdateHandler = { [self] path in"),
        ("test", "DispatchQueue.main.async {", "DispatchQueue.main.async { [self] in"),
    ]:
        assert old in test_method, f"missing in {src_name}: {old}"
        test_method = test_method.replace(old, new, 1)

    assert "{ matched in" in test_decision, "missing probe callback in testDecision"
    test_decision = test_decision.replace("{ matched in", "{ [self] matched in", 1)

    editor = on_demand_view[on_demand_view.index("private struct OnDemandRuleEditor") :]
    fill_methods = "\n".join(
        block(editor, marker).replace("private func ", "func ", 1)
        for marker in ["private func fillCurrentNetwork()", "private func stopFill()", "private func values("]
    )
    fill_methods = fill_methods.replace("monitor.pathUpdateHandler = { path in", "monitor.pathUpdateHandler = { [self] path in", 1)
    fill_methods = fill_methods.replace("DispatchQueue.main.async {", "DispatchQueue.main.async { [self] in", 1)
    fill_methods = fill_methods.replace("deadline: .now() + 3) {", "deadline: .now() + 3) { [self] in", 1)

    on_demand_core = (root / "Sources/App/OnDemand.swift").read_text()
    rule_input = block(on_demand_core, "enum OnDemandRuleInput")

    app_src = (root / "Sources/App/AlwaysConnectApp.swift").read_text()
    power_off_stmt = block(app_src, "powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(")
    term_fn = block(app_src, "func applicationShouldTerminate(")
    is_system_marker = "let isSystemQuit = systemPoweringOff"
    suppress_marker = "let suppressRecoveryPrompt = isSystemQuit"
    shutdown_marker = "QuitRecovery.shutdown {"
    assert is_system_marker in term_fn and suppress_marker in term_fn and shutdown_marker in term_fn
    is_system_line = [ln.strip() for ln in term_fn.splitlines() if is_system_marker in ln][0]
    suppress_block = is_system_line + "\n        " + term_fn[term_fn.index(suppress_marker) : term_fn.index("// The 15 s cap")]
    shutdown_block = block(term_fn, shutdown_marker).replace("NSApp.reply(", "fakeNSApp.reply(")

    quit_src = (root / "Sources/App/QuitRecovery.swift").read_text()
    # Extract the exact pure helpers from QuitRecovery.swift.
    quit_helpers = "\n".join(
        block(quit_src, m)
        for m in [
            "static func markNonInteractiveQuit()",
            "static func consumeNonInteractiveQuit()",
            "static func isSystemQuitReason(",
        ]
    )

    fixture = f'''import AppKit
import Foundation

struct OnDemandProbe: Equatable {{
    var kind: String
    var target: String
}}

struct OnDemandRule: Equatable {{
    var id = UUID()
    var name: String = "家"
    var network: String = "any"
    var ssids: [String] = []
    var domains: [String] = []
    var servers: [String] = []
    var probe: OnDemandProbe? = nil
    var action: String = "disconnect"
}}

struct OnDemandFacts {{
    var network: String?
    var ssid: String?
    var domains: [String]
    var servers: [String]
    var probes: [UUID: Bool] = [:]
}}

struct OnDemandDecision {{
    var action: String
    var rule_id: UUID?
    var probe: OnDemandProbe?
}}

enum OnDemandCore {{
    static var scriptedProbe: OnDemandProbe? = nil
    static var scriptedRuleId: UUID? = nil
    static var decideCalls = 0
    static func decide(enabled: Bool, rules: [OnDemandRule], facts: OnDemandFacts) -> OnDemandDecision {{
        decideCalls += 1
        if let id = scriptedRuleId, let probe = scriptedProbe, facts.probes[id] == nil {{
            return OnDemandDecision(action: "connect", rule_id: id, probe: probe)
        }}
        if let id = scriptedRuleId, facts.probes[id] == true {{
            return OnDemandDecision(action: "disconnect", rule_id: id, probe: nil)
        }}
        if let first = rules.first {{
            return OnDemandDecision(action: first.action, rule_id: first.id, probe: nil)
        }}
        return OnDemandDecision(action: "connect", rule_id: nil, probe: nil)
    }}
}}

{rule_input}

final class NWPathMonitor {{
    static var created: [NWPathMonitor] = []
    static var latest: NWPathMonitor? {{ created.last }}
    var pathUpdateHandler: ((Int) -> Void)?
    var startedQueue: DispatchQueue?
    var cancelled = false
    init() {{ Self.created.append(self) }}
    func start(queue: DispatchQueue) {{ startedQueue = queue }}
    func cancel() {{ cancelled = true }}
}}

final class NetworkFacts {{
    static var authorizationRequests: [Bool] = []
    static var nextFacts = OnDemandFacts(
        network: "wifi", ssid: "Home-WiFi",
        domains: ["home.example", "corp.example"], servers: ["192.0.2.53"]
    )
    var interface: String? = "en0"
    var locationDescription: String = "未授权"
    func collect(path: Int, needsSSID: Bool, requestLocationAuthorization: Bool = true) -> OnDemandFacts {{
        Self.authorizationRequests.append(requestLocationAuthorization)
        return Self.nextFacts
    }}
}}

final class OnDemandNetworkProbe {{
    static var latest: OnDemandNetworkProbe?
    var cancelled = false
    var pendingCompletion: ((Bool) -> Void)?
    init() {{ Self.latest = self }}
    func run(_ probe: OnDemandProbe, interface: String?, servers: [String], completion: @escaping (Bool) -> Void) {{
        pendingCompletion = completion
    }}
    func cancel() {{ cancelled = true; pendingCompletion = nil }}
}}

{action_name}

final class OnDemandSettingsHarness {{
    var enabled = true
    var rules: [OnDemandRule] = []
    var testResult: String?
    var testing = false
    var testGeneration = 0
    var testMonitor: NWPathMonitor?
    var testProbe: OnDemandNetworkProbe?
    var testFacts: NetworkFacts?
    var vpnStateMutations = 0

    {test_method}

    {test_decision}

    func disappear() {{
        let body: () -> Void = {disappear_body}
        body()
    }}
}}

final class OnDemandRuleEditorHarness {{
    var rule = OnDemandRule(network: "wired")
    var filling = false
    var fillGeneration = 0
    var fillMonitor: NWPathMonitor?
    var fillReader: NetworkFacts?
    var fillNote: String?
    var ssids = "Custom-WiFi"
    var domains = "Corp.Example"
    var servers = "192.0.2.54"

    {fill_methods}
}}

enum AppQuit {{
    static func onRunLoop(_ body: @escaping () -> Void) {{ body() }}
}}

final class UpdateChecker {{
    static let shared = UpdateChecker()
    var installing = false
}}

final class FakeStatusItem {{
    var isVisible = false
}}

final class FakeTimer {{
    var invalidated = false
    func invalidate() {{ invalidated = true }}
}}

final class FakeNSApp {{
    var terminateReplies: [Bool] = []
    func reply(toApplicationShouldTerminate shouldTerminate: Bool) {{
        terminateReplies.append(shouldTerminate)
    }}
}}
let fakeNSApp = FakeNSApp()

enum QuitRecovery {{
    enum Phase: Equatable {{
        case idle
        case shuttingDown
        case awaitingForcedRecovery
        case exiting
    }}
    private static let systemQuitReasons: Set<OSType> = [
        0x7368_7574,
        0x7265_7374,
        0x6c6f_676f,
        0x726c_676f,
    ]
    private static var nonInteractiveRequested = false
    static var scriptedLogoutOrShutdown = false
    static var scriptedShutdownReleased = false
    static var forcedRecoveryOffers = 0
    static var forcedRecoveryAction: String = "cancel"

    {quit_helpers}

    static func isSystemLogoutOrShutdown() -> Bool {{ scriptedLogoutOrShutdown }}

    static func shutdown(completion: @escaping (Bool) -> Void) {{
        completion(scriptedShutdownReleased)
    }}

    static func offerForcedRecovery(thenExit exitNow: @escaping () -> Void,
                                    onRestoreSucceeded: @escaping () -> Void,
                                    onCancel: @escaping () -> Void) {{
        forcedRecoveryOffers += 1
        switch forcedRecoveryAction {{
        case "restore":
            onRestoreSucceeded()
            exitNow()
        case "exit":
            onRestoreSucceeded()
            exitNow()
        default:
            onCancel()
        }}
    }}
}}

final class PowerOffQuitHarness {{
    var powerOffObserver: NSObjectProtocol?
    var systemPoweringOff = false
    var statusItem: FakeStatusItem? = FakeStatusItem()
    var quitPhase: QuitRecovery.Phase = .shuttingDown
    var quitting: Bool {{ quitPhase != .idle }}
    var replyCount = 0

    func installObserver() {{
        {power_off_stmt}
    }}

    func removeObserver() {{
        if let obs = powerOffObserver {{
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
            powerOffObserver = nil
        }}
    }}

    func simulateTerminate() {{
        quitPhase = .shuttingDown
        statusItem?.isVisible = false
        let cap = FakeTimer()
        let reply: () -> Void = {{ self.replyCount += 1 }}
        {suppress_block}
        {shutdown_block}
    }}
}}

func spinMain(_ seconds: TimeInterval = 0.05) {{
    RunLoop.main.run(until: Date(timeIntervalSinceNow: seconds))
}}

@main struct AppNotificationsWiringTest {{
    static var failures = 0
    static var checks = 0

    static func check(_ cond: Bool, _ msg: String) {{
        checks += 1
        if cond {{
            print("PASS: " + msg)
        }} else {{
            print("FAIL: " + msg)
            failures += 1
        }}
    }}

    static func main() {{
        // --- Part 1: NWPathMonitor:OnDemandSettings (test + probe + disappear + fillCurrentNetwork) ---
        let settings = OnDemandSettingsHarness()
        settings.enabled = false
        let beforeDisabled = NWPathMonitor.created.count
        settings.test()
        check(NWPathMonitor.created.count == beforeDisabled && !settings.testing,
              "OnDemandSettings.test() while disabled does not start NWPathMonitor")

        settings.enabled = true
        let homeRule = OnDemandRule(name: "家里 Wi-Fi", network: "wifi", ssids: ["Home-WiFi"], action: "disconnect")
        settings.rules = [homeRule]
        settings.test()
        check(settings.testing && settings.testMonitor != nil,
              "OnDemandSettings.test() starts one-shot NWPathMonitor")
        let mon1 = NWPathMonitor.latest!
        mon1.pathUpdateHandler?(1)
        spinMain()
        check(mon1.cancelled && settings.testMonitor == nil && !settings.testing && settings.vpnStateMutations == 0,
              "OnDemandSettings.test() cancels monitor on first callback and never mutates VPN state")
        check((settings.testResult ?? "").contains("家里 Wi-Fi") && (settings.testResult ?? "").contains("测试不会更改连接"),
              "OnDemandSettings.test() formats matched rule and read-only notice")

        // Probe branch + disappear cancellation drops late probe & path callbacks.
        OnDemandCore.scriptedRuleId = homeRule.id
        OnDemandCore.scriptedProbe = OnDemandProbe(kind: "url", target: "https://intranet.example/")
        settings.testResult = nil
        settings.test()
        let mon2 = NWPathMonitor.latest!
        mon2.pathUpdateHandler?(2)
        spinMain()
        let probe = OnDemandNetworkProbe.latest!
        check(settings.testing && settings.testProbe === probe,
              "OnDemandSettings.testDecision starts OnDemandNetworkProbe when rule requires probe")
        probe.pendingCompletion?(true)
        check(!settings.testing && (settings.testResult ?? "").contains("断开 Cisco，使用本地网络"),
              "OnDemandSettings.testDecision applies probe match and finishes cleanly")

        // Disappear mid-test cancels active monitor and ignores late path update.
        OnDemandCore.scriptedProbe = nil
        settings.testResult = nil
        settings.test()
        let mon3 = NWPathMonitor.latest!
        let latePath = mon3.pathUpdateHandler
        settings.disappear()
        check(mon3.cancelled && settings.testMonitor == nil && !settings.testing,
              "OnDemandSettings.onDisappear cancels active NWPathMonitor")
        latePath?(3)
        spinMain()
        check(settings.testResult == nil && !settings.testing,
              "OnDemandSettings.onDisappear drops stale NWPathMonitor callback")

        // Editor fillCurrentNetwork one-shot merge & stopFill cancellation.
        NetworkFacts.authorizationRequests = []
        let editor = OnDemandRuleEditorHarness()
        editor.fillCurrentNetwork()
        let fillMon = NWPathMonitor.latest!
        fillMon.pathUpdateHandler?(1)
        spinMain()
        check(fillMon.cancelled && editor.fillMonitor == nil && !editor.filling,
              "OnDemandRuleEditor.fillCurrentNetwork disposes one-shot NWPathMonitor")
        check(editor.rule.network == "wired" && NetworkFacts.authorizationRequests.last == false,
              "OnDemandRuleEditor.fillCurrentNetwork preserves explicit network without requesting location auth")
        check(editor.ssids == "Custom-WiFi\\nHome-WiFi" && editor.domains.contains("home.example") && editor.servers.contains("192.0.2.53"),
              "OnDemandRuleEditor.fillCurrentNetwork merges facts while keeping existing entries")
        editor.fillCurrentNetwork()
        let lateFill = NWPathMonitor.latest!.pathUpdateHandler
        editor.stopFill()
        editor.domains = "keep.only.example"
        lateFill?(2)
        spinMain()
        check(editor.domains == "keep.only.example",
              "OnDemandRuleEditor.stopFill drops late NWPathMonitor callback")

        // --- Part 2: Notification:NSWorkspace.willPowerOffNotification + QuitRecovery ---
        let harness = PowerOffQuitHarness()
        harness.installObserver()
        defer {{ harness.removeObserver() }}

        // (a) Ordinary quit while Helper does not respond & network held -> MUST offer forced recovery (V1/V2).
        QuitRecovery.scriptedShutdownReleased = false
        QuitRecovery.scriptedLogoutOrShutdown = false
        QuitRecovery.forcedRecoveryOffers = 0
        QuitRecovery.forcedRecoveryAction = "cancel"
        fakeNSApp.terminateReplies = []
        harness.simulateTerminate()
        check(!harness.systemPoweringOff && QuitRecovery.forcedRecoveryOffers == 1 && harness.replyCount == 0
              && fakeNSApp.terminateReplies == [false] && harness.statusItem?.isVisible == true && !harness.quitting,
              "ordinary quit with unresponsive Helper offers forced recovery instead of stranding Mac offline")

        // (b) Deliver real NSWorkspace.willPowerOffNotification -> systemPoweringOff flips true & suppresses modal!
        NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.willPowerOffNotification, object: nil)
        spinMain()
        check(harness.systemPoweringOff,
              "NSWorkspace.willPowerOffNotification sets systemPoweringOff = true via real NSWorkspace notificationCenter")

        QuitRecovery.forcedRecoveryOffers = 0
        harness.replyCount = 0
        harness.simulateTerminate()
        check(QuitRecovery.forcedRecoveryOffers == 0 && harness.replyCount == 1,
              "willPowerOffNotification suppresses modal recovery prompt so macOS shutdown/reboot exits cleanly")

        // (c) Verify QuitRecovery system quit FourCharCodes & non-interactive single-shot flag.
        for code: OSType in [0x7368_7574, 0x7265_7374, 0x6c6f_676f, 0x726c_676f] {{
            check(QuitRecovery.isSystemQuitReason(code), "QuitRecovery recognizes system quit reason \\(code)")
        }}
        check(!QuitRecovery.isSystemQuitReason(0x7573_6572), "QuitRecovery rejects non-system quit reason")
        QuitRecovery.markNonInteractiveQuit()
        check(QuitRecovery.consumeNonInteractiveQuit() && !QuitRecovery.consumeNonInteractiveQuit(),
              "QuitRecovery non-interactive quit flag is single-shot")

        print("AppNotificationsWiringTest completed \\(checks) checks, failures=\\(failures)")
        exit(failures == 0 ? 0 : 1)
    }}
}}
'''
    output.write_text(fixture)


if __name__ == "__main__":
    main()
