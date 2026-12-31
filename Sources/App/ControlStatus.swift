import Combine
import Foundation
import ServiceManagement

/// Only fixed labels, booleans and numeric model fields enter status/watch.
@MainActor
enum ControlStatus {
    private static var checking = false
    private static let null = NSNull()
    private static var dnsAllFailing = false
    private static var dnsSessionVersion: UInt64 = 0
    private static var dnsRead: Task<Void, Never>?
    private static var dnsSessionChanges: AnyCancellable?
    private static let dnsHealthChanged = PassthroughSubject<Void, Never>()

    private struct DNSHealth: Decodable {
        let allFailing: Bool
    }

    static func snapshot() -> [String: Any] {
        let manager = HelperClient.shared
        let settings = ProfileStore.loadAppSettings()
        let profile = ProfileStore.loadProfile()
        let p = StatusLook.presentation(for: manager)
        let state = p.cliState

        let pauseReason: String? = (state == "reconnecting" && manager.detail == "等待网络恢复") ? "no_network" : nil
        let waiting = ControlPrompt.waiting
            ?? (manager.resettingNetwork ? "admin" : nil)
            ?? (manager.awaitingCertificatePermission ? "keychain"
                : manager.loginChallengePending ? "code"
                : (manager.state == .awaitingApproval && manager.ownLoginProgressText == nil ? "phone" : nil))
        let installed = manager.helperAvailable || HelperInstaller.isInstalled
        let helperMatches = HelperInstaller.installedHelperMatchesBundle
        let holding = StatusLook.presentation(for: manager).holding
        var dropProtection: [String: Any] = ["on": manager.protectsDrops, "holding": holding]
        if holding && !p.pfConfirmed { dropProtection["confirmed"] = false }
        let preFlows: [String: Any] = {
            guard let pre = manager.preProtectionFlows else {
                let pending = manager.helperAvailable && HelperInstaller.installedHelperMatchesBundle
                return [
                    "status": pending ? "checking" : "unknown",
                    "filter_state_before": "unknown",
                    "user_apps": [String](),
                    "user_flow_count": 0,
                    "system_flow_count": 0,
                    "unparsed_physical_rows": 0,
                    "notice": null,
                ]
            }
            return [
                "status": pre.status,
                "filter_state_before": pre.filterStateBefore,
                "user_apps": pre.displayApps,
                "user_flow_count": pre.userFlowCount,
                "system_flow_count": pre.systemFlowCount,
                "unparsed_physical_rows": pre.unparsedPhysicalRows ?? 0,
                "notice": manager.activePreProtectionNotice as Any? ?? null,
            ]
        }()
        return [
            "version": version,
            "connection": [
                "engine": "own",
                "state": state,
                "pause_reason": pauseReason as Any? ?? null,
                "server": profile.server.isEmpty ? null as Any : "<已隐去>",
                "since": manager.showsConnected ? date(manager.connectedSince) : null,
            ],
            "waiting": waiting as Any? ?? null,
            "drop_protection": dropProtection,
            "pre_protection_flows": preFlows,
            "split": split(settings, manager),
            "egress": egress(settings, manager),
            "helper": [
                "installed": installed,
                "matches_bundle": helperMatches,
                "updating": manager.helperUpdatePending,
            ],
            "network": manager.networkVerdict.rawValue,
            "dns_health": helperMatches && dnsAllFailing ? "failing" : "no_alert",
            "last_error": redactedDetail(
                (manager.localNetworkRecoveryUnconfirmed ? manager.detail : nil)
                    ?? manager.lastError ?? manager.autoStopNotice ?? manager.loginProtectionNotice
            ),
            "last_drop": manager.lastDrop.map(drop) as Any? ?? null,
        ]
    }

    static func observe() -> AnyPublisher<Void, Never> {
        let notifications = NotificationCenter.default
        return HelperClient.shared.objectWillChange.merge(
            with: notifications.publisher(for: UserDefaults.didChangeNotification).map { _ in () },
            notifications.publisher(for: ControlPrompt.changed).map { _ in () },
            ActionDispatcher.preferencesChanged,
            dnsHealthChanged
        ).eraseToAnyPublisher()
    }

    static func perform(_ action: String, _ args: [String: Any]) async -> ControlResult {
        let manager = HelperClient.shared
        let settings = ProfileStore.loadAppSettings()
        let profile = ProfileStore.loadProfile()
        switch action {
        case "status":
            await within(seconds: 0.5) {
                async let a: Void = refreshFailedProxyStartup(manager)
                async let b: Void = refreshDNSHealth(manager)
                async let c: Void = refreshPreProtectionFlows(manager)
                _ = await (a, b, c)
            }
            return .success(snapshot())
        case "version": return .success(["version": version])
        case "actions":
            guard let text = ControlWire.owned(ac_control_actions_json()),
                  let list = try? JSONSerialization.jsonObject(with: Data(text.utf8)) else {
                return .failure(code: "failed", message: "无法读取动作表")
            }
            return .success(["actions": list])
        case "connections":
            return .success(["connections": profile.servers.enumerated().map { index, server in
                [
                    "id": server.id.uuidString,
                    "name": "VPN-\(index + 1)",
                    "selected": server.target == profile.server,
                    "cisco_entry": server.ciscoName != nil,
                ] as [String: Any]
            }])
        case "traffic":
            return await traffic(manager, args)
        case "drops":
            return .success(["drops": manager.dropHistory.map(drop)])
        case "split.status":
            return .success(await splitStatus(manager, includeDirectRules: args["include_direct_rules"] as? Bool == true))
        case "egress.status": return .success(await egressStatus(settings, manager))
        case "config.get", "config.export": return config(action, key: args["key"] as? String)
        case "checkup": return await checkup(manager)
        case "diag.export":
            let text: String? = await withCheckedContinuation { continuation in
                DiagnosticsExporter.contents(manager: manager) { continuation.resume(returning: $0) }
            }
            guard let text else { return .failure(code: "failed", message: "无法生成脱敏诊断包") }
            return .success(["text": text])
        case "diag.snapshot", "diag.incidents", "logs":
            guard let encoded = ControlWire.text(args) else {
                return .failure(code: "usage", message: "诊断参数无效。")
            }
            let source = args["source"] as? String ?? "helper"
            let text: String?
            if action == "logs" && source != "helper" {
                text = await Task.detached(priority: .utility) {
                    Observability.read(action, encoded, helper: false)
                }.value
            } else {
                text = await withCheckedContinuation { continuation in
                    manager.fetchObservability(action, args: encoded) { continuation.resume(returning: $0) }
                }
            }
            guard let text,
                  let result = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] else {
                return .failure(code: "unavailable", message: "后台服务暂不可用。")
            }
            if let error = result["error"] as? String { return .failure(code: "failed", message: error) }
            return .success(result)
        default: return .failure(code: "not_implemented", message: "这个动作尚未接入 App")
        }
    }

    /// Wait at most `seconds` for optional status refreshes so `status --json`
    /// never blocks 3–6 s on a slow XPC read or busy `skywalkctl`; on timeout
    /// `snapshot()` falls back immediately to cached state while the refresh
    /// finishes updating cached flags in the background (§141, §163).
    static func within(seconds: TimeInterval, _ work: @escaping @MainActor () async -> Void) async {
        let task = Task { @MainActor in await work() }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            var done = false
            let finish: @MainActor () -> Void = {
                guard !done else { return }
                done = true
                continuation.resume()
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { finish() }
            Task { @MainActor in
                await task.value
                finish()
            }
        }
    }

    private static func refreshPreProtectionFlows(_ manager: HelperClient) async {
        guard manager.helperAvailable, HelperInstaller.installedHelperMatchesBundle else { return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            manager.refreshPreProtectionFlows { continuation.resume() }
        }
    }

    private static func refreshDNSHealth(_ manager: HelperClient) async {
        guard manager.showsConnected || manager.proxyOnlyRunning,
              HelperInstaller.installedHelperMatchesBundle else {
            clearDNSHealth()
            return
        }
        if dnsSessionChanges == nil {
            dnsSessionChanges = manager.$state.removeDuplicates().dropFirst().map { _ in () }.merge(
                with: manager.$connectedSince.removeDuplicates().dropFirst().map { _ in () },
                manager.$proxyOnlyRunning.removeDuplicates().dropFirst().map { _ in () },
                manager.$gatewayTrustFailed.removeDuplicates().dropFirst().map { _ in () }
            ).sink { clearDNSHealth() }
        }
        if let dnsRead {
            await dnsRead.value
            return
        }
        let session = dnsSessionVersion
        let proxyOnly = manager.proxyOnlyRunning
        let read = Task {
            defer {
                if dnsSessionVersion == session { dnsRead = nil }
            }
            await readDNSHealth(manager, session: session, proxyOnly: proxyOnly)
        }
        dnsRead = read
        await read.value
    }

    private static func readDNSHealth(_ manager: HelperClient, session: UInt64, proxyOnly: Bool) async {
        let json: String? = await withCheckedContinuation { continuation in
            manager.fetchSplitStatusForDiagnostics { continuation.resume(returning: $0) }
        }
        struct Status: Decodable {
            let dnsHealth: [DNSHealth]?
            let proxyOnly: Bool?
        }
        // Keep the last DNS-only observation for this session if the read times out.
        guard dnsSessionVersion == session, HelperInstaller.installedHelperMatchesBundle, let json,
              let status = try? JSONDecoder().decode(Status.self, from: Data(json.utf8)),
              (status.proxyOnly == true) == proxyOnly, let rows = status.dnsHealth else { return }
        setDNSHealth(rows.contains(where: \.allFailing))
    }

    private static func clearDNSHealth() {
        dnsSessionVersion &+= 1
        dnsRead = nil
        dnsSessionChanges = nil
        setDNSHealth(false)
    }

    private static func setDNSHealth(_ allFailing: Bool) {
        guard dnsAllFailing != allFailing else { return }
        dnsAllFailing = allFailing
        dnsHealthChanged.send()
    }

    static func runFallback(_ action: String, _ args: [String: Any]) async -> ControlResult {
        if args["operation"] as? String == "recover" {
            // `run` verifies HTTPS within its own deadline after privileged cleanup.
            var recoverArgs: [String: Any] = ["cleanup_only": true]
            if let timeout = args["timeout"] as? Int { recoverArgs["timeout"] = timeout }
            return await ActionDispatcher.perform("recover", args: recoverArgs, source: .cli)
        }
        if args["operation"] as? String == "arm", HelperClient.shared.resettingNetwork {
            return .failure(code: "busy", message: "正在恢复网络，请等待恢复完成或取消系统密码框后再运行。")
        }
        // Wait for the XPC operation's own deadline.
        return await withCheckedContinuation { continuation in
            let reply: (Bool, String) -> Void = { ok, message in
                continuation.resume(returning: ok ? .success([:]) : .failure(code: "failed", message: message))
            }
            switch args["operation"] as? String {
            case "arm":
                guard let deadline = args["deadline"] as? Int64 else {
                    continuation.resume(returning: .failure(code: "usage", message: "缺少断网兜底截止时间"))
                    return
                }
                HelperClient.shared.armNetworkFallback(deadline, completion: reply)
            case "disarm": HelperClient.shared.disarmNetworkFallback(completion: reply)
            default: continuation.resume(returning: .failure(code: "usage", message: "无效的断网兜底请求"))
            }
        }
    }

    private static func traffic(_ manager: HelperClient, _ args: [String: Any]) async -> ControlResult {
        let via = (args["via"] as? String ?? "all").lowercased()
        guard ["all", "vpn", "proxy", "direct", "local"].contains(via) else {
            return .failure(code: "usage", message: "无效的流量筛选去向")
        }
        let query = (args["query"] as? String ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let connections: [ConnectionRow]? = await withCheckedContinuation { continuation in
            manager.fetchConnections { continuation.resume(returning: $0) }
        }
        guard let connections else {
            return .failure(code: "failed", message: "后台服务没有回复连接列表")
        }
        let names = ProfileStore.loadAppSettings().activeProxyRoutes.map(\.name)
        let grouped = ConnectionsPage.group(connections, proxyNames: names)
        let filtered = grouped.filter { row in
            if via != "all" && row.via != via { return false }
            guard !query.isEmpty else { return true }
            return row.process.lowercased().contains(query)
                || row.address.lowercased().contains(query)
                || (row.host?.lowercased().contains(query) ?? false)
                || row.remote.lowercased().contains(query)
                || row.protocolName.lowercased().contains(query)
                || row.via.lowercased().contains(query)
                || row.reason.lowercased().contains(query)
                || (row.proxyName?.lowercased().contains(query) ?? false)
        }
        return .success([
            "rows": filtered.map { row in
                var fields: [String: Any] = [
                    "process": row.process,
                    "address": row.address,
                    "protocol": row.protocolName,
                    "via": row.via,
                    "reason": row.reason,
                    "count": row.count,
                    "down_bps": row.down,
                    "up_bps": row.up,
                ]
                fields["proxy_name"] = row.proxyName
                return fields
            },
            "total_connections": connections.count,
            "matched_rows": filtered.count,
        ])
    }

    private static var version: String {
        let raw = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
        return ControlWire.owned(ac_control_status_label("version", raw)) ?? "未提供"
    }

    private static func date(_ value: Date?) -> Any {
        guard let seconds = value?.timeIntervalSince1970,
              seconds.isFinite, seconds >= 0, seconds < Double(Int64.max) / 1000 else { return null }
        return Int64(seconds * 1000)
    }

    private static func redactedDetail(_ text: String?) -> Any {
        guard let text, !text.isEmpty else { return null }
        return ControlWire.owned(ac_control_status_label("detail", text)) ?? "状态未知"
    }

    private static func drop(_ item: DropRecord) -> [String: Any] {
        [
            // What `drops delete` asks for.
            "id": item.id.uuidString,
            "dropped_at": date(item.droppedAt),
            "latest_drop_at": date(item.latestDropAt),
            "ended_at": date(item.recoveredAt),
            "duration_seconds": item.durationSeconds.isFinite ? item.durationSeconds : 0,
            "outcome": item.resolvedOutcome.rawValue,
            "engine": item.engine == "cisco" || item.engine == "own" ? (item.engine as Any? ?? null) : null,
            "retries": item.retries as Any? ?? null,
            "approvals": item.approvals as Any? ?? null,
            "sleep": item.isSleepRecord,
            "sleep_drops": item.sleepDropCount,
            "reason": redactedDetail(item.failureReason),
        ]
    }

    private static func split(_ settings: AppSettings, _ manager: HelperClient) -> [String: Any] {
        [
            "direct": settings.directOn,
            "proxy": settings.proxiesOn && !settings.activeProxyRoutes.isEmpty,
            "proxy_running": manager.proxyOnlyRunning || (manager.showsConnected && !settings.activeProxyRoutes.isEmpty),
        ]
    }

    private static func splitStatus(_ manager: HelperClient, includeDirectRules: Bool) async -> [String: Any] {
        await refreshFailedProxyStartup(manager)
        let settings = ProfileStore.loadAppSettings()
        var result = split(settings, manager)
        let routes = settings.activeProxyRoutes
        var current = settings
        var observations: [ProxyTraffic] = []
        if !routes.isEmpty, result["proxy_running"] as? Bool == true {
            let session = manager.connectedSince
            let standalone = manager.proxyOnlyRunning
            let json: String? = await withCheckedContinuation { continuation in
                manager.fetchSplitStatusForDiagnostics { continuation.resume(returning: $0) }
            }
            current = ProfileStore.loadAppSettings()
            result = split(current, manager)
            if current.activeProxyRoutes == routes, result["proxy_running"] as? Bool == true,
               manager.connectedSince == session, manager.proxyOnlyRunning == standalone, let json {
                struct Status: Decodable { var proxyHealth: [ProxyTraffic]? }
                observations = (try? JSONDecoder().decode(Status.self, from: Data(json.utf8)))?.proxyHealth ?? []
            }
        }
        result.merge(splitProxyHealth(current.activeProxyRoutes, observations)) { _, fresh in fresh }
        if includeDirectRules { result["direct_rules"] = DirectSites.sites(current).flatMap(\.domains) }
        return result
    }

    private static func splitProxyHealth(_ routes: [ProxyRoute], _ observations: [ProxyTraffic]) -> [String: Any] {
        let keys = routes.map { $0.healthKey.uuidString.replacingOccurrences(of: "-", with: "").lowercased() }
        let matching = observations.reduce(into: [Int: ProxyTraffic]()) { rows, row in
            guard let index = row.proxy, keys.indices.contains(index), keys[index] == row.key else { return }
            rows[index] = row
        }
        let health = keys.indices.map { index -> [String: Any] in
            let observation = matching[index]
            let state: String
            if observation?.latestFailed == true { state = "failing" }
            else if observation?.okAt != nil { state = "ok" }
            else { state = "unknown" }
            var row: [String: Any] = ["proxy_index": index + 1, "state": state]
            if state == "failing" {
                switch observation?.reason {
                case "代理没有回应（超时）":
                    row["failure_reason"] = "代理没有回应（超时）"
                case let reason? where routes[index].kind.isManaged && (reason.contains("密码") || reason.contains("认证失败")):
                    row["failure_reason"] = reason
                case let reason? where routes[index].kind.isManaged && reason.contains("证书对不上"):
                    row["failure_reason"] = reason
                default:
                    break
                }
            }
            return row
        }
        var result: [String: Any] = ["proxy_count": keys.count, "proxy_health": health]
        let rejection = "代理拒绝了用户名或密码"
        if matching.values.contains(where: { row in
            row.latestFailed && (row.reason == rejection || row.reason == rejection + "（407）")
        }) {
            result["proxy_auth_failure"] = rejection
        }
        return result
    }

    private static func refreshFailedProxyStartup(_ manager: HelperClient) async {
        guard manager.proxyOnlyStartupWarning != nil, HelperInstaller.installedHelperMatchesBundle else { return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            manager.refreshSplitActivity { continuation.resume() }
        }
    }

    private static func egress(_ settings: AppSettings, _ manager: HelperClient) -> [String: Any] {
        [
            "on": manager.protectsDrops && settings.egressProtection?.isActive == true,
            "active": manager.egressActiveNow,
            "level": manager.egressLevel.rawValue,
            "alerts": manager.egressNotices.map { ["rule": $0.id] },
        ]
    }

    private static func egressStatus(_ settings: AppSettings, _ manager: HelperClient) async -> [String: Any] {
        var result = egress(settings, manager)
        result["paths"] = []
        guard manager.protectsDrops, settings.egressProtection?.isActive == true, manager.egressActiveNow else {
            return result
        }
        let json: String? = await withCheckedContinuation { continuation in
            manager.fetchEgressJSON { continuation.resume(returning: $0) }
        }
        let current = ProfileStore.loadAppSettings()
        result = egress(current, manager)
        result["paths"] = []
        guard manager.protectsDrops, manager.egressActiveNow,
              current.egressProtection == settings.egressProtection,
              current.activeProxyRoutes == settings.activeProxyRoutes,
              let json, let status = EgressProtection.Status.monitoring(Data(json.utf8)), status.running else {
            return result
        }
        let enabled = Set((current.egressProtection?.groups ?? []).filter { $0.enabled && !$0.sites.isEmpty }.map(\.id))
        result["level"] = status.displayLevel(expectedRules: enabled).rawValue
        result["alerts"] = status.blockingNotices.filter { enabled.contains($0.id) }.map { ["rule": $0.id] }
        result["paths"] = status.groups.filter { enabled.contains($0.id) }.flatMap { group in
            (group.paths ?? []).compactMap { path -> [String: Any]? in
                guard let name = ControlWire.owned(ac_control_status_label("egress_path", path.path)) else { return nil }
                var row: [String: Any] = ["rule": group.id, "name": name]
                row["state"] = path.state == "ok" || path.state == "blocked" ? path.state : "unknown"
                if let country = path.country, country.utf8.count == 2,
                   country.utf8.allSatisfy({ (65...90).contains($0) }) {
                    row["country"] = country
                }
                return row
            }
        }
        return result
    }

    private static func config(_ action: String, key: String?) -> ControlResult {
        let settings = ProfileStore.loadAppSettings()
        if let key, key.hasPrefix("local.") {
            let value: Any
            switch key {
            case "local.direct_paused": value = settings.directPaused ?? false
            case "local.proxies_paused": value = settings.proxiesPaused ?? false
            case "local.split_direct": value = settings.directOn
            case "local.split_proxy": value = settings.proxiesOn
            case "local.egress_enabled": value = settings.egressProtection?.enabled ?? false
            case "local.egress_prefetch": value = settings.egressProtection?.prefetch ?? EgressProtection.defaultPrefetch
            case "local.egress_half_life": value = settings.egressProtection?.halfLife ?? EgressProtection.defaultHalfLife
            case "local.egress_steer": value = settings.egressProtection?.steer ?? true
            case "local.hotkey":
                if let code = settings.hotkeyKeyCode, let modifiers = settings.hotkeyModifiers {
                    value = ["code": code, "modifiers": modifiers, "characters": settings.hotkeyCharacters ?? ""]
                } else {
                    value = null
                }
            case "local.on_demand_enabled": value = settings.onDemandEnabled ?? false
            case "local.on_demand", "local.on_demand_rules":
                let rules = settings.onDemandRules ?? []
                let config = ActionDispatcher.OnDemandSettingsValue(enabled: settings.onDemandEnabled ?? false, rules: rules)
                let encoded = key == "local.on_demand" ? ActionDispatcher.encodedSetting(config)
                                                      : ActionDispatcher.encodedSetting(rules)
                guard let encoded, let json = try? JSONSerialization.jsonObject(with: Data(encoded.utf8)) else {
                    return .failure(code: "failed", message: "无法读取按需连接设置")
                }
                value = json
            case "local.proxy_order":
                value = ["ids": (settings.proxyRoutes ?? []).map { $0.id.uuidString }]
            case "local.proxy_enabled":
                value = (settings.proxyRoutes ?? []).map { ["id": $0.id.uuidString, "value": $0.enabled] as [String: Any] }
            case _ where key.hasPrefix("local.proxy_enabled."):
                let routes = settings.proxyRoutes ?? []
                guard let index = Int(key.dropFirst("local.proxy_enabled.".count)), routes.indices.contains(index) else {
                    return .failure(code: "usage", message: "不认识这个代理下标")
                }
                value = ["id": routes[index].id.uuidString, "value": routes[index].enabled]
            case "local.global_hotkey_enabled": value = settings.globalHotkeyEnabled
            case "local.notification_aggregation": value = settings.notificationAggregation
            case "local.login_item": value = SMAppService.mainApp.status == .enabled
            default: return .failure(code: "usage", message: "不认识这个设置键")
            }
            return .success(["key": key, "value": value])
        }
        let local = ConfigShare.local()
        let request = ConfigShare.ExportRequest(
            local: local, direct: true, proxies: local.proxies.map(\.id), egress: local.egress.map(\.id),
            cisco: true, general: true, tunnel_dns: true, full_links: false,
            app_version: version, date: ConfigShare.today)
        guard let file = ConfigShare.export(request), !file.contains_secrets else {
            return .failure(code: "failed", message: "无法生成无密码的分享配置")
        }
        if action == "config.export" { return .success(["text": file.text]) }
        if let key {
            if let direct = proxyField(key, routes: settings.proxyRoutes ?? []) {
                return direct
            }
            guard let json = ControlWire.owned(ac_control_config_value(file.text, key)).flatMap(ControlWire.object),
                  let value = json["value"] else { return .failure(code: "usage", message: "不认识这个设置键") }
            return .success(["key": key, "value": value])
        }
        return .success(["toml": file.text, "keys": ActionDispatcher.configKeys])
    }

    /// Reads optional per-proxy fields (`proxy.<N>.cisco`, `proxy.<N>.fallback`)
    /// directly so unset values still return `false` / `null` rather than failing.
    private static func proxyField(_ key: String, routes: [ProxyRoute]) -> ControlResult? {
        let parts = key.split(separator: ".")
        guard parts.count == 3, parts[0] == "proxy", let index = Int(parts[1]),
              parts[2] == "cisco" || parts[2] == "fallback" else { return nil }
        guard routes.indices.contains(index) else { return .failure(code: "usage", message: "不认识这个代理下标") }
        let route = routes[index]
        if parts[2] == "cisco" {
            let value = route.kind.supportsViaCisco && route.viaCisco == true
            return .success(["key": key, "value": value])
        }
        let fallbackName: Any = route.fallbackID
            .flatMap { id in routes.first(where: { $0.id == id })?.name } ?? NSNull()
        return .success(["key": key, "value": fallbackName])
    }

    private static func checkup(_ manager: HelperClient) async -> ControlResult {
        guard !checking else { return .failure(code: "busy", message: "正在体检，请稍后再试") }
        checking = true
        defer { checking = false }

        let rows: [LeakCheckItem] = await withCheckedContinuation { continuation in
            DiagnosticCheckup.run(manager: manager) { continuation.resume(returning: $0) }
        }
        let results = rows.map { row -> [String: Any] in
            let id = ControlWire.owned(ac_control_checkup_id(row.id ?? "")) ?? "unknown"
            var result: [String: Any] = ["id": id, "passed": row.passed,
                                         "informational": row.informational, "warning": row.warning == true]
            if id == "proxy.health", let index = row.proxyIndex { result["proxy_index"] = index }
            return result
        }
        return .success(["control": ControlServer.health, "items": results])
    }
}

/// Tracks calls that can block on a system prompt. The CLI never starts
/// these on a read request. The notification carries no secret data.
enum ControlPrompt {
    static let changed = Notification.Name("AlwaysConnectControlPromptChanged")
    private static let lock = NSLock()
    private static var counts: [String: Int] = [:]

    static var waiting: String? {
        lock.lock()
        defer { lock.unlock() }
        if counts["admin", default: 0] > 0 { return "admin" }
        if counts["keychain", default: 0] > 0 { return "keychain" }
        return nil
    }

    static func during<T>(_ kind: String, _ body: () -> T) -> T {
        let done = begin(kind)
        defer { done() }
        return body()
    }

    static func begin(_ kind: String) -> () -> Void {
        change(kind, by: 1)
        return { change(kind, by: -1) }
    }

    private static func change(_ kind: String, by delta: Int) {
        lock.lock()
        counts[kind, default: 0] += delta
        lock.unlock()
        NotificationCenter.default.post(name: changed, object: nil)
    }
}

@_silgen_name("ac_control_config_value")
private func ac_control_config_value(_ text: UnsafePointer<CChar>, _ key: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_control_status_label")
func ac_control_status_label(_ kind: UnsafePointer<CChar>, _ text: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_control_checkup_id")
private func ac_control_checkup_id(_ id: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
