import AppKit
import Combine
import CoreFoundation
import OSLog

/// One entry for explicit writes. The settings child forwards through its
/// inherited socket; only the menu-bar process applies network changes.
enum ActionDispatcher {
    enum Source: String {
        case ui, cli
    }

    typealias Reply = ControlResult

    static let preferencesChanged = PassthroughSubject<Void, Never>()
    private static let auditLog = Logger(subsystem: "com.alwaysconnect.app", category: "actions")

    static func notifyPreferencesChanged() {
        // Flush the writer's app-group preferences before telling the child
        // to reload. The private channel carries only the invalidation.
        ProfileStore.syncPreferences()
        preferencesChanged.send()
        if !AppRole.isSettings { SettingsLink.shared.notifyPreferencesChanged() }
    }

    static func ui(_ id: String, _ args: [String: Any] = [:],
                   completion: @escaping (Reply) -> Void = { _ in }) {
        if AppRole.isSettings {
            guard let data = try? JSONSerialization.data(withJSONObject: args) else {
                completion(.failure("usage", "操作参数无效。"))
                return
            }
            SettingsLink.shared.send("dispatchAction", String(decoding: data, as: UTF8.self),
                                     extras: ["action": id], timeout: 180) { response in
                let reply = response.flatMap {
                    (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any]
                }.flatMap(Reply.init(json:))
                completion(reply ?? .failure("timeout", "菜单栏 App 没有回应。"))
            }
            return
        }
        dispatch(id, args: args, source: .ui, completion: completion)
    }

    @MainActor
    static func perform(_ id: String, args: [String: Any], source: Source) async -> Reply {
        await withCheckedContinuation { continuation in
            dispatch(id, args: args, source: source) { continuation.resume(returning: $0) }
        }
    }

    static func dispatch(_ id: String, args: [String: Any], source: Source,
                         completion: @escaping (Reply) -> Void) {
        let client = HelperClient.shared
        let finish: (Reply) -> Void = { reply in
            // Logs contain only known action identifiers and stable codes.
            // Arguments, file paths, server names and error text stay out.
            if reply.code != "unknown_action" {
                auditLog.notice("AlwaysConnect: action=\(id, privacy: .public) source=\(source.rawValue, privacy: .public) result=\(reply.code ?? "ok", privacy: .public)")
            }
            if reply.ok {
                DispatchQueue.main.async { ControlServer.noteChange(source.rawValue) }
                let on = bool(args["on"]) == true
                let event: Observability.Event?
                switch id {
                case "drop-protection.set": event = on ? .dropProtectionEnabled : .dropProtectionDisabled
                case "egress.set": event = on ? .egressEnabled : .egressDisabled
                case "split.proxy.set": event = on ? .proxyEnabled : .proxyDisabled
                default: event = nil
                }
                if let event { Observability.record(event, source == .cli ? .cli : .panel) }
            }
            completion(reply)
        }
        switch id {
        case "connect":
            if !HelperInstaller.isAppBundlePresent {
                finish(.failure("failed", "AlwaysConnect 已被移动或改名，请退出后从新位置重新打开。"))
                return
            }
            if let name = args["server"] as? String {
                guard let target = serverTarget(name, source: source) else {
                    finish(.failure("usage", "找不到唯一匹配的服务器。"))
                    return
                }
                guard !client.switchIsOn || client.loginStopped else {
                    finish(.failure("busy", "已有连接。请用 server switch 切换服务器。"))
                    return
                }
                client.switchServer(to: target)
                notifyPreferencesChanged()
            }
            if source == .cli && client.switchIsOn && !client.loginStopped {
                finish(.success(["accepted": true]))
            } else {
                finish(client.connectWithStoredCredentials(manual: true)
                    ? .success(["accepted": true]) : .failure("failed", "请先在账号页填写服务器、账号和密码。"))
            }
        case "disconnect":
            Observability.record(.disconnected, source == .cli ? .cli : .panel)
            client.disconnectByUser()
            finish(.success(["accepted": true]))
        case "retry-login":
            client.retryLoginNow { ok in
                finish(ok ? .success(["accepted": true]) : .failure("failed", "没有可以重试的登录。"))
            }
        case "reconnect" where source == .ui:
            client.reconnect()
            finish(.success(["accepted": true]))
        case "login.answer" where source == .ui:
            // The gateway's extra question (§126). The code itself is never logged.
            guard let code = args["code"] as? String else {
                finish(.failure("usage", "请输入验证码。"))
                return
            }
            client.submitLoginChallenge(code) { sent in
                finish(sent ? .success(["accepted": true]) : .failure("failed", "验证码没有提交。"))
            }
        case "server.switch", "server.select":
            guard let name = args["name"] as? String, let target = serverTarget(name, source: source) else {
                finish(.failure("usage", "找不到唯一匹配的服务器。"))
                return
            }
            if id == "server.switch" {
                client.switchServer(to: target)
            } else {
                var profile = ProfileStore.loadProfile()
                profile.server = target
                guard ProfileStore.saveProfile(profile) else {
                    finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。"))
                    return
                }
                client.loginSettingsSaved()
            }
            notifyPreferencesChanged()
            finish(.success(["accepted": true]))
        case "server.sync":
            let force = source == .cli || bool(args["force"]) == true
            guard let report = ProfileStore.syncWithCisco(force: force) else {
                finish(.failure("failed", "读取 Cisco 配置失败。"))
                return
            }
            if report.changed { notifyPreferencesChanged() }
            var result: [String: Any] = ["added": report.added.count, "updated": report.updated.count,
                                         "detached": report.detached.count, "found": report.found]
            if source == .ui { result["report"] = encodedSetting(report) }
            finish(.success(result))
        case "split.direct.set", "split.proxy.set", "drop-protection.set":
            guard let on = bool(args["on"]) else {
                finish(.failure("usage", "请输入 on 或 off。"))
                return
            }
            if id == "drop-protection.set" {
                finish(setDropProtection(on))
            } else {
                setSplitSwitch(id, on: on, finish: finish)
            }
        case "egress.set":
            guard let on = bool(args["on"]) else {
                finish(.failure("usage", "请输入 on 或 off。"))
                return
            }
            let settings = ProfileStore.loadAppSettings()
            if source == .ui, let expected = args["expected"] as? String {
                let saved = settings.egressProtection ?? EgressProtection()
                guard (try? JSONDecoder().decode(EgressProtection.self, from: Data(expected.utf8))) == saved else {
                    finish(.failure("busy", "出口保护刚被改过，请重新切换。"))
                    return
                }
            }
            if on, !settings.isDropProtectionOn {
                finish(.failure("failed", "请先打开断线保护。"))
                return
            }
            guard let change = egressSwitch(on: on, settings: settings) else {
                finish(.failure("failed", "没有能打开的保护（要有网站和允许的国家）。"))
                return
            }
            if change.after == change.before {
                finish(.success(["on": change.after.isActive]))
                return
            }
            let paused = change.before.enabled ? change.before.groups.filter(\.enabled).map(\.id) : []
            client.saveEgress(change.after, replacing: change.before) { ok in
                if ok {
                    var latest = ProfileStore.loadAppSettings()
                    latest.egressPausedRules = change.after.isActive ? nil : paused
                    ProfileStore.saveAppSettings(latest)
                    notifyPreferencesChanged()
                }
                client.refreshEgress()
                finish(ok ? .success(["on": change.after.isActive])
                    : .failure("failed", egressSaveFailureMessage(retryHint: true)))
            }
        case "egress.recheck", "egress.rule.set":
            guard let rule = args["rule"] as? String, let group = egressGroup(rule) else {
                finish(.failure("usage", "找不到唯一匹配的出口保护规则。"))
                return
            }
            if id == "egress.recheck" {
                client.recheckEgressRule(group.id) {
                    finish($0 ? .success() : .failure("failed", "这次未完成重新检查。"))
                }
            } else {
                guard let on = bool(args["on"]) else {
                    finish(.failure("usage", "请输入 on 或 off。"))
                    return
                }
                setEgressRule(group.id, on: on, finish: finish)
            }
        case "egress.edit" where source == .ui:
            guard let config = (args["config"] as? String).flatMap({ decode(EgressConfigUpdate.self, $0) }) else {
                finish(.failure("usage", "出口保护参数无效。"))
                return
            }
            saveEgress(config.config, previous: config.previous, finish: finish)
        case "egress.approve" where source == .ui:
            guard let approval = (args["approval"] as? String).flatMap({ decode(EgressCountryApproval.self, $0) }) else {
                finish(.failure("usage", "出口确认参数无效。"))
                return
            }
            client.allowEgressCountry(approval) { ok in
                if ok { notifyPreferencesChanged() }
                finish(ok ? .success() : .failure("failed", "出口状态已变，请看最新状态。"))
            }
        case "drops.clear":
            client.clearDropHistory()
            finish(.success())
        case "drops.delete":
            guard let id = (args["id"] as? String).flatMap(UUID.init(uuidString:)) else {
                finish(.failure("usage", "掉线记录编号无效。"))
                return
            }
            client.deleteDrop(id)
            finish(.success())
        case "recover":
            guard !client.resettingNetwork else { finish(.failure("busy", "正在恢复网络。")); return }
            Observability.record(.restoreStarted, source == .cli ? .cli : .panel)
            client.prepareForNetworkReset()
            let cleanupOnly = args["cleanup_only"] as? Bool == true
            // UI panel "恢复网络" keeps unlimited time for human password entry;
            // CLI calls stay bounded (110 s default for manual `recover`, or
            // `run`'s remaining budget, §161).
            let cliTimeout = NetworkReset.cliTimeout(requested: args["timeout"] as? Int, isCLI: source == .cli)
            NetworkReset.run(cleanupOnly: cleanupOnly, timeout: cliTimeout) { outcome in
                switch outcome {
                case .restored(let text):
                    client.networkResetFinished(persistDisabled: true, confirmedCleared: true)
                    notifyPreferencesChanged()
                    if !cleanupOnly { Observability.record(.restoreComplete, source == .cli ? .cli : .panel) }
                    finish(.success(["message": text]))
                case .failed(let text, let executed):
                    if executed {
                        client.networkResetFinished(persistDisabled: true, confirmedCleared: false)
                        notifyPreferencesChanged()
                        Observability.record(.restoreFailed, source == .cli ? .cli : .panel)
                        finish(.failure("failed", source == .ui ? "没有完全恢复：\(text)" : "网络没有完全恢复。"))
                    } else {
                        client.networkResetCancelled()
                        Observability.record(.restoreCancelled, source == .cli ? .cli : .panel)
                        finish(.failure("failed", source == .ui ? "未能启动恢复网络：\(text)" : text))
                    }
                case .executedUnknown(let text, let observedRootScript):
                    client.finishNetworkResetAfterRefresh(persistDisabled: observedRootScript) {
                        notifyPreferencesChanged()
                        Observability.record(.restoreFailed, source == .cli ? .cli : .panel)
                        finish(.failure("failed", text))
                    }
                case .stillRunning(let text):
                    // Keep resettingNetwork == true until the root script actually exits (§161).
                    finish(.failure("busy", text))
                    NetworkReset.watchUntilRootScriptExits {
                        client.finishNetworkResetAfterRefresh(persistDisabled: true) {
                            notifyPreferencesChanged()
                            Observability.record(.restoreFailed, source == .cli ? .cli : .panel)
                        }
                    }
                case .cancelled:
                    client.networkResetCancelled()
                    Observability.record(.restoreCancelled, source == .cli ? .cli : .panel)
                    finish(.failure("needs_human", "需要在系统对话框输入电脑密码。"))
                }
            }
        case "recover.force" where source == .ui:
            guard !client.resettingNetwork else { finish(.failure("busy", "正在恢复网络。")); return }
            Observability.record(.restoreStarted, .panel)
            client.prepareForForcedRestore()
            HelperInstaller.forceRecover { outcome in
                switch outcome {
                case .restored(let text):
                    Observability.record(.restoreComplete, .panel)
                    client.forcedRestoreDone(confirmedCleared: true)
                    finish(.success(["message": text]))
                case .cancelled:
                    Observability.record(.restoreCancelled, .panel)
                    client.forcedRestoreAbandoned()
                    finish(.failure("needs_human", "已取消：需要输入电脑密码才能强制恢复"))
                case .failed(let text, let executed):
                    if executed {
                        Observability.record(.restoreFailed, .panel)
                        client.forcedRestoreDone(confirmedCleared: false)
                        finish(.failure("failed", "强制恢复未完成：\(text)"))
                    } else {
                        Observability.record(.restoreCancelled, .panel)
                        client.forcedRestoreAbandoned()
                        finish(.failure("failed", "未能启动强制恢复：\(text)"))
                    }
                case .executedUnknown(let text, _):
                    client.finishNetworkResetAfterRefresh(persistDisabled: true) {
                        Observability.record(.restoreFailed, .panel)
                        finish(.failure("failed", text))
                    }
                case .stillRunning(let text):
                    finish(.failure("busy", text))
                    NetworkReset.watchUntilRootScriptExits {
                        client.finishNetworkResetAfterRefresh(persistDisabled: true) {
                            Observability.record(.restoreFailed, .panel)
                        }
                    }
                }
            }
        case "geo.update":
            let updater = GeoUpdater.shared
            guard !updater.checking else { finish(.failure("busy", "正在更新网站清单。")); return }
            let before = updater.version
            updater.check { error in
                notifyPreferencesChanged()
                if let error {
                    finish(.failure("failed", error))
                } else {
                    finish(.success(["changed": before != updater.version]))
                }
            }
        case "helper.install":
            guard !client.helperUpdatePending else { finish(.failure("busy", "正在更新后台服务。")); return }
            client.installHelper { result in
                switch result {
                case .success: finish(.success())
                case .failure(HelperInstaller.InstallError.cancelled):
                    finish(.failure("needs_human", "需要在系统对话框输入电脑密码。"))
                case .failure(let error):
                    finish(.failure("failed", source == .ui ? HelperInstaller.failureText(error) : "安装后台服务失败。"))
                }
            }
        case "app.update.check":
            let updates = UpdateChecker.shared
            guard !updates.checking, !updates.installing else {
                finish(.failure("busy", "正在检查或安装更新。"))
                return
            }
            updates.check { outcome in
                notifyPreferencesChanged()
                switch outcome {
                case .newer(let update):
                    var payload: [String: Any] = [
                        "version": update.version,
                        "tag": update.tag,
                        "url": update.url.absoluteString,
                        "prerelease": update.prerelease,
                        "version_count": update.versionCount,
                        "truncated": update.truncated,
                        "panel_items": update.panelItems,
                        "panel_more": update.panelMore,
                        "groups": update.groups.map { group in
                            ["version": group.version, "items": group.items, "total": group.total]
                        },
                        "older_versions": update.olderVersions,
                    ]
                    if let fromVersion = update.fromVersion {
                        payload["from_version"] = fromVersion
                    }
                    finish(.success(payload))
                case .skipped(let version):
                    finish(.success(["message": "最新的是 \(version)，你之前选了跳过它"]))
                case .current: finish(.success(["message": "已是最新版本"]))
                case .unreadable: finish(.failure("failed", "暂时无法读取发布页，过一会儿再试。"))
                case .failed: finish(.failure("failed", "连不上 GitHub，请检查网络后再试。"))
                }
            }
        case "app.update.skip", "app.update.install":
            let updates = UpdateChecker.shared
            updates.reload()
            guard !updates.installing else { finish(.failure("busy", "正在安装更新。")); return }
            guard let update = updates.available else { finish(.failure("failed", "当前没有可用更新。")); return }
            if id == "app.update.skip" {
                updates.skip(update)
                notifyPreferencesChanged()
                finish(.success(["version": update.version]))
            } else {
                updates.install(update)
                if updates.installing { Observability.record(.disconnected, .upgrade) }
                finish(updates.installing ? .success(["accepted": true])
                    : .failure("failed", updates.installError ?? "更新没有开始。"))
            }
        case "app.quit":
            finish(.success(["accepted": true]))
            if source == .ui { AppQuit.request() }
        case "config.set":
            guard let key = args["key"] as? String, let value = args["value"] as? String else {
                finish(.failure("usage", "请填写设置键和值。"))
                return
            }
            setConfig(key, value: value, source: source, finish: finish)
        case "config.import":
            guard let path = args["path"] as? String else {
                finish(.failure("usage", "请填写配置文件路径。"))
                return
            }
            importConfig(path, snapshot: bool(args["snapshot"]) == true,
                         replaceDNS: bool(args["replace_dns"]) == true, finish: finish)
        default:
            finish(.failure("unknown_action", "没有这个操作。"))
        }
    }

    static func bool(_ value: Any?) -> Bool? {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
        return number.boolValue
    }

    static func uiEgress(_ change: EgressRuleChange, completion: @escaping (Reply) -> Void) {
        let update = EgressConfigUpdate(config: change.after, previous: change.before)
        guard let json = encodedSetting(update) else {
            completion(.failure("usage", "出口保护参数无效。"))
            return
        }
        ui("egress.edit", ["config": json], completion: completion)
    }

    static func uiEgressRecheck(_ id: UInt32, completion: @escaping (Reply) -> Void) {
        ui("egress.recheck", ["rule": String(id)], completion: completion)
    }

    private static func serverTarget(_ name: String, source: Source) -> String? {
        let profile = ProfileStore.loadProfile()
        if source == .ui, let entry = profile.servers.first(where: { $0.target == name }) { return entry.target }
        if let id = UUID(uuidString: name), let entry = profile.servers.first(where: { $0.id == id }) {
            return entry.target
        }
        let matching = profile.servers.filter { $0.name == name }
        if matching.count == 1 { return matching[0].target }
        guard matching.isEmpty, source == .cli, name.hasPrefix("VPN-"),
              let number = Int(name.dropFirst(4)), number > 0, number <= profile.servers.count else { return nil }
        return profile.servers[number - 1].target
    }

    private static func egressGroup(_ name: String) -> EgressProtection.Group? {
        let groups = ProfileStore.loadAppSettings().egressProtection?.groups ?? []
        if let id = UInt32(name), let exact = groups.first(where: { $0.id == id }) { return exact }
        let matches = groups.filter { $0.name == name }
        return matches.count == 1 ? matches.first : nil
    }

    static func egressSwitch(on: Bool, settings: AppSettings) -> EgressRuleChange? {
        let config = settings.egressProtection ?? EgressProtection()
        let wanted = Set(settings.egressPausedRules ?? [])
        let change = EgressRuleChange(config: config) { result in
            for index in result.groups.indices {
                let group = result.groups[index]
                let ready = !group.sites.isEmpty && !group.expect.isEmpty
                result.groups[index].enabled = on && ready && (wanted.isEmpty || wanted.contains(group.id))
            }
        }
        guard (!on || change.after.isActive), change.after.permitsActivation(comparedTo: config) else { return nil }
        return change
    }

    private static func setEgressRule(_ id: UInt32, on: Bool, finish: @escaping (Reply) -> Void) {
        let client = HelperClient.shared
        let stored = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
        var config = stored.rulesForEditing
        guard let index = config.groups.firstIndex(where: { $0.id == id }) else {
            finish(.failure("usage", "找不到这条出口保护规则。"))
            return
        }
        config.groups[index].enabled = on
        config.updateEnabledFromRules()
        if config == stored { finish(.success(["on": on])); return }
        client.saveEgress(config, replacing: stored) { ok in
            if ok { notifyPreferencesChanged() }
            finish(ok ? .success(["on": on]) : .failure("failed", egressSaveFailureMessage()))
        }
    }

    private static func setDropProtection(_ on: Bool) -> Reply {
        var settings = ProfileStore.loadAppSettings()
        let egressDisabled = !on && settings.egressProtection?.enabled == true
        settings.dropProtection = on
        if !on { settings.egressProtection?.enabled = false }
        guard ProfileStore.saveAppSettings(settings, updatingEgress: !on) else {
            return .failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。")
        }
        HelperClient.shared.dropProtectionChanged()
        notifyPreferencesChanged()
        return .success(["on": on, "egress_disabled": egressDisabled])
    }

    private static func setSplitSwitch(_ id: String, on: Bool, finish: @escaping (Reply) -> Void) {
        var settings = ProfileStore.loadAppSettings()
        if id == "split.direct.set" {
            settings.directPaused = on ? nil : true
        } else {
            settings.proxiesPaused = on ? nil : true
        }
        guard ProfileStore.saveAppSettings(settings) else {
            finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。"))
            return
        }
        applySplitSettings()
        if id == "split.proxy.set", on {
            ProxyHealth.shared.check(settings.activeProxyRoutes, force: true)
        }
        notifyPreferencesChanged()
        finish(.success(["on": on]))
    }

    static func applySplitSettings() {
        DirectList.pushNetworks()
        HelperClient.shared.pushDirectDomains()
    }
}

/// Push the shared allowlist used by split settings and configuration sharing.
enum DirectList {
    static func pushNetworks() {
        HelperClient.shared.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
    }
}

extension ControlResult {
    var result: [String: Any] {
        if case .success(let object) = self { return object }
        return [:]
    }

    var code: String? {
        if case .failure(let code, _) = self { return code }
        return nil
    }

    var message: String? {
        if case .failure(_, let message) = self { return message }
        return nil
    }

    var ok: Bool { code == nil }

    static func success() -> Self { .success([:]) }

    static func failure(_ code: String, _ message: String) -> Self {
        .failure(code: code, message: message)
    }

    init?(json: [String: Any]) {
        if json["ok"] as? Bool == true, let result = json["result"] as? [String: Any] {
            self = .success(result)
        } else if let error = json["error"] as? [String: String],
                  let code = error["code"], let message = error["message"] {
            self = .failure(code, message)
        } else {
            return nil
        }
    }
}
