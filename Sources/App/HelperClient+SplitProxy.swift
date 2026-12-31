import Foundation

extension HelperClient {
    // MARK: - Proxies with Cisco off (DESIGN.md §69.20)

    func syncProxyOnly() {
        // While attached to a live outdated Helper (e.g. v0.7.33 during upgrade),
        // avoid pushing legacy-stripped rules that would overwrite its active tunneldns policy (R2-10C).
        if HelperInstaller.installedHelperOutdated && state != .disconnected { return }
        pushDirectDomains()
    }

    /// Refresh `pfConfirmed` (and `oldStateNotice`) when the network is held even
    /// while the menu-bar panel is closed, so tooltip, Settings, and CLI stay in sync (R2-7A).
    func refreshPfConfirmed() {
        guard !AppRole.isSettings, helperAvailable, HelperInstaller.installedHelperMatchesBundle else { return }
        egressRPC({ $0.getSplitStatus(withReply: $1) }) { [weak self] (text: String?) in
            guard let self, let text else { return }
            struct PfCheck: Decodable {
                var pfConfirmed: Bool?
                var oldStateNotice: String?
                var preProtectionFlows: PreProtectionFlows?
            }
            guard let decoded = try? JSONDecoder().decode(PfCheck.self, from: Data(text.utf8)) else { return }
            if self.oldStateNotice != decoded.oldStateNotice { self.oldStateNotice = decoded.oldStateNotice }
            if let pre = decoded.preProtectionFlows, self.preProtectionFlows != pre {
                self.preProtectionFlows = pre
            }
            self.syncPreProtectionNotice()
            let confirmed = decoded.pfConfirmed ?? true
            if self.pfConfirmed != confirmed { self.pfConfirmed = confirmed }
        }
    }

    /// On-demand check of pre-protection user-space Skywalk connections (§163),
    /// called when the panel opens (and while visible only if residuals exist),
    /// when blocking/VPN starts, or when CLI `status --json` asks. Never polled
    /// in the background while the panel is closed.
    func refreshPreProtectionFlows(notifyIfNeeded: Bool = false, completion: (() -> Void)? = nil) {
        guard !AppRole.isSettings, helperAvailable, HelperInstaller.installedHelperMatchesBundle else {
            completion?()
            return
        }
        fetchObservability("pre-protection-flows") { [weak self] text in
            defer { completion?() }
            guard let self, let text else { return }
            guard let decoded = try? JSONDecoder().decode(PreProtectionFlows.self, from: Data(text.utf8)) else { return }
            if self.preProtectionFlows != decoded { self.preProtectionFlows = decoded }
            self.syncPreProtectionNotice()
            if notifyIfNeeded,
               decoded.status == "detected",
               decoded.userFlowCount > 0,
               let notice = self.activePreProtectionNotice, !notice.isEmpty,
               ProfileStore.consumePreProtectionNotification(bootSession: decoded.bootSession ?? "") {
                Notifier.shared.notifyPreProtectionFlows(notice)
            }
        }
    }

    func stopProxyOnly() {
        guard !AppRole.isSettings else { return }
        proxyOnlyStartup.cancel()
        proxyOnlyStatusVersion &+= 1
        let version = proxyOnlyStatusVersion
        guard HelperInstaller.installedHelperMatchesBundle else {
            proxyOnlyRunning = false
            let settings = ProfileStore.loadAppSettings()
            proxyOnlyError = settings.activeProxyRoutes.isEmpty ? nil : "要先更新后台服务"
            updateEgressMonitoring()
            return
        }
        egressRPC({ proxy, done in proxy.setProxyOnly(false) { running, _ in done(running) } }) { [weak self] (running: Bool?) in
            guard let self, let running, self.proxyOnlyStatusVersion == version else { return }
            self.setProxyStartupResult(running, reason: "")
        }
    }

    private func startProxyOnly(rules: String, egress: EgressProtection?, completion: ((Bool?) -> Void)?) {
        proxyOnlyStatusVersion &+= 1
        proxyOnlyStartup.start(open: { [weak self] ready in
            guard let self, self.proxyOnlyWanted, HelperInstaller.installedHelperMatchesBundle else { return }
            let lossCount = self.serviceMark.losses
            self.ensureConnection { proxy in
                let setEgress: ((@escaping (Bool) -> Void) -> Void)? = egress.map { config in
                    { done in
                        guard let text = config.backgroundServiceJSON, text.utf8.count <= 524_288 else { done(false); return }
                        proxy.setEgressProtection(text) { accepted in DispatchQueue.main.async { done(accepted) } }
                    }
                }
                ready(ProxyOnlyStartup.Service(isCurrent: { [weak self] in
                    guard let self else { return false }
                    return self.serviceMark.losses == lossCount && self.proxyOnlyWanted
                }, rules: { done in
                    proxy.setDirectRuleText(rules) { accepted in DispatchQueue.main.async { done(accepted) } }
                }, egress: setEgress, activate: { done in
                    proxy.setProxyOnly(true) { running, reason in DispatchQueue.main.async { done(running, reason) } }
                }))
            }
        }, rulesReply: completion, result: { [weak self] running, reason in
            guard let self, self.proxyOnlyWanted else { return }
            if running { self.markHelperReachable() }
            self.setProxyStartupResult(running, reason: reason)
        })
    }

    private func setProxyStartupResult(_ running: Bool, reason: String) {
        proxyOnlyRunning = running
        proxyOnlyError = !running && !reason.isEmpty ? reason : nil
        updateEgressMonitoring()
    }

    /// Managed proxy pre-save / settings check (spec/sing-box-proxy.md §3):
    /// asks a matching background service to start an async probe and polls
    /// its ticket until done. Every XPC call carries a 3-second timeout and
    /// is sent only when `installedHelperMatchesBundle` holds.
    func probeManagedProxy(serverLine: String, rules: String, completion: @escaping (ProxyCheck) -> Void) {
        guard HelperInstaller.installedHelperMatchesBundle else {
            DispatchQueue.main.async {
                completion(ProxyCheck(level: .fail, text: "需要先安装或更新后台服务才能检测这类代理", at: Date()))
            }
            return
        }
        ask({ proxy, done in proxy.startProxyProbe(serverLine, rules: rules) { done(($0, $1)) } }) { (started: (UInt64, String)?) in
            guard let (ticket, errorText) = started else {
                completion(ProxyCheck(level: .fail, text: "后台服务没有回应，请检查后台服务状态", at: Date()))
                return
            }
            guard ticket != 0 else {
                completion(ProxyCheck(level: .fail, text: errorText.isEmpty ? "无法启动检测" : errorText, at: Date()))
                return
            }
            self.pollProxyProbe(ticket: ticket, deadline: Date().addingTimeInterval(18), finish: completion)
        }
    }

    private func pollProxyProbe(ticket: UInt64, deadline: Date, finish: @escaping (ProxyCheck) -> Void) {
        guard Date() < deadline else {
            finish(ProxyCheck(level: .fail, text: "代理检测超时", at: Date()))
            return
        }
        ask({ proxy, done in proxy.getProxyProbeResult(ticket) { done(($0, $1)) } }) { (answer: (Bool, String)?) in
            guard let (ready, json) = answer else {
                finish(ProxyCheck(level: .fail, text: "后台服务没有回应", at: Date()))
                return
            }
            if ready { finish(ProxyCheck.decode(json: json)); return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                self.pollProxyProbe(ticket: ticket, deadline: deadline, finish: finish)
            }
        }
    }

    // MARK: - Split status and routing

    struct RoutingChange: Decodable, Equatable {
        let at: UInt64
        let reasons: [String]
        let dnsFlushed: Bool
        let connectionsChecked: Bool
        let cut: Int
        let failed: Int
        let udpNotified: Int
        let programs: [String]
        let failedPrograms: [String]

        var isWarning: Bool { failed > 0 || !dnsFlushed || !connectionsChecked }

        var notice: String? {
            let age = Date().timeIntervalSince1970 - Double(at)
            guard (0..<60).contains(age) else { return nil }
            if !dnsFlushed { return "DNS 缓存刷新未确认，部分网站可能仍走旧线路" }
            if !connectionsChecked { return "未能核对旧连接，部分程序可能仍走旧线路" }
            if failed > 0 {
                let names = failedPrograms.isEmpty ? "相关程序" : failedPrograms.joined(separator: "、")
                return "有 \(failed) 条旧连接未断开，可重启\(names)"
            }
            if cut == 0 && udpNotified > 0 { return "已通知 \(udpNotified) 条 UDP 连接切换线路" }
            guard cut > 0 else { return nil }
            let names = programs.isEmpty ? "" : "（\(programs.joined(separator: "、"))）"
            return "已断开 \(cut) 条旧连接\(names)，程序可重连"
        }
    }

    private struct DNSHealth: Decodable {
        let route: String
        let proxyKey: String?
        let allFailing: Bool

        static func notice(_ rows: [Self]) -> String? {
            let failed = rows.filter(\.allFailing)
            guard let first = failed.first else { return nil }
            let name: String
            if first.route == "tunnel" {
                name = "Cisco"
            } else if first.route.hasPrefix("proxy:") {
                let proxy = ProfileStore.loadAppSettings().activeProxyRoutes.first {
                    $0.healthKey.uuidString.replacingOccurrences(of: "-", with: "").lowercased() == first.proxyKey
                }
                name = proxy.flatMap { $0.name.isEmpty ? nil : "分流代理「\($0.name)」" } ?? "分流代理"
            } else if first.route.hasPrefix("egress:"), let id = UInt32(first.route.dropFirst("egress:".count)) {
                let rule = ProfileStore.loadAppSettings().egressProtection?.groups.first { $0.id == id }
                name = rule.flatMap { $0.name.isEmpty ? nil : "出口保护「\($0.name)」" } ?? "出口保护"
            } else {
                return nil
            }
            let others = failed.count > 1 ? "等 \(failed.count) 条线路" : ""
            return "自定义 DNS 连不上（\(name)\(others)），这些网站可能打不开"
        }
    }

    /// A one-shot read on the menu-bar App's connection for diagnostics export.
    func fetchSplitStatusForDiagnostics(_ completion: @escaping (String?) -> Void) {
        if AppRole.isSettings { SettingsLink.shared.send("diagnosticsSplitStatus", done: completion); return }
        guard HelperInstaller.installedHelperMatchesBundle else { completion(nil); return }
        ask({ $0.getSplitStatus(withReply: $1) }, completion: completion)
    }

    var canReadSplitActivity: Bool {
        state == .connected || proxyOnlyRunning || (state == .disconnected && proxyOnlyWanted)
    }

    /// `then` runs on main once the answer is in (or did not come in 3 s):
    /// the panel's speed card reads right after it, with fresh proxied
    /// totals (§69.18).
    func refreshSplitActivity(then done: (() -> Void)? = nil) {
        guard canReadSplitActivity || (done != nil && helperAvailable && HelperInstaller.installedHelperMatchesBundle) else {
            routingChange = nil
            splitActivity = nil; proxyBytes = nil; splitWarning = nil; dnsNotice = nil; done?(); return
        }
        // A visible panel already reads this status for its speed card.
        // Settings has no completion to wait for and can reuse that read.
        if done == nil && Date().timeIntervalSince(lastSplitRead) < 1.5 { return }
        lastSplitRead = Date()
        // An older background service does not know this method, and a
        // call to an unknown method drops the whole XPC connection: polled
        // every 3 s, the panel flickered between 后台服务未运行 and 有新版本
        // (2026-11-05). Ask only a service built from this App.
        guard !HelperInstaller.installedHelperOutdated else {
            routingChange = nil
            splitActivity = nil; proxyBytes = nil; splitWarning = nil; dnsNotice = nil; done?(); return
        }
        let sessionStarted = connectedSince
        let standaloneVersion = proxyOnlyStatusVersion
        guard HelperInstaller.installedHelperMatchesBundle else {
            ask({ proxy, reply in proxy.getSplitActivity { reply(($0, $1, $2)) } }) { (activity: ([String], Int, Bool)?) in
                defer { done?() }
                guard self.connectedSince == sessionStarted, activity == nil || self.state == .connected else { return }
                self.splitWarning = nil
                self.dnsNotice = nil
                self.routingChange = nil
                if let (entries, addresses, running) = activity { self.splitActivity = running ? (entries, addresses) : nil }
            }
            return
        }
        ask({ $0.getSplitStatus(withReply: $1) }) { (text: String?) in
            defer { done?() }
            guard self.connectedSince == sessionStarted else { return }
            guard let text else {
                self.splitWarning = nil
                self.dnsNotice = nil
                self.routingChange = nil
                return
            }
            struct Status: Decodable {
                var splitHits: [String]?; var splitAddresses: Int?
                var splitRunning: Bool?; var splitWarning: String?; var pfError: String?; var dnsNotice: String?
                var oldStateNotice: String?
                var pfConfirmed: Bool?
                var preProtectionFlows: PreProtectionFlows?
                var dnsHealth: [DNSHealth]?
                struct Reroute: Decodable { let last: RoutingChange? }
                var reroute: Reroute?
                var proxyHealth: [ProxyTraffic]?
                struct Bytes: Codable { var direct: [UInt64]; var vpn: [UInt64]; var local: [UInt64] }
                var proxyBytes: Bytes?
                var proxyOnly: Bool?
                var proxyOnlyPaused: String?
            }
            let status = try? JSONDecoder().decode(Status.self, from: Data(text.utf8))
            if self.oldStateNotice != status?.oldStateNotice { self.oldStateNotice = status?.oldStateNotice }
            if let pre = status?.preProtectionFlows, self.preProtectionFlows != pre {
                self.preProtectionFlows = pre
            }
            self.syncPreProtectionNotice()
            let confirmed = status?.pfConfirmed ?? true
            if self.pfConfirmed != confirmed { self.pfConfirmed = confirmed }
            let change = status?.reroute?.last
            let visibleChange = change?.notice == nil ? nil : change
            if self.routingChange != visibleChange { self.routingChange = visibleChange }
            guard self.canReadSplitActivity else {
                self.splitActivity = nil
                self.proxyBytes = nil
                self.splitWarning = nil
                self.dnsNotice = nil
                return
            }
            if let rows = status?.proxyHealth, !rows.isEmpty {
                ProxyHealth.shared.merge(rows, routes: ProfileStore.loadAppSettings().activeProxyRoutes)
            }
            if let status, status.splitRunning == true, let hits = status.splitHits, let addresses = status.splitAddresses {
                self.splitActivity = (hits, addresses)
            } else {
                self.splitActivity = nil
            }
            if let running = status?.proxyOnly, self.state == .disconnected,
               self.proxyOnlyWanted, self.proxyOnlyStatusVersion == standaloneVersion {
                if running {
                    // A successful observation supersedes any earlier startup reply.
                    self.proxyOnlyStatusVersion &+= 1
                    self.proxyOnlyError = nil
                } else if let paused = status?.proxyOnlyPaused, !paused.isEmpty {
                    self.proxyOnlyError = paused
                }
                if self.proxyOnlyRunning != running {
                    self.proxyOnlyRunning = running
                    self.updateEgressMonitoring()
                }
            }
            self.proxyBytes = status?.proxyBytes.flatMap { bytes in
                let reading: [String: Any] = ["at": Date().timeIntervalSince1970,
                                              "direct": bytes.direct, "vpn": bytes.vpn, "local": bytes.local]
                return (try? JSONSerialization.data(withJSONObject: reading)).map { String(decoding: $0, as: UTF8.self) }
            }
            let isCurrentMode = status?.proxyOnly == true
                ? self.state == .disconnected && self.proxyOnlyWanted && self.proxyOnlyRunning
                : self.state == .connected
            let dnsNotice = isCurrentMode ? (status?.dnsNotice ?? DNSHealth.notice(status?.dnsHealth ?? [])) : nil
            if self.dnsNotice != dnsNotice { self.dnsNotice = dnsNotice }
            self.splitWarning = status?.splitWarning
            if let status { self.pfWarning = status.pfError }
        }
    }

    /// The domain split's list (DESIGN.md §26.5), sent before every
    /// connection and on every change. Completion: true = taken, nil =
    /// no reply in 3 s (an older background service).
    func pushDirectDomains(completion: ((Bool?) -> Void)? = nil) {
        if AppRole.isSettings {
            SettingsLink.shared.send("pushDirectDomains") { result in completion?(result.map { $0 == "1" }) }
            return
        }
        let settings = ProfileStore.loadAppSettings()
        ProxyHealth.shared.configure(settings.activeProxyRoutes)
        let text = settings.directRuleText
        // A background service built before §66.30 only knows the list form.
        let legacy = HelperInstaller.installedHelperOutdated
        if !legacy && proxyOnlyWanted {
            let egress = settings.isDropProtectionOn && settings.egressProtection?.isActive == true
                ? settings.egressProtection : nil
            startProxyOnly(rules: text, egress: egress, completion: completion)
            return
        }
        defer { stopProxyOnly() }
        ask({ proxy, reply in
            if legacy {
                // Older services cannot apply the company DNS rules. Keep
                // their tunnel DNS until the matching service takes over.
                let lines = text.split(separator: "\n").filter { !$0.hasPrefix("tunneldns:") }
                proxy.setDirectDomains(lines.map(String.init), withReply: reply)
            } else {
                proxy.setDirectRuleText(text, withReply: reply)
            }
        }) { completion?($0) }
    }

    func watchLocalNetwork() {
        pathMonitor.pathUpdateHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self else { return }
                ProxyHealth.shared.invalidate()
                self.protectedLoginPathChanged()
                self.reachability.networkChanged()
                self.onDemandPathReady = true
                self.scheduleOnDemandEvaluation()
                if let (ssid, done) = self.pendingOnDemandFacts {
                    self.pendingOnDemandFacts = nil
                    done(self.networkFacts.collect(path: self.pathMonitor.currentPath, needsSSID: ssid))
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                guard let self else { return }
                if self.state == .disconnected && self.proxyOnlyWanted {
                    self.refreshSplitActivity()
                }
                let now = LocalNetwork.current()
                guard now != self.lastLocalNetworks else { return }
                self.lastLocalNetworks = now
                guard self.switchIsOn || self.networkHeld else { return }
                self.updateAllowNetworks(ProfileStore.loadAppSettings().effectiveAllowNetworks) { _ in }
            }
        }
        pathMonitor.start(queue: DispatchQueue(label: "com.alwaysconnect.app.path"))
    }

    /// Push the pf allowlist to the Helper (DESIGN.md §十九).
    /// Completion: true = applied, false = no engine running,
    /// nil = Helper did not reply in 3s (version too old).
    func updateAllowNetworks(_ networks: [String], completion: @escaping (Bool?) -> Void) {
        if AppRole.isSettings {
            SettingsLink.shared.send("updateAllowNetworks", networks.joined(separator: "\n")) { result in
                completion(result.map { $0 == "1" })
            }
            return
        }
        ask({ $0.updateAllowNetworks(networks, withReply: $1) }, completion: completion)
    }

    // MARK: - Exit protection

    /// Why exit protection that is switched on enforces nothing right now, for
    /// the panel and Settings alike (§94.4); nil while it does. `warning`: it
    /// should be running, unlike during a drop, when everything is held.
    var egressInactive: (text: String, warning: Bool)? {
        if egressActiveNow { return nil }
        if state != .disconnected { return ("掉线中，断线保护在拦截", false) }
        return ("未生效：" + (proxyOnlyStartupWarning ?? "后台服务没有在执行"), true)
    }

    private func sendEgressDetailed(_ config: EgressProtection, completion: @escaping (Bool?) -> Void) {
        guard let json = config.backgroundServiceJSON, json.utf8.count <= 524_288 else {
            completion(false)
            return
        }
        egressRPC({ $0.setEgressProtection(json, withReply: $1) }, completion: completion)
    }

    func sendEgress(_ config: EgressProtection, completion: @escaping (Bool) -> Void) {
        sendEgressDetailed(config) { completion($0 == true) }
    }

    /// New site lists are in place (GeoUpdater, §66.30): the split list
    /// and exit protection are expanded again and sent, when they name one.
    func siteListsChanged() {
        if AppRole.isSettings {
            SettingsLink.shared.send("siteListsChanged") { _ in }
            return
        }
        let settings = ProfileStore.loadAppSettings()
        let usesLists = { (lines: [String]) in lines.contains { $0.lowercased().hasPrefix("geosite:") } }
        let direct = DirectSites.sites(settings).flatMap(\.domains) + (settings.directExceptions ?? [])
        let proxies = settings.activeProxyRoutes.flatMap { $0.sites + ($0.exceptions ?? []) }
        if usesLists(direct) || usesLists(proxies) {
            pushDirectDomains()
        }
        if let egress = settings.egressProtection, egress.isActive,
           settings.isDropProtectionOn || state == .disconnected,
           usesLists(egress.groups.filter(\.enabled).flatMap { $0.sites + ($0.exceptions ?? []) }) {
            sendEgress(egress) { _ in }
        }
    }

    func saveEgress(_ config: EgressProtection, replacing previous: EgressProtection? = nil,
                    completion: @escaping (Bool) -> Void) {
        if AppRole.isSettings {
            let update = EgressConfigUpdate(config: config, previous: previous)
            guard let data = try? JSONEncoder().encode(update) else { completion(false); return }
            SettingsLink.shared.send("saveEgress", String(decoding: data, as: UTF8.self)) {
                completion($0 == "1")
            }
            return
        }
        applyEgress(config, replacing: previous, completion: completion)
    }

    /// A rollback snapshot can predate the first exit-protection rule.
    func restoreEgress(_ desired: EgressProtection?, replacing previous: EgressProtection,
                       completion: @escaping (Bool) -> Void) {
        guard !AppRole.isSettings else { completion(false); return }
        applyEgress(desired, replacing: previous, completion: completion)
    }

    private func applyEgress(_ desired: EgressProtection?, replacing previous: EgressProtection?,
                             completion: @escaping (Bool) -> Void) {
        let config = desired ?? EgressProtection()
        let settings = ProfileStore.loadAppSettings()
        let stored = settings.egressProtection ?? EgressProtection()
        let allowed = !config.enabled || settings.isDropProtectionOn
        guard !egressSavePending, previous == nil || previous == stored,
              config.permitsActivation(comparedTo: stored), allowed else { completion(false); return }
        // Cancel any in-flight proxy-only startup so its captured old egress config
        // cannot overwrite this update after `sendEgress` succeeds (R2-8C).
        let startup = proxyOnlyStartup.running
        proxyOnlyStartup.cancel()
        egressSavePending = true
        sendEgressDetailed(config) { answer in
            self.egressSavePending = false
            let ok = answer == true
            if ok {
                var latest = ProfileStore.loadAppSettings()
                let stillAllowed = !config.enabled || latest.isDropProtectionOn
                if !stillAllowed {
                    let fallback = latest.egressProtection ?? EgressProtection()
                    self.sendEgress(fallback) { _ in }
                    if startup && self.state == .disconnected { self.syncProxyOnly() }
                    completion(false)
                    return
                }
                latest.egressProtection = desired
                ProfileStore.saveAppSettings(latest, updatingEgress: true)
                if self.state == .disconnected { self.syncProxyOnly() }
                self.updateEgressMonitoring()
            } else if answer == nil && !HelperInstaller.installedHelperOutdated {
                // 3 s XPC timeout on a matching Helper: the Helper may still apply `config`
                // asynchronously after the timeout. Re-push the persisted `stored` config so
                // Helper and UI stay aligned (DESIGN §155).
                let current = ProfileStore.loadAppSettings().egressProtection ?? stored
                self.sendEgress(current) { _ in }
            }
            // The proxies-only start cancelled above has to run again (§175.4).
            if !ok && startup && self.state == .disconnected { self.syncProxyOnly() }
            completion(ok)
        }
    }

    func fetchEgressJSON(_ completion: @escaping (String?) -> Void) {
        if AppRole.isSettings { SettingsLink.shared.send("egressStatus", done: completion); return }
        egressRPC({ $0.getEgressStatus(withReply: $1) }, completion: completion)
    }

    func connectForEgressSetup() {
        if AppRole.isSettings { SettingsLink.shared.send("connect"); return }
        _ = connectWithStoredCredentials(manual: true)
    }

    func allowEgressCountry(_ approval: EgressCountryApproval, completion: @escaping (Bool) -> Void) {
        if AppRole.isSettings {
            guard let json = try? JSONEncoder().encode(approval) else { completion(false); return }
            SettingsLink.shared.send("allowEgressCountry", String(decoding: json, as: UTF8.self)) { completion($0 == "1") }
            return
        }
        fetchEgressJSON { json in
            guard let json,
                  let status = try? JSONDecoder().decode(EgressProtection.Status.self, from: Data(json.utf8)),
                  self.egressActiveNow, !self.egressSavePending,
                  let evidence = try? JSONEncoder().encode(approval.observation) else { completion(false); return }
            let stored = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
            guard status.permits(approval, in: stored) else { completion(false); return }
            let session = self.egressSession
            self.egressSavePending = true
            self.egressRPC({ proxy, done in
                proxy.allowEgressCountry(approval.country, group: approval.group, started: approval.started,
                                         evidence: String(decoding: evidence, as: UTF8.self)) { ok, countries in
                    done(ok ? countries : [])
                }
            }) { (countries: [String]?) in
                self.egressSavePending = false
                var latest = ProfileStore.loadAppSettings()
                guard (latest.isDropProtectionOn || self.proxyOnlyRunning), let config = latest.egressProtection,
                      let updated = approval.applying(countries, then: stored, now: config,
                          sameSession: self.egressSession == session) else { completion(false); return }
                latest.egressProtection = updated
                ProfileStore.saveAppSettings(latest, updatingEgress: true)
                self.refreshEgress()
                completion(true)
            }
        }
    }

    func recheckEgressRule(_ id: UInt32, completion: @escaping (Bool) -> Void) {
        if AppRole.isSettings {
            SettingsLink.shared.send("recheckEgressRule", String(id)) { completion($0 == "1") }
            return
        }
        guard egressActiveNow else { completion(false); return }
        egressRPC({ $0.recheckEgressFailures(id, withReply: $1) }) { didCheck in
            self.refreshEgress()
            completion(didCheck == true)
        }
    }

    func disableEgressGroup(_ id: UInt32, completion: @escaping (Bool) -> Void) {
        let stored = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
        var config = stored.rulesForEditing
        guard config.disableGroup(id) else {
            completion(false)
            return
        }
        config.updateEnabledFromRules()
        saveEgress(config, replacing: stored, completion: completion)
    }

    func updateEgressMonitoring() {
        guard !AppRole.isSettings else { return }
        let settings = ProfileStore.loadAppSettings()
        let groups = settings.egressProtection?.groups ?? []
        egressNotifications.retain(Set(groups.map(\.id)))
        egressActiveRules = Set(groups.filter(\.enabled).map(\.id))
        let hasActiveRules = settings.egressProtection?.isActive == true
        let running = (settings.isDropProtectionOn && state == .connected) || proxyOnlyRunning
        guard hasActiveRules, running else {
            egressTimer?.invalidate()
            egressTimer = nil
            if egressLine != nil { egressLine = nil }
            if egressLevel != .unknown { egressLevel = .unknown }
            if !egressNotices.isEmpty { egressNotices = [] }
            if egressRecheckRule != nil { egressRecheckRule = nil }
            egressCheckSeen = nil
            if state == .disconnected && !proxyOnlyRunning {
                egressNotifications = EgressNoticeLedger()
                egressSession = UUID()
            }
            return
        }
        if egressTimer == nil {
            let timer = Timer(timeInterval: 4, repeats: true) { [weak self] _ in self?.refreshEgress() }
            timer.tolerance = 1
            RunLoop.main.add(timer, forMode: .common)
            egressTimer = timer
        }
        refreshEgress()
    }

    func refreshEgress() {
        guard egressTimer != nil, !egressPollPending else { return }
        egressPollPending = true
        let session = egressSession
        fetchEgressJSON { json in
            self.egressPollPending = false
            guard self.egressTimer != nil, self.egressSession == session else { return }
            let status = json.flatMap { EgressProtection.Status.monitoring(Data($0.utf8)) }
            let notices = status?.blockingNotices ?? []
            let now = Date()
            if status?.checking.isEmpty == false {
                if self.egressCheckSeen == nil { self.egressCheckSeen = now }
            } else { self.egressCheckSeen = nil }
            let caption = status?.panelCaption(checkingFor: self.egressCheckSeen.map { now.timeIntervalSince($0) } ?? 0,
                                            expectedRules: self.egressActiveRules)
                ?? "尚未取得保护状态"
            let line = EgressRouteDisplay.panelCaption(caption, status: status, rules: self.egressActiveRules,
                                                       routes: ProfileStore.loadAppSettings().activeProxyRoutes)
            let level = status?.displayLevel(expectedRules: self.egressActiveRules) ?? .unknown
            let recheckRule = notices.first?.id
            if self.egressLine != line { self.egressLine = line }
            if self.egressLevel != level { self.egressLevel = level }
            if self.egressNotices != notices { self.egressNotices = notices }
            if self.egressRecheckRule != recheckRule { self.egressRecheckRule = recheckRule }
            guard let status, status.running else { return }
            for rule in self.egressNotifications.update(status.groups.filter { self.egressActiveRules.contains($0.id) }) {
                Notifier.shared.egressNotice(rule)
            }
        }
    }
}
