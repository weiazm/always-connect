import Foundation

@_silgen_name("ac_lan_network_check")
private func ac_lan_network_check() -> UnsafeMutablePointer<CChar>?

enum DiagnosticCheckup {
    @MainActor
    static func run(manager: HelperClient, completion: @escaping ([LeakCheckItem]) -> Void) {
        let vpn = manager.showsConnected
        let proxyOnly = manager.proxyOnlyRunning
        let settings = ProfileStore.loadAppSettings()
        let needsHelper = vpn || proxyOnly || manager.networkHeld || manager.state != .disconnected
        let group = DispatchGroup()
        var rows: [LeakCheckItem] = []
        func finish(_ result: [LeakCheckItem]) {
            rows.append(contentsOf: result)
            group.leave()
        }

        group.enter()
        manager.fetchObservability("router") { text in
            let decode: (String?) -> LeakCheckItem? = { value in
                value.flatMap { try? JSONDecoder().decode(LeakCheckItem.self, from: Data($0.utf8)) }
            }
            if let item = decode(text) {
                finish([item])
            } else {
                DispatchQueue.global(qos: .utility).async {
                    let item = decode(Observability.read("router", "{}", helper: false))
                    DispatchQueue.main.async { finish(item.map { [$0] } ?? []) }
                }
            }
        }

        let geo = GeoUpdater.shared
        geo.reload()
        let listAvailable = geo.version != nil
        let lastListCheck = geo.lastSuccess
        group.enter()
        DispatchQueue.global(qos: .utility).async {
            let rows = Self.localCheckup(certChoice: settings.clientCertificate,
                                         listAvailable: listAvailable, lastListCheck: lastListCheck,
                                         autoUpdate: settings.isSiteListsAutoUpdateOn)
            DispatchQueue.main.async { finish(rows) }
        }
        group.enter()
        DispatchQueue.global(qos: .utility).async {
            var observation = NetworkNeighbors.observe(oursActive: vpn, proxyOnlyManagesDNS: proxyOnly)
            // Only the protocol is needed in a shareable result.
            observation.systemProxy = observation.systemProxy.map {
                .init(label: String($0.label.prefix { $0 != " " }), gone: $0.gone)
            }
            let notices = NetworkNeighbors.notices(observation)
            let other = LeakCheckItem(id: "connection.neighbors", warning: notices.contains { $0.level == .warning },
                                      item: "其他 VPN 与代理", passed: notices.isEmpty,
                                      informational: !notices.isEmpty && notices.allSatisfy { $0.level == .info },
                                      detail: notices.isEmpty ? "没有发现已知冲突" : notices.map(\.text).joined(separator: "\n"))
            var rows = [other]
            if let raw = ac_lan_network_check() {
                defer { ac_string_free(raw) }
                if let row = try? JSONDecoder().decode(LeakCheckItem.self, from: Data(String(cString: raw).utf8)) {
                    rows.append(row)
                }
            }
            if !needsHelper {
                rows.append(LeakCheckItem(id: "connection.tunnel", item: "VPN 与分流代理", passed: false,
                                          informational: true, detail: "当前无活动连接，已检查本机网络和配置"))
            }
            let result = rows
            DispatchQueue.main.async { finish(result) }
        }
        // Which part of the network is slow (§一百一十二): three rounds of
        // its own, about 6 s; nothing to say while drop protection blocks.
        group.enter()
        if manager.networkHeld {
            finish([LeakCheckItem(id: "connection.quality", item: "网络状况", passed: false, informational: true,
                                  detail: "断线保护正在拦截，未测")])
        } else {
            var input = NetQualityInput()
            input.vpn = vpn
            input.gateway = vpn ? manager.vpnGatewayEndpoint(server: ProfileStore.loadProfile().server) : nil
            input.hosts = NetworkQuality.hosts
            input.dns = manager.dnsNotice
            DispatchQueue.global(qos: .utility).async {
                let row = NetworkQuality.checkup(input)
                DispatchQueue.main.async { finish(row.map { [$0] } ?? []) }
            }
        }
        if needsHelper {
            group.enter()
            manager.runLeakCheck { finish(Self.helperItems($0)) }
        }
        if manager.helperAvailable {
            group.enter()
            manager.fetchObservability("pre-protection-checkup") { text in
                if let item = text.flatMap({ try? JSONDecoder().decode(LeakCheckItem.self, from: Data($0.utf8)) }) {
                    finish([item])
                } else if HelperInstaller.installedHelperMatchesBundle {
                    finish([LeakCheckItem(id: "protection.pre_flows", warning: true,
                                          item: "开机前旧连接", passed: false,
                                          detail: "没能确认有没有开机前的旧连接（后台服务未返回结果）。")])
                } else {
                    finish([])
                }
            }
        }
        group.notify(queue: .main) {
            completion(rows.sorted { ($0.id ?? "", $0.item) < ($1.id ?? "", $1.item) })
        }
    }

    private static func helperItems(_ reply: DiagnosticCheckupPolicy.Reply) -> [LeakCheckItem] {
        switch reply {
        case .items(let items):
            return items
        case .timeout:
            return [LeakCheckItem(id: "checkup.timeout", item: "线路体检", passed: false,
                                  detail: "线路体检超时，请稍后重试")]
        case .legacy:
            return [LeakCheckItem(id: "checkup.service", item: "线路体检", passed: false,
                                  detail: "后台服务返回了旧版体检结果，请在「通用」确认后台服务版本")]
        case .invalid:
            return [LeakCheckItem(id: "checkup.service", item: "线路体检", passed: false,
                                  detail: "未能读取线路体检结果，请稍后重试")]
        }
    }

    private static func localCheckup(certChoice: String?, listAvailable: Bool,
                                     lastListCheck: Date?, autoUpdate: Bool) -> [LeakCheckItem] {
        let installed = HelperInstaller.isInstalled
        let same = installed && HelperInstaller.installedHelperMatchesBundle
        let helper = LeakCheckItem(id: "helper.version", warning: installed && !same, item: "后台服务版本", passed: same,
                                   detail: same ? "与 App 版本一致" : (installed ? "与 App 版本不一致" : "后台服务未安装"))
        let stale = autoUpdate && (lastListCheck.map { Date().timeIntervalSince($0) > 14 * GeoUpdater.dayInterval } ?? true)
        let list = LeakCheckItem(id: "geodata.version", warning: !listAvailable || stale, item: "网站清单",
                                 passed: listAvailable && !stale,
                                 detail: !listAvailable ? "本机缺少网站清单" : (stale ? "自动更新已开启，近 14 天未确认清单更新状态" : "本机已下载网站清单"))
        let cert: LeakCheckItem
        if certChoice == "none" {
            cert = LeakCheckItem(id: "certificate.expiry", item: "登录证书", passed: false, informational: true,
                                 detail: "未选用登录证书")
        } else if let expiry = CertificateRelay.selectedIdentity(digest: certChoice)?.expires {
            let remaining = expiry.timeIntervalSinceNow
            let days = max(1, Int(ceil(remaining / 86_400)))
            let soon = remaining <= 30 * 86_400
            cert = LeakCheckItem(id: "certificate.expiry", warning: remaining > 0 && soon, item: "登录证书",
                                 passed: !soon, detail: remaining > 0 ? "约 \(days) 天后到期" : "已过期")
        } else {
            cert = LeakCheckItem(id: "certificate.expiry", warning: true, item: "登录证书", passed: false,
                                 detail: "未读到登录证书的有效期")
        }
        return [helper, list, cert]
    }
}
