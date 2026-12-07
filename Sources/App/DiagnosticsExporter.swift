import AppKit
import CryptoKit
import LocalAuthentication
import Security
import UniformTypeIdentifiers

/// Both export buttons collect the same on-demand snapshot. Only the
/// diagnostics page has results from a check the user already ran.
enum DiagnosticsExporter {
    static func export(manager: HelperClient, checkup: [LeakCheckItem]? = nil) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = diagnosticsFileName()
        panel.allowedContentTypes = [.plainText]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            Task { @MainActor in
                contents(manager: manager, checkup: checkup) { report in
                    do {
                        guard let report else { throw CocoaError(.fileWriteUnknown) }
                        try report.write(to: url, atomically: true, encoding: .utf8)
                    } catch {
                        let alert = NSAlert()
                        alert.alertStyle = .warning
                        alert.messageText = "未能保存诊断包"
                        alert.informativeText = "请选择可写入的位置，再试一次。"
                        alert.runModal()
                    }
                }
            }
        }
    }

    @MainActor
    static func contents(manager: HelperClient, checkup: [LeakCheckItem]? = nil, completion: @escaping (String?) -> Void) {
        let settings = ProfileStore.loadAppSettings()
        let profile = ProfileStore.loadProfile()
        let at = Date()
        let group = DispatchGroup()
        var timeline = ""
        var egressJSON: String?
        var splitJSON: String?
        var certificate: [String: Any] = [:]
        var control: [String: Any] = [:]
        var observation: [String: Any] = [:]

        group.enter()
        manager.ciscoTimelineForDiagnostics { timeline = $0; group.leave() }
        if manager.helperAvailable {
            group.enter()
            manager.fetchEgressJSON { egressJSON = $0; group.leave() }
            group.enter()
            manager.fetchSplitStatusForDiagnostics { splitJSON = $0; group.leave() }
        }
        if !manager.usesCisco {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let facts = certificateFacts(choice: settings.clientCertificate, at: at)
                DispatchQueue.main.async { certificate = facts; group.leave() }
            }
        }
        if AppRole.isSettings {
            group.enter()
            SettingsLink.shared.send("control.diagnostics") { control = statusObject($0); group.leave() }
        } else {
            control = controlFacts()
        }
        group.enter()
        manager.fetchObservability("summary") {
            observation = statusObject($0)
            group.leave()
        }
        group.notify(queue: .main) {
            GeoUpdater.shared.reload()
            var collected = snapshot(manager: manager, settings: settings, profile: profile, at: Date(),
                                     timeline: timeline, egressJSON: egressJSON, splitJSON: splitJSON,
                                     certificate: certificate, checkup: checkup, control: control)
            collected["route.ledger"] = observation["routeLedger"]
            collected["network.incidents"] = observation["incidents"]
            let helper = observation["events"] as? [[String: Any]] ?? []
            let app = AppRole.isSettings ? observation["appEvents"] as? [[String: Any]] ?? [] : Observability.events()
            collected["events"] = ["helper": helper, "app": app]
            completion(DiagnosticsRedaction.report(collected))
        }
    }

    @MainActor
    static func controlFacts() -> [String: String] {
        ["state": ControlServer.health, "source": ControlServer.lastChangeSource ?? "none"]
    }

    private static func diagnosticsFileName() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd-HHmm"
        return "AlwaysConnect-Diagnostics-\(formatter.string(from: Date())).txt"
    }

    private static func snapshot(
        manager: HelperClient, settings: AppSettings, profile: Profile, at: Date,
        timeline: String, egressJSON: String?, splitJSON: String?, certificate: [String: Any],
        checkup: [LeakCheckItem]?, control: [String: Any]
    ) -> [String: Any] {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = ""
        #endif
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String
        let installed = manager.helperAvailable || HelperInstaller.isInstalled
        let activeProxies = settings.activeProxyRoutes.enumerated().reduce(into: [UUID: Int]()) {
            $0[$1.element.id] = $1.offset
        }
        let egress = settings.egressProtection ?? EgressProtection()
        let checks = ProxyHealth.shared.checks
        let proxies = (settings.proxyRoutes ?? []).map { route in
            [
                "kind": route.kind.rawValue, "enabled": route.enabled,
                "key": route.healthKey.uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
                "activeIndex": activeProxies[route.id] as Any? ?? NSNull(),
                "health": checks[route.id]?.level.rawValue as Any? ?? NSNull(),
                "dns": dnsFacts(route.dns),
            ] as [String: Any]
        }
        return [
            "at": at.timeIntervalSince1970,
            "app": [
                "arch": arch, "os": "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
                "version": version as Any? ?? NSNull(), "helperInstalled": installed,
                "helperMatches": HelperInstaller.installedHelperMatchesBundle, "helperAvailable": manager.helperAvailable,
            ],
            "connection": [
                "engine": manager.usesCisco ? "cisco" : "own", "state": manager.panelConnectionState.rawValue,
                "detail": manager.detail, "networkHeld": manager.networkHeld, "gatewayTrustFailed": manager.gatewayTrustFailed,
                "seconds": manager.showsConnected
                    ? manager.connectedSince.map { max(0, at.timeIntervalSince($0)) } as Any? ?? NSNull()
                    : NSNull(),
                "dropProtection": settings.isDropProtectionOn, "autoConnect": profile.autoConnectOnLaunch,
            ],
            "split": [
                "entries": DirectSites.sites(settings).count, "exceptions": settings.directExceptions?.count ?? 0,
                "paused": settings.directPaused ?? false, "lan": settings.autoLAN ?? true,
            ],
            "proxies": proxies,
            "proxiesPaused": settings.proxiesPaused ?? false,
            "proxyOnly": manager.proxyOnlyRunning,
            "egress": [
                "enabled": egress.enabled,
                "groups": egress.groups.map { ["id": $0.id, "enabled": $0.enabled, "dns": dnsFacts($0.dns)] as [String: Any] },
            ],
            "tunnelDNS": dnsFacts(settings.tunnelDNS?.dns),
            "companyDNSRules": settings.tunnelDNS?.rules.count ?? 0,
            "splitStatus": statusObject(splitJSON),
            "egressStatus": statusObject(egressJSON),
            "onDemand": [
                "enabled": settings.onDemandEnabled ?? false, "rules": settings.onDemandRules?.count ?? 0,
                "paused": manager.onDemandPaused,
            ] as [String: Any],
            "geodata": [
                "version": GeoUpdater.shared.version as Any? ?? NSNull(),
                "autoUpdate": settings.isSiteListsAutoUpdateOn,
            ],
            "certificate": certificate,
            "control": control,
            "checkup": checkup?.map { row -> [String: Any] in
                ["id": row.id ?? "", "passed": row.passed,
                 "informational": row.informational, "warning": row.warning == true]
            } as Any? ?? NSNull(),
            "timeline": timeline,
            "drops": manager.dropHistory.suffix(ProfileStore.dropHistoryLimit).map { drop in
                [
                    "start": drop.droppedAt.timeIntervalSince1970, "end": drop.recoveredAt.timeIntervalSince1970,
                    "outcome": drop.outcome?.rawValue as Any? ?? NSNull(), "engine": drop.engine as Any? ?? NSNull(),
                    "reason": drop.failureReason as Any? ?? NSNull(), "retries": drop.retries as Any? ?? NSNull(),
                    "approvals": drop.approvals as Any? ?? NSNull(),
                    "downSeconds": drop.durationSeconds.isFinite ? drop.durationSeconds as Any : NSNull(),
                    "sleep": drop.isSleepRecord, "sleepDrops": drop.sleepDropCount,
                ] as [String: Any]
            },
        ]
    }

    private static func dnsFacts(_ dns: DNSOverride?) -> [String: Any] {
        guard let dns else { return [:] }
        return [
            "doh": dns.doh, "backup": dns.backup?.isEmpty == false,
            "fallback": dns.fallback?.target.rawValue ?? "off",
        ]
    }

    private static func statusObject(_ json: String?) -> [String: Any] {
        guard let json, json.utf8.count <= 1_048_576,
              let object = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any]
        else { return [:] }
        return object
    }

    private static func certificateFacts(choice: String?, at: Date) -> [String: Any] {
        guard choice != "none" else { return ["selected": false] }
        let identity = CertificateRelay.selectedIdentity(digest: choice)
        let expires = identity?.expires ?? choice.flatMap(selectedCertificateExpiry)
        var facts: [String: Any] = ["selected": identity != nil || choice != nil]
        if let expires { facts["daysRemaining"] = expires.timeIntervalSince(at) / 86_400 }
        return facts
    }

    /// The normal identity picker only returns currently valid certificates.
    /// For a manual selection, look up the public certificate even after expiry.
    private static func selectedCertificateExpiry(digest: String) -> Date? {
        guard digest.utf8.count == 64 else { return nil }
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassCertificate, kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnRef as String: true, kSecUseAuthenticationContext as String: context,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let certificates = result as? [SecCertificate],
              let certificate = certificates.first(where: {
                  SHA256.hash(data: SecCertificateCopyData($0) as Data).map { String(format: "%02x", $0) }.joined() == digest
              }),
              let values = SecCertificateCopyValues(certificate, [kSecOIDX509V1ValidityNotAfter] as CFArray, nil) as? [String: Any],
              let expiry = values[kSecOIDX509V1ValidityNotAfter as String] as? [String: Any],
              let date = expiry[kSecPropertyKeyValue as String] as? NSNumber
        else { return nil }
        return Date(timeIntervalSinceReferenceDate: date.doubleValue)
    }
}
