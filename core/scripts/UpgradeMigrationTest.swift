import Foundation

// C-06 Historical settings migration, forward/backward ProxyRoute compatibility,
// and downgrade-refusal preservation tests (DESIGN §146.3, MIG-01 & MIG-04).
// Uses an isolated UserDefaults suite and the 10 checked-in release fixtures
// derived from real historical model definitions (v0.2.0 through v0.7.29).

var failures = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "PASS" : "FAIL", name)
    if !ok { failures += 1 }
}

struct FixtureBundle: Decodable {
    let profile: AnyCodableObject
    let appSettings: AnyCodableObject
}

struct AnyCodableObject: Decodable {
    let rawData: Data
    init(from decoder: Decoder) throws {
        let single = try decoder.singleValueContainer()
        let obj = try single.decode([String: AnyDecodable].self)
        let foundation = obj.mapValues { $0.value }
        rawData = try JSONSerialization.data(withJSONObject: foundation, options: [.sortedKeys])
    }
}

struct AnyDecodable: Decodable {
    let value: Any
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { value = NSNull() }
        else if let b = try? c.decode(Bool.self) { value = b }
        else if let i = try? c.decode(Int.self) { value = i }
        else if let d = try? c.decode(Double.self) { value = d }
        else if let s = try? c.decode(String.self) { value = s }
        else if let a = try? c.decode([AnyDecodable].self) { value = a.map(\.value) }
        else if let o = try? c.decode([String: AnyDecodable].self) { value = o.mapValues(\.value) }
        else { throw DecodingError.dataCorruptedError(in: c, debugDescription: "unsupported JSON") }
    }
}

@main
struct UpgradeMigrationTest {
    static func main() {
        let suite = AppGroups.suiteName
        precondition(suite.contains("upgrademigrationtest"), "must use isolated test suite")
        let defaults = UserDefaults(suiteName: suite)!
        let fixtureDir = URL(fileURLWithPath: CommandLine.arguments[1])
        let backupURL = URL(fileURLWithPath: CommandLine.arguments[2])
        ProfileStore.backupFileURLOverride = backupURL
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: backupURL)
        }

        let versions = [
            "v0.2.0", "v0.2.9", "v0.3.0", "v0.5.0", "v0.6.11",
            "v0.7.0", "v0.7.21", "v0.7.22", "v0.7.24", "v0.7.29",
        ]

        for ver in versions {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: backupURL)
            let url = fixtureDir.appendingPathComponent("\(ver).json")
            let data = try! Data(contentsOf: url)
            let bundle = try! JSONDecoder().decode(FixtureBundle.self, from: data)
            defaults.set(bundle.profile.rawData, forKey: AppGroups.profileKey)
            defaults.set(bundle.appSettings.rawData, forKey: AppGroups.appSettingsKey)

            ProfileStore.migrateSplitList()
            _ = ProfileStore.retireCiscoConnection(clientPresent: false)

            let profile = ProfileStore.loadProfile()
            let settings = ProfileStore.loadAppSettings()
            check(ProfileStore.unreadableSettingsNotice == nil,
                  "\(ver): migrates cleanly with zero unreadable-settings notice")
            check(profile.server == "vpn-a.example.com", "\(ver): server preserved")
            check(settings.connectionMode == "own", "\(ver): connectionMode converged to own")

            switch ver {
            case "v0.2.0":
                let allDomains = DirectSites.sites(settings).flatMap(\.domains)
                check(settings.presetsDropped == true && settings.networksMigrated == true,
                      "v0.2.0: legacy split presets dropped and networks migrated")
                check(allDomains.contains("legacy-direct.example") && allDomains.contains("10.88.0.0/16"),
                      "v0.2.0: legacy directCustom and custom allowNetworks migrated into directSites")
                check(!allDomains.contains("192.168.0.0/16"),
                      "v0.2.0: fixed LAN 192.168.0.0/16 excluded from migrated directSites")
                check(settings.directPaused == true,
                      "v0.2.0: retiring cisco mode pauses migrated directSites to prevent unexpected bypass")
            case "v0.2.9":
                let sites = settings.egressProtection?.groups.first?.sites ?? []
                check(sites == ["bank.example", "pay.example"],
                      "v0.2.9: legacy egress members migrated to sites (got \(sites))")
            case "v0.3.0":
                let route = settings.proxyRoutes?.first
                check(route?.kind == .socks5 && route?.host == "192.0.2.10" && route?.port == 1080,
                      "v0.3.0: proxy missing kind defaults to socks5 and keeps endpoint")
            case "v0.5.0":
                let route = settings.proxyRoutes?.first
                let eg = settings.egressProtection?.groups.first
                check(route?.kind == .hysteria2 && route?.hysteriaPorts == "20000-20010"
                      && route?.exceptions == ["direct-ex.example"],
                      "v0.5.0: hysteria2 ports and exceptions preserved")
                check(eg?.exceptions == ["skip.guarded.example"],
                      "v0.5.0: egress exceptions preserved")
            case "v0.6.11":
                let tdns = settings.tunnelDNS
                check(tdns?.dns.primary == "198.51.100.53" && tdns?.dns.fallback?.target == .tunnel,
                      "v0.6.11: legacy companyFallback migrated to fallback.target = .tunnel")
                check(tdns?.rules == ["corp.example", "domain:intranet"],
                      "v0.6.11: legacy companyDomains migrated to rules (got \(String(describing: tdns?.rules)))")
            case "v0.7.0":
                check(settings.tunnelDNS?.dns.backup == "198.51.100.54"
                      && settings.tunnelDNS?.rules == ["domain:corp.example"],
                      "v0.7.0: tunnelDNS backup and rules preserved")
            case "v0.7.21":
                let routes = settings.proxyRoutes ?? []
                check(routes.count == 2 && routes[0].kind == .trojan && routes[0].viaCisco == true
                      && routes[0].fallbackID == routes[1].id,
                      "v0.7.21: trojan viaCisco and fallbackID preserved")
            case "v0.7.22":
                let route = settings.proxyRoutes?.first
                check(route?.kind == .vless && route?.host == "203.0.113.44" && route?.port == 8443
                      && route?.unsupportedKind == nil,
                      "v0.7.22: versioned managed vless decoded accurately")
                // Re-encoding must keep forward-safe kind="unsupported" so older builds fail closed.
                let reencoded = try! JSONEncoder().encode(route!)
                let dict = try! JSONSerialization.jsonObject(with: reencoded) as! [String: Any]
                check(dict["kind"] as? String == "unsupported" && dict["managedKind"] as? String == "vless"
                      && dict["host"] as? String == "" && dict["port"] as? Int == 0,
                      "v0.7.22: re-encoding preserves downgrade-safe managed encoding")
            case "v0.7.24":
                check(settings.directPaused == true
                      && DirectSites.sites(settings).first?.domains == ["direct-v0724.example"],
                      "v0.7.24: retiring cisco mode preserves directSites in paused state")
            case "v0.7.29":
                let route = settings.proxyRoutes?.first
                check(route?.kind == .ss2022 && route?.viaCisco == true && route?.port == 8388,
                      "v0.7.29: ss2022 viaCisco preserved")
            default:
                break
            }

            // Round-trip save and reload must remain intact.
            check(ProfileStore.saveAppSettings(settings), "\(ver): migrated settings save cleanly")
            check(ProfileStore.unreadableSettingsNotice == nil, "\(ver): no warning after save")
        }

        // Downgrade safety: unknown future managed protocol sets unsupportedKind,
        // fails closed (no proxy server dialed), and re-encodes with inert host="" / port=0
        // while preserving managedHost/managedPort and rules for future re-upgrade.
        let futureManaged = Data("""
        {"id":"00000000-0000-0000-0000-000000009999","name":"FutureProto","kind":"unsupported","host":"","port":0,"managedKind":"quantum-vpn-v9","managedHost":"203.0.113.99","managedPort":9999,"sites":["future.example"],"enabled":true}
        """.utf8)
        let decodedFuture = try? JSONDecoder().decode(ProxyRoute.self, from: futureManaged)
        let futureReencoded = decodedFuture.flatMap { try? JSONEncoder().encode($0) }
            .flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        var futureSettings = AppSettings()
        futureSettings.proxyRoutes = decodedFuture.map { [$0] }
        check(decodedFuture?.unsupportedKind == "quantum-vpn-v9"
              && decodedFuture?.sites == ["future.example"]
              && futureSettings.proxyServerDirectRules.isEmpty
              && futureSettings.proxyServerDirectNetworks.isEmpty
              && futureReencoded?["kind"] as? String == "unsupported"
              && futureReencoded?["host"] as? String == ""
              && futureReencoded?["port"] as? Int == 0
              && futureReencoded?["managedKind"] as? String == "quantum-vpn-v9"
              && futureReencoded?["managedHost"] as? String == "203.0.113.99"
              && futureReencoded?["managedPort"] as? Int == 9999,
              "downgrade-safe: unknown future managed proxy fails closed while preserving rules")

        if failures > 0 { exit(1) }
    }
}
