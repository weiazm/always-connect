import Foundation

@_silgen_name("ac_route_dns_valid")
private func ac_route_dns_valid(_ json: UnsafePointer<CChar>, _ tunnel: UInt32) -> UInt32

struct RouteDNSDraft {
    enum Provider: String, CaseIterable {
        case cloudflare = "Cloudflare"
        case google = "Google"
        case quad9 = "Quad9"

        func endpoints(doh: Bool) -> [String] {
            switch (self, doh) {
            case (.cloudflare, false): return ["1.1.1.1", "1.0.0.1"]
            case (.cloudflare, true): return ["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"]
            case (.google, false): return ["8.8.8.8", "8.8.4.4"]
            case (.google, true): return ["https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query", "https://dns.google/dns-query"]
            case (.quad9, false): return ["9.9.9.9", "149.112.112.112"]
            case (.quad9, true): return ["https://dns.quad9.net/dns-query"]
            }
        }
    }

    var automatic = true
    var doh = false
    var fallbackEnabled = false
    var fallbackTarget = DNSOverride.Fallback.Target.routeDefault
    var fallbackServer = ""
    struct Pair {
        var first: String
        var second: String
        var custom: [String] = []
    }
    private var plain = Pair(first: "1.1.1.1", second: "")
    private var https = Pair(first: "https://1.1.1.1/dns-query", second: "")
    var pair: Pair {
        get { doh ? https : plain }
        set { if doh { https = newValue } else { plain = newValue } }
    }

    init(_ saved: DNSOverride?) {
        guard let saved else { return }
        automatic = false
        doh = saved.doh
        pair = Pair(first: saved.primary, second: saved.backup ?? "", custom: [saved.primary, saved.backup].compactMap { $0 })
        if let fallback = saved.fallback {
            fallbackEnabled = true
            fallbackTarget = fallback.target
            fallbackServer = fallback.server ?? ""
        }
    }

    struct Candidate: Identifiable, Hashable {
        let name: String
        let address: String
        var id: String { address }
    }
    var candidates: [Candidate] {
        var seen = Set<String>()
        var result: [Candidate] = []
        for provider in Provider.allCases {
            for address in provider.endpoints(doh: doh) where seen.insert(address).inserted {
                result.append(Candidate(name: provider.rawValue, address: address))
            }
        }
        for address in pair.custom where !address.isEmpty && seen.insert(address).inserted {
            result.append(Candidate(name: "自定义", address: address))
        }
        return result
    }
    mutating func select(_ address: String, primary: Bool) {
        if primary {
            if pair.second == address { pair.second = pair.first }
            pair.first = address
        } else if address != pair.first {
            pair.second = address
        }
    }

    var value: DNSOverride? {
        guard !automatic else { return nil }
        let fallback = fallbackEnabled
            ? DNSOverride.Fallback(target: fallbackTarget, server: fallbackTarget == .custom
                ? fallbackServer.trimmingCharacters(in: .whitespacesAndNewlines) : nil)
            : nil
        return DNSOverride(primary: pair.first, backup: pair.second.isEmpty ? nil : pair.second, doh: doh, fallback: fallback)
    }

    var valid: Bool {
        guard let value else { return true }
        return Self.valid(value)
    }

    static func valid(_ dns: DNSOverride) -> Bool {
        dns.wire?.withCString { ac_route_dns_valid($0, 0) == 1 } == true
    }

    static func valid(_ settings: TunnelDNSSettings) -> Bool {
        settings.wire?.withCString { ac_route_dns_valid($0, 1) == 1 } == true
    }

    static let updateMessage = "更新后台服务后可使用自定义 DNS。"
}
