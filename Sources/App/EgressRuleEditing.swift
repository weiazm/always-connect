import Foundation

@_silgen_name("ac_egress_match_targets")
private func ac_egress_match_targets(_ config: UnsafePointer<CChar>, _ targets: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_geodata_expand_egress")
private func ac_geodata_expand_egress(_ config: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func egress_string_free(_ value: UnsafeMutablePointer<CChar>?)

extension EgressProtection.Unverified {
    var label: String {
        switch self {
        case .allow: return "放行"
        case .whenWrong: return "有异常就拦"
        case .block: return "一律拦"
        }
    }

    var explanation: String {
        switch self {
        case .allow: return "查不到出口的连接照常放行。"
        case .whenWrong: return "同一保护里有服务器走错出口时，查不到出口的连接也先拦住。"
        case .block: return "每条查不到出口的连接都拦住。"
        }
    }
}

/// Lines typed for exit protection, read by the same parser as the
/// split list (ListRule, DESIGN.md §66.30): one syntax for both.
struct EgressRuleInput {
    static let siteLimit = 256
    static let groupLimit = 16

    struct Issue: Identifiable {
        let id: Int
        let message: String
    }

    /// The rules in stored form, in input order, without repeats.
    var sites: [String] = []
    var issues: [Issue] = []

    init(_ input: String, limit: Int? = nil, domainNamesOnly: Bool = false) {
        var seen = Set<String>()
        for (index, raw) in input.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let text = raw.trimmingCharacters(in: .whitespaces)
            guard !text.isEmpty, !text.hasPrefix("#"), !text.hasPrefix("//") else { continue }
            if let rule = ListRule.parse(text, allowSingleLabelSuffix: domainNamesOnly) {
                if domainNamesOnly && (rule.isNetwork || rule.text.hasPrefix("geoip:")) {
                    issues.append(Issue(id: index + 1, message: "选 DNS 时还没有 IP，请填写域名规则。"))
                    continue
                }
                if seen.insert(rule.text).inserted { sites.append(rule.text) }
            } else {
                let hint = "可填写域名、full:、keyword:、regexp: 或 geosite:。"
                let problem = ListRule.problem(text)
                let message = domainNamesOnly
                    ? (ListRule.containsCombiningMark(ListRule.normalizeRuleText(text)) ? (problem ?? hint) : hint)
                    : (problem ?? "写法无效")
                issues.append(Issue(id: index + 1, message: message))
            }
        }
        if let limit, sites.count > limit {
            issues.append(Issue(id: 0, message: "最多 \(limit) 条"))
        }
    }

    func adding(to old: [String]) -> [String] {
        var seen = Set(old)
        return old + sites.filter { seen.insert($0).inserted }
    }

    /// Editing replaces the whole list. Every non-comment line must parse.
    var replacementSites: [String]? {
        guard issues.isEmpty else { return nil }
        return (1...Self.siteLimit).contains(sites.count) ? sites : nil
    }

    /// Every rule as text the input reads back: "# name" before each
    /// protection's lines (a comment, so pasting it all adds the lines).
    static func text(of config: EgressProtection) -> String {
        config.groups.filter { !$0.sites.isEmpty }
            .map { (["# " + $0.name] + $0.sites).joined(separator: "\n") }
            .joined(separator: "\n\n")
    }
}

extension EgressProtection {
    /// A disabled master switch from an older build must not arm its rules
    /// when the interface uses per-rule switches.
    var rulesForEditing: Self {
        guard !enabled else { return self }
        var result = self
        for index in result.groups.indices { result.groups[index].enabled = false }
        return result
    }

    mutating func updateEnabledFromRules() {
        enabled = groups.contains(where: \.enabled)
    }

    /// The settings as the background service takes them, as JSON: each
    /// enabled rule's matches expanded by the Rust core (§66.30), so the
    /// App never holds the expanded entries as separate strings.
    var backgroundServiceJSON: String? {
        GeoData.prepare()
        guard let data = try? JSONEncoder().encode(withoutExpandedMatches),
              let out = ac_geodata_expand_egress(String(decoding: data, as: UTF8.self)) else { return nil }
        defer { egress_string_free(out) }
        return String(cString: out)
    }

    /// The same, decoded (tests and checks only).
    var forBackgroundService: Self {
        backgroundServiceJSON.flatMap { try? JSONDecoder().decode(Self.self, from: Data($0.utf8)) } ?? withoutExpandedMatches
    }

    struct Target: Codable, Hashable {
        let host: String?
        let address: String
    }

    /// Compile the same matcher as the gate, once for an on-screen batch.
    func rules(covering targets: [Target]) -> [Target: UInt32] {
        guard isActive, !targets.isEmpty,
              let config = backgroundServiceJSON,
              let input = try? JSONEncoder().encode(targets),
              let result = ac_egress_match_targets(config,
                                                   String(decoding: input, as: UTF8.self)) else { return [:] }
        defer { egress_string_free(result) }
        guard let matches = try? JSONDecoder().decode([UInt32?].self, from: Data(String(cString: result).utf8))
        else { return [:] }
        return zip(targets, matches).reduce(into: [:]) { result, pair in result[pair.0] = pair.1 }
    }

    static func newGroup(in config: Self, name: String) -> Group {
        let ids = Set(config.groups.map(\.id))
        var id = UInt32.random(in: 1...UInt32.max)
        while ids.contains(id) { id = UInt32.random(in: 1...UInt32.max) }
        return Group(id: id, name: name)
    }
}

extension EgressProtection.Observation {
    var exactExceptionDomain: String? {
        let name = host.lowercased()
        let domain = name.hasSuffix(".") ? String(name.dropLast()) : name
        // Observations must already be hostnames. Do not turn an address,
        // wildcard or URL into an exception for a different destination.
        guard ListRule.parse("full:" + domain) == .full(domain) else { return nil }
        return domain
    }
}

struct EgressRuleChange: Identifiable, Equatable {
    let id = UUID()
    let before: EgressProtection
    let after: EgressProtection

    init(before: EgressProtection, after: EgressProtection) {
        self.before = before
        self.after = after
    }

    init(config: EgressProtection, edit: (inout EgressProtection) -> Void) {
        before = config
        var result = config.rulesForEditing
        edit(&result)
        result.updateEnabledFromRules()
        after = result
    }

    func needsReconnect(connected: Bool) -> Bool { connected && before.isActive != after.isActive }
    var undo: Self { .init(before: after, after: before) }
    var confirmationTitle: String { after.isActive ? "开启并重连" : "关闭并重连" }
    static let reconnectCaption = "需要重新连接一次 Cisco。通常不用在手机上确认，已打开的网页可能需要刷新。"

    struct Rules: Equatable {
        var sites: [String]
        var exceptions: [String]
        var dns: DNSOverride?

        init(sites: [String], exceptions: [String] = [], dns: DNSOverride? = nil) {
            self.sites = sites
            self.exceptions = exceptions
            self.dns = dns
        }

        init(_ group: EgressProtection.Group) {
            self.init(sites: group.sites, exceptions: group.exceptions ?? [], dns: group.dns)
        }
    }

    static func replacingRules(_ rules: Rules, expected: Rules, group id: UInt32, in config: EgressProtection) -> Self? {
        guard let index = config.groups.firstIndex(where: { $0.id == id && Rules($0) == expected }) else { return nil }
        var updated = config
        updated.groups[index].sites = rules.sites
        updated.groups[index].exceptions = rules.exceptions.isEmpty ? nil : rules.exceptions
        updated.groups[index].dns = rules.dns
        return Self(before: config, after: updated)
    }

    static func excluding(_ domain: String, from id: UInt32, in config: EgressProtection) -> Self? {
        guard config.enabled, let group = config.groups.first(where: { $0.id == id && $0.enabled }) else { return nil }
        let original = Rules(group)
        let entry = ListRule.full(domain).text
        if original.exceptions.contains(entry) { return Self(before: config, after: config) }
        guard original.exceptions.count < EgressRuleInput.siteLimit else { return nil }
        var rules = original
        rules.exceptions.append(entry)
        return replacingRules(rules, expected: original, group: id, in: config)
    }

    static func adding(_ input: EgressRuleInput, exceptions: [String] = [], countries: [String], unverified: EgressProtection.Unverified,
                       config: EgressProtection) -> Self? {
        guard let sites = input.replacementSites, let first = sites.first,
              exceptions.count <= EgressRuleInput.siteLimit, !countries.isEmpty else { return nil }
        let change = Self(config: config) { result in
            var group = EgressProtection.newGroup(in: result, name: first)
            group.enabled = true
            group.sites = sites
            group.exceptions = exceptions.isEmpty ? nil : exceptions
            group.expect = countries
            group.unverified = unverified
            result.groups.append(group)
        }
        guard change.after.groups.count <= EgressRuleInput.groupLimit,
              change.after.groups.allSatisfy({ $0.sites.count <= EgressRuleInput.siteLimit }) else { return nil }
        return change
    }
}

struct EgressConfigUpdate: Codable {
    let config: EgressProtection
    let previous: EgressProtection?
}
