// macOS side of proxy-engine-interop-test.sh. Only the Keychain storage is
// replaced. Feed the App's real persisted routes and wire format to the relay.
import Foundation

@main
struct ManagedProxyRoutes {
    static func main() throws {
        let file = URL(fileURLWithPath: CommandLine.arguments[1])
        let data = try Data(contentsOf: file)
        let m = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        func field(_ name: String) -> String {
            guard let value = m[name] else { fatalError("missing fixture field \(name)") }
            return String(describing: value)
        }
        let pin = field("pin")
        let tls = "sni=localhost&pinSHA256=\(pin)"
        func vmess(_ secure: Bool) throws -> String {
            var spec = [
                "v": "2", "add": "127.0.0.1", "net": "ws", "scy": "auto",
                "port": field(secure ? "vmess_wss_port" : "vmess_ws_port"),
                "id": field("vmess_uuid"), "path": field("vmess_path")
            ]
            if secure {
                spec["tls"] = "tls"
                spec["sni"] = "localhost"
                spec["pinSHA256"] = pin
                spec["path"] = field("vmess_path") + "?ticket=fixture-only&sig=a%2Fb%3Dc"
            }
            return "vmess://" + (try JSONEncoder().encode(spec)).base64EncodedString()
        }
        let links = [
            "hy2://\(field("hy2_auth"))@127.0.0.1:\(field("hy2_port"))?\(tls)",
            "hysteria2://\(field("hy2_obfs_auth"))@127.0.0.1:\(field("hy2_obfs_port"))?\(tls)&obfs=salamander&obfs-password=\(field("hy2_obfs_pass"))",
            "trojan://\(field("trojan_auth"))@127.0.0.1:\(field("trojan_port"))?\(tls)",
            "vless://\(field("vless_uuid"))@127.0.0.1:\(field("vless_port"))?security=reality&encryption=none&sni=\(field("vless_sni"))&pbk=\(field("vless_pbk"))&sid=\(field("vless_sid"))&fp=chrome&flow=xtls-rprx-vision",
            "anytls://\(field("anytls_auth"))@127.0.0.1:\(field("anytls_port"))?\(tls)",
            "ss://\(field("ss_method")):\(proxyFieldEncode(field("ss_auth")))@127.0.0.1:\(field("ss_port"))",
            "tuic://\(field("tuic_uuid")):\(field("tuic_auth"))@127.0.0.1:\(field("tuic_port"))?\(tls)&alpn=h3&congestion_control=bbr&udp_relay_mode=native",
            try vmess(false), try vmess(true)
        ]

        var vault: [String: String] = [:]
        var writes = 0
        SecretVault.load = { .found(vault) }
        SecretVault.names = { Array(vault.keys) }
        SecretVault.readLegacy = { _, _ in nil }
        SecretVault.hasLegacy = { _, _ in false }
        SecretVault.save = { value, _ in writes += 1; vault = value; return true }
        var batch: [(route: ProxyRoute, link: ProxyLink?)] = []
        for (n, link) in links.enumerated() {
            guard let parsed = ProxyLink.parse(link).link else { fatalError("node \(n) rejected") }
            var route = ProxyRoute(name: "node\(n)", kind: parsed.kind, host: "", port: 0,
                                   sites: ["full:node\(n).interop.example"])
            route.applyProtocolFields(from: parsed)
            batch.append((route, parsed))
        }
        batch[0].route.fallbackID = batch[2].route.id
        batch[0].route.sites.append("full:switch.interop.example")
        precondition(ProxyPasswords.commitImportBatch(&batch) && writes == 1)
        var settings = AppSettings()
        settings.proxyRoutes = batch.map(\.route)
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .xml
        let plist = try encoder.encode(settings)
        let saved = String(decoding: plist, as: UTF8.self)
        precondition(!vault.isEmpty && vault.values.allSatisfy { !saved.contains($0) })
        let restored = try PropertyListDecoder().decode(AppSettings.self, from: plist)
        precondition(restored.proxyRoutes == settings.proxyRoutes)

        // An interrupted import or cross-protocol edit must leave saved accounts usable.
        let before = vault
        SecretVault.save = { _, _ in writes += 1; return false }
        var changed = batch
        changed[2].link = ProxyLink.parse("trojan://replacement@127.0.0.1:443?sni=localhost").link
        precondition(!ProxyPasswords.commitImportBatch(&changed) && writes == 2)
        precondition(vault == before && changed.map(\.route) == batch.map(\.route))
        var crossRoute = batch[1].route
        let tuicLink = ProxyLink.parse(links[6]).link!
        crossRoute.applyProtocolFields(from: tuicLink)
        let crossSnapshot = crossRoute
        precondition(!ProxyPasswords.commitSecrets(
            for: &crossRoute, link: tuicLink,
            keepsPassword: false, keepsObfsPassword: false, keepsUUID: false, keepsWsPath: false
        ) && writes == 3)
        precondition(vault == before && crossRoute == crossSnapshot)

        // Before the first read (and hence before credentials can be cached),
        // simulate a missing secret path. Its rule must remain, its dial must fail.
        let key = KeychainStore.name(server: batch[8].route.keychainServer, username: "proxy-wspath")
        precondition(vault.removeValue(forKey: key) != nil)
        ProxyPasswords.clearCache()
        let missing = restored.proxyLines
        vault = before
        ProxyPasswords.clearCache()
        let output = ["saved": restored.proxyLines, "missing": missing]
        try JSONEncoder().encode(output).write(to: file.deletingLastPathComponent().appendingPathComponent("app-rules.json"))
    }
}
