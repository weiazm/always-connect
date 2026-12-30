// The split list's rule syntax (DESIGN.md §26.13), compiled with
// Sources/App/ListRules.swift, DirectSites.swift, ProfileStore.swift and
// Sources/Shared by scripts/list-rules-test.sh; data from Sources/App/GeoData.
import Foundation

@main
struct ListRulesTest {
    static func main() {
        var fails = 0
        func check(_ name: String, _ ok: Bool) {
            print("\(ok ? "PASS" : "FAIL") \(name)")
            if !ok { fails += 1 }
        }
        let oldSettings = Data(#"{"notificationAggregation":true,"globalHotkeyEnabled":false}"#.utf8)
        let migrated = try! JSONDecoder().decode(AppSettings.self, from: oldSettings)
        check("old settings decode with on-demand disabled", migrated.onDemandEnabled == nil && migrated.onDemandRules == nil)
        check("a web address becomes its domain", ListRule.parse("https://www.Example.com/path") == .domain("www.example.com"))
        check("geosite list by name", ListRule.parse("geosite:GitHub") == .geosite("github", attribute: nil))
        check("geosite with an attribute", ListRule.parse("geosite:google@cn") == .geosite("google", attribute: "cn"))
        check("geosite accepts a negated attribute and rejects malformed negation",
              ListRule.parse("geosite:google@!CN") == .geosite("google", attribute: "!cn")
              && ListRule.parse("geosite:google@!") == nil && ListRule.parse("geosite:google@") == nil)
        check("unknown geosite refused with a reason", ListRule.parse("geosite:nosuchlist") == nil
              && ListRule.problem("geosite:nosuchlist") == "没有叫这个名字的网站清单")
        check("geoip:cn accepted, other countries explained", ListRule.parse("geoip:CN") == .geoip("cn")
              && ListRule.problem("geoip:us") == "目前只支持 geoip:cn")
        check("network and single address", ListRule.parse("10.1.0.0/16") == .network("10.1.0.0/16")
              && ListRule.parse("192.168.1.5") == .network("192.168.1.5/32"))
        check("junk explained", ListRule.problem("not a rule") != nil && ListRule.problem("") == nil)
        // One syntax for the split list and exit protection (§66.30).
        check("domain: is the plain form", ListRule.parse("domain:Example.com") == .domain("example.com")
              && ListRule.parse("domain:example.com")?.text == "example.com")
        check("full, keyword and regexp", ListRule.parse("full:WWW.example.com") == .full("www.example.com")
              && ListRule.parse("keyword:Example") == .keyword("example")
              && ListRule.parse(#"regexp:^a\d+\.Example\.com$"#) == .regexp(#"^a\d+\.Example\.com$"#))
        check("a regexp the background service cannot compile is refused",
              ListRule.parse("regexp:(") == nil && ListRule.problem("regexp:(") == "正则表达式写得不对")
        check("a pasted Clash line is converted, its policy dropped",
              ListRule.parse("GEOSITE,github,PROXY")?.text == "geosite:github"
              && ListRule.parse("DOMAIN-SUFFIX,Example.com")?.text == "example.com"
              && ListRule.parse("DOMAIN,a.example.com,X")?.text == "full:a.example.com"
              && ListRule.parse("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")?.text == "10.0.0.0/8"
              && ListRule.parse("GEOIP,CN")?.text == "geoip:cn"
              && ListRule.parse("PROCESS-NAME,example") == nil)
        check("a malformed network is not read as a domain", ListRule.parse("192.0.2.0/33") == nil
              && ListRule.parse("full:192.0.2.1") == nil && ListRule.parse("IP-CIDR,192.0.2.0/33") == nil)
        check("an attribute nothing carries is refused", ListRule.parse("geosite:github@nosuchattr") == nil)
        check("full/keyword/regexp go to the forwarder as written",
              ListRule.full("a.example.com").expanded == ["full:a.example.com"]
              && ListRule.keyword("example").expanded == ["keyword:example"])

        let gh = ListRule.geosite("github", attribute: nil).expanded
        check("geosite:github brings its related names", gh.contains("domain:github.com") && gh.contains("domain:ghcr.io"))
        let cn = ListRule.geosite("cn", attribute: nil).expanded
        check("geosite:cn is a large resolved list (\(cn.count))", cn.count > 1000 && cn.allSatisfy {
            $0.hasPrefix("domain:") || $0.hasPrefix("full:") || $0.hasPrefix("keyword:") || $0.hasPrefix("regexp:") })
        let googleCN = ListRule.geosite("google", attribute: "cn").expanded
        let google = ListRule.geosite("google", attribute: nil).expanded
        check("an attribute filters (\(googleCN.count) of \(google.count))", !googleCN.isEmpty && googleCN.count < google.count)
        let googleWithoutCN = ListRule.geosite("google", attribute: "!cn").expanded
        check("negated attribute returns the complement", !googleWithoutCN.isEmpty
              && Set(googleCN + googleWithoutCN) == Set(google))
        let ip = ListRule.geoip("cn").expanded
        check("geoip:cn expands to IP ranges (\(ip.count))", ip.count > 1000 && ip.allSatisfy { $0.hasPrefix("ipcidr:") })
        check("networks are not sent to the forwarder", ListRule.network("10.0.0.0/8").expanded.isEmpty)

        // The split page's examples (SplitPage.examples) must all be valid
        // and the attribute example must select something.
        for example in ["example.com", "full:www.example.com", "keyword:example", "10.0.0.5", "192.168.50.0/24", "geosite:apple", "geosite:microsoft",
                        "geosite:github", "geosite:apple@cn"] {
            check("example \(example) is valid", ListRule.parse(example) != nil)
        }
        check("geosite:apple@cn selects rules", !ListRule.geosite("apple", attribute: "cn").expanded.isEmpty)

        var legacy = AppSettings()
        legacy.directGroups = ["preset-a"]
        legacy.directCustom = ["example.org"]
        check("old groups are not migrated, own names are",
              DirectSites.sites(legacy) == [DirectSite(name: "example.org", domains: ["example.org"])])

        var settings = AppSettings()
        settings.directSites = [DirectSite(name: "x", domains: ["example.com"]),
                                DirectSite(name: "10.9.0.0/16", domains: ["10.9.0.0/16"]),
                                DirectSite(name: "geosite:github", domains: ["geosite:github"])]
        settings.autoLAN = false
        // One newline-joined text from the Rust core (§66.30).
        let direct = settings.directRuleText.split(separator: "\n").map(String.init)
        check("the forwarder gets names and lists, not networks, without repeats",
              direct.contains("example.com") && direct.contains("domain:ghcr.io") && !direct.contains("10.9.0.0/16")
              && direct.count == Set(direct).count)
        check("the allowlist gets the list's networks", settings.effectiveAllowNetworks == ["10.9.0.0/16"])
        var withExceptions = settings
        withExceptions.directExceptions = ["full:login.example.com", "10.9.0.0/17"]
        let oldProxy = try! JSONDecoder().decode(ProxyRoute.self, from: Data(
            #"{"id":"00000000-0000-0000-0000-000000000001","name":"Proxy","kind":"socks5","host":"proxy.example","port":1080,"sites":["example.com"],"enabled":true}"#.utf8))
        var editedProxy = oldProxy
        editedProxy.exceptions = ["full:login.example.com"]
        withExceptions.proxyRoutes = [editedProxy]
        let restoredExceptions = try! JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(withExceptions))
        check("legacy and edited settings feed exception rules into the normal service payloads",
              migrated.directExceptions == nil && oldProxy.exceptions == nil
              && restoredExceptions.effectiveAllowNetworks == ["10.9.128.0/17"]
              && restoredExceptions.directRuleText.contains("except:full:login.example.com")
              && restoredExceptions.directRuleText.contains("directserver:proxy.example")
              && restoredExceptions.proxyRuleText.contains("via:0:except:full:login.example.com"))
        settings.autoLAN = nil
        let local = LocalNetwork.current()
        check("local network on by default (\(local.joined(separator: ",")))",
              settings.effectiveAllowNetworks == ["10.9.0.0/16"] + local.filter { $0 != "10.9.0.0/16" })
        check("local networks are real CIDRs no wider than /16", local.allSatisfy { isValidCIDR($0)
              && (Int($0.split(separator: "/")[1]) ?? 0) >= 16 })
        // Adding from the 连接 page (DESIGN.md §四十四).
        check("site of a name", DirectSites.site(of: "www.example.com") == "example.com"
              && DirectSites.site(of: "a.b.example.com.cn") == "example.com.cn"
              && DirectSites.site(of: "files.example.co.uk") == "example.co.uk"
              && DirectSites.site(of: "example.com") == "example.com")
        let menu = DirectSites.choices(host: "a.b.example.com", address: "93.184.215.14")
        check("menu: whole site first, each level, the name, then the address",
              menu.map(\.rule) == ["example.com", "b.example.com", "full:a.b.example.com", "93.184.215.14/32"]
              && menu.first?.label.contains("整个网站") == true && menu[2].label.contains("只这一个"))
        check("menu for a bare site has no duplicate",
              DirectSites.choices(host: "example.com", address: "93.184.215.14").map(\.rule) == ["example.com", "93.184.215.14/32"])
        check("a full: line covers only that name",
              DirectSites.covering([DirectSite(name: "full:a.example.com", domains: ["full:a.example.com"])],
                                   host: "a.example.com", address: "203.0.113.1") == "full:a.example.com"
              && DirectSites.covering([DirectSite(name: "full:a.example.com", domains: ["full:a.example.com"])],
                                      host: "b.a.example.com", address: "203.0.113.1") == nil)
        check("menu without a name offers only the address",
              DirectSites.choices(host: nil, address: "203.0.113.10").map(\.rule) == ["203.0.113.10/32"])
        check("every menu line is a valid list line", menu.allSatisfy { ListRule.parse($0.rule) != nil })
        let list = [DirectSite(name: "example.com", domains: ["example.com"]),
                    DirectSite(name: "198.51.100.0/24", domains: ["198.51.100.0/24"]),
                    DirectSite(name: "geosite:github", domains: ["geosite:github"])]
        check("a name under a list domain is covered",
              DirectSites.covering(list, host: "mail.example.com", address: "203.0.113.1") == "example.com")
        check("a look-alike name is not covered",
              DirectSites.covering(list, host: "badexample.com", address: "203.0.113.1") == nil)
        check("an address in a list network is covered",
              DirectSites.covering(list, host: nil, address: "198.51.100.77") == "198.51.100.0/24")
        check("site lists are not looked into", DirectSites.covering(list, host: "github.com", address: "203.0.113.1") == nil)
        let added = DirectSites.adding("203.0.113.10/32", to: list)
        check("adding appends once", added.count == 4 && DirectSites.adding("203.0.113.10/32", to: added) == added
              && DirectSites.adding("example.com", to: list) == list)
        check("removing takes out only that line", DirectSites.removing("example.com", from: list) == Array(list.dropFirst()))
        let group = [DirectSite(name: "Old group", domains: ["example.com", "example.org"])]
        check("removing from a migrated group keeps the rest",
              DirectSites.removing("example.org", from: group) == [DirectSite(name: "Old group", domains: ["example.com"])])

        // Proxied sites (DESIGN.md §69): old settings have none; the lines
        // ride in the split list after the direct rules, in the user's order.
        check("old settings have no proxies and send no proxy lines",
              migrated.proxyRoutes == nil && migrated.proxyLines.isEmpty)
        var proxied = AppSettings()
        proxied.directSites = [DirectSite(name: "d", domains: ["direct.example"])]
        proxied.proxyRoutes = [
            ProxyRoute(name: "off", kind: .http, host: "10.0.0.9", port: 3128, sites: ["off.example"], enabled: false),
            ProxyRoute(name: "a", kind: .socks5, host: "127.0.0.1", port: 1080, sites: ["Example.com", "full:api.example.org", "geosite:github", "10.0.0.0/8"]),
            ProxyRoute(name: "bad", kind: .http, host: "bad host", port: 99999, sites: ["bad.example"]),
            ProxyRoute(name: "empty", kind: .http, host: "proxy.lan", port: 8080, sites: []),
        ]
        let lines = proxied.directRuleText.split(separator: "\n").map(String.init)
        check("direct rules first, then the proxies", lines.first == "direct.example" && lines[1] == "proxy:0 socks5 127.0.0.1 1080")
        check("a proxy's rules are expanded by the same parser",
              lines.contains("via:0:example.com") && lines.contains("via:0:full:api.example.org") && lines.contains("via:0:domain:github.com"))
        check("a written network is routed to its proxy", lines.contains("vianet:0:10.0.0.0/8") && !lines.contains { $0.hasPrefix("via:") && $0.contains("10.0.0.0") })
        check("a switched-off or empty proxy is not sent", !lines.contains { $0.contains("off.example") || $0.contains("proxy.lan") })
        check("an invalid address is still declared, so its sites are refused, not freed",
              lines.contains("proxy:1 http invalid 0") && lines.contains("via:1:bad.example"))
        // The panel's 分流直连 switch (§69.9): the list rests, names and
        // networks alike; the proxies and the local network are untouched.
        var restingDirect = proxied
        restingDirect.directSites = [DirectSite(name: "d", domains: ["direct.example"]), DirectSite(name: "n", domains: ["10.9.0.0/16"])]
        restingDirect.directPaused = true
        let restingLines = restingDirect.directRuleText.split(separator: "\n").map(String.init)
        check("paused direct list sends no direct rule and keeps the proxies",
              !restingLines.contains("direct.example") && restingLines.first == "proxy:0 socks5 127.0.0.1 1080")
        check("paused direct list frees no network", !restingDirect.effectiveAllowNetworks.contains("10.9.0.0/16")
              && DirectSites.sites(restingDirect).count == 2)
        restingDirect.directPaused = nil
        check("the direct list applies again when switched on", restingDirect.effectiveAllowNetworks.contains("10.9.0.0/16"))
        // The panel's 代理 switch (§69.8): paused sends no proxy at all; the
        // rules stay, and the old settings (no key) count as on.
        var paused = proxied
        paused.proxiesPaused = true
        check("paused proxies send no proxy lines and keep their rules",
              paused.proxyLines.isEmpty && paused.activeProxyRoutes.isEmpty && paused.proxyRoutes?.count == 4)
        check("settings without the switch have proxies on", proxied.proxiesOn && proxied.activeProxyRoutes.map(\.name) == ["a", "bad"])
        check("the check uses the same server line", proxied.proxyRoutes![1].serverLine(password: nil) == "socks5 127.0.0.1 1080")
        // Username and password: percent-encoded, the password from the keychain stand-in.
        ProxyPasswords.read = { _ in "p@ss word" }
        var withLogin = AppSettings()
        withLogin.proxyRoutes = [ProxyRoute(name: "l", kind: .socks5, host: "127.0.0.1", port: 1080, sites: ["geoip:cn", "x.example"],
                                            username: "alice", passwordStamp: "s1")]
        let login = withLogin.proxyLines
        check("credentials ride encoded on the proxy line", login.first == "proxy:0 socks5 127.0.0.1 1080 alice p%40ss%20word")
        check("geoip becomes address rules of the proxy", login.contains { $0.hasPrefix("via:0:ipcidr:") } && login.contains("via:0:x.example"))
        ProxyPasswords.read = { _ in nil }
        withLogin.proxyRoutes![0].passwordStamp = "s2"
        check("a missing password still names the user (refused there, not dropped)",
              withLogin.proxyLines.first == "proxy:0 socks5 127.0.0.1 1080 alice %00")
        // One-line proxy addresses (the 添加代理 window).
        func link(_ text: String) -> ProxyLink? { ProxyLink.parse(text).link }
        let full = link("socks5://al%40ice:p%3Ass@1.2.3.4:1080")
        check("socks5 URL with percent-encoded login", full?.kind == .socks5 && full?.host == "1.2.3.4" && full?.port == 1080
              && full?.username == "al@ice" && full?.password == "p:ss" && full?.assumedKind == false)
        check("http URL, path and name ignored or kept", link("http://proxy.example.net:8080/#家里")?.kind == .http
              && link("http://proxy.example.net:8080/#家里")?.name == "家里")
        check("socks5h and socks mean SOCKS5", link("socks5h://h:1")?.kind == .socks5 && link("socks://h:1")?.kind == .socks5)
        check("bare host:port is SOCKS5, said so", link("127.0.0.1:7891")?.assumedKind == true && link("user:pw@h:2")?.username == "user")
        check("IPv6 in brackets", link("socks5://[::1]:1080")?.host == "::1")
        let surge = link("VPS = socks5, 203.0.113.7, 443, bob, secret, udp-relay=true")
        check("Surge / Clash comma form with a name", surge?.name == "VPS" && surge?.host == "203.0.113.7" && surge?.port == 443
              && surge?.username == "bob" && surge?.password == "secret")
        check("proxy link keeps Swift character boundaries and Foundation whitespace",
              link("\u{200B}socks5://u:\u{0301}p@h:+80\u{0085}")?.username == "u:\u{0301}p"
              && link("socks5,h,1,u,p,\u{0301}rest")?.password == "p,\u{0301}rest"
              && ProxyLink.parse("socks5://h:1#\u{0301}name").problem == "端口是 1–65535 之间的数字")
        check("proxy link preserves invalid escape, NUL, and credential length handling",
              link("socks5://u:%+1@h:1#%FF")?.password == nil && link("socks5://u:%+1@h:1#%FF")?.name == nil
              && link("socks5://u:p\0q@h:1")?.password == "p\0q"
              && ProxyLink.parse("socks5://\(String(repeating: "é", count: 128))@h:1").problem == "用户名和密码各最多 255 字节")
        check("bad lines say why", ProxyLink.parse("https://h:443").problem?.contains("HTTPS") == true
              && ProxyLink.parse("socks4://h:1").problem?.contains("SOCKS4") == true
              && ProxyLink.parse("1.2.3.4").problem?.contains("端口") == true
              && ProxyLink.parse("socks5://h:99999").problem?.contains("端口") == true
              && ProxyLink.parse("").problem != nil)
        let shown = ProxyLink.display(ProxyRoute(name: "n", kind: .http, host: "h", port: 8080, sites: [], username: "u", passwordStamp: "s"))
        check("editing shows the line without the password", shown == "http://u@h:8080")
        let roundTrip = try! JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(proxied))
        check("proxies survive saving", roundTrip.proxyRoutes == proxied.proxyRoutes)
        let sparse = try! JSONDecoder().decode(ProxyRoute.self, from: Data(#"{"name":"x","host":"h","port":1}"#.utf8))
        check("a proxy saved without newer fields still reads", sparse.kind == .socks5 && sparse.enabled && sparse.sites.isEmpty)

        // Hysteria2 proxy links, display, serverLine, vault stand-in and direct hint (§七十).
        let pin = String(repeating: "ab", count: 32)
        let hy = link("hy2://sec%40ret@203.0.113.10:443,20000-50000/?sni=edge.example.com&pinSHA256=\(pin)&obfs=salamander&obfs-password=ob%20pw&upmbps=50&downmbps=200&hop=20#%E7%A4%BA%E4%BE%8B")
        check("hysteria2 URI parses all fields including comma port hopping",
              hy?.kind == .hysteria2 && hy?.host == "203.0.113.10" && hy?.ports == "443,20000-50000"
              && hy?.password == "sec@ret" && hy?.sni == "edge.example.com" && hy?.pinSHA256 == pin
              && hy?.obfs == "salamander" && hy?.obfsPassword == "ob pw"
              && hy?.upMbps == 50 && hy?.downMbps == 200 && hy?.hopSeconds == 20 && hy?.name == "示例")
        check("hysteria2 summary names type, hop, pin, obfs, bandwidth",
              hy?.summary.contains("Hysteria2") == true && hy?.summary.contains("端口跳跃") == true
              && hy?.summary.contains("证书指纹已固定") == true && hy?.summary.contains("salamander 混淆") == true
              && hy?.summary.contains("上 50 / 下 200 Mbps") == true)
        check("hysteria2 refuses insecure=1, IPv6, IP without sni/pin, realm and unknown params",
              ProxyLink.parse("hy2://pw@proxy.example.com/?insecure=1").problem?.contains("pinSHA256") == true
              && ProxyLink.parse("hy2://pw@[2001:db8::1]:443").problem?.contains("IPv6") == true
              && ProxyLink.parse("hy2://pw@203.0.113.10:443").problem?.contains("pinSHA256") == true
              && ProxyLink.parse("hysteria2+realm://t@r.example.com/room?auth=pw").problem?.contains("不支持") == true
              && ProxyLink.parse("hy2://pw@proxy.example.com/?ca=/tmp/a").problem?.contains("不支持") == true)

        // In-memory SecretVault stand-in (never touches real keychain)
        var memVault: [String: String] = [:]
        SecretVault.load = { .found(memVault) }
        SecretVault.save = { all, _ in memVault = all; return true }
        SecretVault.names = { Array(memVault.keys) }
        SecretVault.readLegacy = { _, _ in nil }
        SecretVault.hasLegacy = { _, _ in false }
        let hyRoute = ProxyRoute(name: "示例", kind: .hysteria2, host: "203.0.113.10", port: 443, sites: ["example.com"],
                                 passwordStamp: "s1", hysteriaPorts: "443,20000-50000", sni: "edge.example.com",
                                 pinSHA256: pin, obfs: "salamander", obfsPasswordStamp: "o1", upMbps: 50, downMbps: 200, hopSeconds: 20)
        check("hysteria2 vault stores auth and obfs-password under expected keys",
              ProxyPasswords.save("sec@ret", for: hyRoute) && ProxyPasswords.saveObfs("ob pw", for: hyRoute)
              && memVault["proxy@proxy-\(hyRoute.id.uuidString)"] == "sec@ret"
              && memVault["proxy-obfs@proxy-\(hyRoute.id.uuidString)"] == "ob pw")
        ProxyPasswords.read = { KeychainStore.read(server: $0.keychainServer, username: "proxy") }
        ProxyPasswords.readObfs = { KeychainStore.read(server: $0.keychainServer, username: "proxy-obfs") }
        let hyLine = hyRoute.serverLine(password: ProxyPasswords.password(for: hyRoute),
                                        obfsPassword: ProxyPasswords.obfsPassword(for: hyRoute))
        check("hysteria2 serverLine encodes fields and secrets",
              hyLine.hasPrefix("hysteria2 203.0.113.10 443%2C20000-50000 auth=sec%40ret ")
              && hyLine.contains("sni=edge.example.com") && hyLine.contains("pin=\(pin)")
              && hyLine.contains("obfs=salamander") && hyLine.contains("obfs_password=ob%20pw")
              && hyLine.contains("upmbps=50") && hyLine.contains("downmbps=200") && hyLine.contains("hop=20"))
        let hyDisplay = ProxyLink.display(hyRoute)
        check("hysteria2 editing line hides auth and obfs-password",
              hyDisplay.hasPrefix("hysteria2://203.0.113.10:443,20000-50000/?")
              && !hyDisplay.contains("sec@ret") && !hyDisplay.contains("ob pw")
              && hyDisplay.contains("obfs=salamander") && hyDisplay.contains("pinSHA256=\(pin)"))
        check("hysteria2 rowSubtitle shows Hysteria2 type label", hyRoute.rowSubtitle == "Hysteria2 · 203.0.113.10:443,20000-50000")
        var hintSettings = AppSettings()
        hintSettings.autoLAN = false
        hintSettings.directSites = [DirectSite(name: "direct.example.com", domains: ["direct.example.com"])]
        check("a new proxy server outside the direct list and LAN still goes through Cisco",
              ProxyLink.serverStillThroughCisco(host: "203.0.113.10", settings: hintSettings)
              && !ProxyLink.serverStillThroughCisco(host: "sub.direct.example.com", settings: hintSettings)
              && !ProxyLink.serverStillThroughCisco(host: "192.168.1.5", settings: hintSettings))
        // Every proxy's own server goes around Cisco (§69.21, §70.6).
        var aroundSettings = AppSettings()
        aroundSettings.autoLAN = false
        aroundSettings.proxyRoutes = [
            hyRoute,
            ProxyRoute(name: "named", kind: .hysteria2, host: "Hy.Example.net", port: 443, sites: ["example.org"]),
            ProxyRoute(name: "off", kind: .hysteria2, host: "198.51.100.9", port: 443, sites: ["example.org"], enabled: false),
            ProxyRoute(name: "socks", kind: .socks5, host: "198.51.100.8", port: 1080, sites: ["example.org"]),
            ProxyRoute(name: "http", kind: .http, host: "proxy.example.org", port: 8080, sites: ["example.org"]),
            ProxyRoute(name: "local", kind: .socks5, host: "127.0.0.1", port: 7890, sites: ["example.org"]),
            ProxyRoute(name: "again", kind: .socks5, host: "198.51.100.8", port: 1081, sites: ["example.net"]),
        ]
        check("every enabled proxy server becomes a direct entry (names as full:, addresses as /32), loopback and duplicates skipped",
              aroundSettings.proxyServerDirectRules == ["full:hy.example.net", "full:proxy.example.org"]
              && aroundSettings.proxyServerDirectNetworks == ["203.0.113.10/32", "198.51.100.8/32"]
              && aroundSettings.effectiveAllowNetworks.contains("203.0.113.10/32")
              && aroundSettings.effectiveAllowNetworks.contains("198.51.100.8/32")
              && !aroundSettings.effectiveAllowNetworks.contains("198.51.100.9/32")
              && !aroundSettings.effectiveAllowNetworks.contains(where: { $0.hasPrefix("127.") }))
        check("the split-off rule text carries the proxy servers before the proxies",
              aroundSettings.proxyRuleText.hasPrefix(
                  "full:hy.example.net\nfull:proxy.example.org\n"
                  + "directserver:hy.example.net\ndirectserver:proxy.example.org\nproxy:0 hysteria2 "
              )
              && aroundSettings.directRuleText.contains("directserver:proxy.example.org"))
        check("a saved proxy server counts as going around Cisco when edited",
              !ProxyLink.serverStillThroughCisco(host: "203.0.113.10", settings: aroundSettings)
              && !ProxyLink.serverStillThroughCisco(host: "Proxy.Example.org", settings: aroundSettings))
        aroundSettings.proxiesPaused = true
        check("paused proxies send no server around Cisco",
              aroundSettings.proxyServerDirectRules.isEmpty && aroundSettings.proxyServerDirectNetworks.isEmpty)
        ProxyPasswords.delete(for: hyRoute)
        check("deleting hysteria2 route removes both vault entries",
              memVault["proxy@proxy-\(hyRoute.id.uuidString)"] == nil
              && memVault["proxy-obfs@proxy-\(hyRoute.id.uuidString)"] == nil)

        // Trojan and backups (spec/trojan-proxy.md, DESIGN §一百一十七).
        let tj = ProxyLink.parse("trojan://p%40ss@proxy.example.net:8443?sni=cdn.example.net#备用").link
        check("trojan link parses with password, port, sni and name",
              tj?.kind == .trojan && tj?.host == "proxy.example.net" && tj?.port == 8443 && tj?.password == "p@ss"
              && tj?.sni == "cdn.example.net" && tj?.name == "备用" && tj?.summary.hasPrefix("Trojan · proxy.example.net:8443") == true)
        check("trojan refuses insecure, websocket and IP without sni/pin",
              ProxyLink.parse("trojan://p@proxy.example.net?allowInsecure=1").problem?.contains("证书") == true
              && ProxyLink.parse("trojan://p@proxy.example.net?type=ws").problem?.contains("type=ws") == true
              && ProxyLink.parse("trojan://p@203.0.113.7").problem?.contains("pinSHA256") == true)
        var tjRoute = ProxyRoute(name: "备用", kind: .trojan, host: "proxy.example.net", port: 8443, sites: [],
                                 passwordStamp: "t1", sni: "cdn.example.net")
        tjRoute.viaCisco = true
        check("trojan keeps its password without a user name",
              ProxyPasswords.save("p w", for: tjRoute) && ProxyPasswords.password(for: tjRoute) == "p w")
        check("trojan serverLine encodes password, sni and the Cisco switch",
              tjRoute.serverLine(password: "p w") == "trojan proxy.example.net 8443 auth=p%20w sni=cdn.example.net cisco=1")
        check("trojan editing line and row hide the password",
              ProxyLink.display(tjRoute) == "trojan://proxy.example.net:8443?sni=cdn.example.net"
              && tjRoute.rowSubtitle == "Trojan · proxy.example.net:8443 · 直连不通时经 Cisco")
        var backupSettings = AppSettings()
        var hyMain = ProxyRoute(name: "主", kind: .hysteria2, host: "hy.example.net", port: 443, sites: ["example.org"])
        hyMain.fallbackID = tjRoute.id
        let unused = ProxyRoute(name: "闲置", kind: .socks5, host: "198.51.100.8", port: 1080, sites: [])
        backupSettings.proxyRoutes = [hyMain, unused, tjRoute]
        check("a backup without sites runs; a proxy without sites that nobody uses does not",
              backupSettings.activeProxyRoutes.map(\.name) == ["主", "备用"])
        check("the backup goes to the service as a fallback line by index",
              backupSettings.proxyLines.contains("fallback:0:1")
              && backupSettings.proxyLines.contains(where: { $0.hasPrefix("proxy:1 trojan proxy.example.net 8443 ") }))
        let names = { (routes: [ProxyRoute]) in routes.map(\.name) }
        check("dragging a proxy places it at the row it is dropped on",
              names(backupSettings.proxyRoutes!.movingProxy(from: 2, to: 0)) == ["备用", "主", "闲置"]
              && names(backupSettings.proxyRoutes!.movingProxy(from: 0, to: 2)) == ["闲置", "备用", "主"]
              && names(backupSettings.proxyRoutes!.movingProxy(from: 1, to: 9)) == ["主", "闲置", "备用"])
        var dragged = backupSettings
        dragged.proxyRoutes = dragged.proxyRoutes!.movingProxy(from: 2, to: 0)
        check("after a drag the service gets the new order, the backup still by its id",
              dragged.proxyLines.contains(where: { $0.hasPrefix("proxy:0 trojan proxy.example.net 8443 ") })
              && dragged.proxyLines.contains("fallback:1:0"))
        backupSettings.proxyRoutes![2].enabled = false
        check("a disabled backup sends no fallback line",
              !backupSettings.proxyLines.contains(where: { $0.hasPrefix("fallback:") }))
        // All TCP-based proxies support viaCisco; QUIC-based (HY2, TUIC) do not.
        check("TCP proxy kinds support viaCisco, QUIC kinds do not",
              ProxyRoute.Kind.vless.supportsViaCisco && ProxyRoute.Kind.ss2022.supportsViaCisco
              && ProxyRoute.Kind.trojan.supportsViaCisco && ProxyRoute.Kind.anytls.supportsViaCisco
              && ProxyRoute.Kind.vmess.supportsViaCisco && ProxyRoute.Kind.socks5.supportsViaCisco
              && ProxyRoute.Kind.http.supportsViaCisco
              && !ProxyRoute.Kind.hysteria2.supportsViaCisco && !ProxyRoute.Kind.tuic.supportsViaCisco)
        var vlCisco = ProxyRoute(name: "VL", kind: .vless, host: "203.0.113.10", port: 8443, sites: ["example.org"],
                                 sni: "www.example.com", uuidStamp: "u1",
                                 publicKey: "c3ByaW5nLXB1YmxpYy1rZXktMzItYnl0ZXMtZXhhbXA", fingerprint: "chrome")
        vlCisco.viaCisco = true
        check("vless serverLine encodes cisco=1 and rowSubtitle shows Cisco note",
              vlCisco.serverLine(password: nil, uuid: "11111111-2222-3333-4444-555555555555").hasSuffix(" cisco=1")
              && vlCisco.rowSubtitle.contains("直连不通时经 Cisco"))
        var ssCisco = ProxyRoute(name: "SS", kind: .ss2022, host: "203.0.113.10", port: 8388, sites: ["example.org"],
                                 passwordStamp: "p1", method: "2022-blake3-aes-128-gcm")
        ssCisco.viaCisco = true
        check("ss2022 serverLine encodes cisco=1",
              ssCisco.serverLine(password: "AAAAAAAAAAAAAAAAAAAAAA==").hasSuffix(" cisco=1"))
        var s5Cisco = ProxyRoute(name: "S5", kind: .socks5, host: "203.0.113.10", port: 1080, sites: ["example.org"])
        s5Cisco.viaCisco = true
        check("socks5 serverLine encodes trailing cisco=1",
              s5Cisco.serverLine(password: nil) == "socks5 203.0.113.10 1080 cisco=1")
        ProxyPasswords.delete(for: tjRoute)

        // Five new managed protocols + safe downgrade / 0.7.21 compatibility (spec/sing-box-proxy.md §4).
        let vl = ProxyLink.parse("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:8443?encryption=none&security=reality&sni=www.example.com&fp=chrome&pbk=c3ByaW5nLXB1YmxpYy1rZXktMzItYnl0ZXMtZXhhbXA&sid=a1b2c3d4&flow=xtls-rprx-vision#VL").link
        check("vless-reality link parses",
              vl?.kind == .vless && vl?.uuid == "11111111-2222-3333-4444-555555555555" && vl?.fingerprint == "chrome")
        let at = ProxyLink.parse("anytls://anypw@proxy.example.net:9443?sni=any.example.net#AT").link
        check("anytls link parses", at?.kind == .anytls && at?.password == "anypw")
        let ss = ProxyLink.parse("ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@203.0.113.10:8388#SS").link
        check("ss2022 link parses", ss?.kind == .ss2022 && ss?.method == "2022-blake3-aes-128-gcm" && ss?.password == "AAAAAAAAAAAAAAAAAAAAAA==")
        let tu = ProxyLink.parse("tuic://22222222-3333-4444-5555-666666666666:tuicpw@proxy.example.net:8443?sni=tuic.example.net&congestion_control=bbr&alpn=h3&udp_relay_mode=native#TU").link
        check("tuic link parses", tu?.kind == .tuic && tu?.uuid == "22222222-3333-4444-5555-666666666666" && tu?.password == "tuicpw")
        let vmJson = #"{"v":"2","ps":"VM","add":"proxy.example.net","port":"2053","id":"33333333-4444-5555-6666-777777777777","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.net","path":"/ws?token=tok1","tls":"tls","sni":"ws.example.net"}"#
        let vm = ProxyLink.parse("vmess://" + Data(vmJson.utf8).base64EncodedString()).link
        check("vmess-wss link parses", vm?.kind == .vmess && vm?.tls == true && vm?.wsPath == "/ws?token=tok1")

        // Verify encoding of a new managed protocol is inert for 0.7.21 decoders (never dials SOCKS5)
        // while round-tripping losslessly in the new decoder.
        struct Legacy0721Route: Decodable {
            enum OldKind: String, Decodable { case socks5, http, hysteria2, trojan }
            let kind: OldKind
            let host: String
            let port: Int
            let username: String?
            let passwordStamp: String?
            enum CodingKeys: String, CodingKey { case kind, host, port, username, passwordStamp }
            init(from decoder: Decoder) throws {
                let c = try decoder.container(keyedBy: CodingKeys.self)
                kind = (try? c.decodeIfPresent(OldKind.self, forKey: .kind)) ?? .socks5
                host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
                port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
                username = try c.decodeIfPresent(String.self, forKey: .username)
                passwordStamp = try c.decodeIfPresent(String.self, forKey: .passwordStamp)
            }
        }
        var vlRoute = ProxyRoute(name: "VL", kind: .vless, host: "203.0.113.10", port: 8443, sites: ["example.org"],
                                 sni: "www.example.com", uuidStamp: "u1", publicKey: "c3ByaW5nLXB1YmxpYy1rZXktMzItYnl0ZXMtZXhhbXA",
                                 shortID: "a1b2c3d4", fingerprint: "chrome", flow: "xtls-rprx-vision")
        let encodedVl = try! JSONEncoder().encode(vlRoute)
        let oldDecoded = try! JSONDecoder().decode(Legacy0721Route.self, from: encodedVl)
        check("0.7.21 decoder sees inert host/port for new managed protocol (never dials SOCKS5)",
              oldDecoded.host.isEmpty && oldDecoded.port == 0 && oldDecoded.username == nil && oldDecoded.passwordStamp == nil)
        let newDecoded = try! JSONDecoder().decode(ProxyRoute.self, from: encodedVl)
        check("new decoder round-trips versioned managed protocol cleanly",
              newDecoded.kind == .vless && newDecoded.host == "203.0.113.10" && newDecoded.port == 8443
              && newDecoded.publicKey == vlRoute.publicKey && newDecoded.unsupportedKind == nil)
        check("vless display hides uuid and serverLine includes uuid",
              !ProxyLink.display(vlRoute).contains("11111111")
              && vlRoute.serverLine(password: nil, uuid: "11111111-2222-3333-4444-555555555555").hasPrefix("vless 203.0.113.10 8443 uuid=11111111-2222-3333-4444-555555555555 "))

        // 0.7.21 legacy JSON fixture (trojan + hysteria2) decodes identically.
        let legacyFixture = Data(#"{"name":"旧 Trojan","kind":"trojan","host":"proxy.example.net","port":443,"sites":["example.org"],"enabled":true,"passwordStamp":"p1","sni":"proxy.example.net","viaCisco":true}"#.utf8)
        let decodedLegacy = try! JSONDecoder().decode(ProxyRoute.self, from: legacyFixture)
        check("0.7.21 trojan fixture decodes identically",
              decodedLegacy.kind == .trojan && decodedLegacy.host == "proxy.example.net" && decodedLegacy.port == 443
              && decodedLegacy.passwordStamp == "p1" && decodedLegacy.viaCisco == true && decodedLegacy.unsupportedKind == nil)

        // Unknown future protocol preserves rules and fails closed.
        let futureFixture = Data(#"{"name":"未来","kind":"unsupported","host":"","port":0,"managedKind":"futureproto","managedHost":"203.0.113.9","managedPort":443,"sites":["example.org"],"enabled":true}"#.utf8)
        let decodedFuture = try! JSONDecoder().decode(ProxyRoute.self, from: futureFixture)
        check("unknown future protocol preserves rules and fails closed",
              decodedFuture.unsupportedKind == "futureproto" && decodedFuture.sites == ["example.org"]
              && decodedFuture.serverLine(password: nil) == "socks5 invalid 0")
        vlRoute.sites = []

        // Strict URI rejections via Swift ProxyLink.parse + Rust FFI.
        let dupTlsJson = #"{"v":"2","ps":"dup","add":"proxy.example.net","port":"2053","id":"33333333-4444-5555-6666-777777777777","aid":"0","net":"ws","path":"/ws","tls":"tls","tls":""}"#
        check("vmess duplicate JSON key tls is rejected",
              ProxyLink.parse("vmess://" + Data(dupTlsJson.utf8).base64EncodedString()).link == nil)
        check("vmess edit format with malformed tls and sni is rejected",
              ProxyLink.parse("vmess://proxy.example.net:2053?tls=malformed&sni=ws.example.net").link == nil)
        check("unsupported non-empty alpn and fp are rejected",
              ProxyLink.parse("trojan://pw@proxy.example.net:443?alpn=h2").link == nil
              && ProxyLink.parse("trojan://pw@proxy.example.net:443?fp=madeUp").link == nil
              && ProxyLink.parse("vmess://proxy.example.net:2053?tls=1&alpn=h2").link == nil
              && ProxyLink.parse("vmess://proxy.example.net:2053?tls=1&fp=madeUp").link == nil)
        let vmPlainNone = ProxyRoute(name: "VM无加密", kind: .vmess, host: "proxy.example.net", port: 2053,
                                     sites: ["example.org"], vmessSecurity: "none", wsPath: "/ws", vmessTLS: false)
        let vmPlainZero = ProxyRoute(name: "VM零加密", kind: .vmess, host: "proxy.example.net", port: 2053,
                                     sites: ["example.org"], vmessSecurity: "zero", wsPath: "/ws", vmessTLS: false)
        check("vmess plaintext with scy=none/zero reports 无加密 in subtitle",
              vmPlainNone.rowSubtitle.contains("无加密") && vmPlainZero.rowSubtitle.contains("无加密"))

        // TUIC serverLine uses udpmode= matching Rust TuicSpec::parse_rule_line.
        let tuRoute = ProxyRoute(name: "TU", kind: .tuic, host: "proxy.example.net", port: 8443, sites: ["example.org"],
                                 sni: "tuic.example.net", uuidStamp: "tu1", alpn: ["h3"],
                                 congestionControl: "bbr", udpRelayMode: "native")
        check("tuic serverLine encodes udpmode=native",
              tuRoute.serverLine(password: "tuicpw", uuid: "22222222-3333-4444-5555-666666666666").contains("udpmode=native"))

        // VMess wsPathStamp missing secret MUST fail closed (wspath=%00, never wspath=/).
        let vmSecretRoute = ProxyRoute(name: "VM密路径", kind: .vmess, host: "proxy.example.net", port: 2053,
                                       sites: ["example.org"], sni: "ws.example.net", uuidStamp: "u-vm",
                                       vmessSecurity: "auto", wsPath: nil, wsPathStamp: "wp-missing", vmessTLS: true)
        ProxyPasswords.clearCache()
        check("vmess missing wsPathStamp secret returns nil from ProxyPasswords.wsPath",
              ProxyPasswords.wsPath(for: vmSecretRoute) == nil)
        let missingWsLine = vmSecretRoute.serverLine(password: nil, uuid: "33333333-4444-5555-6666-777777777777",
                                                     wsPath: ProxyPasswords.wsPath(for: vmSecretRoute))
        check("vmess missing wsPathStamp secret fails closed in serverLine instead of sending wspath=/",
              missingWsLine.contains("wspath=%00") && !missingWsLine.contains("wspath=%2F"))

        // Atomic Keychain commit with in-memory vault write-failure tests (spec/sing-box-proxy.md §4):
        // TUIC, VMess, and cross-protocol edit must leave old credentials & route stamps untouched on failure.
        var failVaultWrites = false
        var vaultWriteCalls = 0
        SecretVault.save = { all, _ in
            vaultWriteCalls += 1
            if failVaultWrites { return false }
            memVault = all
            return true
        }

        // 1. TUIC commit write failure (UUID + password).
        var tuicCommit = ProxyRoute(name: "TU", kind: .tuic, host: "proxy.example.net", port: 8443, sites: ["example.org"])
        tuicCommit.applyProtocolFields(from: tu!)
        let vaultBeforeTuic = memVault
        failVaultWrites = true
        vaultWriteCalls = 0
        let tuicFailed = ProxyPasswords.commitSecrets(for: &tuicCommit, link: tu!,
                                                      keepsPassword: false, keepsObfsPassword: false,
                                                      keepsUUID: false, keepsWsPath: false)
        check("TUIC vault write failure aborts atomically with zero partial secrets",
              !tuicFailed && vaultWriteCalls == 1 && memVault == vaultBeforeTuic
              && tuicCommit.uuidStamp == nil && tuicCommit.passwordStamp == nil)

        // 2. VMess commit write failure (UUID + tokenized wsPath).
        var vmessCommit = ProxyRoute(name: "VM", kind: .vmess, host: "proxy.example.net", port: 2053, sites: ["example.org"])
        vmessCommit.applyProtocolFields(from: vm!)
        let vaultBeforeVmess = memVault
        vaultWriteCalls = 0
        let vmessFailed = ProxyPasswords.commitSecrets(for: &vmessCommit, link: vm!,
                                                       keepsPassword: false, keepsObfsPassword: false,
                                                       keepsUUID: false, keepsWsPath: false)
        check("VMess vault write failure aborts atomically with zero partial secrets",
              !vmessFailed && vaultWriteCalls == 1 && memVault == vaultBeforeVmess
              && vmessCommit.uuidStamp == nil && vmessCommit.wsPathStamp == nil)

        // 3. Cross-protocol edit (Hysteria2 with auth + obfs-password -> TUIC):
        //    write failure MUST NOT prune old Hysteria2 secrets; success prunes old & writes new in ONE write.
        failVaultWrites = false
        let crossID = UUID()
        let crossRoute = ProxyRoute(id: crossID, name: "跨协议", kind: .hysteria2, host: "203.0.113.10", port: 443,
                                    sites: ["example.org"], passwordStamp: "old-p", hysteriaPorts: "443",
                                    sni: "edge.example.com", obfs: "salamander", obfsPasswordStamp: "old-o")
        _ = ProxyPasswords.save("old-hy-auth", for: crossRoute)
        _ = ProxyPasswords.saveObfs("old-hy-obfs", for: crossRoute)
        let vaultWithOldHy = memVault
        var crossDraft = crossRoute
        crossDraft.applyProtocolFields(from: tu!)
        failVaultWrites = true
        vaultWriteCalls = 0
        let crossFailed = ProxyPasswords.commitSecrets(for: &crossDraft, link: tu!,
                                                       keepsPassword: false, keepsObfsPassword: false,
                                                       keepsUUID: false, keepsWsPath: false)
        check("cross-protocol edit vault write failure preserves old Hysteria2 secrets intact",
              !crossFailed && vaultWriteCalls == 1 && memVault == vaultWithOldHy
              && memVault["proxy@proxy-\(crossID.uuidString)"] == "old-hy-auth"
              && memVault["proxy-obfs@proxy-\(crossID.uuidString)"] == "old-hy-obfs"
              && crossDraft.uuidStamp == nil)

        failVaultWrites = false
        vaultWriteCalls = 0
        let crossOk = ProxyPasswords.commitSecrets(for: &crossDraft, link: tu!,
                                                   keepsPassword: false, keepsObfsPassword: false,
                                                   keepsUUID: false, keepsWsPath: false)
        check("cross-protocol edit succeeds in ONE atomic vault write and prunes old obfs-password",
              crossOk && vaultWriteCalls == 1
              && memVault["proxy@proxy-\(crossID.uuidString)"] == "tuicpw"
              && memVault["proxy-uuid@proxy-\(crossID.uuidString)"] == "22222222-3333-4444-5555-666666666666"
              && memVault["proxy-obfs@proxy-\(crossID.uuidString)"] == nil
              && crossDraft.obfsPasswordStamp == nil && crossDraft.uuidStamp != nil && crossDraft.passwordStamp != nil)
        ProxyPasswords.delete(for: crossDraft)

        // IDN rules (DESIGN §146.8): UI keeps readable Unicode text; invalid/overlong IDN and
        // non-ASCII keywords fail immediately with clear Chinese feedback.
        check("IDN bare domain preserved for UI display",
              ListRule.parse("例子.测试") == .domain("例子.测试")
              && ListRule.parse("例子。测试")?.text == "例子.测试")
        check("IDN full: and domain: preserved for UI display",
              ListRule.parse("full:子.例子.测试")?.text == "full:子.例子.测试"
              && ListRule.parse("domain:MÜNCHEN.DE")?.text == "münchen.de")
        // 60 repeated CJK chars encode to a 66-byte Punycode label (> 63-byte DNS label cap).
        let overlongIDN = String(repeating: "测", count: 60) + ".测试"
        check("overlong IDN label rejected immediately with Punycode hint",
              ListRule.parse(overlongIDN) == nil
              && (ListRule.problem(overlongIDN)?.contains("Punycode") == true))
        check("malformed edge-hyphen IDN rejected immediately",
              ListRule.parse("-例子.测试") == nil && ListRule.parse("例子-.测试") == nil)
        check("non-ASCII keyword rejected immediately with clear Chinese hint",
              ListRule.parse("keyword:例子") == nil
              && (ListRule.problem("keyword:例子")?.contains("中文域名") == true))

        // Combining diacritics / IDN NFC normalization (review-a #6):
        // Swift `==` uses canonical equivalence, so compare raw UTF-8 bytes to verify true NFC.
        func exactUTF8(_ actual: String?, _ expected: String) -> Bool {
            guard let actual else { return false }
            return Array(actual.utf8) == Array(expected.utf8)
        }
        let nfdMuenchen = "mu\u{0308}nchen.de"
        let nfcMuenchen = "m\u{00FC}nchen.de"
        let nfdEcole = "e\u{0301}cole.fr"
        let nfcEcole = "\u{00E9}cole.fr"
        let nfdManana = "man\u{0303}ana.com"
        let nfcManana = "ma\u{00F1}ana.com"
        check("UI/CLI ListRule.parse normalizes NFD domain/full/Clash lines to NFC UTF-8",
              exactUTF8(ListRule.parse(nfdMuenchen)?.text, nfcMuenchen)
              && exactUTF8(ListRule.parse("full:\(nfdEcole)")?.text, "full:\(nfcEcole)")
              && exactUTF8(ListRule.parse("domain:MU\u{0308}NCHEN.DE")?.text, nfcMuenchen)
              && exactUTF8(ListRule.parse("DOMAIN-SUFFIX,\(nfdMuenchen),DIRECT")?.text, nfcMuenchen)
              && exactUTF8(ListRule.parse("domain:mu\u{0308}nchen", allowSingleLabelSuffix: true)?.text, "domain:m\u{00FC}nchen")
              && exactUTF8(DirectSites.clean("https://\(nfdMuenchen)/path"), nfcMuenchen))
        check("uncomposable combining mark rejected with clear Chinese hint",
              ListRule.parse("z\u{0308}.example") == nil
              && (ListRule.problem("z\u{0308}.example")?.contains("组合音标") == true))

        // Old persisted settings carrying NFD rules must be normalized to NFC on load (both strict & salvage).
        let legacyNFDJSON = """
        {
          "notificationAggregation": true,
          "globalHotkeyEnabled": false,
          "directCustom": ["\(nfdMuenchen)"],
          "directSites": [{"name": "\(nfdMuenchen)", "domains": ["\(nfdMuenchen)", "full:\(nfdEcole)"]}],
          "directExceptions": ["full:\(nfdEcole)"],
          "proxyRoutes": [{
            "id": "00000000-0000-0000-0000-000000000002",
            "name": "P",
            "kind": "socks5",
            "host": "127.0.0.1",
            "port": 1080,
            "sites": ["\(nfdMuenchen)"],
            "exceptions": ["full:\(nfdManana)"],
            "enabled": true
          }],
          "tunnelDNS": {
            "dns": {"primary": "1.1.1.1", "doh": false},
            "rules": ["\(nfdManana)", "domain:mu\u{0308}nchen"]
          },
          "egressProtection": {
            "enabled": true,
            "groups": [{
              "id": 1,
              "name": "G",
              "sites": ["\(nfdMuenchen)"],
              "exceptions": ["full:\(nfdEcole)"],
              "expect": ["US"],
              "unverified": "block",
              "enabled": true
            }]
          }
        }
        """
        let decodedStrict = ProfileStore.decodeAppSettings(from: Data(legacyNFDJSON.utf8))
        let st = decodedStrict.settings
        check("old stored settings normalize all NFD rule fields to NFC on strict load",
              !decodedStrict.unreadable
              && exactUTF8(st.directCustom?.first, nfcMuenchen)
              && exactUTF8(st.directSites?.first?.name, nfcMuenchen)
              && exactUTF8(st.directSites?.first?.domains.first, nfcMuenchen)
              && exactUTF8(st.directSites?.first?.domains.last, "full:\(nfcEcole)")
              && exactUTF8(st.directExceptions?.first, "full:\(nfcEcole)")
              && exactUTF8(st.proxyRoutes?.first?.sites.first, nfcMuenchen)
              && exactUTF8(st.proxyRoutes?.first?.exceptions?.first, "full:\(nfcManana)")
              && exactUTF8(st.tunnelDNS?.rules.first, nfcManana)
              && exactUTF8(st.tunnelDNS?.rules.last, "domain:m\u{00FC}nchen")
              && exactUTF8(st.egressProtection?.groups.first?.sites.first, nfcMuenchen)
              && exactUTF8(st.egressProtection?.groups.first?.exceptions?.first, "full:\(nfcEcole)"))

        // Salvage path (unknown egress unverified enum forces per-field salvage) must also NFC-normalize.
        let salvageNFDJSON = legacyNFDJSON.replacingOccurrences(of: "\"unverified\": \"block\"", with: "\"unverified\": \"futureMode\"")
        let decodedSalvage = ProfileStore.decodeAppSettings(from: Data(salvageNFDJSON.utf8))
        let sv = decodedSalvage.settings
        check("old stored settings normalize NFD rules to NFC on salvage load",
              decodedSalvage.unreadable && decodedSalvage.salvagedAny
              && exactUTF8(sv.directSites?.first?.domains.first, nfcMuenchen)
              && exactUTF8(sv.tunnelDNS?.rules.first, nfcManana)
              && exactUTF8(sv.egressProtection?.groups.first?.sites.first, nfcMuenchen))

        print("list-rules FAILS=\(fails)")
        exit(fails == 0 ? 0 : 1)
    }
}
