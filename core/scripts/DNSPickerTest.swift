import Foundation

@main enum DNSPickerTest {
    static func main() {
        let old = DNSOverride(primary: "https://dns.google/dns-query", backup: nil, doh: true,
                              fallback: .init(target: .routeDefault))
        var draft = RouteDNSDraft(old)
        precondition(draft.value == old)
        precondition(draft.candidates.filter { $0.name == "Google" }.map(\.address).contains("https://8.8.4.4/dns-query"))
        let google = old.primary
        let cloudflare = "https://1.1.1.1/dns-query"
        draft.select(cloudflare, primary: true)
        draft.select(google, primary: false)
        precondition(draft.value?.primary == cloudflare && draft.value?.backup == google)
        draft.select(google, primary: true)
        precondition(draft.value?.primary == google && draft.value?.backup == cloudflare)
        draft.select(google, primary: false)
        precondition(draft.value?.backup == cloudflare)
        draft.pair.second = ""
        precondition(draft.value == old)
        draft.doh = false
        precondition(draft.candidates.allSatisfy { !$0.address.hasPrefix("https:") })
        draft.doh = true
        precondition(draft.value == old)
        let custom = DNSOverride(primary: "https://dns.example.net/dns-query",
                                 backup: "https://dns.example.org/dns-query", doh: true, fallback: nil)
        let imported = RouteDNSDraft(custom)
        precondition(imported.value == custom && Set(imported.candidates.map(\.address)).isSuperset(of: [custom.primary, custom.backup!]))
        var h = DNSPickerHistory()
        for _ in 0..<10 { h.record(.init(epoch: 4, status: "ok", millis: 12), for: google) }
        h.record(.init(epoch: 4, status: "timeout", millis: nil), for: google)
        precondition(h.rows[google]?.count == 10 && h.rows[google]?.last?.text == "超时")
        h.record(.init(epoch: 5, status: "ok", millis: 0), for: cloudflare)
        h.record(.init(epoch: 4, status: "ok", millis: 10), for: google)
        precondition(h.rows[google] == nil && h.rows[cloudflare]?.count == 1)
        h.record(.init(epoch: 5, status: "applyFirst", millis: nil), for: google)
        precondition(h.notices[google] == "应用后可测" && h.rows[google] == nil)
        print("PASS DNS picker roles, imported addresses, fallback and bounded history")
    }
}
