import CoreWLAN
import SwiftUI

@_silgen_name("ac_net_quality")
private func ac_net_quality(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_net_quality_reset")
private func ac_net_quality_reset()
@_silgen_name("ac_net_quality_checkup")
private func ac_net_quality_checkup(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func net_quality_string_free(_ s: UnsafeMutablePointer<CChar>?)

/// The panel's network health (spec/panel-network-quality.md, DESIGN
/// §一百一十二, §一百二十七): how each segment does and what to do, judged and
/// worded in Rust; drawn by PanelPathCard.
struct NetVerdict: Codable, Equatable {
    struct Seg: Codable, Equatable {
        /// ok, slow or down for the segment itself; pending, unknown or
        /// unreached (the hop before it is down) without an answer.
        var level: String
        var name: String
        /// The value only: "4 ms", "通", "不通", "到不了", "测不到", "…".
        var text: String
        var help: String
    }
    struct Action: Codable, Equatable {
        /// wifi, network or proxy.
        var kind: String
        var title: String
    }
    /// pending, ok, slow or down.
    var level: String
    /// local, exit, tunnel or proxy: the first one at fault.
    var root: String?
    var headline: String
    var advice: String?
    var action: Action?
    var note: String?
    var local: Seg
    /// 直连, and the way the other two take out.
    var exit: Seg
    var tunnel: Seg?
    var proxy: Seg?

    /// The Cisco row's own words: only a tunnel that is itself down.
    var tunnelDown: Bool { tunnel?.level == "down" }

    /// Before the first answer: the path's shape, nothing measured yet.
    static func pending(vpn: Bool, proxy: Bool) -> NetVerdict {
        let seg = { (name: String) in Seg(level: "pending", name: name, text: "…", help: "检测中") }
        return NetVerdict(level: "pending", root: nil, headline: "检测中…", advice: nil, action: nil, note: nil,
                          local: seg("Wi-Fi"), exit: seg("直连"), tunnel: vpn ? seg("Cisco") : nil,
                          proxy: proxy ? seg("代理") : nil)
    }
}

/// One request to the Rust core; the panel's own knowledge of the moment.
struct NetQualityInput: Encodable, Equatable {
    struct Proxy: Encodable, Equatable {
        var level: String
        var millis: Int?
        var text: String
    }
    var probe = false
    var physical: String?
    var wifi: String?
    var rssi: Int?
    var gateway: String?
    var vpn = false
    /// We are the ones who paused the network.
    var held = false
    var hosts: [String] = []
    var proxy: Proxy?
    var dns: String?
}

/// Runs only while the panel shows it: a round every 2 s, off the main
/// thread (a round waits up to ~2.5 s). The window lives in Rust, so a
/// reopened panel shows the last answer at once (kept a minute).
final class NetworkQuality: ObservableObject {
    @Published private(set) var verdict: NetVerdict?
    private var running = false
    private var last = Date.distantPast
    private var previewing = false

    func showPreview(_ sample: NetVerdict) { previewing = true; verdict = sample }

    /// The connection changed: earlier rounds measured another path.
    func reset() {
        guard !previewing else { return }
        ac_net_quality_reset()
        verdict = nil
        last = .distantPast
    }

    /// The last answer, without measuring (panel just opened).
    func load(_ input: NetQualityInput) { run(input, probe: false) }

    func checkIfDue(_ input: NetQualityInput) {
        guard !previewing, !running, Date().timeIntervalSince(last) >= 2 else { return }
        last = Date()
        run(input, probe: true)
    }

    private func run(_ input: NetQualityInput, probe: Bool) {
        guard !previewing else { return }
        let work = { () -> NetVerdict? in
            var request = input
            request.probe = probe
            Self.fillPhysical(&request)
            guard let data = try? JSONEncoder().encode(request), let json = String(data: data, encoding: .utf8),
                  let raw = ac_net_quality(json) else { return nil as NetVerdict? }
            defer { net_quality_string_free(raw) }
            return try? JSONDecoder().decode(NetVerdict.self, from: Data(String(cString: raw).utf8))
        }
        guard probe else {
            if let verdict = work(), verdict.level != "pending" || self.verdict == nil { self.verdict = verdict }
            return
        }
        running = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let verdict = work()
            DispatchQueue.main.async {
                guard let self else { return }
                self.running = false
                if let verdict { self.verdict = verdict }
            }
        }
    }

    /// The Mac's physical interface and Wi-Fi signal (configd and
    /// CoreWLAN; the signal needs no location permission, only the SSID
    /// would). Rust prefers the interface the gateway is routed through.
    static func fillPhysical(_ input: inout NetQualityInput) {
        let wifi = CWWiFiClient.shared().interface()
        input.wifi = wifi?.interfaceName
        input.rssi = wifi.map { $0.rssiValue() }.flatMap { $0 < 0 ? $0 : nil }
        input.physical = PhysicalNetwork.current()?.interface
    }

    /// The 体检 row: three rounds of its own (Rust), about 6 s; never on
    /// the main thread.
    static func checkup(_ input: NetQualityInput) -> LeakCheckItem? {
        var request = input
        fillPhysical(&request)
        guard let data = try? JSONEncoder().encode(request), let json = String(data: data, encoding: .utf8),
              let raw = ac_net_quality_checkup(json) else { return nil }
        defer { net_quality_string_free(raw) }
        struct Row: Decodable { var passed: Bool; var warning: Bool; var informational: Bool; var detail: String }
        guard let row = try? JSONDecoder().decode(Row.self, from: Data(String(cString: raw).utf8)) else { return nil }
        return LeakCheckItem(id: "connection.quality", warning: row.warning, item: "网络状况", passed: row.passed,
                             informational: row.informational, detail: row.detail)
    }

    /// The probe hosts the panel already used (§69.8).
    static var hosts: [String] { Reachability.probes.compactMap(\.host) }
}

extension HelperClient {
    /// The connected VPN's gateway "ip:port" (§一百一十二): the address the
    /// relay pinned.
    func vpnGatewayEndpoint(server: String) -> String? {
        let target = GatewayAddress(CiscoProfiles.resolve(server))
        if let live = relay?.gatewayEndpoint { return live }
        // The settings process has no relay: the address the session
        // pinned and remembered (§30.6).
        guard let target, let last = GatewayMemory.load(target.host).last else { return nil }
        return "\(last):\(target.port)"
    }
}
