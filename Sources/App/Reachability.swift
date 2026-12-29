import Foundation

/// Does the Mac get anywhere through Cisco or the proxies (DESIGN §134.5,
/// §26.11)? Logged in and usable are two things: the icon kept its green
/// lock on 2026-12-29 while no site opened. Rust (`on_demand/runtime/
/// reachability.rs`) decides when to look and what it means; this shell
/// asks the web and keeps the clock.
final class Reachability {
    enum Verdict: String { case unknown, ok, down }

    /// Any HTTP answer from any of these counts: the point is whether
    /// traffic gets through and back, names included, not whether one site
    /// is up. HTTPS only (App Transport Security).
    static let probes = [
        "https://captive.apple.com/hotspot-detect.html",
        "https://www.apple.com/library/test/success.html",
        "https://www.gstatic.com/generate_204",
        "https://www.baidu.com/",
    ].compactMap(URL.init(string:))

    /// Names nobody has asked for before: the system may still remember the
    /// probes' own long after the resolver went silent.
    static func freshNames() -> [URL] {
        ["apple.com", "gstatic.com", "baidu.com"].compactMap {
            URL(string: "https://\(UUID().uuidString.prefix(12).lowercased()).\($0)/")
        }
    }

    var changed: (Verdict) -> Void = { _ in }
    /// The session never got anywhere in its first half minute (§26.11).
    var giveUp: () -> Void = {}
    /// The Mac has no network of its own: nothing to report.
    var offline: () -> Bool = { false }
    /// Whether the names asked for just now all went unanswered.
    var namesUnanswered: (@escaping (Bool) -> Void) -> Void = { $0(false) }
    /// Did any of these answer? On the main queue, after all have ended.
    var request: ([URL], @escaping (Bool) -> Void) -> Void = Reachability.ask
    var after: (TimeInterval, @escaping () -> Void) -> Void = {
        DispatchQueue.main.asyncAfter(deadline: .now() + $0, execute: $1)
    }
    var clock: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }

    private let machine = OnDemandMachine("reachability")
    var watching: Bool { machine.state["watching"] as? Bool ?? false }

    /// `unproven`: this session has not worked yet and may be given up.
    func up(unproven: Bool) { send(["kind": "up", "unproven": unproven]) }
    func gone() { if watching { send(["kind": "gone"]) } }
    func networkChanged() { send(["kind": "changed"]) }
    func namesWentUnanswered() { send(["kind": "suspect"]) }

    private func send(_ event: [String: Any]) {
        machine.send(event.merging(["now": clock()]) { own, _ in own }) { [weak self] in self?.perform($0) }
    }

    private func perform(_ action: [String: Any]) {
        let token = action["token"] ?? 0
        switch action["kind"] as? String {
        case "probe":
            let names = action["names"] as? Bool ?? false
            request(Self.probes + (names ? Self.freshNames() : [])) { [weak self] answered in
                guard names, answered else { self?.probed(token, answered); return }
                self?.namesUnanswered { self?.probed(token, !$0) }
            }
        case "arm":
            after(action["seconds"] as? Double ?? 5) { [weak self] in self?.send(["kind": "due", "token": token]) }
        case "verdict":
            if let verdict = (action["value"] as? String).flatMap(Verdict.init) { changed(verdict) }
        case "give_up": giveUp()
        default: break
        }
    }

    private func probed(_ token: Any, _ ok: Bool) {
        send(["kind": "probed", "token": token, "ok": ok, "offline": !ok && offline()])
    }

    /// Straight out, the way the tunnel carries it. The proxy in the system
    /// settings is somebody else's and may be long gone: asked through it, a
    /// good VPN looked dead and was given up after half a minute (§135.4).
    private static let direct = session { $0.connectionProxyDictionary = [:] }
    /// The way the Mac's browsers go: on some networks the only one.
    private static let system = session { _ in }

    private static func session(_ adjust: (URLSessionConfiguration) -> Void) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 4
        configuration.timeoutIntervalForResource = 5
        configuration.waitsForConnectivity = false
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.httpMaximumConnectionsPerHost = 1
        adjust(configuration)
        return URLSession(configuration: configuration)
    }

    private static func ask(_ urls: [URL], completion: @escaping (Bool) -> Void) {
        ask(urls, in: direct) { answered in
            guard !answered, proxyIsSet() else { completion(answered); return }
            ask(urls, in: system, completion: completion)
        }
    }

    private static func proxyIsSet() -> Bool {
        let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] ?? [:]
        return settings.contains { $0.key.hasSuffix("Enable") && ($0.value as? Int) == 1 }
    }

    private static func ask(_ urls: [URL], in session: URLSession, completion: @escaping (Bool) -> Void) {
        let group = DispatchGroup()
        let lock = NSLock()
        var answered = false
        for url in urls {
            group.enter()
            var request = URLRequest(url: url)
            request.httpMethod = "HEAD"
            session.dataTask(with: request) { _, response, _ in
                if response is HTTPURLResponse { lock.lock(); answered = true; lock.unlock() }
                group.leave()
            }.resume()
        }
        group.notify(queue: .main) { completion(answered) }
    }
}
