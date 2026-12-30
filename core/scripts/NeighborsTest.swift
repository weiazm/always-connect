// Other-VPN notices (DESIGN.md §27.2), compiled with
// Sources/App/NetworkNeighbors.swift by scripts/neighbors-test.sh.
import Foundation
import SystemConfiguration

@main
struct NeighborsTest {
    static func main() {
        var fails = 0
        func check(_ name: String, _ ok: Bool) {
            print("\(ok ? "PASS" : "FAIL") \(name)")
            if !ok { fails += 1 }
        }
        typealias O = NetworkNeighbors.Observation
        let calm = O(defaultInterface: "en0", oursActive: false, apps: [],
                     systemProxy: nil, port53Busy: false)
        check("nothing running: no notice", NetworkNeighbors.notices(calm).isEmpty)

        var tun = calm; tun.defaultInterface = "utun9"; tun.apps = ["ClashX"]
        let t = NetworkNeighbors.notices(tun)
        check("a foreign TUN default route is a warning naming the app",
              t.count == 1 && t[0].level == .warning && t[0].text.contains("ClashX") && t[0].text.contains("utun9"))

        var ours = tun; ours.oursActive = true
        check("our own tunnel as default route is not reported as foreign",
              NetworkNeighbors.notices(ours).allSatisfy { !$0.text.contains("utun9") })

        var proxyMode = calm; proxyMode.apps = ["sing-box"]
        let p = NetworkNeighbors.notices(proxyMode)
        check("a proxy app without TUN is only information",
              p.count == 1 && p[0].level == .info && p[0].text.contains("sing-box"))

        var dns = calm; dns.port53Busy = true
        check("port 53 taken is a warning", NetworkNeighbors.notices(dns).first?.level == .warning)

        var sys = calm; sys.systemProxy = .init(label: "HTTP 127.0.0.1:7890")
        check("a system proxy alone is information", NetworkNeighbors.notices(sys).first?.level == .info)
        // Left behind by a proxy client that is gone (DESIGN §135.4): sites fail, and only this says why.
        sys.systemProxy?.gone = true
        for apps in [[], ["ClashX"]] {
            sys.apps = apps
            let dead = NetworkNeighbors.notices(sys).last
            check("a dead system proxy is a warning (\(apps.count) clients)",
                  dead?.level == .warning && dead?.text.contains("127.0.0.1:7890") == true)
        }

        // PAC auto-configuration script (DESIGN §148, ENV-06).
        let livePac = NetworkNeighbors.systemProxy(from: [
            kSCPropNetProxiesProxyAutoConfigEnable as String: 1,
            kSCPropNetProxiesProxyAutoConfigURLString as String: "http://127.0.0.1:18080/proxy.pac",
        ]) { $0 == 18080 }
        var pacLiveObs = calm; pacLiveObs.systemProxy = livePac
        check("a live local PAC script is reported as info",
              livePac == .init(label: "自动配置脚本 127.0.0.1:18080", gone: false) &&
              NetworkNeighbors.notices(pacLiveObs).first?.level == .info &&
              NetworkNeighbors.notices(pacLiveObs).first?.text.contains("自动配置脚本") == true)

        let deadPac = NetworkNeighbors.systemProxy(from: [
            kSCPropNetProxiesProxyAutoConfigEnable as String: 1,
            kSCPropNetProxiesProxyAutoConfigURLString as String: "http://127.0.0.1:18081/proxy.pac",
        ]) { _ in false }
        var pacDeadObs = calm; pacDeadObs.systemProxy = deadPac
        check("a dead local PAC script is reported as warning",
              deadPac == .init(label: "自动配置脚本 127.0.0.1:18081", gone: true) &&
              NetworkNeighbors.notices(pacDeadObs).first?.level == .warning &&
              NetworkNeighbors.notices(pacDeadObs).first?.text.contains("127.0.0.1:18081") == true)

        let remotePac = NetworkNeighbors.systemProxy(from: [
            kSCPropNetProxiesProxyAutoConfigEnable as String: 1,
            kSCPropNetProxiesProxyAutoConfigURLString as String: "https://pac.example/wpad.dat",
        ]) { _ in false }
        check("a remote PAC script is reported as active info without probing",
              remotePac == .init(label: "自动配置脚本", gone: false))

        print("neighbors FAILS=\(fails)")
        exit(fails == 0 ? 0 : 1)
    }
}
