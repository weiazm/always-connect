// Sources/App/Reachability.swift with the Rust rules behind it (DESIGN
// §134.5, §26.11): a stub web and clock, no network.
import Foundation

@main
struct ReachabilityTest {
    static func main() {
        var fails = 0
        func check(_ name: String, _ ok: Bool) {
            print("\(ok ? "PASS" : "FAIL") \(name)")
            if !ok { fails += 1 }
        }

        final class Mac {
            let watch = Reachability()
            var now: TimeInterval = 1000
            var web = true, names = false, offline = false
            var requests: [[URL]] = [], verdicts: [Reachability.Verdict] = [], gaveUp: [TimeInterval] = []
            var timers: [(TimeInterval, () -> Void)] = []
            init() {
                watch.clock = { [unowned self] in now }
                watch.after = { [unowned self] in timers.append((now + $0, $1)) }
                watch.request = { [unowned self] urls, done in
                    requests.append(urls)
                    let answered = web
                    timers.append((now + (answered ? 0.3 : 5), { done(answered) }))
                }
                watch.namesUnanswered = { [unowned self] in $0(names) }
                watch.offline = { [unowned self] in offline }
                watch.changed = { [unowned self] in verdicts.append($0) }
                watch.giveUp = { [unowned self] in gaveUp.append(now) }
            }
            func run(_ seconds: TimeInterval) {
                let end = now + seconds
                while let next = timers.filter({ $0.0 <= end }).min(by: { $0.0 < $1.0 }) {
                    timers.remove(at: timers.firstIndex { $0.0 == next.0 }!)
                    now = next.0
                    next.1()
                }
                now = end
            }
        }

        let mac = Mac()
        mac.watch.up(unproven: false)
        mac.run(3600)
        check("a working network is asked once in an hour", mac.requests.count == 1 && mac.verdicts == [.ok])

        mac.names = true
        mac.watch.namesWentUnanswered()
        mac.run(1)
        check("names of its own are asked, because the system remembers the others",
              mac.requests.last!.count == Reachability.probes.count + 3
              && Set(mac.requests.last!).isDisjoint(with: Set(Reachability.freshNames())))
        check("sites the system remembers do not hide names nobody answers", mac.verdicts == [.ok, .down])
        mac.names = false
        mac.run(6)
        check("the first answer brings the green lock back", mac.verdicts == [.ok, .down, .ok])
        let settled = mac.requests.count
        mac.run(3600)
        check("and the checking ends", mac.requests.count == settled)

        mac.web = false
        mac.watch.networkChanged()
        mac.run(20)
        check("a network change that breaks the web shows within 20 s", mac.verdicts.last == .down)
        mac.run(600)
        check("while cut off it looks again at most every half minute", mac.requests.count - settled < 25)
        mac.offline = true
        mac.run(60)
        check("no Wi-Fi and no cable is not reported as ours", mac.verdicts.last == .unknown)

        let fresh = Mac()
        fresh.web = false
        fresh.watch.up(unproven: true)
        fresh.run(300)
        check("a session that never worked is given up once, after 30 s", fresh.gaveUp.count == 1
              && (1030...1040).contains(fresh.gaveUp[0]) && !fresh.watch.watching)

        let proven = Mac()
        proven.watch.up(unproven: true)
        proven.run(130)
        proven.web = false
        proven.watch.networkChanged()
        proven.run(600)
        check("a session that has worked is never given up", proven.gaveUp.isEmpty && proven.verdicts.last == .down)

        let ended = Mac()
        ended.web = false
        ended.watch.up(unproven: true)
        ended.run(4)
        ended.watch.gone()
        ended.run(300)
        check("an ended session reports nothing any more", ended.verdicts.isEmpty && ended.requests.count == 1)

        print("reachability FAILS=\(fails)")
        exit(fails == 0 ? 0 : 1)
    }
}
