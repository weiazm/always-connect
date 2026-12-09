import Foundation

extension OnDemandTest {
    static func testProxyOnlyStartup() {
        let startup = ProxyOnlyStartup()
        var timers: [(TimeInterval, () -> Void)] = []
        startup.schedule = { timers.append(($0, $1)) }
        var events: [String] = []
        var generation = 0
        var oldRuleReply: ((Bool) -> Void)?
        var oldEgressReply: ((Bool) -> Void)?
        var ruleReplies: [Bool?] = []
        var running: [Bool] = []
        starter()
        check(events == ["rules-1"], "proxy launch waits for the first rule receipt")
        check(timers.first?.0 == 3, "proxy startup has a bounded XPC attempt")
        timers.removeFirst().1()
        check(ruleReplies.count == 1 && ruleReplies[0] == nil, "a rule timeout is reported exactly once")
        oldRuleReply?(true)
        check(events == ["rules-1"], "timed-out rule receipt cannot activate the proxy")
        timers.removeFirst().1()
        check(events == ["rules-1", "rules-2", "egress-2"], "retry restages the rule set with the replacement service")
        generation += 1
        oldEgressReply?(true)
        check(!events.contains("activate-2"), "a reply from the interrupted service cannot authorize activation")
        timers.removeFirst().1()
        timers.removeFirst().1()
        check(events.suffix(3) == ["rules-4", "egress-4", "activate-4"] && running == [true],
              "proxy and exit protection activate in order after a cold service restart")
        timers.removeFirst().1()
        check(timers.isEmpty, "accepted startup stops retrying")

        var delayedActivation: ((Bool, String) -> Void)?
        var attempts = 0
        var staged = 0
        startup.start(open: { ready in
            attempts += 1
            ready(.init(isCurrent: { true }, rules: { staged += 1; $0(true) }, egress: { staged += 1; $0(true) },
                        activate: { receipt in
                            if attempts == 1 { delayedActivation = receipt } else { receipt(true, "") }
                        }))
        }, rulesReply: nil, result: { active, _ in running.append(active) })
        timers.removeFirst().1()
        delayedActivation?(true, "")
        timers.removeFirst().1()
        check(attempts == 2 && staged == 4 && running == [true, true],
              "an unanswered activation triggers a full replay and ignores the old result")
        timers.removeFirst().1()

        startup.start(open: { ready in
            ready(.init(isCurrent: { true }, rules: { $0(true) }, egress: { $0(false) },
                        activate: { _ in preconditionFailure("activated without the configured exit protection") }))
        }, rulesReply: nil, result: { running.append($0); _ = $1 })
        check(running == [true, true, false], "a rejected protection configuration blocks activation")
        timers.removeFirst().1()
        startup.start(open: { _ in events.append("pending") }, rulesReply: nil, result: { _, _ in })
        timers.removeFirst().1()
        startup.cancel()
        timers.removeFirst().1()
        check(events.filter { $0 == "pending" }.count == 1 && timers.isEmpty,
              "turning proxies off cancels the pending startup retry")

        func starter() {
            startup.start(open: { ready in
                generation += 1
                let opened = generation
                ready(.init(isCurrent: { opened == generation }, rules: { receipt in
                    events.append("rules-\(opened)")
                    if opened == 1 { oldRuleReply = receipt } else { receipt(true) }
                }, egress: { receipt in
                    events.append("egress-\(opened)")
                    if opened == 2 { oldEgressReply = receipt } else { receipt(true) }
                }, activate: { receipt in
                    events.append("activate-\(opened)")
                    receipt(true, "")
                }))
            }, rulesReply: { ruleReplies.append($0) }, result: { active, _ in running.append(active) })
        }
    }
}
