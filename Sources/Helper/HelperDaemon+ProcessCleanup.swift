import Foundation

extension HelperDaemon {
    /// Before the daemon exits (idle, or SIGTERM from launchd) and when
    /// it starts: its own children (openconnect, a vpnc-script, a pfctl
    /// or route call), and any openconnect an earlier run left behind —
    /// found by our installed vpnc-script on its command line
    /// (`--script`) (§23.7, §23.11, F6).
    /// `keepSession`: our openconnect gets SIGHUP, which does not log the
    /// session off; the service taking over reuses it (§156.4).
    static func endOwnProcesses(includeChildren: Bool = true, keepSession: Bool = false) {
        var targets = includeChildren ? ProcessSweep.descendants() : []
        for (program, marker) in leftoverMarkers {
            for pid in ProcessSweep.pids(commandContaining: marker) where !targets.contains(pid) {
                // Our exact arguments AND the program: a `tail -f` on the
                // log or a recover running the script is not a leftover.
                guard let line = ProcessSweep.commandLine(of: pid), line.contains(program) else { continue }
                targets.append(pid)
            }
        }
        // SIGHUP: an openconnect that outlived a crashed service leaves
        // without logging the session off, so the App's reconnect can
        // reuse the cookie (§30.3; SIGTERM cost a phone approval).
        let names = Dictionary(uniqueKeysWithValues: targets.map { ($0, ProcessSweep.name(of: $0)) })
        let ownScripts = leftoverMarkers.filter { $0.0 == "openconnect" }.map(\.1)
        let detached = !includeChildren ? Set(targets) : !keepSession ? [] : Set(targets.filter { pid in
            ProcessSweep.commandLine(of: pid).map { line in ownScripts.contains(where: line.contains) } ?? false
        })
        let killed = ProcessSweep.terminate(targets, grace: 2) { detached.contains($0) ? SIGHUP : SIGTERM }
        let forced = Set(killed)
        for pid in targets {
            let initial = detached.contains(pid) ? "SIGHUP" : "SIGTERM"
            let signal = forced.contains(pid) ? "SIGKILL" : initial
            HelperSession.log("[service] retired name=\(names[pid] ?? "unknown") signal=\(signal)")
            if forced.contains(pid) {
                let name = names[pid] ?? ""
                let detail: Observability.Detail = name.contains("openconnect") ? .openconnect
                    : (name.contains("alwaysconnect-proxy") || name.contains("hysteria")) ? .hysteria : .other
                Observability.record(.forcedProcess, detail)
            }
        }
        if !targets.isEmpty {
            HelperSession.log("ended \(targets.count) leftover process(es), \(killed.count) by SIGKILL")
        }
    }

    /// (program, exact argument) pairs of what an earlier run started:
    /// openconnect with our installed vpnc-script.
    static var leftoverMarkers: [(String, String)] {
        let dir = CLIOrchestrator.defaultSupportDir
        let script = dir.appendingPathComponent("alwaysconnect-vpnc.sh").path
        let gate = ClientRequirement.egressGatePath
        let engine = ClientRequirement.proxyEnginePath
        let legacyHy = ClientRequirement.legacyHysteriaClientPath
        let quotedScript = CLIOrchestrator.shellQuoted(script)
        return [
            ("openconnect", "--script=" + quotedScript),
            ("openconnect", "--script=" + CLIOrchestrator.shellQuoted(gate) + " " + quotedScript),
            (gate, gate + " " + script),
            (engine, engine + " run -c stdin"),
            (legacyHy, legacyHy + " client"),
            (ClientRequirement.legacyHysteriaPath, ClientRequirement.legacyHysteriaPath + " client"),
        ]
    }
}
