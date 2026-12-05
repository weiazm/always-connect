import Foundation
import Security

/// Helper-side XPC daemon (DESIGN.md §16.9).
///
/// Run as a LaunchDaemon (root) via `AlwaysConnectHelper daemon`. It
/// owns one CLIOrchestrator at a time and forwards its state to the
/// App over XPC. The daemon never stores credentials: they arrive per
/// connect call and live only in the engine's memory.
///
/// The session belongs to the daemon, not to an XPC connection: the
/// App quitting, crashing or relaunching only adds or removes a
/// status subscriber. Losing the UI is never a manual disconnect, so
/// it can never restore the local network (DESIGN.md §二十).
///
/// Client validation (DESIGN.md §36.3): only the App signed with the
/// same certificate as this daemon may connect (ClientRequirement). A
/// refused client is turned away at the listener, before any method
/// runs, and every message is checked again by audit token
/// (setCodeSigningRequirement): an arbitrary local process cannot
/// drive the root daemon's pf rules or tunnel. A daemon without a
/// signing certificate (ad-hoc build) accepts nobody; local builds are
/// signed with scripts/dev-signing-identity.sh's identity.
final class HelperDaemon: NSObject, NSXPCListenerDelegate {
    private let listener: NSXPCListener
    private let session = HelperSession()
    private let clientUID = ClientUIDPolicy()

    init(machServiceName: String = AlwaysConnectHelperMachService) {
        listener = NSXPCListener(machServiceName: machServiceName)
        super.init()
        listener.delegate = self
    }

    func shutdown() {
        session.shutdown()
        ac_hysteria_stop_all()
        Self.endOwnProcesses()
    }

    func start() {
        // A crashed predecessor's openconnect (F6) or managed hysteria client:
        // the engine that ran them is gone, nothing will ever stop them.
        Self.endOwnProcesses(includeChildren: false)
        ac_hysteria_clean_runtime()
        if TestSeam.isActive, let testHy = ProcessInfo.processInfo.environment["ALWAYSCONNECT_TEST_HYSTERIA"], !testHy.isEmpty {
            ac_hysteria_set_binary(testHy, nil, true)
        } else {
            // The signature is checked when a client is first about to run
            // (and again if the file changes), not on every service start.
            ac_hysteria_set_binary(ClientRequirement.hysteriaPath, { path in
                guard let path else { return false }
                return ClientRequirement.verifiesHysteria(atPath: String(cString: path))
            }, false)
        }
        // The network gate (DESIGN.md §25.2): adopt a hold from this
        // boot (blocking set, grace clock running until an App is
        // back), drop one from an earlier boot. A hold that outlives
        // its App is released as on a quit.
        NetworkGuard.shared.onGraceExpired = { [weak self] in
            guard let self else { return }
            self.session.releaseEverything(reason: NetworkGuard.Reason.appGone)
            self.startQuickIdleExit()
        }
        NetworkGuard.shared.adoptAtStart()
        // Routes and DNS entries a dead session left (§26.3, §26.5), the
        // proxy-only DNS entry among them (§69.20).
        if !TestSeam.isActive { ProxyOnlySession.removeLeftover() }
        let routes = CLIOrchestrator.undoJournalAtStart()
        if routes != "none" { HelperSession.log("route journal at start: \(routes)") }
        listener.resume()
        startIdleExit()
    }

    /// Quitting the App means nothing of ours keeps running (DESIGN.md
    /// §21.5, §23.11): with no App attached, no tunnel, no kill switch
    /// and no held network, the daemon exits cleanly. launchd starts
    /// it again on demand (MachServices) and restarts it only after a
    /// crash (KeepAlive Crashed = true, DESIGN.md §25.6).
    ///
    /// The last App leaving (a quit invalidates its connection) starts
    /// a 1 s check, so the daemon is gone a few seconds after the App
    /// instead of 30-45 s later; an openconnect still logging out keeps
    /// the session non-idle until it has exited. The 15 s check stays
    /// as the fallback (a daemon started at boot with no App at all).
    private var idleTimer: DispatchSourceTimer?
    private var quickTimer: DispatchSourceTimer?
    private let idleQueue = DispatchQueue(label: "com.alwaysconnect.helper.idle")
    private var idleChecks = 0
    private var quickChecks = 0

    private func startIdleExit() {
        session.onLastClientGone = { [weak self] in self?.startQuickIdleExit() }
        let timer = DispatchSource.makeTimerSource(queue: idleQueue)
        timer.schedule(deadline: .now() + 15, repeating: 15, leeway: .seconds(3))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.idleChecks = self.isFullyIdle ? self.idleChecks + 1 : 0
            if self.idleChecks >= 2 { self.exitIdle() }
        }
        timer.resume()
        idleTimer = timer
    }

    private var isFullyIdle: Bool {
        session.isIdle && KillSwitch.shared.isOff && !CLIOrchestrator.localNetworkHeld()
    }

    /// Exposed for the grace path; idempotent while a check runs.
    func checkIdleSoon() { startQuickIdleExit() }

    /// Two idle checks in a row, 1 s apart, then exit. Gives up after
    /// a minute (a held network or an App reattaching keeps it busy;
    /// the 15 s check takes over from there).
    private func startQuickIdleExit() {
        idleQueue.async {
            guard self.quickTimer == nil else { return }
            self.quickChecks = 0
            var ticks = 0
            let timer = DispatchSource.makeTimerSource(queue: self.idleQueue)
            timer.schedule(deadline: .now() + 1, repeating: 1)
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                ticks += 1
                self.quickChecks = self.isFullyIdle ? self.quickChecks + 1 : 0
                if self.quickChecks >= 2 { self.exitIdle() }
                if ticks >= 60 {
                    self.quickTimer?.cancel()
                    self.quickTimer = nil
                }
            }
            timer.resume()
            self.quickTimer = timer
        }
    }

    private func exitIdle() {
        HelperSession.log("idle, exiting")
        ac_hysteria_stop_all()
        Self.endOwnProcesses()
        exit(0)
    }

    /// Before the daemon exits (idle, or SIGTERM from launchd) and when
    /// it starts: its own children (openconnect, a vpnc-script, a pfctl
    /// or route call), and any openconnect an earlier run left behind —
    /// found by our installed vpnc-script on its command line
    /// (`--script`) (§23.7, §23.11, F6).
    static func endOwnProcesses(includeChildren: Bool = true) {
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
        let killed = ProcessSweep.terminate(targets, grace: 2, signal: includeChildren ? SIGTERM : SIGHUP)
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
        let hysteria = ClientRequirement.hysteriaPath
        let quotedScript = CLIOrchestrator.shellQuoted(script)
        return [
            ("openconnect", "--script=" + quotedScript),
            ("openconnect", "--script=" + CLIOrchestrator.shellQuoted(gate) + " " + quotedScript),
            (gate, gate + " " + script),
            (hysteria, hysteria + " client"),
            (ClientRequirement.legacyHysteriaPath, ClientRequirement.legacyHysteriaPath + " client"),
        ]
    }

    // MARK: - NSXPCListenerDelegate

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection connection: NSXPCConnection
    ) -> Bool {
        guard let requirement = ClientRequirement.forThisProcess else {
            fputs("HelperDaemon: refused client: this background service has no signing "
                  + "certificate (ad-hoc build); sign with scripts/dev-signing-identity.sh\n", stderr)
            return false
        }
        guard ClientRequirement.runningProcess(pid: connection.processIdentifier,
                                               satisfies: requirement) else {
            fputs("HelperDaemon: refused client pid \(connection.processIdentifier): "
                  + "not the App signed like this service\n", stderr)
            return false
        }
        connection.setCodeSigningRequirement(requirement)
        // The uid is supplied by XPC, never by the caller's payload. Claim
        // ownership only after signing validation; retain it through grace.
        guard clientUID.accept(connection.effectiveUserIdentifier) else {
            fputs("HelperDaemon: refused client from another login session\n", stderr)
            return false
        }
        if !TestSeam.isActive { ac_reroute_enable(connection.effectiveUserIdentifier) }
        connection.exportedInterface = NSXPCInterface(with: AlwaysConnectHelperProtocol.self)
        connection.exportedObject = session
        connection.remoteObjectInterface = NSXPCInterface(
            with: AlwaysConnectHelperClientProtocol.self)
        // Unsubscribe only: the engine keeps running (and pf keeps
        // holding) whether or not any App is attached.
        connection.invalidationHandler = { [weak self, weak connection] in
            guard let self, let connection else { return }
            self.session.removeClient(connection)
        }
        connection.resume()
        session.addClient(connection)
        return true
    }
}

/// The daemon's one VPN session: translates XPC calls into engine
/// actions and engine state into XPC pushes to every attached App.
/// All mutable state lives on `queue`; XPC replies and engine
/// callbacks arrive on arbitrary threads and hop onto it.
final class HelperSession: NSObject, AlwaysConnectHelperProtocol {
    private let queue = DispatchQueue(label: "com.alwaysconnect.helper.session")
    private var clients: [ObjectIdentifier: NSXPCConnection] = [:]
    private var engine: CLIOrchestrator?
    /// The parameters of the engine currently running (nil once it
    /// reaches a terminal state). A repeated connect with the same
    /// parameters — the App relaunching and auto-connecting — joins
    /// the running session instead of tearing it down.
    private var activeParameters: [String]?
    /// Set by prepareRelay, used by the next connect (DESIGN.md §二十三).
    private var relay: RelaySettings?
    /// Names that go out the local network (DESIGN.md §26.5), from the App.
    /// The split list as the App expanded it, newline-joined (§66.30).
    private var directRuleText = ""
    /// The App's direct networks (its list and the local network), kept
    /// for the next engine: one that starts takes over a held set at
    /// once and must pass the LAN from its first second (§30.1).
    private var allowNetworks: [String] = []
    /// 断线保护 for the own connection (DESIGN.md §26.19), from the App.
    private var requiresLoginPreparation = !TestSeam.isActive
    private var preparedLogin: (target: GatewayAddress, gateways: [String], physical: String, cisco: Bool)?
    private var pendingLogin: (ticket: UInt64, target: GatewayAddress, physical: String, cisco: Bool)?
    private var dropProtection = true
    private var egress = EgressProtection()
    private var egressJSON = ""
    private var egressConfigured = false
    private var lastStateCode = 0
    private var terminalDetail: String?
    private var lastDetail = ""
    /// Last terminal reason code + drop-episode retries, for
    /// getSessionInfo (DESIGN.md §十九): 0 = none/ongoing,
    /// 1 = manual stop, 2 = credentials rejected, 3 = attempts
    /// exhausted. Reset on every new connect.
    private var lastReasonCode = 0
    private var lastRetryCount = 0
    /// Proxies with Cisco off (DESIGN.md §69.20): what the App asked for,
    /// the current standalone state, its network watch, and the clock that ends it
    /// when the App went away without saying so and never came back.
    private enum ProxyOnlyState {
        case inactive
        case failed(String)
        case running(ProxyOnlySession)
    }

    private var proxyOnlyWanted = false
    private var proxyOnlyState: ProxyOnlyState = .inactive
    private var proxyOnly: ProxyOnlySession? {
        if case .running(let session) = proxyOnlyState { return session }
        return nil
    }
    private var proxyOnlyNetwork: PhysicalNetworkChanges?
    private var proxyOnlyOrphan: DispatchWorkItem?
    private var proxyOnlyRetry: DispatchWorkItem?
    /// Bounded in-memory table of async Hysteria2 pre-save probes (§七十).
    private var nextProbeTicket: UInt64 = 1
    private var proxyProbes: [UInt64: (done: Bool, json: String, at: Date)] = [:]

    /// One timestamped line to the daemon's stderr (launchd's
    /// StandardErrorPath when configured). Engine details only:
    /// never credentials, never raw child output.
    static func log(_ line: String) {
        let stamp = ISO8601DateFormatter().string(from: Date())
        FileHandle.standardError.write(Data("\(stamp) \(line)\n".utf8))
    }

    /// Keeps the daemon's log (launchd's StandardErrorPath) bounded
    /// (§32.3): it only ever grew, and the dev install logs every
    /// redacted openconnect line of every login. Over `limit` bytes it
    /// is cut to its last `keep` bytes, from the start of a line. Run at
    /// start and on every connect; stderr that is not a file is left.
    static func trimLog(limit: Int = 4_000_000, keep: Int = 1_000_000) {
        var info = stat()
        guard fstat(STDERR_FILENO, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              Int(info.st_size) > limit else { return }
        let size = Int(info.st_size)
        // launchd opens the file write-only: read it through its path.
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        guard fcntl(STDERR_FILENO, F_GETPATH, &path) == 0 else { return }
        let reader = open(path, O_RDONLY)
        guard reader >= 0 else { return }
        var tail = [UInt8](repeating: 0, count: keep)
        let read = pread(reader, &tail, keep, off_t(size - keep))
        Darwin.close(reader)
        guard read > 0 else { return }
        var kept = tail.prefix(read)
        if let newline = kept.firstIndex(of: 0x0A) { kept = kept[(newline + 1)...] }
        guard ftruncate(STDERR_FILENO, 0) == 0 else { return }
        lseek(STDERR_FILENO, 0, SEEK_SET)
        _ = kept.withUnsafeBytes { write(STDERR_FILENO, $0.baseAddress, $0.count) }
        log("log trimmed: was \(size) bytes, kept the last \(kept.count)")
    }

    /// No App attached and no session running or retrying.
    var isIdle: Bool {
        queue.sync { clients.isEmpty && activeParameters == nil && !NetworkGuard.shared.hasPendingLoginDeadline && proxyOnly == nil }
    }

    func addClient(_ connection: NSXPCConnection) {
        let app = AppRelauncher.App(pid: connection.processIdentifier,
                                    uid: connection.effectiveUserIdentifier)
        queue.async {
            self.clients[ObjectIdentifier(connection)] = connection
            self.ownerAttached(app: app)
            self.push(to: connection, state: self.lastStateCode, detail: self.lastDetail)
        }
    }

    /// Called (on `queue`) when the last App connection goes away.
    var onLastClientGone: (() -> Void)?

    func removeClient(_ connection: NSXPCConnection) {
        queue.async {
            guard self.clients.removeValue(forKey: ObjectIdentifier(connection)) != nil else { return }
            if self.clients.isEmpty { self.ownerGone() }
        }
    }

    private let relauncher = AppRelauncher()

    /// On `queue`. An App is attached: the gate's hold has an owner.
    func ownerAttached(app: AppRelauncher.App?) {
        if let app { relauncher.remember(app) }
        NetworkGuard.shared.ownerAttached()
        proxyOnlyOrphan?.cancel()
        proxyOnlyOrphan = nil
    }

    /// Session harness only: an App attaching or vanishing, no XPC.
    func harnessOwner(attached: Bool, appPath: String? = nil) {
        queue.sync {
            if attached {
                ownerAttached(app: appPath.map { AppRelauncher.App(path: $0, uid: getuid()) })
            } else {
                ownerGone()
            }
        }
    }

    /// On `queue`. The last App went away. A quit releases first, so a
    /// hold still in place means the App did not quit on purpose
    /// (crash, force quit): start the gate's grace clock and try to
    /// bring the App back (DESIGN.md §25.2).
    func ownerGone() {
        if proxyOnlyRetry != nil {
            proxyOnlyWanted = false
            cancelProxyOnlyRetry()
        }
        // After the user's own release (a quit, a disconnect) the App
        // leaving is expected: no relaunch, even if a late engine event
        // briefly re-created a hold (it is released by the engine's own
        // wind-down).
        let sessionActive = (activeParameters != nil || pendingLogin != nil) && !userReleased
        NetworkGuard.shared.ownerLost(sessionActive: sessionActive)
        if !userReleased, NetworkGuard.shared.isHolding || sessionActive {
            relauncher.relaunch()
        } else if proxyOnly != nil {
            // A quit turns the proxies off first: still running means the
            // App did not quit on purpose. Like the network gate (§25.2):
            // try to bring it back, end them if it is not back in 2 minutes.
            relauncher.relaunch()
            let orphan = DispatchWorkItem { [weak self] in
                guard let self, self.clients.isEmpty else { return }
                Self.log("proxy only: the App did not come back, stopped")
                self.proxyOnlyWanted = false
                self.stopProxyOnly(handover: false)
                ac_hysteria_stop_all()
                self.onLastClientGone?()
            }
            proxyOnlyOrphan?.cancel()
            proxyOnlyOrphan = orphan
            queue.asyncAfter(deadline: .now() + 120, execute: orphan)
        }
        onLastClientGone?()
    }

    func setProxyOnly(_ on: Bool, withReply reply: @escaping (Bool, String) -> Void) {
        queue.async {
            self.proxyOnlyWanted = on
            self.reconcileProxyOnly()
            switch self.proxyOnlyState {
            case .inactive: reply(false, "")
            case .failed(let reason): reply(false, reason)
            case .running: reply(true, "")
            }
        }
    }

    /// On `queue`. Starts or stops the proxy-only session to match what the
    /// App wants and who owns the proxies now (the rule is the core's):
    /// the own connection's split runs them itself, and Cisco's client
    /// decides while its kill switch is armed.
    private func reconcileProxyOnly() {
        let engineActive = engine != nil || stoppingEngine != nil
        let ciscoActive = !KillSwitch.shared.isOff
        let run = ProxyOnlySession.shouldRun(wanted: proxyOnlyWanted, engineActive: engineActive, ciscoActive: ciscoActive)
        if run, proxyOnly == nil {
            guard !CLIOrchestrator.localNetworkHeld() else {
                cancelProxyOnlyRetry()
                proxyOnlyState = .failed("本地网络恢复未确认，可点「恢复网络」")
                return
            }
            let (session, error) = ProxyOnlySession.start(rules: directRuleText,
                                                          egressJSON: egress.isActive && !egressJSON.isEmpty ? egressJSON : nil)
            guard let session else {
                let reason = error ?? "只开代理没能启动"
                let previousReason: String?
                if case .failed(let previous) = proxyOnlyState { previousReason = previous }
                else { previousReason = nil }
                if previousReason != reason { Self.log("proxy only: " + reason) }
                proxyOnlyState = .failed(reason)
                scheduleProxyOnlyRetry(for: reason)
                return
            }
            cancelProxyOnlyRetry()
            proxyOnlyState = .running(session)
            if proxyOnlyNetwork == nil {
                proxyOnlyNetwork = PhysicalNetworkChanges { [weak self] in
                    self?.queue.async { self?.proxyOnly?.networkChanged() }
                }
            }
        } else if !run {
            stopProxyOnly(handover: false)
            if !engineActive { ac_hysteria_stop_all() }
        }
    }

    private func scheduleProxyOnlyRetry(for reason: String) {
        let delay = ProxyOnlySession.startupRetryMs(for: reason)
        guard delay > 0 else { cancelProxyOnlyRetry(); return }
        guard proxyOnlyRetry == nil else { return }
        let retry = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.proxyOnlyRetry = nil
            self.reconcileProxyOnly()
        }
        proxyOnlyRetry = retry
        queue.asyncAfter(deadline: .now() + .milliseconds(Int(delay)), execute: retry)
    }

    private func cancelProxyOnlyRetry() {
        proxyOnlyRetry?.cancel()
        proxyOnlyRetry = nil
    }

    /// On `queue`.
    private func stopProxyOnly(handover: Bool = false) {
        cancelProxyOnlyRetry()
        let session = proxyOnly
        proxyOnlyState = .inactive
        proxyOnlyNetwork?.cancel()
        proxyOnlyNetwork = nil
        session?.stop(handover: handover)
    }

    func startProxyProbe(_ serverLine: String, rules: String, withReply reply: @escaping (UInt64, String) -> Void) {
        queue.async {
            let now = Date()
            self.proxyProbes = self.proxyProbes.filter { now.timeIntervalSince($0.value.at) < 60 }
            if self.proxyProbes.count >= 16 {
                reply(0, "正在进行的检测太多，请稍后再试")
                return
            }
            let ticket = self.nextProbeTicket
            self.nextProbeTicket &+= 1
            if self.nextProbeTicket == 0 { self.nextProbeTicket = 1 }
            self.proxyProbes[ticket] = (done: false, json: "", at: now)
            reply(ticket, "")
            DispatchQueue.global(qos: .userInitiated).async {
                let json = NetworkGuard.take(ac_hysteria_probe(serverLine, rules))
                    ?? #"{"level":"fail","text":"检测没有结果","millis":0}"#
                self.queue.async {
                    if self.proxyProbes[ticket] != nil {
                        self.proxyProbes[ticket] = (done: true, json: json, at: Date())
                    }
                }
            }
        }
    }

    func getProxyProbeResult(_ ticket: UInt64, withReply reply: @escaping (Bool, String) -> Void) {
        queue.async {
            guard let entry = self.proxyProbes[ticket] else {
                reply(true, #"{"level":"fail","text":"检测任务已过期","millis":0}"#)
                return
            }
            if entry.done {
                self.proxyProbes.removeValue(forKey: ticket)
                reply(true, entry.json)
            } else {
                reply(false, "")
            }
        }
    }

    /// Set by the user's release, cleared by the next connect or arm.
    private var userReleased = false

    func connect(
        server: String,
        group: String,
        username: String,
        password: String,
        withReply reply: @escaping (Bool) -> Void
    ) {
        queue.async {
            // A new relay (the App restarted it: new pin, maybe a new
            // gateway address) must restart the engine too.
            let parameters = [server, group, username, password,
                              self.relay?.gatewayIp ?? "", self.relay?.serverPin ?? ""]
            if self.activeParameters == parameters {
                reply(true)
                return
            }
            self.startEngine(server: server, group: group, username: username,
                             password: password, parameters: parameters, reply: reply)
        }
    }

    /// On `queue`. Different parameters while an engine runs (the
    /// Credentials page's test connection) replace it, as before.
    /// An engine still winding down (a replacement waits for it), and
    /// the start that waits: a later connect or a disconnect bumps the
    /// generation, so a superseded start never runs.
    private var stoppingEngine: CLIOrchestrator?
    private var startGeneration = 0

    private func startEngine(
        server: String, group: String, username: String, password: String,
        parameters: [String], reply: @escaping (Bool) -> Void
    ) {
        // The connection's split takes the proxies over (§69.20): the
        // proxy-only session lets go of port 53, the DNS entry and the
        // redirect before the engine's forwarder needs them.
        if proxyOnly != nil {
            Self.log("proxy only: handed over to the connection")
        }
        stopProxyOnly(handover: true)
        startGeneration += 1
        userReleased = false
        let generation = startGeneration
        // Replacing a running engine (new server, new relay): stop it
        // the whole way first — routes back, its own pf hold released —
        // then start the new one (§25.7). Starting at once left the old
        // blocking set and missing default route in the new one's way.
        var sameLogin = false
        if let previous = engine, let running = activeParameters {
            stoppingEngine = previous
            // Same server, group and user: only the App's relay changed
            // (the App was reopened, or picked another gateway address).
            sameLogin = Array(running.prefix(3)) == Array(parameters.prefix(3))
        }
        engine = nil
        activeParameters = nil
        if stoppingEngine != nil, dropProtection, NetworkGuard.shared.isHolding {
            // Fail-closed handover (§30.1): the outgoing engine's release
            // is ignored from here, the new one takes the set over at its
            // start. Before, the network was open for the whole new login.
            NetworkGuard.shared.supersedeOwnHolders()
        }
        if let stopping = stoppingEngine {
            var started = false
            let begin: () -> Void = { [weak self] in
                guard let self else { return }
                self.queue.async {
                    guard !started else { return }
                    started = true
                    if self.stoppingEngine === stopping { self.stoppingEngine = nil }
                    guard generation == self.startGeneration else { reply(false); return }
                    self.startEngineNow(server: server, group: group, username: username,
                                        password: password, parameters: parameters, reply: reply)
                }
            }
            stopping.stop(keepSession: sameLogin, completion: begin)
            // Fallback only: the old engine's own restore must not land
            // on top of the new session's routes (§30.3). It stays below the
            // App's login watch (15 s, LOGIN_STEP_SECONDS): a watch that ran
            // out first restarted the login and cancelled this start (§80).
            queue.asyncAfter(deadline: .now() + 12) { begin() }
            return
        }
        startEngineNow(server: server, group: group, username: username,
                       password: password, parameters: parameters, reply: reply)
    }

    private func startEngineNow(
        server: String, group: String, username: String, password: String,
        parameters: [String], reply: @escaping (Bool) -> Void
    ) {
        // A helper upgrade, stale relay or direct XPC caller cannot skip protection.
        // The non-root session harness exercises legacy starts with its private firewall.
        let login = preparedLogin
        if dropProtection && requiresLoginPreparation {
            guard let login, !login.cisco, login.target == GatewayAddress(server),
                  relay.map({ login.gateways.contains($0.gatewayIp) }) ?? true else {
                let firewall = NetworkGuard.shared
                let holder = firewall.newOwnHolder()
                _ = firewall.installLogin(holder: holder, physical: "", gateways: [],
                                          port: GatewayAddress(server)?.port ?? 443, cisco: false, verify: false)
                Self.log("protected login paused: missing current preparation")
                reply(false); return
            }
        }
        lastReasonCode = 0
        lastRetryCount = 0
        let script: String
        do {
            script = try VpncScript.install()
        } catch {
            reply(false)
            return
        }
        var config = CLIOrchestrator.Config(
            server: server,
            group: group,
            username: username,
            password: password,
            openconnectPath: nil,
            scriptPath: script,
            cookieStore: CookieStore(fileURL: CookieStore.defaultFileURL),
            physicalIf: "en0",
            allowNetworks: allowNetworks,  // the App's last push (§27.1, §30.1)
            maxAttempts: nil,
            noRoutes: TestSeam.isActive,
            supportDir: nil
        )
        config.relay = relay
        // Own connection: the domain split's forwarder runs (§26.5).
        if relay != nil { config.directDomainsText = directRuleText }
        if relay != nil { config.egress = egress }
        config.dropProtection = dropProtection
        if !TestSeam.isActive || login != nil {
            config.loginTarget = GatewayAddress(server)
            config.loginGateways = login?.gateways ?? []
            if let login { config.physicalIf = login.physical }
        }
        // Redacted child output into the daemon's log (launchd
        // StandardErrorPath), only when the plist opts in: the dev
        // install does, to record the real gateway's output shapes
        // (approval wait, rejection text) that DESIGN §16.5 waits on.
        config.debugChildOutput =
            ProcessInfo.processInfo.environment["ALWAYSCONNECT_DEBUG_CHILD_OUTPUT"] == "1"
        Self.trimLog()
        let engine = CLIOrchestrator(config: config)
        terminalDetail = nil
        engine.onState = { [weak self, weak engine] state, detail in
            guard let self, let engine else { return }
            let retries = engine.episodeRetries
            Self.log("state=\(state.rawValue) \(detail)")
            self.queue.async {
                guard self.engine === engine else { return }
                if state == .disconnected {
                    self.terminalDetail = detail
                    return
                }
                self.lastStateCode = state.rawValue
                self.lastDetail = detail
                self.lastRetryCount = retries
                self.push(state: state.rawValue, detail: detail)
            }
        }
        engine.onTerminal = { [weak self, weak engine] reason in
            guard let self, let engine else { return }
            let retries = engine.episodeRetries
            let error = engine.lastError
            Self.log("terminal=\(reason)")
            self.queue.async {
                guard self.engine === engine else { return }
                // A finished engine is gone: keeping the object made the
                // next disconnect (in Cisco mode) call its no-op stop()
                // instead of releasing the kill switch (§25.1, F1).
                self.engine = nil
                self.activeParameters = nil
                switch reason {
                case .stoppedManual: self.lastReasonCode = 1
                case .authFailure: self.lastReasonCode = 2
                case .attemptsExhausted: self.lastReasonCode = 3
                case .componentMissing: self.lastReasonCode = 4
                case .approvalDeclined: self.lastReasonCode = 5
                }
                self.lastRetryCount = retries
                var detail = self.terminalDetail ?? ""
                self.terminalDetail = nil
                if reason == .authFailure || reason == .approvalDeclined, let error {
                    detail = error
                }
                // The App reads proxy status in response to disconnected.
                // Hand back the DNS listener and redirect before publishing it.
                self.reconcileProxyOnly()
                self.lastStateCode = SessionDriverClient.State.disconnected.rawValue
                self.lastDetail = detail
                self.push(state: self.lastStateCode, detail: detail)
            }
        }
        self.engine = engine
        activeParameters = parameters
        engine.start()
        reply(true)
    }

    /// The user asked for the direct network back: every holder lets
    /// go, whatever ran before in this service's lifetime (§25.1, F1).
    func disconnect(withReply reply: @escaping () -> Void) {
        queue.async {
            self.releaseEverythingLocked(reason: NetworkGuard.Reason.user)
            reply()
        }
    }

    /// The same, when the gate's grace ended with no App back.
    func releaseEverything(reason: String) {
        queue.sync {
            // The grace callback hops queues; an App that attached in
            // between keeps its session.
            if reason == NetworkGuard.Reason.appGone, !clients.isEmpty { return }
            releaseEverythingLocked(reason: reason)
        }
    }

    /// On `queue`. pf first — the network is direct the moment this
    /// returns — then the parts that take their time.
    private func releaseEverythingLocked(reason: String) {
        // The App is gone for good (the gate's grace ended): nothing of
        // ours keeps running, the proxies included (§69.20).
        if reason == NetworkGuard.Reason.appGone {
            proxyOnlyWanted = false
            stopProxyOnly(handover: false)
            ac_hysteria_stop_all()
        }
        pendingLogin = nil
        startGeneration += 1 // a replacement waiting to start never does
        preparedLogin = nil
        if reason == NetworkGuard.Reason.user { userReleased = true }
        NetworkGuard.shared.release(holder: nil, reason: reason)
        // The Cisco kill switch, always: an own-connection engine
        // object must never stand in for it.
        KillSwitch.shared.disarm()
        if let engine, activeParameters != nil {
            // A running own connection restores routes itself once
            // openconnect has logged out.
            engine.stop()
        } else {
            engine = nil
            activeParameters = nil
            // No engine running: a Cisco session, or a service
            // restarted under a held set (DESIGN.md §20.4, §二十一).
            CLIOrchestrator.restoreLocalNetworkWithoutEngine(reason: reason, proxyOnlyActive: proxyOnly != nil)
            reconcileProxyOnly()
        }
    }

    func setDirectDomains(_ domains: [String], withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            // Rules as the App expanded them (§26.13); SplitRules ignores
            // what it does not understand.
            self.directRuleText = domains.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                .joined(separator: "\n")
            self.engine?.updateDirectRules(self.directRuleText)
            self.proxyOnly?.update(rules: self.directRuleText)
            reply(true)
        }
    }

    func setDirectRuleText(_ text: String, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            // Rules as the App's Rust core expanded them; SplitRules ignores
            // what it does not understand (§26.13, §66.30).
            self.directRuleText = text
            self.engine?.updateDirectRules(text)
            self.proxyOnly?.update(rules: text)
            reply(true)
        }
    }

    func setDropProtection(_ on: Bool, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let changed = self.dropProtection != on
            let wasGated = self.dropProtection && self.egress.isActive
            self.dropProtection = on
            if !on {
                if self.pendingLogin != nil {
                    self.pendingLogin = nil
                    NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
                }
                self.preparedLogin = nil
                self.egress.enabled = false
                self.proxyOnly?.updateEgress(nil)
                self.reconcileProxyOnly()
                if wasGated && self.restartForEgressChange() { reply(true); return }
            }
            if let engine = self.engine {
                engine.updateDropProtection(on)
            } else if !on, let held = NetworkGuard.shared.held, held.holder != NetworkGuard.ciscoHolder {
                // Switched off with no engine to ask: a set a restarted
                // service adopted or a refused login left (§30.1) goes
                // now, as the switch promises.
                CLIOrchestrator.restoreLocalNetworkWithoutEngine(reason: NetworkGuard.Reason.user,
                                                                 proxyOnlyActive: self.proxyOnly != nil)
                self.reconcileProxyOnly()
            }
            if changed && self.engine == nil { ac_reroute_drop_protection_changed() }
            reply(true)
        }
    }

    /// Use the normal same-login handover so the cookie and network hold survive.
    @discardableResult
    private func restartForEgressChange() -> Bool {
        guard relay != nil, let parameters = activeParameters else { return false }
        startEngine(server: parameters[0], group: parameters[1], username: parameters[2],
                    password: parameters[3], parameters: parameters) { _ in }
        return true
    }

    func setEgressProtection(_ json: String, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            guard ac_egress_config_valid(json),
                  let config = try? JSONDecoder().decode(EgressProtection.self, from: Data(json.utf8)),
                  !config.enabled || self.dropProtection else { reply(false); return }
            self.applyEgressConfiguration(config, json: json)
            reply(true)
        }
    }

    private func applyEgressConfiguration(_ config: EgressProtection, json: String) {
        let modeChanged = config.isActive != egress.isActive
        egress = config
        egressJSON = json
        egressConfigured = true
        if relay != nil && modeChanged {
            // Only switching the gate on or off changes how OpenConnect is started.
            HelperSession.log("egress: protection turned \(config.isActive ? "on" : "off"); reconnecting with the same login")
        }
        if relay != nil && !(modeChanged && restartForEgressChange()) { engine?.updateEgress(json) }
        proxyOnly?.updateEgress(config.isActive ? json : nil)
        reconcileProxyOnly()
    }

    func getEgressStatus(withReply reply: @escaping (String) -> Void) {
        queue.async { reply(self.engine?.egressStatus() ?? self.proxyOnly?.egressStatus() ?? "{}") }
    }

    func retryLoginNow(withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let taken = self.engine?.retryNow() ?? false
            if taken { HelperSession.log("login retry requested by the user") }
            reply(taken)
        }
    }

    /// §69.11: the update the user just approved, from the caller's own
    /// bundle, through the same checks as the password path.
    func updateService(_ authorization: Data, withReply reply: @escaping (Bool, String) -> Void) {
        guard let pid = NSXPCConnection.current()?.processIdentifier else { reply(false, "没有找到发起更新的 App"); return }
        DispatchQueue.global(qos: .userInitiated).async {
            guard ServiceUpdate.authorized(authorization) else {
                HelperSession.log("service update refused: no approval")
                reply(false, "没有得到你的确认")
                return
            }
            guard let requirement = ClientRequirement.forThisProcess,
                  let bundle = ServiceUpdate.bundlePath(pid: pid) else {
                HelperSession.log("service update refused: caller bundle or signature unknown")
                reply(false, "找不到发起更新的 App")
                return
            }
            let script = RootBootstrap.script(bundle: bundle, requirement: requirement, resource: "dev-helper.sh",
                                              arguments: ["install"], helper: true,
                                              minimumVersion: ServiceUpdate.installedVersion ?? "0")
            guard ServiceUpdate.startDetached(script) else {
                HelperSession.log("service update: could not start the installer")
                reply(false, "没能启动更新")
                return
            }
            HelperSession.log("service update started from the approved App bundle")
            reply(true, "")
        }
    }

    func recheckEgressFailures(_ group: UInt32, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            guard self.egress.isActive else { reply(false); return }
            if let engine = self.engine {
                guard self.dropProtection else { reply(false); return }
                DispatchQueue.global(qos: .userInitiated).async {
                    let finished = engine.recheckEgressFailures(group)
                    self.queue.async { reply(finished && self.engine === engine) }
                }
            } else if let proxyOnly = self.proxyOnly {
                DispatchQueue.global(qos: .userInitiated).async {
                    let finished = proxyOnly.recheckEgressFailures(group)
                    self.queue.async { reply(finished && self.proxyOnly === proxyOnly) }
                }
            } else {
                reply(false)
            }
        }
    }

    func allowEgressCountry(_ country: String, group: UInt32, started: Double, evidence: String,
                            withReply reply: @escaping (Bool, [String]) -> Void) {
        queue.async {
            guard self.egress.isActive,
                  let index = self.egress.groups.firstIndex(where: { $0.id == group && $0.enabled }) else {
                reply(false, [])
                return
            }
            let countries: [String]?
            if let engine = self.engine {
                guard self.dropProtection else { reply(false, []); return }
                countries = engine.allowEgressCountry(country, group: group, started: started,
                                                      evidence: evidence, expected: self.egress)
            } else if let proxyOnly = self.proxyOnly {
                countries = proxyOnly.allowEgressCountry(country, group: group, started: started,
                                                         evidence: evidence, expected: self.egress)
            } else {
                countries = nil
            }
            guard let countries else { reply(false, []); return }
            self.egress.groups[index].expect = countries
            if let data = try? JSONEncoder().encode(self.egress) {
                self.egressJSON = String(decoding: data, as: UTF8.self)
            }
            reply(true, countries)
        }
    }

    func getSplitActivity(withReply reply: @escaping ([String], Int, Bool) -> Void) {
        queue.async {
            guard let engine = self.engine else { reply([], 0, false); return }
            let (entries, addresses) = engine.splitActivity()
            reply(entries, addresses, true)
        }
    }

    // The installer replaces this root-private version together with the
    // daemon. Cache the field so visible panel refreshes do no extra file IO.
    private lazy var diagnosticsVersionField: String? = {
        guard let value = ServiceUpdate.installedVersion, value.utf8.count <= 20,
              value.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 }) else { return nil }
        return "\"helperVersion\":\"\(value)\""
    }()

    func getSplitStatus(withReply reply: @escaping (String) -> Void) {
        queue.async {
            var status = self.engine?.splitStatusJSON() ?? self.proxyOnly?.statusJSON
                ?? NetworkGuard.take(ac_reroute_status()) ?? "{}"
            // Old connections the pre-login cleanup left (§94.2), in every mode.
            if let notice = NetworkGuard.shared.oldStateNoticeJSON, status.last == "}" {
                status = status == "{}" ? "{\"oldStateNotice\":\(notice)}" : "\(status.dropLast()),\"oldStateNotice\":\(notice)}"
            }
            guard let version = self.diagnosticsVersionField, status.last == "}" else {
                reply(status)
                return
            }
            // Rust supplies a JSON object, including {} when no engine is running.
            reply(status == "{}" ? "{\(version)}" : "\(status.dropLast()),\(version)}")
        }
    }

    func getConnections(withReply reply: @escaping (String) -> Void) {
        queue.async {
            let engine = self.engine
            let cisco = KillSwitch.shared.snapshot
            DispatchQueue.global(qos: .userInitiated).async {
                let fallback = cisco?.gatewayIps ?? []
                reply(engine?.connectionsJSON(fallbackGateways: fallback)
                      ?? CLIOrchestrator.connectionsJSONWithoutEngine(gateways: fallback))
            }
        }
    }

    func updateAllowNetworks(_ networks: [String], withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let valid = networks.map { $0.trimmingCharacters(in: .whitespaces) }.filter { isValidCIDR($0) }
            let changed = self.allowNetworks != valid
            if NetworkGuard.shared.held?.inputs.loginPort == nil {
                KillSwitch.shared.updateAllowNetworks(networks)
            }
            self.allowNetworks = valid
            guard let engine = self.engine else {
                // Held with no engine (a refused login, §30.1): the new
                // LAN gets through the held set too.
                NetworkGuard.shared.updateHeldAllowNetworks(valid)
                if changed { ac_reroute_drop_protection_changed() }
                reply(true)
                return
            }
            engine.updateAllowNetworks(networks)
            reply(true)
        }
    }

    func getSessionInfo(withReply reply: @escaping (Int, Int) -> Void) {
        queue.async { reply(self.lastReasonCode, self.lastRetryCount) }
    }

    func getStatus(withReply reply: @escaping (Int, String) -> Void) {
        queue.async { reply(self.lastStateCode, self.lastDetail) }
    }

    func getNetworkHeld(withReply reply: @escaping (Bool) -> Void) {
        queue.async { reply(CLIOrchestrator.localNetworkHeld()) }
    }

    func armNetworkFallback(_ deadline: Int64, withReply reply: @escaping (Bool, String) -> Void) {
        NetworkFallback.arm(deadline, reply)
    }

    func disarmNetworkFallback(withReply reply: @escaping (Bool, String) -> Void) {
        NetworkFallback.disarm(reply)
    }

    func getLastRelease(withReply reply: @escaping (String, Double) -> Void) {
        let last = NetworkGuard.shared.lastRelease
        reply(last?.reason ?? "", last?.at.timeIntervalSince1970 ?? 0)
    }

    /// SIGTERM from launchd: take the openconnect child down too. An own
    /// connection already winding down (the user disconnected, then the
    /// App started a service update) first finishes taking its routes and
    /// firewall back: ended mid-way it left hundreds of routes behind that
    /// only a reboot removed (§80). Bounded well inside launchd's 20 s.
    func shutdown() {
        let (current, winding) = queue.sync { () -> (CLIOrchestrator?, [CLIOrchestrator]) in
            (engine, [engine, stoppingEngine].compactMap { $0 }.filter { $0.stopRequested })
        }
        if !winding.isEmpty {
            let group = DispatchGroup()
            for engine in winding {
                group.enter()
                engine.stop(keepSession: true, completion: { group.leave() })
            }
            if group.wait(timeout: .now() + 10) == .timedOut {
                Self.log("shutdown: the stopping connection did not finish within 10 s")
            }
        }
        current?.killChild()
        queue.sync { stopProxyOnly() }
    }

    private func activeRelayEngine(_ pin: String) -> CLIOrchestrator? {
        guard !userReleased, !pin.isEmpty, relay?.serverPin == pin, activeParameters?.last == pin else { return nil }
        return engine
    }

    func gatewayCertificateRejected(_ serverPin: String, withReply reply: @escaping (Bool) -> Void) {
        recordGatewayRejection(serverPin, incident: 0, withReply: reply)
    }

    func noteRelayDatagram(_ serverPin: String, flow: String, withReply reply: @escaping (Bool) -> Void) {
        queue.async { reply(self.activeRelayEngine(serverPin)?.noteDatagram(flow) ?? false) }
    }

    func recordGatewayRejection(_ serverPin: String, incident: UInt64, withReply reply: @escaping (Bool) -> Void) {
        queue.async { reply(self.activeRelayEngine(serverPin)?.rejectGatewayCertificate(incident) ?? false) }
    }

    func hasVerifiedRelayTunnel(_ serverPin: String, incident: UInt64, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let direct = serverPin.isEmpty && !self.userReleased && self.relay == nil && self.activeParameters?.last == ""
            let engine = direct ? self.engine : self.activeRelayEngine(serverPin)
            reply(engine?.hasVerifiedTunnel(incident) ?? false)
        }
    }

    private func loginAddresses(for target: GatewayAddress, cisco: Bool, candidate: String = "") -> [String] {
        var addresses = LoginGatewayCache.lookup(in: CLIOrchestrator.defaultSupportDir, target: target)
        if NetworkGuard.isIPAddress(candidate), !addresses.contains(candidate) {
            addresses.insert(candidate, at: 0)
        }
        if !cisco { addresses = addresses.filter(isValidIPv4) }
        return Array(addresses.prefix(8))
    }

    func hasTrustedLoginGateway(_ server: String, cisco: Bool, withReply reply: @escaping (Bool) -> Void) {
        getLoginGatewayReadiness(server, cisco: cisco) { reply($0 == 1) }
    }

    private func savedGatewayReadiness(_ target: GatewayAddress, cisco: Bool) -> Int {
        guard let peers = LoginGatewayCache.read(in: CLIOrchestrator.defaultSupportDir, target: target) else { return -1 }
        return peers.contains(where: { cisco || isValidIPv4($0) }) ? 1 : 0
    }

    func getLoginGatewayReadiness(_ server: String, cisco: Bool, withReply reply: @escaping (Int) -> Void) {
        queue.async {
            guard let target = GatewayAddress(server) else { reply(-1); return }
            reply(self.savedGatewayReadiness(target, cisco: cisco))
        }
    }

    private func startLoginHolder(cisco: Bool) -> String {
        self.requiresLoginPreparation = true
        self.preparedLogin = nil
        self.pendingLogin = nil
        self.startGeneration += 1
        self.userReleased = false
        self.dropProtection = true
        let firewall = NetworkGuard.shared
        firewall.supersedeOwnHolders()
        return cisco ? NetworkGuard.ciscoHolder : firewall.newOwnHolder()
    }

    private func loginPhysicalInterface() -> String? {
        TestSeam.isActive ? "en0" : PhysicalNetwork.current(preferring: "")?.interface
    }

    private func loginDirectInterface() -> String? {
        TestSeam.isActive ? "en0" : NetworkGuard.take(ac_login_direct_interface())
    }

    private func installProtectedLogin(target: GatewayAddress?, holder: String, cisco: Bool, candidate: String,
                                       blockOnly: Bool = false, emptyNotice: String = ProtectedLoginNotice.noTrustedAddress,
                                       reply: (Bool, [String], String) -> Void) {
        func reject(_ message: String) {
            Self.log("protected login paused: " + message)
            reply(false, [], message)
        }
        let firewall = NetworkGuard.shared
        let port = target?.port ?? 443
        if let error = firewall.installLogin(holder: holder, physical: "", gateways: [], port: port, cisco: cisco, verify: false) {
            reject(error); return
        }
        guard let target, let physical = loginPhysicalInterface() else {
            reject("网关或物理网络不可用，登录已暂停"); return
        }
        let addresses = blockOnly ? [] : loginAddresses(for: target, cisco: cisco, candidate: candidate)
        if let error = firewall.installLogin(holder: holder, physical: physical, gateways: addresses,
                                             port: port, cisco: cisco, verify: true) {
            _ = firewall.installLogin(holder: holder, physical: physical, gateways: [], port: port, cisco: cisco, verify: false)
            reject(error); return
        }
        guard !addresses.isEmpty else { reject(emptyNotice); return }
        preparedLogin = (target, addresses, physical, cisco)
        Self.log(candidate.isEmpty ? "protected login verified (cache only)" : "protected login verified")
        reply(true, addresses, "")
    }

    func beginProtectedLogin(_ server: String, cisco: Bool, candidate: String,
                             withReply reply: @escaping (Bool, [String], String) -> Void) {
        queue.async {
            self.installProtectedLogin(target: GatewayAddress(server), holder: self.startLoginHolder(cisco: cisco),
                                       cisco: cisco, candidate: candidate, reply: reply)
        }
    }

    func requestProtectedLogin(_ server: String, cisco: Bool, candidate: String, rejected: Bool,
                               allowPreparation: Bool, deadline: UInt64,
                               withReply reply: @escaping (UInt64, Bool, [String], String) -> Void) {
        queue.async {
            let firewall = NetworkGuard.shared
            let canPrepare = allowPreparation && !rejected && candidate.isEmpty && self.pendingLogin == nil
                && self.activeParameters == nil && !firewall.isHolding
            let target = GatewayAddress(server)
            let holder = self.startLoginHolder(cisco: cisco)
            func protect(blockOnly: Bool, notice: String = ProtectedLoginNotice.noTrustedAddress) {
                self.installProtectedLogin(target: target, holder: holder, cisco: cisco, candidate: candidate,
                                           blockOnly: blockOnly, emptyNotice: notice) { reply(0, $0, $1, $2) }
            }
            guard canPrepare, let target else {
                protect(blockOnly: rejected); return
            }
            switch self.savedGatewayReadiness(target, cisco: cisco) {
            case 0: break
            case 1: protect(blockOnly: false); return
            default: protect(blockOnly: true, notice: "网络已拦截。后台服务无法核实已保存的网关地址。"); return
            }
            guard DispatchTime.now().uptimeNanoseconds < deadline else {
                protect(blockOnly: true, notice: ProtectedLoginNotice.preparationTimedOut); return
            }
            guard let physical = self.loginDirectInterface() else {
                protect(blockOnly: true, notice: ProtectedLoginNotice.preparationUnavailable); return
            }
            let ticket = firewall.armLoginDeadline(holder: holder, physical: physical, port: target.port,
                                                   cisco: cisco, deadline: deadline)
            guard ticket != 0 else {
                let notice = DispatchTime.now().uptimeNanoseconds >= deadline
                    ? ProtectedLoginNotice.preparationTimedOut : ProtectedLoginNotice.preparationUnavailable
                protect(blockOnly: true, notice: notice); return
            }
            self.pendingLogin = (ticket, target, physical, cisco)
            // The anchor audit may have consumed the remainder of the budget.
            guard DispatchTime.now().uptimeNanoseconds < deadline, !firewall.isHolding else {
                self.finishPendingLogin(ticket, candidate: "", emptyNotice: ProtectedLoginNotice.preparationUnavailable) {
                    reply(0, $0, $1, $2)
                }
                return
            }
            reply(ticket, false, [], "")
        }
    }

    private func finishPendingLogin(_ ticket: UInt64, candidate: String, emptyNotice: String,
                                    reply: (Bool, [String], String) -> Void) {
        guard let pending = pendingLogin, pending.ticket == ticket, !userReleased else {
            reply(false, [], "连接请求已过期"); return
        }
        pendingLogin = nil
        let usable = pending.cisco ? NetworkGuard.isIPAddress(candidate) : isValidIPv4(candidate)
        let routeChanged = usable && loginDirectInterface() != pending.physical
        let peers = usable && !routeChanged ? [candidate] : []
        let firewall = NetworkGuard.shared
        if let error = firewall.finishLoginDeadline(ticket, gateways: peers) {
            let notice = firewall.loginDeadlineStatus(ticket) == .timedOutBlocked ? ProtectedLoginNotice.preparationTimedOut : error
            Self.log("protected login paused: " + notice)
            reply(false, [], notice)
        } else if peers.isEmpty {
            let notice = routeChanged ? ProtectedLoginNotice.preparationUnavailable : emptyNotice
            Self.log("protected login paused: " + notice)
            reply(false, [], notice)
        } else {
            preparedLogin = (pending.target, peers, pending.physical, pending.cisco)
            Self.log("protected login verified (prepared gateway)")
            reply(true, peers, "")
        }
    }

    func finishProtectedLogin(_ ticket: UInt64, candidate: String,
                              withReply reply: @escaping (Bool, [String], String) -> Void) {
        queue.async {
            self.finishPendingLogin(ticket, candidate: candidate, emptyNotice: ProtectedLoginNotice.noTrustedAddress, reply: reply)
        }
    }

    func prepareRelay(gatewayIp: String, serverPin: String,
                      withReply reply: @escaping (String) -> Void) {
        queue.async {
            guard !gatewayIp.isEmpty else {
                self.relay = nil
                reply("")
                return
            }
            var v4 = in_addr()
            guard inet_pton(AF_INET, gatewayIp, &v4) == 1, RelaySettings.isValidPin(serverPin),
                  let files = try? RelayClientIdentity.ensure(supportDir: CLIOrchestrator.defaultSupportDir)
            else {
                Self.log("prepareRelay rejected")
                reply("")
                return
            }
            self.relay = RelaySettings(
                gatewayIp: gatewayIp, serverPin: serverPin,
                certificatePath: files.certificatePath, keyPath: files.keyPath)
            Self.log("prepareRelay ok")
            reply(files.certificatePEM)
        }
    }

    func setKillSwitch(_ mode: Int, tunnelIf: String, gatewayIps: [String],
                       withReply reply: @escaping (Bool, String) -> Void) {
        guard let parsed = KillSwitch.Mode(rawValue: mode) else {
            reply(false, "unknown kill switch mode")
            return
        }
        // Serialize the system effect too, not just userReleased: an older
        // queued disconnect must never unload a new session's protection.
        queue.async {
            if parsed != .off { self.userReleased = false }
            let login = self.preparedLogin
            KillSwitch.shared.set(mode: parsed, tunnelIf: tunnelIf, gatewayIps: gatewayIps) { ok, message in
                if ok, parsed == .connected, let login, login.cisco, gatewayIps.count == 1,
                   login.gateways.contains(gatewayIps[0]) {
                    if !LoginGatewayCache.rememberConnected(in: CLIOrchestrator.defaultSupportDir,
                                                           target: login.target, peer: gatewayIps[0]) {
                        Self.log("gateway cache write failed")
                    }
                }
                reply(ok, message)
                // Cisco's client owns the traffic while it is armed (§69.20).
                self.queue.async { self.reconcileProxyOnly() }
            }
        }
    }

    func evaluateRule(
        app: String,
        domain: String,
        ip: String,
        rulesJSON: String,
        defaultMode: Int,
        withReply reply: @escaping (Int, String) -> Void
    ) {
        let (direction, reason) = RuleEvaluator.evaluate(
            app: app, domain: domain, ip: ip,
            rulesJSON: rulesJSON, defaultMode: defaultMode)
        reply(direction, reason)
    }

    func resolveGatewayIPv4(_ host: String, withReply reply: @escaping ([String]) -> Void) {
        if let held = NetworkGuard.shared.held, held.inputs.loginPort != nil && held.inputs.tunnelIf.isEmpty {
            reply([]); return
        }
        guard let lease = GatewayLookupLease() else { reply([]); return }
        DispatchQueue.global(qos: .utility).async {
            withExtendedLifetime(lease) {
                let context = NetworkGuard.shared.gatewayBootstrapContext
                guard ac_gateway_active(lease.handle),
                      let network = PhysicalNetwork.current(preferring: context?.physicalIf ?? "") else { reply([]); return }
                let servers = context?.localDNSServers ?? LocalDNS.servers(for: network.interface)
                let csv = NetworkGuard.take(ac_resolve_gateway(lease.handle, host, servers.joined(separator: ","), network.interface)) ?? ""
                reply(csv.split(separator: ",").map(String.init))
            }
        }
    }

    func getStats(withReply reply: @escaping (Int64, Int64, String) -> Void) {
        queue.async {
            guard let tunnelIf = self.engine?.tunnelInterface else {
                reply(0, 0, "")
                return
            }
            let (bytesIn, bytesOut) = SystemChecks.interfaceBytes(tunnelIf)
            reply(bytesIn, bytesOut, tunnelIf)
        }
    }

    func runLeakCheck(withReply reply: @escaping (String) -> Void) {
        queue.async {
            let engine = self.engine
            if let engine {
                // Read-only subprocesses must not occupy the session's serial
                // queue: disconnect and recovery stay responsive.
                DispatchQueue.global(qos: .utility).async { reply(engine.runNetworkCheck()) }
                return
            }
            if let job = self.proxyOnly?.networkCheckJob() {
                DispatchQueue.global(qos: .utility).async {
                    reply(NetworkGuard.take(ac_proxy_only_network_check_run(job)) ?? "[]")
                }
                return
            }
            DispatchQueue.global(qos: .utility).async {
                reply(NetworkGuard.take(ac_cisco_network_check()) ?? "[]")
            }
        }
    }

    /// On `queue`.
    private func push(state: Int, detail: String) {
        for connection in clients.values {
            push(to: connection, state: state, detail: detail)
        }
    }

    private func push(to connection: NSXPCConnection, state: Int, detail: String) {
        guard let proxy = connection.remoteObjectProxy
                as? AlwaysConnectHelperClientProtocol
        else { return }
        proxy.statusChanged(state: state, detail: detail)
    }
}

@_silgen_name("ac_resolve_gateway")
func ac_resolve_gateway(_ lease: OpaquePointer, _ host: UnsafePointer<CChar>, _ servers: UnsafePointer<CChar>, _ interface: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?


private final class GatewayLookupLease: @unchecked Sendable {
    let handle: OpaquePointer
    init?() { guard let handle = ac_gateway_claim() else { return nil }; self.handle = handle }
    deinit { ac_gateway_free(handle) }
}
@_silgen_name("ac_gateway_claim") func ac_gateway_claim() -> OpaquePointer?
@_silgen_name("ac_gateway_active") func ac_gateway_active(_ lease: OpaquePointer) -> Bool
@_silgen_name("ac_gateway_free") func ac_gateway_free(_ lease: OpaquePointer)

@_silgen_name("ac_login_direct_interface") private func ac_login_direct_interface() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_hysteria_set_binary") private func ac_hysteria_set_binary_c32(_ path: UnsafePointer<CChar>, _ verifier: (@convention(c) (UnsafePointer<CChar>?) -> Bool)?, _ testMode: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_hysteria_set_binary(_ path: UnsafePointer<CChar>, _ verifier: (@convention(c) (UnsafePointer<CChar>?) -> Bool)?, _ testMode: Bool) { ac_hysteria_set_binary_c32(path, verifier, testMode ? 1 : 0) }
@_silgen_name("ac_hysteria_stop_all") private func ac_hysteria_stop_all()
@_silgen_name("ac_hysteria_clean_runtime") private func ac_hysteria_clean_runtime()
@_silgen_name("ac_hysteria_probe") private func ac_hysteria_probe(_ server: UnsafePointer<CChar>, _ rules: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_cisco_network_check")
private func ac_cisco_network_check() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_proxy_only_network_check_run")
private func ac_proxy_only_network_check_run(_ job: OpaquePointer) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_reroute_enable")
private func ac_reroute_enable(_ uid: UInt32)
@_silgen_name("ac_reroute_status")
private func ac_reroute_status() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_reroute_drop_protection_changed")
private func ac_reroute_drop_protection_changed()
