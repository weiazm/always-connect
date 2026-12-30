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

    func shutdown(releaseNetwork: Bool = false) {
        session.shutdown(releaseNetwork: releaseNetwork)
        ac_managed_proxy_stop_all()
        Self.endOwnProcesses()
    }

    func start() {
        // A crashed predecessor's openconnect (F6) or managed proxy engine:
        // the engine that ran them is gone, nothing will ever stop them.
        Self.endOwnProcesses(includeChildren: false)
        ac_managed_proxy_clean_legacy()
        #if ALWAYSCONNECT_TEST_ENV
        if TestSeam.isActive, let testBin = ProcessInfo.processInfo.environment["ALWAYSCONNECT_TEST_PROXY_ENGINE"], !testBin.isEmpty {
            ac_managed_proxy_set_binary(testBin, nil, true)
        } else {
            // The signature is checked when the engine is first about to run
            // (and again if the file changes), not on every service start.
            ac_managed_proxy_set_binary(ClientRequirement.proxyEnginePath, { path in
                guard let path else { return false }
                return ClientRequirement.verifiesProxyEngine(atPath: String(cString: path))
            }, false)
        }
        #else
        // The signature is checked when the engine is first about to run
        // (and again if the file changes), not on every service start.
        ac_managed_proxy_set_binary(ClientRequirement.proxyEnginePath, { path in
            guard let path else { return false }
            return ClientRequirement.verifiesProxyEngine(atPath: String(cString: path))
        }, false)
        #endif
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
    /// §21.5, §23.11): with no App attached, no tunnel and no
    /// held network, the daemon exits cleanly. launchd starts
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
            ac_network_events_flush(0)
            HelperSession.trimLog()
            self.idleChecks = self.isFullyIdle ? self.idleChecks + 1 : 0
            if self.idleChecks >= 2 { self.exitIdle() }
        }
        timer.resume()
        idleTimer = timer
    }

    private var isFullyIdle: Bool {
        session.isIdle && !CLIOrchestrator.localNetworkHeldLocked()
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
        ac_managed_proxy_stop_all()
        Self.endOwnProcesses()
        ac_network_events_flush(1)
        Observability.flush()
        exit(0)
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
    let queue = DispatchQueue(label: "com.alwaysconnect.helper.session")
    let readLock = NSLock()
    var readSnapshot = ReadSnapshot()
    private(set) var clients: [ObjectIdentifier: NSXPCConnection] = [:]
    /// Apps that want to hear of unanswered names (HelperDaemon+Names).
    var nameWatchers: Set<ObjectIdentifier> = []
    var engine: CLIOrchestrator? { didSet { publishReadSnapshot() } }
    /// The parameters of the engine currently running (nil once it
    /// reaches a terminal state). A repeated connect with the same
    /// parameters — the App relaunching and auto-connecting — joins
    /// the running session instead of tearing it down.
    var activeParameters: [String]?
    /// Set by prepareRelay, used by the next connect (DESIGN.md §二十三).
    var relay: RelaySettings?
    /// Names that go out the local network (DESIGN.md §26.5), from the App.
    /// The split list as the App expanded it, newline-joined (§66.30).
    private var directRuleText = ""
    /// The App's direct networks (its list and the local network), kept
    /// for the next engine: one that starts takes over a held set at
    /// once and must pass the LAN from its first second (§30.1).
    private var allowNetworks: [String] = []
    /// 断线保护 for the own connection (DESIGN.md §26.19), from the App.
    private var requiresLoginPreparation = !TestSeam.isActive
    var preparedLogin: (target: GatewayAddress, gateways: [String], physical: String, fromCache: Bool)?
    private var loginTracker = ActiveLoginTracker()
    var pendingLogin: (ticket: UInt64, target: GatewayAddress, physical: String)?
    private var dropProtection = true
    private var egress = EgressProtection()
    private var egressJSON = ""
    private var egressConfigured = false
    var lastStateCode = 0 { didSet { publishReadSnapshot() } }
    private var terminalDetail: String?
    var lastDetail = "" { didSet { publishReadSnapshot() } }
    /// Last terminal reason code + drop-episode retries, for
    /// getSessionInfo (DESIGN.md §十九): 0 = none/ongoing,
    /// 1 = manual stop, 2 = credentials rejected, 3 = attempts
    /// exhausted. Reset on every new connect.
    var lastReasonCode = 0 { didSet { publishReadSnapshot() } }
    var lastRetryCount = 0 { didSet { publishReadSnapshot() } }
    /// Proxies with Cisco off (DESIGN.md §69.20): what the App asked for,
    /// the current standalone state, its network watch, and the clock that ends it
    /// when the App went away without saying so and never came back.
    private enum ProxyOnlyState {
        case inactive
        case failed(String)
        case running(ProxyOnlySession)
    }

    var proxyOnlyWanted = false
    private var proxyOnlyState: ProxyOnlyState = .inactive { didSet { publishReadSnapshot() } }
    var proxyOnly: ProxyOnlySession? {
        if case .running(let session) = proxyOnlyState { return session }
        return nil
    }
    private var proxyOnlyNetwork: PhysicalNetworkChanges?
    var proxyOnlyOrphan: DispatchWorkItem?
    private var proxyOnlyRetry: DispatchWorkItem?
    /// Bounded in-memory table of async managed proxy pre-save probes.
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

    /// No App attached and no session running or retrying. A wedged stopping
    /// engine cannot keep the daemon alive forever: `stoppingDeadline` bounds
    /// the idle guard (§145.1).
    var isIdle: Bool {
        queue.sync {
            let stoppingActive = stoppingEngine != nil && (stoppingDeadline.map { Date() < $0 } ?? true)
            return clients.isEmpty && activeParameters == nil && !stoppingActive
                && !NetworkGuard.shared.hasPendingLoginDeadlineLocked && proxyOnly == nil
        }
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
            self.nameWatchers.remove(ObjectIdentifier(connection))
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
        let shouldRelaunch = NetworkGuard.shared.ownerLost(sessionActive: sessionActive)
        if !userReleased, shouldRelaunch {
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
                ac_managed_proxy_stop_all()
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
            case .running(let session):
                if let paused = session.pausedReason { reply(false, paused) }
                else { reply(true, "") }
            }
        }
    }

    /// On `queue`. Starts or stops the proxy-only session to match what the
    /// App wants and who owns the proxies now (the rule is the core's):
    /// a connection's split runs them itself.
    private func reconcileProxyOnly() {
        let engineActive = engine != nil || stoppingEngine != nil
        let run = ProxyOnlySession.shouldRun(wanted: proxyOnlyWanted, engineActive: engineActive)
        if run, proxyOnly == nil {
            guard !CLIOrchestrator.localNetworkHeldLocked() else {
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
            if !engineActive { ac_managed_proxy_stop_all() }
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
    func stopProxyOnly(handover: Bool = false) {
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
                let json = NetworkGuard.take(ac_managed_proxy_probe(serverLine, rules))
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
    var userReleased = false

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
            if self.activeParameters == parameters && self.preparedLogin == nil && self.pendingLogin == nil {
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
    var stoppingEngine: CLIOrchestrator?
    var stoppingParameters: [String]?
    var stoppingDeadline: Date?
    var stopTimeout: TimeInterval = 5
    var startGeneration = 0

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
        var sameServer = false
        if let previous = engine, let running = activeParameters {
            stoppingEngine = previous
            stoppingParameters = running
            // Same server, group and user: only the password or App's relay changed
            // (e.g. password/certificate update, reopened App, or another gateway IP).
            sameLogin = Array(running.prefix(3)) == Array(parameters.prefix(3))
            sameServer = running.first == parameters.first
        } else if stoppingEngine != nil, let running = stoppingParameters {
            // A second handover arrived while the previous engine is still winding down
            // (e.g. rapid drop/egress toggle after restartForEgressChange): keep comparing
            // against the outgoing handover's parameters so same-login does not wipe session.json.
            sameLogin = Array(running.prefix(3)) == Array(parameters.prefix(3))
            sameServer = running.first == parameters.first
        }
        if stoppingEngine != nil && sameServer {
            prepareRestart(server: server)
        }
        if stoppingEngine != nil && !sameLogin {
            CookieStore(fileURL: CookieStore.defaultFileURL).clear()
        }
        engine = nil
        activeParameters = nil
        if stoppingEngine != nil, dropProtection {
            // Fail-closed handover (§30.1, §143): always supersede before stopping
            // even if the outgoing engine's first pf load has not yet published
            // snapshot.record. supersedeOwnHolders() acquires NetworkGuard's state
            // lock, serializing with any in-flight apply_locked so the outgoing
            // engine cannot flush PF during shutdown and open a leak window.
            NetworkGuard.shared.supersedeOwnHolders()
        }
        if let stopping = stoppingEngine {
            var started = false
            let begin: () -> Void = { [weak self] in
                guard let self else { return }
                self.queue.async {
                    guard !started else { return }
                    started = true
                    if self.stoppingEngine === stopping {
                        self.stoppingEngine = nil
                        self.stoppingParameters = nil
                        self.stoppingDeadline = nil
                    }
                    guard generation == self.startGeneration else { reply(false); return }
                    self.startEngineNow(server: server, group: group, username: username,
                                        password: password, parameters: parameters, reply: reply)
                }
            }
            stopping.stop(keepSession: sameLogin, completion: begin)
            // Fallback only: the old engine's own restore must not land
            // on top of the new session's routes (§30.3). Bounded to 5 s
            // matching the 3 s child stop grace (§141).
            queue.asyncAfter(deadline: .now() + 5) { begin() }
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
        if dropProtection {
            NetworkGuard.shared.enableDropProtection()
        }
        if dropProtection && requiresLoginPreparation {
            guard let login, login.target == GatewayAddress(server),
                  relay.map({ login.gateways.contains($0.gatewayIp) }) ?? true else {
                let firewall = NetworkGuard.shared
                let holder = firewall.newOwnHolder()
                _ = firewall.installLogin(holder: holder, physical: "", gateways: [],
                                          port: GatewayAddress(server)?.port ?? 443, verify: false)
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
            physicalIf: loginPhysicalInterface() ?? "en0",  // no network yet: the engine follows the first one
            allowNetworks: allowNetworks,  // the App's last push (§27.1, §30.1)
            maxAttempts: nil,
            noRoutes: TestSeam.isActive,
            supportDir: nil
        )
        config.relay = relay
        // Own connection: the domain split's forwarder and exit protection run
        // regardless of whether a client-certificate relay is used (§26.5).
        config.directDomainsText = directRuleText
        config.egress = egress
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
        loginTracker.begin(target: login?.target ?? GatewayAddress(server), gateways: login?.gateways ?? [],
                           primaryPeer: relay?.gatewayIp ?? login?.gateways.first, usedCache: login?.fromCache ?? false)
        terminalDetail = nil
        engine.onState = { [weak self, weak engine] state, detail in
            guard let self, let engine else { return }
            let retries = engine.episodeRetries
            Self.log("state=\(state.rawValue) \(detail)")
            self.queue.async {
                guard self.engine === engine else { return }
                self.loginTracker.observe(state: state, detail: detail)
                if state == .connected {
                    self.loginTracker.recordConnectedPeers(in: CLIOrchestrator.defaultSupportDir,
                                                           connectedPeer: self.relay?.gatewayIp ?? engine.gatewayAddresses.first)
                }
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
                self.loginTracker.observeTerminal(reason)
                self.loginTracker.forgetUnreachableCachedPeer(in: CLIOrchestrator.defaultSupportDir)
                // A finished engine is gone: keeping the object made the
                // next disconnect call its no-op stop() instead of
                // releasing the network (§25.1, F1).
                self.engine = nil
                self.activeParameters = nil
                switch reason {
                case .stoppedManual: self.lastReasonCode = 1
                case .authFailure: self.lastReasonCode = 2
                case .attemptsExhausted: self.lastReasonCode = 3
                case .componentMissing: self.lastReasonCode = 4
                case .approvalDeclined: self.lastReasonCode = 5
                case .serverDisconnected: self.lastReasonCode = 6
                case .credentialsRejected: self.lastReasonCode = 7
                }
                self.lastRetryCount = retries
                var detail = self.terminalDetail ?? ""
                self.terminalDetail = nil
                if reason != .stoppedManual, let error {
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
            ac_managed_proxy_stop_all()
        }
        pendingLogin = nil
        startGeneration += 1 // a replacement waiting to start never does
        preparedLogin = nil
        loginTracker.forgetUnreachableCachedPeer(in: CLIOrchestrator.defaultSupportDir)
        relay = nil
        if reason == NetworkGuard.Reason.user { userReleased = true }
        // Hand off the active engine to stoppingEngine immediately so an
        // immediate reconnect with the same or different parameters is never
        // swallowed by activeParameters deduplication, while late callbacks
        // from the outgoing engine cannot clobber the new session (§145.1).
        let outgoing = (activeParameters != nil) ? engine : nil
        if let outgoing {
            stoppingEngine = outgoing
            stoppingParameters = nil
            engine = nil
            activeParameters = nil
        }
        let generation = startGeneration
        let finishStop: (CLIOrchestrator) -> Void = { [weak self] stopping in
            guard let self else { return }
            let timeout = self.stopTimeout
            self.stoppingDeadline = Date().addingTimeInterval(timeout)
            stopping.stop { [weak self] in
                guard let self else { return }
                self.queue.async {
                    if self.stoppingEngine === stopping {
                        self.stoppingEngine = nil
                        self.stoppingParameters = nil
                        self.stoppingDeadline = nil
                    }
                    guard self.startGeneration == generation else { return }
                    self.publishManualStop()
                }
            }
            // Bound the idle guard even if a wedged engine never invokes stopped (§145.1).
            self.queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                guard let self, self.stoppingEngine === stopping else { return }
                Self.log("disconnect: stopping engine did not finish within \(Int(timeout)) s; forcing child stop and local network restore")
                guard self.startGeneration == generation else {
                    self.stoppingEngine = nil
                    self.stoppingParameters = nil
                    self.stoppingDeadline = nil
                    stopping.killChild()
                    return
                }
                _ = self.forceStopAndRestoreLocalNetwork(
                    engines: [stopping], reason: reason, proxyOnlyActive: self.proxyOnly != nil)
                self.stoppingEngine = nil
                self.stoppingParameters = nil
                self.stoppingDeadline = nil
                self.publishManualStop()
            }
        }
        // Signal stop and supersede before releasing so an engine mid-network-
        // change cannot re-install PF rules after disconnect flushed them (§141).
        if let outgoing {
            finishStop(outgoing)
        }
        NetworkGuard.shared.supersedeOwnHolders()
        NetworkGuard.shared.release(holder: nil, reason: reason)
        if outgoing != nil {
            // Stop and manual-stop callback already armed above; openconnect's exit restores routes.
        } else if let stopping = stoppingEngine {
            finishStop(stopping)
        } else {
            engine = nil
            activeParameters = nil
            // No engine running: a service restarted under a held set
            // (DESIGN.md §20.4).
            CLIOrchestrator.restoreLocalNetworkWithoutEngine(reason: reason, proxyOnlyActive: proxyOnly != nil)
            publishManualStop()
        }
    }

    private func publishManualStop() {
        reconcileProxyOnly()
        let recoveryUnconfirmed = CLIOrchestrator.localNetworkHeldLocked()
        lastStateCode = SessionDriverClient.State.disconnected.rawValue
        lastDetail = recoveryUnconfirmed ? "本地网络恢复未确认，可点「恢复网络」" : ""
        lastReasonCode = 1
        lastRetryCount = 0
        push(state: lastStateCode, detail: lastDetail)
    }

    func setDirectDomains(_ domains: [String], withReply reply: @escaping (Bool) -> Void) {
        setDirectRuleText(domains.joined(separator: "\n"), withReply: reply)
    }

    func setDirectRuleText(_ text: String, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            // Rules as the App's Rust core expanded them; SplitRules ignores
            // what it does not understand (§26.13, §66.30).
            self.directRuleText = text
            let error = NetworkGuard.shared.updateLoginNetworks(text)
            self.engine?.updateDirectRules(text)
            self.proxyOnly?.update(rules: text)
            if let error { Self.log(error) }
            reply(error == nil)
        }
    }

    func setDropProtection(_ on: Bool, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let changed = self.dropProtection != on
            let wasGated = self.dropProtection && self.egress.isActive
            self.dropProtection = on
            if on {
                NetworkGuard.shared.enableDropProtection()
            } else {
                if self.pendingLogin != nil {
                    self.pendingLogin = nil
                    NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
                }
                self.preparedLogin = nil
                self.egress.enabled = false
                self.proxyOnly?.updateEgress(nil)
                if wasGated {
                    // Atomically suppress queued engine PF loads and flush PF
                    // before restartForEgressChange pushes .connecting (§141, §144.4).
                    NetworkGuard.shared.disableDropProtectionAndRelease(reason: NetworkGuard.Reason.user)
                    NetworkGuard.shared.supersedeOwnHolders()
                    self.reconcileProxyOnly()
                    if self.restartForEgressChange() { reply(true); return }
                }
            }
            if let engine = self.engine {
                if !on {
                    // Single-lock suppress + release so queued engine events
                    // cannot reload PF after drop protection is off (§144.4).
                    NetworkGuard.shared.disableDropProtectionAndRelease(reason: NetworkGuard.Reason.user)
                    self.reconcileProxyOnly()
                }
                engine.updateDropProtection(on)
            } else if !on {
                // Switched off with no engine to ask: supersede any in-flight
                // login/adoption holder first, then release under the locked
                // view so a mid-load set can never survive (DESIGN §144).
                NetworkGuard.shared.supersedeOwnHolders()
                if CLIOrchestrator.localNetworkHeldLocked() {
                    CLIOrchestrator.restoreLocalNetworkWithoutEngine(reason: NetworkGuard.Reason.user,
                                                                     proxyOnlyActive: self.proxyOnly != nil)
                }
                // Also reset login_deadline_needs_recovery and flush any partial
                // pre-login PF/token left behind after a failed cold login.
                _ = NetworkGuard.shared.disableDropProtectionAndRelease(reason: NetworkGuard.Reason.user)
                self.reconcileProxyOnly()
            }
            if changed && self.engine == nil { ac_reroute_drop_protection_changed() }
            reply(true)
        }
    }

    /// Use the normal same-login handover so the cookie and network hold survive.
    @discardableResult
    private func restartForEgressChange() -> Bool {
        guard engine != nil, let parameters = activeParameters else { return false }
        prepareRestart(server: parameters[0])
        startEngine(server: parameters[0], group: parameters[1], username: parameters[2],
                    password: parameters[3], parameters: parameters) { _ in }
        // Told before the App hears that its change is saved: with the old
        // tunnel still in its books it would call the new rules active
        // while nothing enforces them yet (§125.11).
        lastStateCode = SessionDriverClient.State.connecting.rawValue
        lastDetail = "starting"
        push(state: lastStateCode, detail: lastDetail)
        return true
    }

    /// Drop protection may have come on after this login, which then never
    /// prepared a gateway address. A protected start without one is refused
    /// and nobody tries again (§133.3). The running tunnel has verified its
    /// gateway: the relay's, or the one remembered when it came up.
    private func prepareRestart(server: String) {
        guard dropProtection, let target = GatewayAddress(server), preparedLogin?.target != target,
              let physical = loginPhysicalInterface() else { return }
        let gateways = relay.map { [$0.gatewayIp] } ?? loginAddresses(for: target)
        if !gateways.isEmpty { preparedLogin = (target, gateways, physical, false) }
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
        let hasActiveEngine = engine != nil
        if hasActiveEngine && modeChanged {
            // Only switching the gate on or off changes how OpenConnect is started.
            HelperSession.log("egress: protection turned \(config.isActive ? "on" : "off"); reconnecting with the same login")
        }
        if hasActiveEngine && !(modeChanged && restartForEgressChange()) { engine?.updateEgress(json) }
        proxyOnly?.updateEgress(config.isActive ? json : nil)
        reconcileProxyOnly()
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

    // The installer replaces this root-private version together with the
    // daemon. Cache the field so visible panel refreshes do no extra file IO.
    lazy var diagnosticsVersionField: String? = {
        guard let value = ServiceUpdate.installedVersion, value.utf8.count <= 20,
              value.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 }) else { return nil }
        return "\"helperVersion\":\"\(value)\""
    }()

    func getConnections(withReply reply: @escaping (String) -> Void) {
        queue.async {
            let engine = self.engine
            let proxyJob = engine == nil ? self.proxyOnly?.connectionsJob() : nil
            DispatchQueue.global(qos: .userInitiated).async {
                if let proxyJob {
                    reply(NetworkGuard.take(ac_proxy_only_connections_run(proxyJob)) ?? "[]")
                    return
                }
                reply(engine?.connectionsJSON() ?? CLIOrchestrator.connectionsJSONWithoutEngine())
            }
        }
    }

    func updateAllowNetworks(_ networks: [String], withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let valid = networks.map { $0.trimmingCharacters(in: .whitespaces) }.filter { isValidCIDR($0) }
            let changed = self.allowNetworks != valid
            self.allowNetworks = valid
            guard let engine = self.engine else {
                // Held with no engine (a refused login, §30.1): skip DNS flush while pre-login pf blocks port 53.
                let loginHeld = NetworkGuard.shared.updateHeldAllowNetworks(valid)
                if changed && !loginHeld { ac_reroute_drop_protection_changed() }
                reply(true)
                return
            }
            engine.updateAllowNetworks(networks)
            reply(true)
        }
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

    // shutdown(releaseNetwork:) lives in HelperDaemon+Shutdown.swift.

    func activeRelayEngine(_ pin: String) -> CLIOrchestrator? {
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
        queue.async {
            guard let engine = self.activeRelayEngine(serverPin) else { reply(false); return }
            // The engine answers this one itself: never on the session's queue (§134.3).
            DispatchQueue.global(qos: .userInitiated).async { reply(engine.rejectGatewayCertificate(incident)) }
        }
    }

    func hasVerifiedRelayTunnel(_ serverPin: String, incident: UInt64, withReply reply: @escaping (Bool) -> Void) {
        queue.async {
            let direct = serverPin.isEmpty && !self.userReleased && self.relay == nil && self.activeParameters?.last == ""
            let engine = direct ? self.engine : self.activeRelayEngine(serverPin)
            reply(engine?.hasVerifiedTunnel(incident) ?? false)
        }
    }

    private func startLoginHolder() -> String {
        self.requiresLoginPreparation = true
        self.preparedLogin = nil
        self.pendingLogin = nil
        self.startGeneration += 1
        self.userReleased = false
        self.dropProtection = true
        let firewall = NetworkGuard.shared
        firewall.enableDropProtection()
        firewall.supersedeOwnHolders()
        return firewall.newOwnHolder()
    }

    private func loginPhysicalInterface() -> String? {
        TestSeam.isActive ? "en0" : PhysicalNetwork.current()?.interface
    }

    private func loginDirectInterface() -> String? {
        TestSeam.isActive ? "en0" : NetworkGuard.take(ac_login_direct_interface())
    }

    private func installProtectedLogin(target: GatewayAddress?, holder: String, candidate: String,
                                       blockOnly: Bool = false, emptyNotice: String = ProtectedLoginNotice.noTrustedAddress,
                                       reply: (Bool, [String], String) -> Void) {
        func reject(_ message: String) {
            Self.log("protected login paused: " + message)
            reply(false, [], message)
        }
        let firewall = NetworkGuard.shared
        let port = target?.port ?? 443
        if let error = firewall.installLogin(holder: holder, physical: "", gateways: [], port: port, verify: false) {
            reject(error); return
        }
        guard let target else { reject("网关不可用，登录已暂停"); return }
        guard let physical = loginPhysicalInterface() else { reject(ProtectedLoginNotice.physicalNetworkUnavailable); return }
        let addresses = blockOnly ? [] : loginAddresses(for: target, candidate: candidate)
        if let error = firewall.installLogin(holder: holder, physical: physical, gateways: addresses,
                                             port: port, verify: true) {
            _ = firewall.installLogin(holder: holder, physical: physical, gateways: [], port: port, verify: false)
            reject(error); return
        }
        guard !addresses.isEmpty else { reject(emptyNotice); return }
        preparedLogin = (target, addresses, physical, candidate.isEmpty)
        Self.log(candidate.isEmpty ? "protected login verified (cache only)" : "protected login verified")
        reply(true, addresses, "")
    }

    func beginProtectedLogin(_ server: String, candidate: String,
                             withReply reply: @escaping (Bool, [String], String) -> Void) {
        queue.async {
            self.installProtectedLogin(target: GatewayAddress(server), holder: self.startLoginHolder(),
                                       candidate: candidate, reply: reply)
        }
    }

    func requestProtectedLogin(_ server: String, candidate: String, rejected: Bool,
                               allowPreparation: Bool, deadline: UInt64,
                               withReply reply: @escaping (UInt64, Bool, [String], String) -> Void) {
        queue.async {
            guard DispatchTime.now().uptimeNanoseconds < deadline else { reply(0, false, [], ProtectedLoginNotice.requestExpired); return }
            let firewall = NetworkGuard.shared
            let canPrepare = allowPreparation && !rejected && candidate.isEmpty && self.pendingLogin == nil
                && self.activeParameters == nil && !firewall.isHoldingLocked
            let target = GatewayAddress(server)
            let holder = self.startLoginHolder()
            func protect(blockOnly: Bool, notice: String = ProtectedLoginNotice.noTrustedAddress) {
                self.installProtectedLogin(target: target, holder: holder, candidate: candidate,
                                           blockOnly: blockOnly, emptyNotice: notice) { reply(0, $0, $1, $2) }
            }
            guard canPrepare, let target else {
                protect(blockOnly: rejected); return
            }
            switch self.savedGatewayReadiness(target) {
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
                                                   deadline: deadline)
            guard ticket != 0 else {
                let notice = DispatchTime.now().uptimeNanoseconds >= deadline
                    ? ProtectedLoginNotice.preparationTimedOut : ProtectedLoginNotice.preparationUnavailable
                protect(blockOnly: true, notice: notice); return
            }
            self.pendingLogin = (ticket, target, physical)
            // The anchor audit may have consumed the remainder of the budget.
            guard DispatchTime.now().uptimeNanoseconds < deadline, !firewall.isHoldingLocked else {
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
        let parsed = LoginGatewayCache.parsePreparedCandidate(candidate, defaultTarget: pending.target,
                                                             isValidPeer: isValidIPv4)
        let routeChanged = parsed != nil && loginDirectInterface() != pending.physical
        let peers = !routeChanged ? (parsed?.peers ?? []) : []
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
            preparedLogin = (parsed?.target ?? pending.target, peers, pending.physical, false)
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
        // Claim the lease BEFORE checking the locked guard state: if a pre-login
        // block installs concurrently, install_login invalidates every active
        // lease so this lookup cannot slip through with a fresh permit (§144).
        guard let lease = GatewayLookupLease() else { reply([]); return }
        DispatchQueue.global(qos: .utility).async {
            withExtendedLifetime(lease) {
                guard case .allowed(let context) = NetworkGuard.shared.gatewayLookupContextLocked(),
                      ac_gateway_active(lease.handle),
                      let network = PhysicalNetwork.current(on: context?.physicalIf ?? "") else { reply([]); return }
                let servers = context?.localDNSServers ?? LocalDNS.servers(for: network.interface)
                let csv = NetworkGuard.take(ac_resolve_gateway(lease.handle, host, servers.joined(separator: ","), network.interface)) ?? ""
                reply(csv.split(separator: ",").map(String.init))
            }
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
                reply(NetworkGuard.take(ac_network_check_without_engine()) ?? "[]")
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
@_silgen_name("ac_managed_proxy_set_binary") private func ac_managed_proxy_set_binary_c32(_ path: UnsafePointer<CChar>, _ verifier: (@convention(c) (UnsafePointer<CChar>?) -> Bool)?, _ testMode: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_managed_proxy_set_binary(_ path: UnsafePointer<CChar>, _ verifier: (@convention(c) (UnsafePointer<CChar>?) -> Bool)?, _ testMode: Bool) { ac_managed_proxy_set_binary_c32(path, verifier, testMode ? 1 : 0) }
@_silgen_name("ac_managed_proxy_stop_all") private func ac_managed_proxy_stop_all()
@_silgen_name("ac_managed_proxy_clean_legacy") private func ac_managed_proxy_clean_legacy()
@_silgen_name("ac_managed_proxy_probe") private func ac_managed_proxy_probe(_ server: UnsafePointer<CChar>, _ rules: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_network_check_without_engine")
private func ac_network_check_without_engine() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_proxy_only_network_check_run")
private func ac_proxy_only_network_check_run(_ job: OpaquePointer) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_proxy_only_connections_run")
private func ac_proxy_only_connections_run(_ job: OpaquePointer) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_reroute_enable")
private func ac_reroute_enable(_ uid: UInt32)
@_silgen_name("ac_reroute_status")
func ac_reroute_status() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_reroute_drop_protection_changed")
private func ac_reroute_drop_protection_changed()
