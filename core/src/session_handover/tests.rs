use std::collections::{BTreeMap, BTreeSet};

use super::*;

fn params(server: &str) -> ConnectParams {
    ConnectParams {
        server: server.into(),
        group: "Staff".into(),
        username: "u".into(),
        password_tag: "p".into(),
        relay_gateway_ip: String::new(),
        relay_server_pin: String::new(),
    }
}

/// Faithful simulated HelperSession runtime driven solely by [`SessionHandover`]
/// actions. Verifies every invariant at EVERY intermediate transition AND after
/// draining all in-flight async callbacks.
#[derive(Clone)]
struct SimWorld {
    sm: SessionHandover,
    next_req: u64,
    /// Currently alive `openconnect` child processes (must NEVER exceed 1).
    live_children: BTreeSet<EngineId>,
    /// Which engine currently owns dirty routes/DNS on the OS.
    dirty_routes_owner: Option<EngineId>,
    /// Whether `NetworkGuard` PF is currently holding.
    pf_held: bool,
    /// Whether the user has explicitly disconnected or turned drop protection off.
    user_allowed_pf_release: bool,
    /// Armed stop-timeout timers: `tx`.
    pending_timeouts: Vec<StopTxId>,
    /// In-flight `stopping.stop` callbacks: `(tx, engine, abandoned_flag)`.
    pending_stops: Vec<(StopTxId, EngineId, bool)>,
    /// Engines whose guard holder was superseded by a newer `StartLoginHolder`
    /// (`own:<gen>`), so their `finish_manual_stop` skips route cleanup even on
    /// normal exit!
    superseded_engines: BTreeSet<EngineId>,
    /// In-flight off-queue `stopping.killChild()` tasks: `(tx, engine)`.
    pending_kills: Vec<(StopTxId, EngineId)>,
    /// Count of `ReplyConnect` observations per issued `ConnectReqId`.
    replies: BTreeMap<ConnectReqId, usize>,
    /// Last published UI state notice.
    published: Option<StateNotice>,
    /// Effective UI state seen by user (drives UI ↔ PF consistency invariant).
    ui_state: UiState,
    /// Whether standalone proxy-only was reconciled after an engine ended/failed.
    proxy_only_reconciled: bool,
    /// Last user intent.
    last_user_op: Option<LastUserOp>,
    /// Number of password-carrying `StartNewEngine` spawns where `session.json` was absent.
    password_spawns: usize,
    /// Whether `session.json` holds a saved cookie (set once an engine reaches `Connected`).
    has_saved_cookie: bool,
    /// Whether a running engine has reached `Connected` at least once.
    connected_engines: BTreeSet<EngineId>,
    /// `NetworkGuard`'s own-holder generation, the generation up to which PF
    /// loads are suppressed, and each engine's own generation (§171).
    guard_generation: u64,
    suppressed_generation: u64,
    holders: BTreeMap<EngineId, u64>,
    /// Engines that ever ran with drop protection: only they can load PF.
    protecting: BTreeSet<EngineId>,
    /// Trace of steps for clear failure diagnostics.
    trace: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UiState {
    Disconnected,
    Disconnecting,
    Connecting,
    AwaitingApproval,
    Connected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LastUserOp {
    Connect(ConnectParams),
    Disconnect,
    LoginHolder,
    EngineEnded,
}

impl SimWorld {
    fn new(drop_protection: bool, egress_active: bool) -> Self {
        Self {
            sm: SessionHandover::new(drop_protection, egress_active),
            next_req: 1,
            live_children: BTreeSet::new(),
            dirty_routes_owner: None,
            pf_held: false,
            user_allowed_pf_release: !drop_protection,
            pending_timeouts: Vec::new(),
            pending_stops: Vec::new(),
            superseded_engines: BTreeSet::new(),
            pending_kills: Vec::new(),
            replies: BTreeMap::new(),
            published: None,
            ui_state: UiState::Disconnected,
            proxy_only_reconciled: true,
            last_user_op: None,
            password_spawns: 0,
            has_saved_cookie: false,
            connected_engines: BTreeSet::new(),
            guard_generation: 0,
            suppressed_generation: 0,
            holders: BTreeMap::new(),
            protecting: BTreeSet::new(),
            trace: Vec::new(),
        }
    }

    fn user_connect(&mut self, p: ConnectParams) -> (ConnectReqId, Vec<Action>) {
        let req = ConnectReqId(self.next_req);
        self.next_req += 1;
        self.replies.insert(req, 0);
        self.last_user_op = Some(LastUserOp::Connect(p.clone()));
        self.trace.push(format!("Connect(req={}, {})", req.0, p.server));
        let actions = self.apply(Event::Connect { req, params: p });
        (req, actions)
    }

    fn user_disconnect(&mut self) -> Vec<Action> {
        self.user_disconnect_with(DisconnectReason::User)
    }

    fn user_disconnect_with(&mut self, reason: DisconnectReason) -> Vec<Action> {
        self.user_allowed_pf_release = true;
        self.last_user_op = Some(LastUserOp::Disconnect);
        self.trace.push(format!("Disconnect({reason:?})"));
        self.apply(Event::Disconnect { reason })
    }

    fn engine_terminal(&mut self, engine: EngineId) -> Vec<Action> {
        self.live_children.remove(&engine);
        let superseded = self.superseded_engines.remove(&engine);
        if !superseded && self.dirty_routes_owner == Some(engine) {
            self.dirty_routes_owner = None;
        }
        if self.sm.active_engine() == Some(engine) {
            self.last_user_op = Some(LastUserOp::EngineEnded);
        }
        self.trace.push(format!("EngineTerminal(eng={})", engine.0));
        self.apply(Event::EngineTerminal { engine })
    }

    fn start_engine_failed(&mut self, engine: EngineId) -> Vec<Action> {
        self.live_children.remove(&engine);
        if self.dirty_routes_owner == Some(engine) {
            self.dirty_routes_owner = None;
        }
        if self.sm.active_engine() == Some(engine) {
            self.last_user_op = Some(LastUserOp::EngineEnded);
        }
        self.trace.push(format!("StartEngineFailed(eng={})", engine.0));
        self.apply(Event::StartEngineFailed { engine })
    }

    fn start_login_holder(&mut self) -> Vec<Action> {
        self.pf_held = true;
        // Any currently alive engine now has a strictly older own:<gen> than the
        // new pre-login holder, so its finish_manual_stop will skip route cleanup!
        for &eng in &self.live_children {
            self.superseded_engines.insert(eng);
        }
        self.last_user_op = Some(LastUserOp::LoginHolder);
        self.trace.push("StartLoginHolder".into());
        let actions = self.apply(Event::StartLoginHolder);
        self.guard_generation += 1; // HelperSession.startLoginHolder takes a new holder.
        self.assert_step_invariants();
        actions
    }

    fn fire_timeout(&mut self, idx: usize) -> Vec<Action> {
        let tx = self.pending_timeouts.remove(idx);
        self.trace.push(format!("WaitTimeout(tx={})", tx.0));
        self.apply(Event::WaitTimeout { tx })
    }

    fn fire_engine_stopped(&mut self, idx: usize) -> Vec<Action> {
        let (tx, engine, abandoned) = self.pending_stops.remove(idx);
        // Real openconnect exits before `stopped` callback runs.
        self.live_children.remove(&engine);
        // If NOT abandoned and NOT superseded by a newer StartLoginHolder,
        // normal finish_manual_stop cleans its own routes. Otherwise it skips cleanup!
        let superseded = self.superseded_engines.remove(&engine);
        if !abandoned && !superseded && self.dirty_routes_owner == Some(engine) {
            self.dirty_routes_owner = None;
        }
        self.trace.push(format!(
            "EngineStopped(tx={}, eng={}, abandoned={})",
            tx.0, engine.0, abandoned
        ));
        self.apply(Event::EngineStopped { tx, engine, engine_was_abandoned: abandoned })
    }

    fn fire_force_kill_done(&mut self, idx: usize) -> Vec<Action> {
        let (tx, engine) = self.pending_kills.remove(idx);
        // killChild() has terminated the child process and marked it abandoned.
        self.live_children.remove(&engine);
        for (stx, seng, ab) in &mut self.pending_stops {
            if *stx == tx && *seng == engine {
                *ab = true;
            }
        }
        self.trace.push(format!("ForceKillDone(tx={}, eng={})", tx.0, engine.0));
        self.apply(Event::ForceKillDone { tx, engine })
    }

    fn set_drop_protection(&mut self, on: bool) -> Vec<Action> {
        if !on {
            self.user_allowed_pf_release = true;
            if self.last_user_op == Some(LastUserOp::LoginHolder) {
                self.last_user_op = Some(LastUserOp::EngineEnded);
            }
        }
        self.trace.push(format!("SetDropProtection({on})"));
        self.apply(Event::SetDropProtection { on })
    }

    fn set_egress_active(&mut self, active: bool) -> Vec<Action> {
        self.trace.push(format!("SetEgressActive({active})"));
        self.apply(Event::SetEgressActive { active })
    }

    fn engine_phase(&mut self, engine: EngineId, phase: EnginePhase) -> Vec<Action> {
        if phase == EnginePhase::Connected && self.live_children.contains(&engine) {
            self.has_saved_cookie = true;
            self.connected_engines.insert(engine);
        }
        self.trace.push(format!("EngineStateChanged(eng={}, {:?})", engine.0, phase));
        self.apply(Event::EngineStateChanged { engine, phase })
    }

    fn apply(&mut self, event: Event) -> Vec<Action> {
        let actions = self.sm.handle(event);
        for action in &actions {
            self.exec(action);
        }
        self.assert_step_invariants();
        actions
    }

    fn exec(&mut self, action: &Action) {
        match action {
            Action::ClearSavedSession => {
                self.has_saved_cookie = false;
            }
            Action::EnableDropProtection => {
                // Armed once an engine starts or login holder installs.
                self.suppressed_generation = 0;
            }
            Action::SupersedeGuard => self.guard_generation += 1,
            Action::DisableDropProtectionAndReleaseGuard => {
                assert!(
                    self.user_allowed_pf_release,
                    "PF released without user disconnect or drop-off! trace={:?}",
                    self.trace
                );
                self.pf_held = false;
                self.suppressed_generation = self.suppressed_generation.max(self.guard_generation);
            }
            Action::SupersedeAndReleaseGuard { .. } => {
                assert!(
                    self.user_allowed_pf_release,
                    "PF released without user disconnect! trace={:?}",
                    self.trace
                );
                self.pf_held = false;
                self.guard_generation += 1;
            }
            Action::StopEngine { tx, engine, .. } => {
                self.pending_stops.push((*tx, *engine, false));
            }
            Action::ArmStopTimeout { tx } => {
                self.pending_timeouts.push(*tx);
            }
            Action::ForceKillEngine { tx, engine } => {
                // `killChild()` marks the stopping engine abandoned immediately.
                for (stx, seng, ab) in &mut self.pending_stops {
                    if stx == tx && seng == engine {
                        *ab = true;
                    }
                }
                self.pending_kills.push((*tx, *engine));
            }
            Action::RestoreRoutesKeepingGuard => {
                // MUST NEVER tear down routes of an actively running engine (R3-1 B)!
                assert!(
                    self.live_children.is_empty(),
                    "RestoreRoutesKeepingGuard ran while child(ren) {:?} still alive! trace={:?}",
                    self.live_children,
                    self.trace
                );
                self.dirty_routes_owner = None;
                // PF MUST remain untouched.
            }
            Action::RestoreAllAndReleaseGuard { .. } => {
                assert!(
                    self.live_children.is_empty(),
                    "RestoreAllAndReleaseGuard ran while child(ren) {:?} still alive! trace={:?}",
                    self.live_children,
                    self.trace
                );
                assert!(
                    self.user_allowed_pf_release,
                    "RestoreAllAndReleaseGuard released PF without disconnect! trace={:?}",
                    self.trace
                );
                self.dirty_routes_owner = None;
                self.pf_held = false;
            }
            Action::RestoreWithoutEngineIfHeld => {
                assert!(
                    self.live_children.is_empty(),
                    "RestoreWithoutEngineIfHeld ran while child(ren) {:?} alive! trace={:?}",
                    self.live_children,
                    self.trace
                );
                self.dirty_routes_owner = None;
            }
            Action::StartNewEngine { engine, req, .. } => {
                // Invariant 1: NEVER two openconnect children alive at once!
                assert!(
                    self.live_children.is_empty(),
                    "StartNewEngine({:?}) while {:?} still alive! trace={:?}",
                    engine,
                    self.live_children,
                    self.trace
                );
                // Invariant 4 (R2-9A): NEVER start a new engine on top of uncleaned stale routes!
                assert!(
                    self.dirty_routes_owner.is_none(),
                    "StartNewEngine({:?}) on top of stale routes from {:?}! trace={:?}",
                    engine,
                    self.dirty_routes_owner,
                    self.trace
                );
                self.live_children.insert(*engine);
                self.guard_generation += 1; // Engine::new takes a new holder.
                self.holders.insert(*engine, self.guard_generation);
                if self.sm.drop_protection() {
                    self.protecting.insert(*engine);
                }
                self.dirty_routes_owner = Some(*engine);
                if self.sm.drop_protection() {
                    self.pf_held = true;
                }
                if !self.has_saved_cookie {
                    self.password_spawns += 1;
                }
                if let Some(req_id) = req {
                    *self.replies.entry(*req_id).or_insert(0) += 1;
                }
            }
            Action::ReplyConnect { req, .. } => {
                *self.replies.entry(*req).or_insert(0) += 1;
            }
            Action::PublishState(notice) => {
                self.published = Some(*notice);
                self.ui_state = match notice {
                    StateNotice::Disconnecting => UiState::Disconnecting,
                    StateNotice::ManualStop | StateNotice::StoppedHolding => UiState::Disconnected,
                    StateNotice::ConnectingRestart => UiState::Connecting,
                };
            }
            Action::ForwardEngineState { phase, .. } => {
                self.ui_state = match phase {
                    EnginePhase::Disconnected => UiState::Disconnected,
                    EnginePhase::Connecting | EnginePhase::Authenticating | EnginePhase::Reconnecting => {
                        UiState::Connecting
                    }
                    EnginePhase::AwaitingApproval => UiState::AwaitingApproval,
                    EnginePhase::Connected => UiState::Connected,
                };
            }
            Action::ForwardEngineTerminal { .. } => {
                self.ui_state = UiState::Disconnected;
            }
            Action::StopProxyOnly { .. } => {
                self.proxy_only_reconciled = false;
            }
            Action::UpdateEngineDropProtection { engine, on } => {
                if *on {
                    self.protecting.insert(*engine);
                }
            }
            Action::ReconcileProxyOnly => {
                self.proxy_only_reconciled = true;
            }
            Action::ShutdownFinish { .. }
            | Action::StopAllProxies
            | Action::PrepareRestart { .. }
            | Action::UpdateEngineEgress { .. }
            | Action::RerouteDropProtectionChanged => {}
        }
    }

    fn assert_step_invariants(&self) {
        // Invariant 1: at most 1 openconnect running at all times.
        assert!(
            self.live_children.len() <= 1,
            "more than 1 openconnect running: {:?} trace={:?}",
            self.live_children,
            self.trace
        );
        // Invariant 6 (UI ↔ PF/engine consistency): UI must NEVER display "Connected"
        // when no active engine is running (e.g. while blocked by pre-login PF, SH-2).
        if self.ui_state == UiState::Connected {
            assert!(
                self.sm.active_engine().is_some() && self.live_children.len() == 1,
                "UI shows Connected while no active engine is running (pf_held={})! trace={:?}",
                self.pf_held,
                self.trace
            );
        }
        // Invariant 5 (intermediate): no connect request is EVER replied to more than once.
        for (req, count) in &self.replies {
            assert!(
                *count <= 1,
                "connect request {:?} replied {} times! trace={:?}",
                req,
                count,
                self.trace
            );
        }
        // Invariant 8 (§171): the engine in use is never superseded; one on its
        // way out always is.
        for (engine, holder) in &self.holders {
            let stale = *holder != self.guard_generation;
            if self.sm.active_engine() == Some(*engine) {
                assert!(!stale, "the active engine was superseded! trace={:?}", self.trace);
            } else if self.live_children.contains(engine) {
                assert!(stale, "a replaced engine still owns the guard! trace={:?}", self.trace);
            }
            // Invariant 9 (§144.4): with drop protection off nothing late can
            // close the network again.
            if !self.sm.drop_protection() && self.protecting.contains(engine) && self.live_children.contains(engine) {
                assert!(
                    stale || *holder <= self.suppressed_generation,
                    "a late PF load could block the network after drop-off! trace={:?}",
                    self.trace
                );
            }
        }
        // Invariant 7: whenever the user's latest op is Connect, UI must NEVER
        // remain on "正在断开…" (Disconnecting), including during Case 2 handover.
        if matches!(self.last_user_op, Some(LastUserOp::Connect(_))) {
            assert_ne!(
                self.ui_state,
                UiState::Disconnecting,
                "UI stuck on Disconnecting after Connect! trace={:?}",
                self.trace
            );
        }
    }

    /// Drain all remaining in-flight async callbacks (in both kill-first and
    /// stop-first orders) and assert ALL 5 end-state invariants.
    fn drain_and_assert_final(&self, prefer_kill_first: bool) {
        let mut w = self.clone();
        let mut guard_steps = 0;
        while !w.pending_kills.is_empty()
            || !w.pending_stops.is_empty()
            || !w.pending_timeouts.is_empty()
        {
            guard_steps += 1;
            assert!(guard_steps < 64, "drain did not terminate! trace={:?}", w.trace);
            if prefer_kill_first && !w.pending_kills.is_empty() {
                w.fire_force_kill_done(0);
            } else if !w.pending_stops.is_empty() {
                w.fire_engine_stopped(0);
            } else if !w.pending_kills.is_empty() {
                w.fire_force_kill_done(0);
            } else if !w.pending_timeouts.is_empty() {
                w.fire_timeout(0);
            }
        }

        // Invariant 5: EVERY issued connect request received EXACTLY ONE reply.
        for (req, count) in &w.replies {
            assert_eq!(
                *count, 1,
                "connect request {:?} replied {} times (expected 1)! trace={:?}",
                req, count, w.trace
            );
        }

        // Invariant 1: at most 1 openconnect running.
        assert!(w.live_children.len() <= 1, "trace={:?}", w.trace);

        match &w.last_user_op {
            Some(LastUserOp::Disconnect) => {
                // Invariant 3: final op is Disconnect -> direct network + no saved cookie + ManualStop + idle.
                assert!(w.live_children.is_empty(), "child still alive after disconnect: {:?}", w.trace);
                assert!(!w.pf_held, "PF still held after disconnect: {:?}", w.trace);
                assert!(
                    !w.has_saved_cookie,
                    "SH-1: saved session cookie still on disk after disconnect: {:?}",
                    w.trace
                );
                assert!(
                    w.dirty_routes_owner.is_none(),
                    "dirty routes left after disconnect: {:?}",
                    w.trace
                );
                assert_eq!(
                    w.published,
                    Some(StateNotice::ManualStop),
                    "UI did not receive ManualStop after disconnect: {:?}",
                    w.trace
                );
                assert_eq!(w.ui_state, UiState::Disconnected, "UI not Disconnected after disconnect: {:?}", w.trace);
                assert!(w.sm.is_idle(), "machine not idle after disconnect: {:?}", w.trace);
            }
            Some(LastUserOp::Connect(expected_params)) => {
                // Invariant 4: final op is Connect -> active engine running with expected params
                // and its routes intact (never clobbered by stale callbacks).
                let active = w
                    .sm
                    .active_engine()
                    .unwrap_or_else(|| panic!("no active engine after final Connect: {:?}", w.trace));
                assert_eq!(w.sm.active_params(), Some(expected_params), "trace={:?}", w.trace);
                assert_eq!(
                    w.live_children.iter().copied().collect::<Vec<_>>(),
                    vec![active],
                    "live children mismatch active engine: {:?}",
                    w.trace
                );
                assert_eq!(
                    w.dirty_routes_owner,
                    Some(active),
                    "active engine routes were clobbered by stale stop/kill! trace={:?}",
                    w.trace
                );
                // Invariant 2: if drop protection stayed on and user never disconnected, PF is held.
                if w.sm.drop_protection() && !w.user_allowed_pf_release {
                    assert!(w.pf_held, "PF dropped while drop_protection=on! trace={:?}", w.trace);
                }
            }
            Some(LastUserOp::LoginHolder) => {
                // SH-2 (NO exemption!): pre-login holder armed without a follow-up Connect ->
                // any prior active engine must have been stopped, routes restored, PF matches
                // drop_protection (held unless user turned drop protection off), and UI must
                // NEVER show Connected.
                assert!(
                    w.sm.active_engine().is_none() && w.live_children.is_empty(),
                    "SH-2: prior engine still active under LoginHolder without Connect: {:?}",
                    w.trace
                );
                if w.sm.drop_protection() {
                    assert!(w.pf_held, "PF must remain held under LoginHolder: {:?}", w.trace);
                } else {
                    assert!(!w.pf_held, "PF must be released once drop_protection turned off: {:?}", w.trace);
                }
                assert!(
                    w.dirty_routes_owner.is_none(),
                    "stale routes left under LoginHolder: {:?}",
                    w.trace
                );
                assert_ne!(
                    w.ui_state,
                    UiState::Connected,
                    "SH-2: UI shows Connected while PF holds pre-login block: {:?}",
                    w.trace
                );
            }
            Some(LastUserOp::EngineEnded) => {
                // SH-3: after EngineTerminal or StartEngineFailed with no follow-up Connect,
                // proxy-only must have been reconciled and UI must not claim Connected.
                assert!(w.sm.is_idle(), "machine not idle after engine ended: {:?}", w.trace);
                assert!(
                    w.proxy_only_reconciled,
                    "SH-3: proxy-only not reconciled after engine failed/terminated: {:?}",
                    w.trace
                );
                assert_ne!(w.ui_state, UiState::Connected, "trace={:?}", w.trace);
            }
            None => {}
        }
    }
}

/// Canonical structural signature for state-space deduplication during
/// exhaustive DFS (collapses monotonic IDs while preserving all relative
/// relationships between active/stopping/pending callbacks and stale txes).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CanonicalKey {
    has_active: bool,
    active_server: Option<u8>,
    active_phase: Option<u8>,
    active_gate: bool,
    stopping_intent: u8, // 0=none, 1=disconnect, 2=connectA, 3=connectB, 4=idleKeepGuard
    stopping_kill_in_flight: bool,
    stopping_abandoned: bool,
    stopping_login_interleaved: bool,
    stopping_handover_server: Option<u8>,
    drop_protection: bool,
    egress_active: bool,
    login_hold_superseded: bool,
    pf_held: bool,
    user_allowed_pf_release: bool,
    live_children_count: usize,
    dirty_is_active: bool,
    dirty_is_stopping: bool,
    // Relative counts of current-tx vs stale-tx pending callbacks:
    cur_timeouts: usize,
    stale_timeouts: usize,
    cur_stops_normal: usize,
    cur_stops_abandoned: usize,
    stale_stops: usize,
    cur_kills: usize,
    stale_kills: usize,
    last_user_op: u8, // 0=none, 1=connectA, 2=connectB, 3=disconnect, 4=loginHolder, 5=ended
    published: u8,
    ui_state: u8,
    has_saved_cookie: bool,
    proxy_only_reconciled: bool,
}

fn server_tag(s: &str) -> u8 {
    if s == "vpn-a" { 1 } else { 2 }
}

impl SimWorld {
    fn canonical_key(&self) -> CanonicalKey {
        let active_id = self.sm.active_engine();
        let stopping = self.sm.stopping.as_ref();
        let cur_tx = stopping.map(|s| s.tx);
        let stopping_id = stopping.map(|s| s.engine);
        let mut cur_timeouts = 0;
        let mut stale_timeouts = 0;
        for &tx in &self.pending_timeouts {
            if Some(tx) == cur_tx { cur_timeouts += 1; } else { stale_timeouts += 1; }
        }
        let mut cur_stops_normal = 0;
        let mut cur_stops_abandoned = 0;
        let mut stale_stops = 0;
        for &(tx, _, ab) in &self.pending_stops {
            if Some(tx) == cur_tx {
                if ab { cur_stops_abandoned += 1; } else { cur_stops_normal += 1; }
            } else {
                stale_stops += 1;
            }
        }
        let mut cur_kills = 0;
        let mut stale_kills = 0;
        for &(tx, _) in &self.pending_kills {
            if Some(tx) == cur_tx { cur_kills += 1; } else { stale_kills += 1; }
        }
        CanonicalKey {
            has_active: self.sm.active.is_some(),
            active_server: self.sm.active.as_ref().map(|a| server_tag(&a.params.server)),
            active_phase: self.sm.active.as_ref().map(|a| a.phase as u8),
            active_gate: self.sm.active.as_ref().is_some_and(|a| a.egress_gate_active),
            stopping_intent: match stopping.map(|s| &s.intent) {
                None => 0,
                Some(StopIntent::Disconnect { .. }) => 1,
                Some(StopIntent::Connect { params, .. }) => 1 + server_tag(&params.server),
                Some(StopIntent::IdleKeepingGuard) => 4,
            },
            stopping_kill_in_flight: stopping.is_some_and(|s| s.kill_in_flight),
            stopping_abandoned: stopping.is_some_and(|s| s.abandoned),
            stopping_login_interleaved: stopping.is_some_and(|s| s.login_holder_interleaved),
            stopping_handover_server: stopping
                .and_then(|s| s.handover_login.as_ref())
                .map(|k| server_tag(&k.server)),
            drop_protection: self.sm.drop_protection,
            egress_active: self.sm.egress_active,
            login_hold_superseded: self.sm.login_hold_superseded,
            pf_held: self.pf_held,
            user_allowed_pf_release: self.user_allowed_pf_release,
            live_children_count: self.live_children.len(),
            dirty_is_active: active_id.is_some() && self.dirty_routes_owner == active_id,
            dirty_is_stopping: stopping_id.is_some() && self.dirty_routes_owner == stopping_id,
            cur_timeouts: cur_timeouts.min(2),
            stale_timeouts: stale_timeouts.min(2),
            cur_stops_normal: cur_stops_normal.min(2),
            cur_stops_abandoned: cur_stops_abandoned.min(2),
            stale_stops: stale_stops.min(2),
            cur_kills: cur_kills.min(2),
            stale_kills: stale_kills.min(2),
            last_user_op: match &self.last_user_op {
                None => 0,
                Some(LastUserOp::Connect(p)) => server_tag(&p.server),
                Some(LastUserOp::Disconnect) => 3,
                Some(LastUserOp::LoginHolder) => 4,
                Some(LastUserOp::EngineEnded) => 5,
            },
            published: match self.published {
                None => 0,
                Some(StateNotice::Disconnecting) => 1,
                Some(StateNotice::ManualStop) => 2,
                Some(StateNotice::ConnectingRestart) => 3,
                Some(StateNotice::StoppedHolding) => 4,
            },
            ui_state: self.ui_state as u8,
            has_saved_cookie: self.has_saved_cookie,
            proxy_only_reconciled: self.proxy_only_reconciled,
        }
    }
}

/// Exhaustively explores EVERY reachable interleaving of:
/// `Connect(vpn-a)`, `Connect(vpn-b)`, `Disconnect`, `StartLoginHolder`,
/// `WaitTimeout(any)`, `EngineStopped(any)`, `ForceKillDone(any)`
/// up to depth 7 (both `drop_protection = true` and `false`), checking ALL 5
/// invariants at every step and after both kill-first and stop-first drains!
#[test]
fn exhaustive_all_event_interleavings_depth_7() {
    let p_a = params("vpn-a");
    let p_b = params("vpn-b");
    let mut visited_total = 0usize;
    let mut leaves_checked = 0usize;

    for drop_protection in [true, false] {
        // Memoize (canonical_key, remaining_depth) so we explore every distinct
        // state with at least `remaining` steps left without redundant repeats.
        let mut best_rem: BTreeMap<CanonicalKey, usize> = BTreeMap::new();
        let mut stack: Vec<(SimWorld, usize)> = vec![(SimWorld::new(drop_protection, false), 7)];

        while let Some((world, rem)) = stack.pop() {
            visited_total += 1;
            // Verify both async drain orders on every reached state.
            world.drain_and_assert_final(true);
            world.drain_and_assert_final(false);
            if rem == 0 {
                leaves_checked += 1;
                continue;
            }
            let key = world.canonical_key();
            if best_rem.get(&key).is_some_and(|&prev| prev >= rem) {
                continue;
            }
            best_rem.insert(key, rem);

            // 1. User Connect(vpn-a)
            let mut next = world.clone();
            next.user_connect(p_a.clone());
            stack.push((next, rem - 1));

            // 2. User Connect(vpn-b)
            let mut next = world.clone();
            next.user_connect(p_b.clone());
            stack.push((next, rem - 1));

            // 3. User Disconnect
            let mut next = world.clone();
            next.user_disconnect();
            stack.push((next, rem - 1));

            // 4. StartLoginHolder (both when drop_protection on or off)
            let mut next = world.clone();
            next.start_login_holder();
            stack.push((next, rem - 1));

            // 5. Disconnect(AppGone)
            let mut next = world.clone();
            next.user_disconnect_with(DisconnectReason::AppGone);
            stack.push((next, rem - 1));

            // 6. Active engine events: Connected, EngineTerminal, StartEngineFailed
            if let Some(active) = &world.sm.active {
                let eng = active.engine;
                if active.phase != EnginePhase::Connected {
                    let mut next = world.clone();
                    next.engine_phase(eng, EnginePhase::Connected);
                    stack.push((next, rem - 1));
                }
                let mut next = world.clone();
                next.engine_terminal(eng);
                stack.push((next, rem - 1));
                let mut next = world.clone();
                next.start_engine_failed(eng);
                stack.push((next, rem - 1));
            }

            // 7. Policy toggles crossed with handover (SetDropProtection, SetEgressActive)
            for on in [false, true] {
                if world.sm.drop_protection() != on {
                    let mut next = world.clone();
                    next.set_drop_protection(on);
                    stack.push((next, rem - 1));
                }
            }
            for eg in [false, true] {
                if world.sm.egress_active() != eg && (!eg || world.sm.drop_protection()) {
                    let mut next = world.clone();
                    next.set_egress_active(eg);
                    stack.push((next, rem - 1));
                }
            }

            // 8. Every pending WaitTimeout (including stale ones!)
            for i in 0..world.pending_timeouts.len() {
                let mut next = world.clone();
                next.fire_timeout(i);
                stack.push((next, rem - 1));
            }

            // 9. Every pending EngineStopped (including stale/late ones!)
            for i in 0..world.pending_stops.len() {
                let mut next = world.clone();
                next.fire_engine_stopped(i);
                stack.push((next, rem - 1));
            }

            // 10. Every pending ForceKillDone (including stale/late ones!)
            for i in 0..world.pending_kills.len() {
                let mut next = world.clone();
                next.fire_force_kill_done(i);
                stack.push((next, rem - 1));
            }
        }
    }

    eprintln!(
        "exhaustive_all_event_interleavings_depth_9: visited={visited_total}, leaves={leaves_checked}"
    );
    assert!(
        visited_total > 1_000 && leaves_checked > 500,
        "exhaustive DFS should cover rich state space (visited={visited_total}, leaves={leaves_checked})"
    );
}

/// Zero-pruning brute-force enumeration of EVERY reachable 7-event sequence
/// (no canonical deduplication) over Connect(A), Connect(B), Disconnect,
/// WaitTimeout, EngineStopped, and ForceKillDone.
#[test]
fn exhaustive_unpruned_all_7_event_sequences() {
    let p_a = params("vpn-a");
    let p_b = params("vpn-b");
    let mut sequences = 0usize;
    let mut stack: Vec<(SimWorld, usize)> = vec![(SimWorld::new(true, false), 7)];

    while let Some((world, rem)) = stack.pop() {
        if rem == 0 {
            sequences += 1;
            world.drain_and_assert_final(true);
            world.drain_and_assert_final(false);
            continue;
        }
        // 1. Connect(vpn-a)
        let mut next = world.clone();
        next.user_connect(p_a.clone());
        stack.push((next, rem - 1));
        // 2. Connect(vpn-b)
        let mut next = world.clone();
        next.user_connect(p_b.clone());
        stack.push((next, rem - 1));
        // 3. Disconnect
        let mut next = world.clone();
        next.user_disconnect();
        stack.push((next, rem - 1));
        // 4. Every armed WaitTimeout
        for i in 0..world.pending_timeouts.len() {
            let mut next = world.clone();
            next.fire_timeout(i);
            stack.push((next, rem - 1));
        }
        // 5. Every in-flight EngineStopped
        for i in 0..world.pending_stops.len() {
            let mut next = world.clone();
            next.fire_engine_stopped(i);
            stack.push((next, rem - 1));
        }
        // 6. Every in-flight ForceKillDone
        for i in 0..world.pending_kills.len() {
            let mut next = world.clone();
            next.fire_force_kill_done(i);
            stack.push((next, rem - 1));
        }
    }

    eprintln!("exhaustive_unpruned_all_7_event_sequences: checked {sequences} full 7-event traces");
    assert!(sequences > 10_000, "expected >10,000 unpruned 7-event sequences, got {sequences}");
}

/// Exhaustively explores policy toggles (`SetDropProtection`, `SetEgressActive`)
/// interleaved with `Connect`, `Disconnect`, `AwaitingApproval`, `Connected`,
/// `WaitTimeout`, `EngineStopped`, `ForceKillDone` up to depth 7, verifying
/// R2-6A and all core invariants simultaneously.
#[test]
fn exhaustive_policy_toggles_and_approval_wait_depth_7() {
    let p_a = params("vpn-a");
    let mut best_rem: BTreeMap<CanonicalKey, usize> = BTreeMap::new();
    // Start with drop_protection=true, egress_active=true so turning off during
    // approval wait is explored immediately from depth 1.
    let mut stack: Vec<(SimWorld, usize)> = vec![(SimWorld::new(true, true), 7)];
    let mut visited = 0usize;

    while let Some((world, rem)) = stack.pop() {
        visited += 1;
        world.drain_and_assert_final(true);
        world.drain_and_assert_final(false);
        if rem == 0 {
            continue;
        }
        let key = world.canonical_key();
        if best_rem.get(&key).is_some_and(|&prev| prev >= rem) {
            continue;
        }
        best_rem.insert(key, rem);

        // User Connect / Disconnect
        let mut w = world.clone();
        w.user_connect(p_a.clone());
        stack.push((w, rem - 1));

        let mut w = world.clone();
        w.user_disconnect();
        stack.push((w, rem - 1));

        // Policy toggles
        for on in [false, true] {
            if world.sm.drop_protection() != on {
                let mut w = world.clone();
                let before_active = w.sm.active_engine();
                let awaiting = w
                    .sm
                    .active
                    .as_ref()
                    .is_some_and(|a| a.phase.is_awaiting_login());
                let actions = w.set_drop_protection(on);
                // R2-6A invariant: turning drop protection OFF while awaiting login
                // must NEVER kill the waiting login AND must release PF immediately!
                if !on && awaiting && before_active.is_some() {
                    assert!(
                        !actions.iter().any(|a| matches!(a, Action::StopEngine { .. })),
                        "drop off during login must NOT stop waiting engine: {:?}",
                        w.trace
                    );
                    assert!(!w.pf_held, "drop off during login must release PF immediately: {:?}", w.trace);
                }
                stack.push((w, rem - 1));
            }
        }
        for active in [false, true] {
            if world.sm.egress_active() != active && (!active || world.sm.drop_protection()) {
                let mut w = world.clone();
                let before_active = w.sm.active_engine();
                let awaiting = w
                    .sm
                    .active
                    .as_ref()
                    .is_some_and(|a| a.phase.is_awaiting_login());
                let had_gate = w.sm.active.as_ref().is_some_and(|a| a.egress_gate_active);
                let actions = w.set_egress_active(active);
                if !active && awaiting && before_active.is_some() {
                    // R2-6A: turning egress OFF during login must NOT stop waiting engine.
                    assert!(
                        !actions.iter().any(|a| matches!(a, Action::StopEngine { .. })),
                        "egress off during login must NOT stop waiting engine: {:?}",
                        w.trace
                    );
                }
                if active && awaiting && before_active.is_some() && !had_gate {
                    // Security invariant: turning egress ON when engine has no gate MUST restart immediately.
                    assert!(
                        actions.iter().any(|a| matches!(a, Action::StopEngine { .. })),
                        "egress on without gate during login must restart immediately to protect traffic: {:?}",
                        w.trace
                    );
                }
                stack.push((w, rem - 1));
            }
        }

        // Engine phase transitions on active engine
        if let Some(active) = &world.sm.active {
            let eng = active.engine;
            if active.phase == EnginePhase::Connecting {
                let mut w = world.clone();
                w.engine_phase(eng, EnginePhase::AwaitingApproval);
                stack.push((w, rem - 1));
            }
            if active.phase != EnginePhase::Connected {
                let mut w = world.clone();
                w.engine_phase(eng, EnginePhase::Connected);
                stack.push((w, rem - 1));
            }
        }

        // Pending async callbacks
        for i in 0..world.pending_timeouts.len() {
            let mut w = world.clone();
            w.fire_timeout(i);
            stack.push((w, rem - 1));
        }
        for i in 0..world.pending_stops.len() {
            let mut w = world.clone();
            w.fire_engine_stopped(i);
            stack.push((w, rem - 1));
        }
        for i in 0..world.pending_kills.len() {
            let mut w = world.clone();
            w.fire_force_kill_done(i);
            stack.push((w, rem - 1));
        }
    }

    eprintln!("exhaustive_policy_toggles_and_approval_wait_depth_7: visited={visited}");
    assert!(visited > 1_000, "policy exhaustive DFS should visit >1000 states (got {visited})");
}

// MARK: - Targeted regression sequences for R3-1, R3-2, R2-8A/B, R2-9A/B/C, R2-6A

#[test]
fn r3_1a_connect_timeout_kill_in_flight_then_disconnect_completes_cleanly() {
    let mut w = SimWorld::new(true, false);
    let (_, _) = w.user_connect(params("vpn-a"));
    // Replace with vpn-b -> E1 stops under tx=1.
    let (req_b, _) = w.user_connect(params("vpn-b"));
    // E1 wedges past stopTimeout -> ForceKillEngine(tx=1) dispatched off-queue.
    w.fire_timeout(0);
    assert_eq!(w.pending_kills.len(), 1);
    // While killChild() is blocking off-queue, user clicks Disconnect!
    let disc_actions = w.user_disconnect();
    assert!(disc_actions.contains(&Action::ReplyConnect { req: req_b, ok: false }));
    assert!(disc_actions.contains(&Action::PublishState(StateNotice::Disconnecting)));
    // Now killChild() finishes -> must restore all and publish ManualStop (never strand UI!).
    let done_actions = w.fire_force_kill_done(0);
    assert!(done_actions.contains(&Action::RestoreAllAndReleaseGuard { reason: DisconnectReason::User }));
    assert!(done_actions.contains(&Action::PublishState(StateNotice::ManualStop)));
    assert!(w.sm.is_idle());
    w.drain_and_assert_final(true);
}

#[test]
fn r3_1b_stale_force_kill_done_never_tears_down_new_session_routes() {
    let mut w = SimWorld::new(true, false);
    w.user_connect(params("vpn-a"));
    w.user_connect(params("vpn-b"));
    w.fire_timeout(0); // tx=1 ForceKillEngine in flight
    // Normal EngineStopped(tx=1, abandoned=true) arrives FIRST -> restores routes keeping PF & starts E2!
    let stop_actions = w.fire_engine_stopped(0);
    assert!(stop_actions.contains(&Action::RestoreRoutesKeepingGuard));
    let e2 = w.sm.active_engine().expect("E2 started");
    assert_eq!(w.dirty_routes_owner, Some(e2));
    // Late ForceKillDone(tx=1) arrives AFTER E2 is already running -> MUST emit zero actions!
    let late_actions = w.fire_force_kill_done(0);
    assert!(late_actions.is_empty(), "stale ForceKillDone must emit zero actions: {late_actions:?}");
    assert_eq!(w.dirty_routes_owner, Some(e2), "E2 routes must remain intact");
    assert_eq!(w.sm.active_engine(), Some(e2));
    w.drain_and_assert_final(true);
}

#[test]
fn r3_2_double_disconnect_during_kill_in_flight_still_restores_and_notifies() {
    let mut w = SimWorld::new(true, false);
    w.user_connect(params("vpn-a"));
    w.user_disconnect(); // tx=1
    w.fire_timeout(0); // ForceKillEngine(tx=1) in flight
    // User clicks Disconnect a second time while killChild() is blocking off-queue!
    let disc2 = w.user_disconnect();
    assert!(disc2.contains(&Action::PublishState(StateNotice::Disconnecting)));
    // ForceKillDone(tx=1) returns -> MUST still restore all & publish ManualStop!
    let done = w.fire_force_kill_done(0);
    assert!(done.contains(&Action::RestoreAllAndReleaseGuard { reason: DisconnectReason::User }));
    assert!(done.contains(&Action::PublishState(StateNotice::ManualStop)));
    assert!(w.sm.is_idle());
    w.drain_and_assert_final(true);
}

#[test]
fn r3_2b_abandoned_engine_late_normal_stop_still_restores_routes_on_disconnect() {
    let mut w = SimWorld::new(true, false);
    w.user_connect(params("vpn-a"));
    w.user_disconnect();
    w.fire_timeout(0); // marks abandoned=true and starts killChild
    // EngineStopped(tx=1, abandoned=true) arrives before ForceKillDone:
    // because engine was abandoned, finish_manual_stop skipped route cleanup,
    // so state machine MUST still emit RestoreAllAndReleaseGuard!
    let done = w.fire_engine_stopped(0);
    assert!(done.contains(&Action::RestoreAllAndReleaseGuard { reason: DisconnectReason::User }));
    assert!(done.contains(&Action::PublishState(StateNotice::ManualStop)));
    // Late ForceKillDone(tx=1) is a no-op.
    assert!(w.fire_force_kill_done(0).is_empty());
    w.drain_and_assert_final(true);
}

#[test]
fn r2_9a_disconnect_then_reconnect_wedged_kills_restores_keeping_guard_then_starts() {
    let mut w = SimWorld::new(true, false);
    w.user_connect(params("vpn-a"));
    w.user_disconnect();
    w.start_login_holder(); // arms pre-login PF
    assert!(w.pf_held);
    w.user_allowed_pf_release = false; // from here on PF must NEVER be released
    let (req2, _) = w.user_connect(params("vpn-a"));
    w.fire_timeout(0); // wedged old child killed
    let actions = w.fire_force_kill_done(0);
    // Exact order: RestoreRoutesKeepingGuard BEFORE StartNewEngine, PF stays held!
    let restore_pos = actions
        .iter()
        .position(|a| matches!(a, Action::RestoreRoutesKeepingGuard))
        .expect("must restore routes keeping guard");
    let start_pos = actions
        .iter()
        .position(|a| matches!(a, Action::StartNewEngine { req: Some(r), .. } if *r == req2))
        .expect("must start new engine");
    assert!(restore_pos < start_pos, "must restore routes BEFORE starting new engine");
    assert!(w.pf_held, "PF must remain held throughout");
    w.drain_and_assert_final(true);
}

#[test]
fn r2_9c_disconnect_immediately_publishes_disconnecting_then_manual_stop() {
    let mut w = SimWorld::new(true, false);
    w.user_connect(params("vpn-a"));
    let e1 = w.sm.active_engine().unwrap();
    w.engine_phase(e1, EnginePhase::Connected);
    let actions = w.user_disconnect();
    assert!(actions.contains(&Action::PublishState(StateNotice::Disconnecting)));
    assert!(!actions.contains(&Action::PublishState(StateNotice::ManualStop)));
    assert_eq!(w.published, Some(StateNotice::Disconnecting));
    let done = w.fire_engine_stopped(0);
    assert!(done.contains(&Action::PublishState(StateNotice::ManualStop)));
    assert_eq!(w.published, Some(StateNotice::ManualStop));
}

#[test]
fn r2_6a_egress_off_and_drop_off_during_approval_defer_until_connected() {
    // Case A: turn egress OFF while AwaitingApproval -> no restart, 1 password spawn,
    // then seamless cookie restart on Connected!
    let mut w = SimWorld::new(true, true);
    w.user_connect(params("vpn-a"));
    let e1 = w.sm.active_engine().unwrap();
    assert_eq!(w.password_spawns, 1);
    w.engine_phase(e1, EnginePhase::AwaitingApproval);

    let off = w.set_egress_active(false);
    assert!(!off.iter().any(|a| matches!(a, Action::StopEngine { .. })));
    assert!(off.contains(&Action::UpdateEngineEgress { engine: e1, disabled: true }));
    assert!(w.pf_held, "drop protection stays armed when only egress is turned off");

    // User approves on phone -> Connected (cookie saved!) -> automatic same-login restart!
    let conn = w.engine_phase(e1, EnginePhase::Connected);
    assert!(conn.iter().any(|a| matches!(a, Action::StopEngine { keep_session: true, .. })));
    assert!(conn.contains(&Action::PublishState(StateNotice::ConnectingRestart)));
    w.fire_engine_stopped(0);
    assert_eq!(w.password_spawns, 1, "must NOT re-send password after cookie saved");
    assert_eq!(w.sm.active.as_ref().unwrap().egress_gate_active, false);

    // Case B: turn drop protection OFF while AwaitingApproval (with egress ON) ->
    // PF released IMMEDIATELY, waiting login NOT interrupted, cookie restart on Connected!
    let mut w2 = SimWorld::new(true, true);
    w2.user_connect(params("vpn-a"));
    let e1 = w2.sm.active_engine().unwrap();
    w2.engine_phase(e1, EnginePhase::AwaitingApproval);
    assert!(w2.pf_held);
    let drop_off = w2.set_drop_protection(false);
    assert!(!w2.pf_held, "PF must be released immediately");
    assert!(!drop_off.iter().any(|a| matches!(a, Action::StopEngine { .. })));
    assert_eq!(w2.password_spawns, 1);
    let conn2 = w2.engine_phase(e1, EnginePhase::Connected);
    assert!(conn2.iter().any(|a| matches!(a, Action::StopEngine { keep_session: true, .. })));
    w2.fire_engine_stopped(0);
    assert_eq!(w2.password_spawns, 1, "must NOT re-send password on deferred drop-off restart");
    assert!(!w2.pf_held);
    assert_eq!(w2.sm.active.as_ref().unwrap().egress_gate_active, false);
}

#[test]
fn r2_6a_egress_on_during_approval_protects_immediately() {
    let mut w = SimWorld::new(true, false);
    w.user_connect(params("vpn-a"));
    let e1 = w.sm.active_engine().unwrap();
    w.engine_phase(e1, EnginePhase::AwaitingApproval);
    assert!(!w.sm.active.as_ref().unwrap().egress_gate_active);
    let on = w.set_egress_active(true);
    assert!(
        on.iter().any(|a| matches!(a, Action::StopEngine { .. })),
        "turning egress ON without gate must restart immediately so traffic never slips un-gated"
    );
    assert!(w.pf_held, "PF must stay held while restarting for egress ON");
    w.fire_engine_stopped(0);
    assert!(w.sm.active.as_ref().unwrap().egress_gate_active);
}

#[test]
fn r2_8a_and_r2_8b_preserved_in_state_machine() {
    // R2-8A + SH-2: StartLoginHolder immediately moves the prior active engine
    // into Stopping(IdleKeepingGuard, login_holder_interleaved=true), so:
    // - a follow-up Connect replaces it cleanly (no dedup) and restores routes keeping PF;
    // - if no Connect follows, the prior engine stops cleanly and UI never shows Connected.
    let mut w = SimWorld::new(false, false);
    w.user_connect(params("vpn-a"));
    let e1 = w.sm.active_engine().unwrap();
    let holder_actions = w.start_login_holder();
    assert!(
        holder_actions.iter().any(|a| matches!(a, Action::StopEngine { engine, .. } if *engine == e1)),
        "SH-2: StartLoginHolder must immediately stop prior active engine"
    );
    let (_, actions) = w.user_connect(params("vpn-a"));
    assert!(
        !actions.iter().any(|a| matches!(a, Action::ReplyConnect { ok: true, .. })),
        "R2-8A: Connect after StartLoginHolder must NOT dedup"
    );
    let stop_done = w.fire_engine_stopped(0);
    assert!(
        stop_done.contains(&Action::RestoreRoutesKeepingGuard),
        "must restore routes before E2 starts after E1 was superseded by StartLoginHolder"
    );
    w.drain_and_assert_final(true);

    // R2-8B: rapid drop off->on during egress handover keeps handover_login so
    // session.json is NOT wiped!
    let mut w2 = SimWorld::new(true, true);
    w2.user_connect(params("vpn-a"));
    let e1 = w2.sm.active_engine().unwrap();
    w2.engine_phase(e1, EnginePhase::Connected);
    w2.set_egress_active(false); // starts handover, E1 moves to stopping with handover_login=vpn-a
    w2.set_drop_protection(false);
    w2.set_drop_protection(true);
    w2.start_login_holder();
    let (_, reconn) = w2.user_connect(params("vpn-a"));
    assert!(
        !reconn.contains(&Action::ClearSavedSession),
        "R2-8B: same-login reconnect during handover must NOT clear session.json"
    );
    assert!(w2.has_saved_cookie);
}

#[test]
fn start_engine_failed_reconciles_proxy_only() {
    let mut sm = SessionHandover::new(false, false);
    let actions = sm.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    assert!(actions.contains(&Action::StopProxyOnly { handover: true }));
    let engine = sm.active_engine().expect("allocated engine");
    let fail_actions = sm.handle(Event::StartEngineFailed { engine });
    assert!(sm.is_idle());
    assert!(
        fail_actions.contains(&Action::ReconcileProxyOnly),
        "StartEngineFailed must reconcile proxy-only so standalone proxy restarts: {fail_actions:?}"
    );
}

#[test]
fn login_preparation_failed_stops_superseded_active_engine_keeping_pf() {
    let mut w = SimWorld::new(false, false);
    w.user_connect(params("vpn-a"));
    let e1 = w.sm.active_engine().unwrap();
    w.engine_phase(e1, EnginePhase::Connected);
    assert_eq!(w.ui_state, UiState::Connected);
    // SH-2: StartLoginHolder moves E1 to Stopping immediately and drops UI off Connected.
    let holder = w.start_login_holder();
    assert!(
        holder.iter().any(|a| matches!(a, Action::StopEngine { engine, .. } if *engine == e1)),
        "StartLoginHolder must stop prior active engine: {holder:?}"
    );
    assert_ne!(w.ui_state, UiState::Connected);
    assert!(w.pf_held);
    // Preparation fails -> LoginPreparationFailed is safe & idempotent.
    let _ = w.apply(Event::LoginPreparationFailed);
    let done = w.fire_engine_stopped(0);
    assert!(done.contains(&Action::RestoreRoutesKeepingGuard));
    assert!(done.contains(&Action::PublishState(StateNotice::StoppedHolding)));
    assert_eq!(w.ui_state, UiState::Disconnected);
    assert!(w.pf_held, "pre-login PF hold must remain armed (fail-closed) after preparation failure");
    assert!(w.sm.is_idle());
    // User always has the Disconnect escape hatch to restore direct network.
    w.user_disconnect();
    w.drain_and_assert_final(true);
}

#[test]
fn sh1_disconnect_during_same_login_handover_clears_saved_cookie() {
    let mut w = SimWorld::new(true, true);
    w.user_connect(params("vpn-a"));
    let e1 = w.sm.active_engine().unwrap();
    w.engine_phase(e1, EnginePhase::Connected);
    assert!(w.has_saved_cookie);
    // Turning egress off starts same-login handover (StopEngine keep_session=true).
    w.set_egress_active(false);
    assert!(w.has_saved_cookie);
    // User clicks Disconnect before E1 finishes exiting -> MUST clear session.json!
    let disc = w.user_disconnect();
    assert!(disc.contains(&Action::ClearSavedSession));
    assert!(!w.has_saved_cookie);
    let done = w.fire_engine_stopped(0);
    assert!(done.contains(&Action::ClearSavedSession));
    w.drain_and_assert_final(true);
}

#[test]
fn sh4_set_drop_protection_off_clears_login_hold_superseded() {
    let mut sm = SessionHandover::new(true, false);
    sm.handle(Event::StartLoginHolder);
    sm.handle(Event::SetDropProtection { on: false });
    let c1 = sm.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    assert!(c1.iter().any(|a| matches!(a, Action::StartNewEngine { .. })));
    // Second identical Connect should now deduplicate cleanly because login_hold_superseded was cleared.
    let c2 = sm.handle(Event::Connect { req: ConnectReqId(2), params: params("vpn-a") });
    assert_eq!(c2, vec![Action::ReplyConnect { req: ConnectReqId(2), ok: true }]);
}

#[test]
fn shutdown_during_disconnecting_cancels_stopping_tx_and_ignores_late_callbacks() {
    let mut sm = SessionHandover::new(true, false);
    sm.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    let e1 = sm.active_engine().unwrap();
    sm.handle(Event::Disconnect { reason: DisconnectReason::User });
    let tx = sm.stopping_tx().unwrap();
    let shut = sm.handle(Event::Shutdown { release_network: true });
    assert!(sm.is_idle());
    assert!(shut.contains(&Action::ShutdownFinish {
        release_network: true,
        keep_session: false,
        active: None,
        stopping: Some(e1),
    }));
    // Any late callback from the in-flight tx is ignored cleanly.
    assert!(sm.handle(Event::WaitTimeout { tx }).is_empty());
    assert!(sm.handle(Event::EngineStopped { tx, engine: e1, engine_was_abandoned: false }).is_empty());
    assert!(sm.handle(Event::ForceKillDone { tx, engine: e1 }).is_empty());
}

/// R4-B4 (DESIGN §156.4): a service update keeps the session of whatever is
/// still running, unless that session was already given up.
#[test]
fn update_shutdown_keeps_the_session_unless_it_was_given_up() {
    fn keeps(release_network: bool, events: Vec<Event>) -> bool {
        let mut sm = SessionHandover::new(true, false);
        sm.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
        for event in events { sm.handle(event); }
        let actions = sm.handle(Event::Shutdown { release_network });
        actions.iter().find_map(|a| match a {
            Action::ShutdownFinish { keep_session, .. } => Some(*keep_session),
            _ => None,
        }).expect("shutdown finishes")
    }
    let connect = |server: &str| Event::Connect { req: ConnectReqId(2), params: params(server) };
    let user_stop = || Event::Disconnect { reason: DisconnectReason::User };
    assert!(keeps(false, vec![]), "connected");
    assert!(keeps(false, vec![Event::SetEgressActive { active: true }]), "same-login handover");
    assert!(keeps(false, vec![Event::StartLoginHolder]), "login prepared again");
    assert!(!keeps(false, vec![user_stop()]), "user disconnect still logs off");
    assert!(!keeps(false, vec![Event::SetEgressActive { active: true }, user_stop()]), "disconnect during a handover");
    assert!(!keeps(false, vec![user_stop(), connect("vpn-a")]), "reconnect after a disconnect starts afresh");
    assert!(!keeps(false, vec![connect("vpn-b")]), "another server");
    assert!(!keeps(true, vec![]), "a real stop logs off");
}

#[test]
fn connect_params_debug_redacts_password_tag() {
    let p = ConnectParams {
        server: "vpn.example".into(),
        group: "Staff".into(),
        username: "u".into(),
        password_tag: "super-secret-tag-12345".into(),
        relay_gateway_ip: String::new(),
        relay_server_pin: String::new(),
    };
    let rendered = format!("{p:?}");
    assert!(!rendered.contains("super-secret-tag-12345"), "Debug must redact password_tag: {rendered}");
    assert!(rendered.contains("<redacted>"));
}

#[test]
fn connect_during_disconnecting_publishes_connecting_restart_and_sets_session_intent() {
    let mut w = SimWorld::new(false, false);
    w.user_connect(params("vpn-a"));
    assert!(w.sm.has_session_intent());
    w.user_disconnect();
    assert_eq!(w.ui_state, UiState::Disconnecting);
    assert!(!w.sm.has_session_intent(), "disconnect intent must not count as active session intent");
    // While engine 1 is still stopping (Case 2), user clicks Connect again.
    let (_, reconnect) = w.user_connect(params("vpn-b"));
    assert!(
        reconnect.contains(&Action::PublishState(StateNotice::ConnectingRestart)),
        "Case 2 Connect must publish ConnectingRestart so UI leaves Disconnecting: {reconnect:?}"
    );
    assert_eq!(w.ui_state, UiState::Connecting);
    assert!(w.sm.active_engine().is_none());
    assert!(
        w.sm.has_session_intent(),
        "stopping tx with Connect intent must keep has_session_intent=true for ownerGone grace"
    );
    w.drain_and_assert_final(false);
}

#[test]
fn set_drop_protection_on_during_stopping_connect_prepares_restart() {
    // R4-B1: turning drop protection ON while a previous engine is still stopping
    // with Connect intent must emit PrepareRestart so Swift prepares login gateways
    // before StartNewEngine runs (otherwise startEngineInstance fails closed with
    // empty-gateway PF and blank detail).
    let mut sm = SessionHandover::new(false, false);
    sm.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    let e1 = sm.active_engine().unwrap();
    sm.handle(Event::EngineStateChanged { engine: e1, phase: EnginePhase::Connected });
    // Start a handover while drop_protection is OFF (no PrepareRestart emitted yet).
    let mut p2 = params("vpn-a");
    p2.password_tag = "p2".into();
    let handover = sm.handle(Event::Connect { req: ConnectReqId(2), params: p2 });
    assert!(sm.stopping_engine() == Some(e1));
    assert!(
        handover.contains(&Action::PrepareRestart { server: "vpn-a".into() }),
        "same-server handover emits PrepareRestart (no-op in Swift while drop_protection=false)"
    );
    // User turns drop protection ON before E1 finishes stopping.
    let enable = sm.handle(Event::SetDropProtection { on: true });
    assert!(
        enable.contains(&Action::PrepareRestart { server: "vpn-a".into() }),
        "R4-B1: enabling drop protection while stopping.intent=Connect must emit PrepareRestart: {enable:?}"
    );
}

#[test]
fn start_login_holder_stops_proxy_only_before_pre_login_pf() {
    // R4-B3: starting pre-login PF protection must stop any running proxy-only
    // session first so standalone proxy DNS/routing neither interferes with
    // pre-login checks nor stays active behind a pre-login PF block.
    let mut sm = SessionHandover::new(true, false);
    let actions = sm.handle(Event::StartLoginHolder);
    assert!(
        actions.contains(&Action::StopProxyOnly { handover: false }),
        "R4-B3: StartLoginHolder must stop proxy-only before arming pre-login PF: {actions:?}"
    );
}

#[test]
fn closing_session_handover_mutants_killed() {
    // 1. EnginePhase::from_code (0..=5 + out-of-range) & is_awaiting_login.
    assert_eq!(EnginePhase::from_code(0), Some(EnginePhase::Disconnected));
    assert_eq!(EnginePhase::from_code(1), Some(EnginePhase::Connecting));
    assert_eq!(EnginePhase::from_code(2), Some(EnginePhase::Authenticating));
    assert_eq!(EnginePhase::from_code(3), Some(EnginePhase::AwaitingApproval));
    assert_eq!(EnginePhase::from_code(4), Some(EnginePhase::Connected));
    assert_eq!(EnginePhase::from_code(5), Some(EnginePhase::Reconnecting));
    assert_eq!(EnginePhase::from_code(-1), None);
    assert_eq!(EnginePhase::from_code(6), None);
    assert!(EnginePhase::Connecting.is_awaiting_login());
    assert!(EnginePhase::Authenticating.is_awaiting_login());
    assert!(EnginePhase::AwaitingApproval.is_awaiting_login());
    assert!(!EnginePhase::Disconnected.is_awaiting_login());
    assert!(!EnginePhase::Connected.is_awaiting_login());
    assert!(!EnginePhase::Reconnecting.is_awaiting_login());

    // 2. Getters: engine_active, is_idle, egress_active, user_released + alloc_tx monotonicity.
    let mut sm = SessionHandover::new(true, true);
    assert!(!sm.engine_active());
    assert!(sm.is_idle());
    assert!(sm.egress_active());
    assert!(!sm.user_released());

    sm.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    let e1 = sm.active_engine().unwrap();
    assert!(sm.engine_active());
    assert!(!sm.is_idle());

    // Disconnect via User -> user_released becomes true, does NOT emit StopAllProxies, allocates tx1.
    let disc1 = sm.handle(Event::Disconnect { reason: DisconnectReason::User });
    assert!(sm.user_released());
    assert!(!disc1.contains(&Action::StopAllProxies));
    assert!(sm.engine_active(), "stopping engine keeps engine_active() true");
    assert!(!sm.is_idle(), "stopping engine keeps is_idle() false");
    let tx1 = disc1.iter().find_map(|a| match a { Action::StopEngine { tx, .. } => Some(*tx), _ => None }).unwrap();

    // 3. on_wait_timeout wrong tx ignored; second timeout while kill_in_flight ignored.
    assert!(sm.handle(Event::WaitTimeout { tx: StopTxId(tx1.0 + 99) }).is_empty());
    let fk = sm.handle(Event::WaitTimeout { tx: tx1 });
    assert_eq!(fk, vec![Action::ForceKillEngine { tx: tx1, engine: e1 }]);
    assert!(sm.handle(Event::WaitTimeout { tx: tx1 }).is_empty(), "duplicate WaitTimeout must be ignored");

    // 4. on_stop_finished matching tx with wrong engine must be ignored.
    assert!(sm.handle(Event::EngineStopped {
        tx: tx1,
        engine: EngineId(e1.0 + 99),
        engine_was_abandoned: false,
    }).is_empty());
    sm.handle(Event::ForceKillDone { tx: tx1, engine: e1 });
    assert!(sm.is_idle());
    assert!(!sm.engine_active());

    // 5. Second stop transaction proves alloc_tx increments (tx2 > tx1, kills += -> *=).
    // Disconnect via AppGone emits StopAllProxies and does NOT set user_released.
    let mut sm2 = SessionHandover::new(true, false);
    assert!(!sm2.egress_active());
    sm2.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    let e2a = sm2.active_engine().unwrap();
    let d_app = sm2.handle(Event::Disconnect { reason: DisconnectReason::AppGone });
    assert!(d_app.contains(&Action::StopAllProxies));
    assert!(!sm2.user_released());
    let tx_a = d_app.iter().find_map(|a| match a { Action::StopEngine { tx, .. } => Some(*tx), _ => None }).unwrap();
    sm2.handle(Event::EngineStopped { tx: tx_a, engine: e2a, engine_was_abandoned: false });
    sm2.handle(Event::Connect { req: ConnectReqId(2), params: params("vpn-a") });
    let e2b = sm2.active_engine().unwrap();
    let d2 = sm2.handle(Event::Disconnect { reason: DisconnectReason::User });
    let tx_b = d2.iter().find_map(|a| match a { Action::StopEngine { tx, .. } => Some(*tx), _ => None }).unwrap();
    assert!(tx_b.0 > tx_a.0, "second stop tx must be strictly greater: {tx_a:?} -> {tx_b:?}");
    sm2.handle(Event::EngineStopped { tx: tx_b, engine: e2b, engine_was_abandoned: false });

    // 6. begin_start while stopping: switching to a DIFFERENT server must NOT emit PrepareRestart (kills 468:43 !=),
    // and normal stop with engine_was_abandoned=true MUST emit RestoreRoutesKeepingGuard (kills 667:32 &&).
    let mut sm3 = SessionHandover::new(true, false);
    sm3.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    let e3 = sm3.active_engine().unwrap();
    let mut p_same_srv = params("vpn-a");
    p_same_srv.password_tag = "p2".into();
    let ho = sm3.handle(Event::Connect { req: ConnectReqId(2), params: p_same_srv });
    let tx3 = ho.iter().find_map(|a| match a { Action::StopEngine { tx, .. } => Some(*tx), _ => None }).unwrap();
    let switch_srv = sm3.handle(Event::Connect { req: ConnectReqId(3), params: params("vpn-b") });
    assert!(
        !switch_srv.iter().any(|a| matches!(a, Action::PrepareRestart { .. })),
        "switching to a different server while stopping must not emit PrepareRestart: {switch_srv:?}"
    );
    let fin3 = sm3.handle(Event::EngineStopped { tx: tx3, engine: e3, engine_was_abandoned: true });
    assert!(
        fin3.contains(&Action::RestoreRoutesKeepingGuard),
        "abandoned_signal=true on clean stop must emit RestoreRoutesKeepingGuard: {fin3:?}"
    );

    // 7. on_set_drop_protection(false) boundaries:
    // (a) idle & already OFF (changed == false) -> must NOT emit RerouteDropProtectionChanged (kills 737:44 ==).
    let mut sm4 = SessionHandover::new(false, false);
    let off_noop = sm4.handle(Event::SetDropProtection { on: false });
    assert!(!off_noop.contains(&Action::RerouteDropProtectionChanged));
    // (b) idle & gated (was_gated == true) -> must NOT emit duplicate SupersedeGuard / DisableDropProtectionAndReleaseGuard (kills 796:16).
    let mut sm5 = SessionHandover::new(true, true);
    let off_idle_gated = sm5.handle(Event::SetDropProtection { on: false });
    assert_eq!(
        off_idle_gated.iter().filter(|a| matches!(a, Action::SupersedeGuard)).count(),
        1,
        "gated idle drop-off must supersede guard once: {off_idle_gated:?}"
    );
    assert_eq!(
        off_idle_gated.iter().filter(|a| matches!(a, Action::DisableDropProtectionAndReleaseGuard)).count(),
        1,
        "gated idle drop-off must disable guard once: {off_idle_gated:?}"
    );
    assert!(off_idle_gated.contains(&Action::RerouteDropProtectionChanged));
    // (c) stopping & gated (was_gated == true) -> must NOT emit duplicate DisableDropProtectionAndReleaseGuard (kills 787:16).
    let mut sm6 = SessionHandover::new(true, true);
    sm6.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    sm6.handle(Event::Disconnect { reason: DisconnectReason::User });
    let off_stop_gated = sm6.handle(Event::SetDropProtection { on: false });
    assert_eq!(
        off_stop_gated.iter().filter(|a| matches!(a, Action::DisableDropProtectionAndReleaseGuard)).count(),
        1,
        "gated stopping drop-off must disable guard once: {off_stop_gated:?}"
    );

    // 8. on_set_egress_active with mode_changed == false while active & egress ON emits disabled: false (kills 842:27).
    let mut sm7 = SessionHandover::new(true, true);
    sm7.handle(Event::Connect { req: ConnectReqId(1), params: params("vpn-a") });
    let e7 = sm7.active_engine().unwrap();
    let keep_on = sm7.handle(Event::SetEgressActive { active: true });
    assert!(
        keep_on.contains(&Action::UpdateEngineEgress { engine: e7, disabled: false }),
        "redundant SetEgressActive(true) must pass disabled=false: {keep_on:?}"
    );
}
