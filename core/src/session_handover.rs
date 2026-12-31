//! Pure state machine coordinating HelperSession connect / disconnect /
//! engine handover / timeout force-kill / policy-change restarts (DESIGN §156).
//!
//! Replaces scattered mutable generation/flag checks across Swift callbacks
//! (`stoppingEngine`, `stoppingParameters`, `stoppingDeadline`,
//! `startGeneration`, `stoppingTimeoutGeneration`, `started`). Every outgoing
//! engine stop is a numbered transaction (`StopTxId`):
//!
//! - At most one engine is active and at most one engine is stopping; a new
//!   engine is NEVER started while an outgoing engine is still alive.
//! - Changing intent (`Connect`, `Disconnect`, `StartLoginHolder`) while an
//!   engine is stopping mutates only `stopping.intent`, never discarding the
//!   live transaction's `tx`, `kill_in_flight`, or `abandoned` state.
//! - Only the first terminal callback (`EngineStopped` or `ForceKillDone`)
//!   matching the active `stopping.tx` consumes the transaction and runs
//!   route/PF cleanup or spawns the next engine. Every stale callback with a
//!   non-matching `tx` produces zero actions and touches no shared state.
//! - Transitional disconnecting notice (R2-9C) and deferred login-wait egress/
//!   drop-off mode switches (R2-6A) are emitted directly from this machine.

/// Unique monotonic ID for each spawned engine instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EngineId(pub u64);

/// Unique monotonic ID for each stop transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StopTxId(pub u64);

/// Unique monotonic ID for each external `connect` XPC request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectReqId(pub u64);

/// Identity tuple `(server, group, username)` that decides whether a handover
/// keeps `session.json` (`same_login`) and reuses cached gateway prep (`same_server`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LoginKey {
    pub server: String,
    pub group: String,
    pub username: String,
}

/// Full connection parameters used for connect deduplication and restart.
/// `password_tag` is an opaque per-process salted digest (never the raw password)
/// and is redacted even in `Debug` output so secrets never reach logs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ConnectParams {
    pub server: String,
    pub group: String,
    pub username: String,
    pub password_tag: String,
    pub relay_gateway_ip: String,
    pub relay_server_pin: String,
}

impl std::fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectParams")
            .field("server", &self.server)
            .field("group", &self.group)
            .field("username", &self.username)
            .field("password_tag", &"<redacted>")
            .field("relay_gateway_ip", &self.relay_gateway_ip)
            .field("relay_server_pin", &self.relay_server_pin)
            .finish()
    }
}

impl ConnectParams {
    pub fn login_key(&self) -> LoginKey {
        LoginKey {
            server: self.server.clone(),
            group: self.group.clone(),
            username: self.username.clone(),
        }
    }
}

/// Engine lifecycle phase reported by `CLIOrchestrator.onState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnginePhase {
    Disconnected = 0,
    Connecting = 1,
    Authenticating = 2,
    AwaitingApproval = 3,
    Connected = 4,
    Reconnecting = 5,
}

impl EnginePhase {
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Disconnected),
            1 => Some(Self::Connecting),
            2 => Some(Self::Authenticating),
            3 => Some(Self::AwaitingApproval),
            4 => Some(Self::Connected),
            5 => Some(Self::Reconnecting),
            _ => None,
        }
    }

    /// True while the engine is still mid-login / waiting for phone approval
    /// and has not yet established a tunnel or saved a session cookie (R2-6A).
    pub fn is_awaiting_login(self) -> bool {
        matches!(self, Self::Connecting | Self::Authenticating | Self::AwaitingApproval)
    }
}

/// Reason why a disconnect was initiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisconnectReason {
    User = 0,
    AppGone = 1,
    ServiceStopped = 2,
}

/// Status publication driven by the handover state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StateNotice {
    /// Transitional state while openconnect unwinds routes/logout (0–5 s, R2-9C).
    Disconnecting,
    /// Final manual stop once the outgoing engine has stopped or been force-killed.
    ManualStop,
    /// Reconnecting with the same login after an egress/drop mode change.
    ConnectingRestart,
    /// Outgoing engine stopped under a pre-login PF hold with no follow-up connect
    /// (SH-2): UI must move to disconnected (with PF held), never stay "connected".
    StoppedHolding,
}

/// Inputs fed into [`SessionHandover::handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// External `connect` XPC request (guaranteed exactly one `ReplyConnect`).
    Connect { req: ConnectReqId, params: ConnectParams },
    /// User disconnect or app-gone grace expiry.
    Disconnect { reason: DisconnectReason },
    /// Pre-login protection holder armed (`startLoginHolder`, R2-8A): disables
    /// active-parameter dedup and prevents an in-flight disconnect from dropping
    /// the new pre-login PF hold.
    StartLoginHolder,
    /// `installProtectedLogin` failed after `StartLoginHolder` armed pre-login
    /// PF (no `connect` will follow): stop any superseded active engine so it
    /// does not retry forever behind the pre-login PF block while keeping PF
    /// armed (DESIGN §156).
    LoginPreparationFailed,
    /// Daemon received SIGTERM (`shutdown(releaseNetwork:)`). Atomically hands
    /// out any active/stopping engine IDs and cancels pending connects so late
    /// callbacks cannot race with shutdown.
    Shutdown { release_network: bool },
    /// `stopping.stop` normal completion callback for transaction `tx`.
    EngineStopped { tx: StopTxId, engine: EngineId, engine_was_abandoned: bool },
    /// Bounded `stopTimeout` timer fired for transaction `tx`.
    WaitTimeout { tx: StopTxId },
    /// Blocking off-queue `stopping.killChild()` finished for transaction `tx`.
    ForceKillDone { tx: StopTxId, engine: EngineId },
    /// Running engine reported a state transition (`onState`).
    EngineStateChanged { engine: EngineId, phase: EnginePhase },
    /// Running engine ended on its own (`onTerminal`).
    EngineTerminal { engine: EngineId },
    /// Synchronous failure while launching `StartNewEngine` (e.g. missing login
    /// preparation or script install error). `req` was already replied `false`.
    StartEngineFailed { engine: EngineId },
    /// User toggled drop protection (`setDropProtection`).
    SetDropProtection { on: bool },
    /// User updated egress protection (`setEgressProtection`); `active` is
    /// `config.enabled && !config.groups.is_empty()`.
    SetEgressActive { active: bool },
}

/// Side effects Swift executes in exact order on `HelperSession.queue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Hand over or stop proxy-only before starting a connection.
    StopProxyOnly { handover: bool },
    /// App is gone for good: stop proxy-only and all managed proxies.
    StopAllProxies,
    /// Prepare gateway cache for a same-server handover restart.
    PrepareRestart { server: String },
    /// Clear saved `session.json` when switching login identity.
    ClearSavedSession,
    /// Enable drop protection on `NetworkGuard`.
    EnableDropProtection,
    /// Supersede outgoing own holders so the old engine cannot flush PF.
    SupersedeGuard,
    /// Atomically suppress queued engine PF loads and flush PF.
    DisableDropProtectionAndReleaseGuard,
    /// Supersede own holders and immediately release PF for disconnect.
    SupersedeAndReleaseGuard { reason: DisconnectReason },
    /// Signal the outgoing engine to stop (emitted at most once per `StopTxId`).
    StopEngine { tx: StopTxId, engine: EngineId, keep_session: bool },
    /// Arm the bounded `stopTimeout` timer for `tx` (at most once per `StopTxId`).
    ArmStopTimeout { tx: StopTxId },
    /// Dispatch blocking `killChild()` off `queue` (at most once per `StopTxId`).
    ForceKillEngine { tx: StopTxId, engine: EngineId },
    /// Restore leftover routes/DNS/proxy redirect WITHOUT releasing PF (R2-9A).
    RestoreRoutesKeepingGuard,
    /// Restore leftover routes/DNS/proxy redirect AND release PF (disconnect).
    RestoreAllAndReleaseGuard { reason: DisconnectReason },
    /// Spawn a new engine with the latest policy (`drop_protection`, `egress_gate_active`).
    /// Swift replies `true` to `req` on spawn success or `false` + `StartEngineFailed` on failure.
    StartNewEngine {
        engine: EngineId,
        req: Option<ConnectReqId>,
        params: ConnectParams,
        egress_gate_active: bool,
    },
    /// Reply to an external `connect` XPC request (dedup `true` or superseded `false`).
    ReplyConnect { req: ConnectReqId, ok: bool },
    /// Reconcile standalone proxy-only session against current engine/stopping state.
    ReconcileProxyOnly,
    /// Publish a handover-driven status update to connected App clients.
    PublishState(StateNotice),
    /// Forward a normal non-stale engine state update to App clients.
    ForwardEngineState { engine: EngineId, phase: EnginePhase },
    /// Forward a normal non-stale engine terminal event to App clients.
    ForwardEngineTerminal { engine: EngineId },
    /// Push updated drop-protection flag to the currently running engine.
    UpdateEngineDropProtection { engine: EngineId, on: bool },
    /// Push updated egress JSON to the currently running engine.
    UpdateEngineEgress { engine: EngineId, disabled: bool },
    /// Reroute connections after a drop-protection change.
    RerouteDropProtectionChanged,
    /// Restore local routes when drop protection is turned off with no engine running.
    RestoreWithoutEngineIfHeld,
    /// Daemon SIGTERM shutdown handover: Swift winds down `active`/`stopping`
    /// according to `release_network` while the state machine is now cleared.
    /// `keep_session`: whatever openconnect is left ends with SIGHUP (the
    /// replacement service reuses the session); false = it logs off (§156.4).
    ShutdownFinish {
        release_network: bool,
        keep_session: bool,
        active: Option<EngineId>,
        stopping: Option<EngineId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveEngine {
    engine: EngineId,
    params: ConnectParams,
    phase: EnginePhase,
    egress_gate_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StopIntent {
    Disconnect { reason: DisconnectReason },
    Connect { req: Option<ConnectReqId>, params: ConnectParams },
    /// Pre-login hold superseded an earlier disconnect/connect without a new
    /// engine yet: finish stopping/restoring routes while keeping PF intact.
    IdleKeepingGuard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoppingTx {
    tx: StopTxId,
    engine: EngineId,
    /// Preserved from handover restarts (`startEngine` / `restartForEgressChange`)
    /// so rapid toggles keep comparing same-login and do not wipe `session.json` (R2-8B).
    /// Cleared on explicit `Disconnect`.
    handover_login: Option<LoginKey>,
    kill_in_flight: bool,
    abandoned: bool,
    /// Set if `StartLoginHolder` armed a newer `own:<gen>` holder while this
    /// engine was stopping (so `finish_manual_stop` may skip route cleanup).
    login_holder_interleaved: bool,
    intent: StopIntent,
}

/// Pure, deterministic orchestrator for HelperSession engine lifecycle.
#[derive(Debug, Clone)]
pub struct SessionHandover {
    next_engine: u64,
    next_tx: u64,
    active: Option<ActiveEngine>,
    stopping: Option<StoppingTx>,
    drop_protection: bool,
    egress_active: bool,
    /// Set by `StartLoginHolder` (R2-8A); cleared once a new engine starts or on disconnect.
    login_hold_superseded: bool,
    /// True after a user disconnect until a new connect or login holder starts.
    user_released: bool,
}

impl Default for SessionHandover {
    fn default() -> Self {
        Self::new(true, false)
    }
}

impl SessionHandover {
    pub fn new(drop_protection: bool, egress_active: bool) -> Self {
        Self {
            next_engine: 1,
            next_tx: 1,
            active: None,
            stopping: None,
            drop_protection,
            egress_active: drop_protection && egress_active,
            login_hold_superseded: false,
            user_released: false,
        }
    }

    pub fn active_engine(&self) -> Option<EngineId> {
        self.active.as_ref().map(|a| a.engine)
    }

    pub fn active_params(&self) -> Option<&ConnectParams> {
        self.active.as_ref().map(|a| &a.params)
    }

    pub fn stopping_tx(&self) -> Option<StopTxId> {
        self.stopping.as_ref().map(|s| s.tx)
    }

    pub fn stopping_engine(&self) -> Option<EngineId> {
        self.stopping.as_ref().map(|s| s.engine)
    }

    pub fn engine_active(&self) -> bool {
        self.active.is_some() || self.stopping.is_some()
    }

    /// True while an engine is active OR a stopping transaction intends to
    /// launch a new connection (used by `ownerGone` so an App crash during
    /// handover still arms the orphan grace timer even with drop protection off).
    pub fn has_session_intent(&self) -> bool {
        self.active.is_some()
            || self
                .stopping
                .as_ref()
                .is_some_and(|s| matches!(s.intent, StopIntent::Connect { .. }))
    }

    pub fn is_idle(&self) -> bool {
        self.active.is_none() && self.stopping.is_none()
    }

    pub fn drop_protection(&self) -> bool {
        self.drop_protection
    }

    pub fn egress_active(&self) -> bool {
        self.egress_active
    }

    pub fn desired_egress_gate(&self) -> bool {
        self.drop_protection && self.egress_active
    }

    pub fn user_released(&self) -> bool {
        self.user_released
    }

    fn alloc_engine(&mut self) -> EngineId {
        let id = EngineId(self.next_engine);
        self.next_engine += 1;
        id
    }

    fn alloc_tx(&mut self) -> StopTxId {
        let id = StopTxId(self.next_tx);
        self.next_tx += 1;
        id
    }

    pub fn handle(&mut self, event: Event) -> Vec<Action> {
        let mut actions = Vec::new();
        match event {
            Event::Connect { req, params } => self.on_connect(Some(req), params, &mut actions),
            Event::Disconnect { reason } => self.on_disconnect(reason, &mut actions),
            Event::StartLoginHolder => self.on_start_login_holder(&mut actions),
            Event::LoginPreparationFailed => self.on_login_preparation_failed(&mut actions),
            Event::Shutdown { release_network } => self.on_shutdown(release_network, &mut actions),
            Event::EngineStopped { tx, engine, engine_was_abandoned } => {
                self.on_stop_finished(tx, engine, engine_was_abandoned, &mut actions);
            }
            Event::WaitTimeout { tx } => self.on_wait_timeout(tx, &mut actions),
            Event::ForceKillDone { tx, engine } => {
                self.on_stop_finished(tx, engine, true, &mut actions);
            }
            Event::EngineStateChanged { engine, phase } => {
                self.on_engine_state(engine, phase, &mut actions);
            }
            Event::EngineTerminal { engine } => self.on_engine_terminal(engine, &mut actions),
            Event::StartEngineFailed { engine } => self.on_start_failed(engine, &mut actions),
            Event::SetDropProtection { on } => self.on_set_drop_protection(on, &mut actions),
            Event::SetEgressActive { active } => self.on_set_egress_active(active, &mut actions),
        }
        actions
    }

    fn on_connect(
        &mut self,
        req: Option<ConnectReqId>,
        params: ConnectParams,
        actions: &mut Vec<Action>,
    ) {
        // R2-8A: deduplicate only when an active engine matches AND no pre-login
        // holder superseded it.
        if let Some(req_id) = req {
            if !self.login_hold_superseded
                && self.stopping.is_none()
                && self.active.as_ref().is_some_and(|a| a.params == params)
            {
                actions.push(Action::ReplyConnect { req: req_id, ok: true });
                return;
            }
        }
        self.begin_start(req, params, actions);
    }

    fn begin_start(
        &mut self,
        req: Option<ConnectReqId>,
        params: ConnectParams,
        actions: &mut Vec<Action>,
    ) {
        actions.push(Action::StopProxyOnly { handover: true });
        self.user_released = false;
        let was_superseded = std::mem::replace(&mut self.login_hold_superseded, false);

        // Case 1: an engine is currently active -> move it into a new stop transaction.
        if let Some(prev) = self.active.take() {
            debug_assert!(self.stopping.is_none(), "never active and stopping simultaneously");
            let prev_key = prev.params.login_key();
            let same_login = prev_key == params.login_key();
            let same_server = prev_key.server == params.server;
            if same_server {
                actions.push(Action::PrepareRestart { server: params.server.clone() });
            }
            if !same_login {
                actions.push(Action::ClearSavedSession);
            }
            // Whatever drop protection is now: this engine is on its way out (§171).
            actions.push(Action::SupersedeGuard);
            let tx = self.alloc_tx();
            self.stopping = Some(StoppingTx {
                tx,
                engine: prev.engine,
                handover_login: Some(prev_key),
                kill_in_flight: false,
                abandoned: false,
                login_holder_interleaved: was_superseded,
                intent: StopIntent::Connect { req, params },
            });
            actions.push(Action::StopEngine { tx, engine: prev.engine, keep_session: same_login });
            actions.push(Action::ArmStopTimeout { tx });
            actions.push(Action::PublishState(StateNotice::ConnectingRestart));
            return;
        }

        // Case 2: a previous engine is already stopping -> keep the SAME StopTxId,
        // reply false to any superseded pending connect, and update intent.
        if let Some(stopping) = self.stopping.as_mut() {
            let old_intent = std::mem::replace(
                &mut stopping.intent,
                StopIntent::Connect { req, params: params.clone() },
            );
            if let StopIntent::Connect { req: Some(old_req), .. } = old_intent {
                actions.push(Action::ReplyConnect { req: old_req, ok: false });
            }
            // R2-8B: compare against preserved handover_login (None after explicit Disconnect).
            let same_login = stopping.handover_login.as_ref() == Some(&params.login_key());
            let same_server = stopping
                .handover_login
                .as_ref()
                .is_some_and(|k| k.server == params.server);
            if same_server {
                actions.push(Action::PrepareRestart { server: params.server });
            }
            if !same_login {
                actions.push(Action::ClearSavedSession);
            }
            if self.drop_protection {
                actions.push(Action::SupersedeGuard);
            }
            actions.push(Action::PublishState(StateNotice::ConnectingRestart));
            return;
        }

        // Case 3: completely idle -> start the new engine immediately.
        self.spawn_engine_now(req, params, actions);
    }

    fn spawn_engine_now(
        &mut self,
        req: Option<ConnectReqId>,
        params: ConnectParams,
        actions: &mut Vec<Action>,
    ) {
        if self.drop_protection {
            actions.push(Action::EnableDropProtection);
        }
        let engine = self.alloc_engine();
        let gate = self.desired_egress_gate();
        self.active = Some(ActiveEngine {
            engine,
            params: params.clone(),
            phase: EnginePhase::Connecting,
            egress_gate_active: gate,
        });
        actions.push(Action::StartNewEngine { engine, req, params, egress_gate_active: gate });
    }

    fn on_disconnect(&mut self, reason: DisconnectReason, actions: &mut Vec<Action>) {
        if reason == DisconnectReason::AppGone {
            actions.push(Action::StopAllProxies);
        }
        if reason == DisconnectReason::User {
            self.user_released = true;
        }
        let was_superseded = std::mem::replace(&mut self.login_hold_superseded, false);

        if let Some(prev) = self.active.take() {
            debug_assert!(self.stopping.is_none());
            let tx = self.alloc_tx();
            self.stopping = Some(StoppingTx {
                tx,
                engine: prev.engine,
                handover_login: None,
                kill_in_flight: false,
                abandoned: false,
                login_holder_interleaved: was_superseded,
                intent: StopIntent::Disconnect { reason },
            });
            actions.push(Action::ClearSavedSession);
            actions.push(Action::StopEngine { tx, engine: prev.engine, keep_session: false });
            actions.push(Action::ArmStopTimeout { tx });
            actions.push(Action::SupersedeAndReleaseGuard { reason });
            actions.push(Action::PublishState(StateNotice::Disconnecting));
            return;
        }

        if let Some(stopping) = self.stopping.as_mut() {
            let old_intent =
                std::mem::replace(&mut stopping.intent, StopIntent::Disconnect { reason });
            stopping.handover_login = None;
            if let StopIntent::Connect { req: Some(old_req), .. } = old_intent {
                actions.push(Action::ReplyConnect { req: old_req, ok: false });
            }
            // SH-1: an in-flight same-login handover may have signaled SIGHUP
            // (keep_session=true); clear session.json immediately AND again on
            // stop completion so no saved cookie survives user/app-gone disconnect.
            actions.push(Action::ClearSavedSession);
            actions.push(Action::SupersedeAndReleaseGuard { reason });
            actions.push(Action::PublishState(StateNotice::Disconnecting));
            return;
        }

        // No engine running or stopping: release guard, clear saved session, restore routes/DNS.
        actions.push(Action::ClearSavedSession);
        actions.push(Action::SupersedeAndReleaseGuard { reason });
        actions.push(Action::RestoreAllAndReleaseGuard { reason });
        actions.push(Action::ReconcileProxyOnly);
        actions.push(Action::PublishState(StateNotice::ManualStop));
    }

    fn on_start_login_holder(&mut self, actions: &mut Vec<Action>) {
        self.login_hold_superseded = true;
        self.user_released = false;
        self.drop_protection = true;
        actions.push(Action::StopProxyOnly { handover: false });
        actions.push(Action::EnableDropProtection);
        actions.push(Action::SupersedeGuard);
        // SH-2: if an engine is currently active while a new pre-login holder
        // takes over PF, immediately move it into a stopping transaction so it
        // cannot stay active or report "Connected" behind a pre-login PF block
        // if preparation fails (no follow-up Connect). Preserve handover_login
        // so a follow-up same-login Connect still keeps session.json (R2-8A/8B).
        if let Some(prev) = self.active.take() {
            debug_assert!(self.stopping.is_none());
            let tx = self.alloc_tx();
            self.stopping = Some(StoppingTx {
                tx,
                engine: prev.engine,
                handover_login: Some(prev.params.login_key()),
                kill_in_flight: false,
                abandoned: false,
                login_holder_interleaved: true,
                intent: StopIntent::IdleKeepingGuard,
            });
            actions.push(Action::StopEngine { tx, engine: prev.engine, keep_session: true });
            actions.push(Action::ArmStopTimeout { tx });
            actions.push(Action::PublishState(StateNotice::ConnectingRestart));
            return;
        }
        if let Some(stopping) = self.stopping.as_mut() {
            stopping.login_holder_interleaved = true;
            let old_intent = std::mem::replace(&mut stopping.intent, StopIntent::IdleKeepingGuard);
            if let StopIntent::Connect { req: Some(old_req), .. } = old_intent {
                actions.push(Action::ReplyConnect { req: old_req, ok: false });
            }
        }
    }

    fn on_login_preparation_failed(&mut self, actions: &mut Vec<Action>) {
        if !self.login_hold_superseded {
            return;
        }
        // Keep `login_hold_superseded = true` if no active engine needed stopping,
        // or stop the superseded active engine so it cannot spin behind pre-login PF.
        if let Some(prev) = self.active.take() {
            debug_assert!(self.stopping.is_none());
            let tx = self.alloc_tx();
            self.stopping = Some(StoppingTx {
                tx,
                engine: prev.engine,
                handover_login: None,
                kill_in_flight: false,
                abandoned: false,
                login_holder_interleaved: true,
                intent: StopIntent::IdleKeepingGuard,
            });
            actions.push(Action::StopEngine { tx, engine: prev.engine, keep_session: false });
            actions.push(Action::ArmStopTimeout { tx });
        }
    }

    fn on_shutdown(&mut self, release_network: bool, actions: &mut Vec<Action>) {
        let active = self.active.take().map(|a| a.engine);
        let stopping = self.stopping.take();
        if let Some(ref s) = stopping {
            if let StopIntent::Connect { req: Some(old_req), .. } = s.intent {
                actions.push(Action::ReplyConnect { req: old_req, ok: false });
            }
        }
        self.login_hold_superseded = false;
        if release_network {
            self.user_released = true;
        }
        // A disconnect, or a switch to another login, has already given the
        // old session up; `handover_login` is None once the user disconnected.
        let keep_session = !release_network
            && stopping.as_ref().is_none_or(|s| match &s.intent {
                StopIntent::Disconnect { .. } => false,
                StopIntent::IdleKeepingGuard => s.handover_login.is_some(),
                StopIntent::Connect { params, .. } => {
                    s.handover_login.as_ref() == Some(&params.login_key())
                }
            });
        actions.push(Action::ShutdownFinish {
            release_network,
            keep_session,
            active,
            stopping: stopping.map(|s| s.engine),
        });
    }

    fn on_wait_timeout(&mut self, tx: StopTxId, actions: &mut Vec<Action>) {
        let Some(stopping) = self.stopping.as_mut() else { return };
        if stopping.tx != tx || stopping.kill_in_flight {
            return;
        }
        stopping.kill_in_flight = true;
        stopping.abandoned = true;
        actions.push(Action::ForceKillEngine { tx, engine: stopping.engine });
    }

    fn on_stop_finished(
        &mut self,
        tx: StopTxId,
        engine: EngineId,
        abandoned_signal: bool,
        actions: &mut Vec<Action>,
    ) {
        // Strict transaction check: any stale callback for a non-current `tx`
        // (or mismatched engine) emits zero actions and touches nothing (R3-1, R3-2).
        let matches = self
            .stopping
            .as_ref()
            .is_some_and(|s| s.tx == tx && s.engine == engine);
        if !matches {
            return;
        }
        let stopping = self.stopping.take().expect("checked above");
        let needs_route_restore =
            stopping.abandoned || abandoned_signal || stopping.login_holder_interleaved;
        match stopping.intent {
            StopIntent::Disconnect { reason } => {
                // Always clear any cookie (in case the outgoing engine exited via
                // an earlier keep_session=true SIGHUP, SH-1) and run idempotent
                // route/DNS + guard cleanup once the outgoing engine is gone (R3-2).
                actions.push(Action::ClearSavedSession);
                actions.push(Action::RestoreAllAndReleaseGuard { reason });
                actions.push(Action::ReconcileProxyOnly);
                actions.push(Action::PublishState(StateNotice::ManualStop));
            }
            StopIntent::Connect { req, params } => {
                // R2-9A: if the outgoing engine was abandoned (or superseded by a
                // newer pre-login holder), its finish_manual_stop skips route/DNS
                // cleanup; restore routes/DNS BEFORE spawning the new engine while
                // keeping PF (drop protection) intact.
                if needs_route_restore {
                    actions.push(Action::RestoreRoutesKeepingGuard);
                }
                self.spawn_engine_now(req, params, actions);
            }
            StopIntent::IdleKeepingGuard => {
                if needs_route_restore {
                    actions.push(Action::RestoreRoutesKeepingGuard);
                }
                actions.push(Action::ReconcileProxyOnly);
                actions.push(Action::PublishState(StateNotice::StoppedHolding));
            }
        }
    }

    fn on_engine_state(&mut self, engine: EngineId, phase: EnginePhase, actions: &mut Vec<Action>) {
        let desired_gate = self.desired_egress_gate();
        let Some(active) = self.active.as_mut() else { return };
        if active.engine != engine {
            return;
        }
        active.phase = phase;
        // R2-6A: a deferred egress/drop-off mode change takes effect as soon as
        // login completes (cookie saved in session.json), restarting seamlessly
        // with keep_session=true and no second phone prompt.
        if phase == EnginePhase::Connected && active.egress_gate_active != desired_gate {
            let params = active.params.clone();
            self.begin_start(None, params, actions);
            return;
        }
        actions.push(Action::ForwardEngineState { engine, phase });
    }

    fn on_engine_terminal(&mut self, engine: EngineId, actions: &mut Vec<Action>) {
        if self.active.as_ref().is_none_or(|a| a.engine != engine) {
            return;
        }
        self.active = None;
        if self.login_hold_superseded {
            actions.push(Action::RestoreRoutesKeepingGuard);
        }
        actions.push(Action::ReconcileProxyOnly);
        actions.push(Action::ForwardEngineTerminal { engine });
    }

    fn on_start_failed(&mut self, engine: EngineId, actions: &mut Vec<Action>) {
        if self.active.as_ref().is_some_and(|a| a.engine == engine) {
            self.active = None;
            actions.push(Action::ReconcileProxyOnly);
            actions.push(Action::PublishState(StateNotice::StoppedHolding));
        }
    }

    fn on_set_drop_protection(&mut self, on: bool, actions: &mut Vec<Action>) {
        let changed = self.drop_protection != on;
        let was_gated = self.desired_egress_gate();
        self.drop_protection = on;
        if on {
            actions.push(Action::EnableDropProtection);
            if let Some(active) = &self.active {
                actions.push(Action::UpdateEngineDropProtection { engine: active.engine, on: true });
            } else if let Some(stopping) = &self.stopping {
                if let StopIntent::Connect { params, .. } = &stopping.intent {
                    actions.push(Action::PrepareRestart { server: params.server.clone() });
                }
            }
            return;
        }

        // Turning drop protection OFF also turns egress protection OFF and
        // clears any stale pre-login superseded flag (SH-4).
        self.egress_active = false;
        self.login_hold_superseded = false;
        if was_gated {
            actions.push(Action::DisableDropProtectionAndReleaseGuard);
            let kept = self.active.as_ref().is_some_and(|a| a.phase.is_awaiting_login());
            if !kept {
                actions.push(Action::SupersedeGuard);
            }
            actions.push(Action::ReconcileProxyOnly);
            if let Some(active) = self.active.clone() {
                if kept {
                    // R2-6A: PF is already released immediately; do not kill the
                    // in-flight login waiting for phone confirmation. Its holder
                    // stays valid, or it could never start openconnect (§171);
                    // the release above keeps its late PF loads out until drop
                    // protection is switched on again.
                    actions.push(Action::UpdateEngineEgress {
                        engine: active.engine,
                        disabled: true,
                    });
                    actions.push(Action::UpdateEngineDropProtection {
                        engine: active.engine,
                        on: false,
                    });
                    if changed {
                        actions.push(Action::RerouteDropProtectionChanged);
                    }
                    return;
                }
                self.begin_start(None, active.params, actions);
                return;
            }
        }

        if let Some(active) = &self.active {
            actions.push(Action::DisableDropProtectionAndReleaseGuard);
            actions.push(Action::ReconcileProxyOnly);
            actions.push(Action::UpdateEngineDropProtection { engine: active.engine, on: false });
        } else if self.stopping.is_some() {
            if !was_gated {
                actions.push(Action::SupersedeGuard);
                actions.push(Action::DisableDropProtectionAndReleaseGuard);
                actions.push(Action::ReconcileProxyOnly);
            }
            if changed {
                actions.push(Action::RerouteDropProtectionChanged);
            }
        } else {
            if !was_gated {
                actions.push(Action::SupersedeGuard);
            }
            actions.push(Action::RestoreWithoutEngineIfHeld);
            if !was_gated {
                actions.push(Action::DisableDropProtectionAndReleaseGuard);
                actions.push(Action::ReconcileProxyOnly);
            }
            if changed {
                actions.push(Action::RerouteDropProtectionChanged);
            }
        }
    }

    fn on_set_egress_active(&mut self, active_flag: bool, actions: &mut Vec<Action>) {
        // Egress protection requires drop protection.
        if active_flag && !self.drop_protection {
            return;
        }
        let mode_changed = active_flag != self.egress_active;
        self.egress_active = active_flag;

        if let Some(active) = self.active.clone() {
            if mode_changed {
                if !active_flag && active.phase.is_awaiting_login() {
                    // R2-6A: turning egress OFF while waiting for phone approval:
                    // update the engine immediately without interrupting login;
                    // switch off script-tun using the saved cookie on Connected.
                    actions.push(Action::UpdateEngineEgress {
                        engine: active.engine,
                        disabled: true,
                    });
                    actions.push(Action::ReconcileProxyOnly);
                    return;
                }
                // Turning egress ON (must protect before tunnel carries traffic)
                // or toggling while already connected/reconnecting: restart now
                // unless the active engine already matches the desired mode.
                if active.egress_gate_active != self.desired_egress_gate() {
                    self.begin_start(None, active.params, actions);
                    actions.push(Action::ReconcileProxyOnly);
                    return;
                }
            }
            actions.push(Action::UpdateEngineEgress {
                engine: active.engine,
                disabled: !active_flag,
            });
        }
        actions.push(Action::ReconcileProxyOnly);
    }
}

#[cfg(test)]
mod tests;
