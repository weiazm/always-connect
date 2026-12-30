//! C ABI bridge for [`crate::session_handover::SessionHandover`] (DESIGN §156).
//!
//! All numeric parameters cross the Swift/Rust boundary as 32-bit/64-bit
//! integers or UTF-8 JSON strings (DESIGN §79.5; zero `bool` or 8/16-bit args).
//! Secret passwords never cross this boundary: Swift passes only a per-process
//! salted SHA-256 digest (`passwordTag`) and keeps raw passwords in memory
//! keyed by request/engine ID, wiping them when the engine ends.

use std::ffi::c_char;

use serde::{Deserialize, Serialize};

use crate::session_handover::{
    Action, ConnectParams, ConnectReqId, DisconnectReason, EngineId, EnginePhase, Event,
    SessionHandover, StateNotice, StopTxId,
};

use super::{c_str, owned};

pub struct SessionHandoverHandle {
    sm: SessionHandover,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum WireEvent {
    Connect {
        req: u64,
        server: String,
        group: String,
        username: String,
        #[serde(rename = "passwordTag")]
        password_tag: String,
        #[serde(rename = "relayGatewayIp")]
        relay_gateway_ip: String,
        #[serde(rename = "relayServerPin")]
        relay_server_pin: String,
    },
    Disconnect {
        reason: u32,
    },
    StartLoginHolder,
    LoginPreparationFailed,
    Shutdown {
        #[serde(rename = "releaseNetwork")]
        release_network: bool,
    },
    EngineStopped {
        tx: u64,
        engine: u64,
        #[serde(rename = "engineWasAbandoned")]
        engine_was_abandoned: bool,
    },
    WaitTimeout {
        tx: u64,
    },
    ForceKillDone {
        tx: u64,
        engine: u64,
    },
    EngineStateChanged {
        engine: u64,
        phase: i32,
    },
    EngineTerminal {
        engine: u64,
    },
    StartEngineFailed {
        engine: u64,
    },
    SetDropProtection {
        on: bool,
    },
    SetEgressActive {
        active: bool,
    },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum WireAction {
    StopProxyOnly {
        handover: bool,
    },
    StopAllProxies,
    PrepareRestart {
        server: String,
    },
    ClearSavedSession,
    EnableDropProtection,
    SupersedeGuard,
    DisableDropProtectionAndReleaseGuard,
    SupersedeAndReleaseGuard {
        reason: u32,
    },
    StopEngine {
        tx: u64,
        engine: u64,
        #[serde(rename = "keepSession")]
        keep_session: bool,
    },
    ArmStopTimeout {
        tx: u64,
    },
    ForceKillEngine {
        tx: u64,
        engine: u64,
    },
    RestoreRoutesKeepingGuard,
    RestoreAllAndReleaseGuard {
        reason: u32,
    },
    StartNewEngine {
        engine: u64,
        req: Option<u64>,
        server: String,
        group: String,
        username: String,
        #[serde(rename = "egressGateActive")]
        egress_gate_active: bool,
    },
    ReplyConnect {
        req: u64,
        ok: bool,
    },
    ReconcileProxyOnly,
    PublishState {
        notice: &'static str,
    },
    ForwardEngineState {
        engine: u64,
        phase: i32,
    },
    ForwardEngineTerminal {
        engine: u64,
    },
    UpdateEngineDropProtection {
        engine: u64,
        on: bool,
    },
    UpdateEngineEgress {
        engine: u64,
        disabled: bool,
    },
    RerouteDropProtectionChanged,
    RestoreWithoutEngineIfHeld,
    ShutdownFinish {
        #[serde(rename = "releaseNetwork")]
        release_network: bool,
        active: Option<u64>,
        stopping: Option<u64>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireState {
    active_engine: Option<u64>,
    stopping_engine: Option<u64>,
    engine_active: bool,
    is_idle: bool,
    drop_protection: bool,
    egress_active: bool,
    user_released: bool,
    active_server: Option<String>,
    active_relay_pin: Option<String>,
}

#[derive(Serialize)]
struct WireStepResponse {
    actions: Vec<WireAction>,
    state: WireState,
}

fn reason_from_u32(v: u32) -> DisconnectReason {
    match v {
        1 => DisconnectReason::AppGone,
        2 => DisconnectReason::ServiceStopped,
        _ => DisconnectReason::User,
    }
}

fn reason_to_u32(r: DisconnectReason) -> u32 {
    r as u32
}

fn to_wire_action(action: Action) -> WireAction {
    match action {
        Action::StopProxyOnly { handover } => WireAction::StopProxyOnly { handover },
        Action::StopAllProxies => WireAction::StopAllProxies,
        Action::PrepareRestart { server } => WireAction::PrepareRestart { server },
        Action::ClearSavedSession => WireAction::ClearSavedSession,
        Action::EnableDropProtection => WireAction::EnableDropProtection,
        Action::SupersedeGuard => WireAction::SupersedeGuard,
        Action::DisableDropProtectionAndReleaseGuard => {
            WireAction::DisableDropProtectionAndReleaseGuard
        }
        Action::SupersedeAndReleaseGuard { reason } => {
            WireAction::SupersedeAndReleaseGuard { reason: reason_to_u32(reason) }
        }
        Action::StopEngine { tx, engine, keep_session } => {
            WireAction::StopEngine { tx: tx.0, engine: engine.0, keep_session }
        }
        Action::ArmStopTimeout { tx } => WireAction::ArmStopTimeout { tx: tx.0 },
        Action::ForceKillEngine { tx, engine } => {
            WireAction::ForceKillEngine { tx: tx.0, engine: engine.0 }
        }
        Action::RestoreRoutesKeepingGuard => WireAction::RestoreRoutesKeepingGuard,
        Action::RestoreAllAndReleaseGuard { reason } => {
            WireAction::RestoreAllAndReleaseGuard { reason: reason_to_u32(reason) }
        }
        Action::StartNewEngine { engine, req, params, egress_gate_active } => {
            WireAction::StartNewEngine {
                engine: engine.0,
                req: req.map(|r| r.0),
                server: params.server,
                group: params.group,
                username: params.username,
                egress_gate_active,
            }
        }
        Action::ReplyConnect { req, ok } => WireAction::ReplyConnect { req: req.0, ok },
        Action::ReconcileProxyOnly => WireAction::ReconcileProxyOnly,
        Action::PublishState(notice) => WireAction::PublishState {
            notice: match notice {
                StateNotice::Disconnecting => "disconnecting",
                StateNotice::ManualStop => "manualStop",
                StateNotice::ConnectingRestart => "connectingRestart",
                StateNotice::StoppedHolding => "stoppedHolding",
            },
        },
        Action::ForwardEngineState { engine, phase } => {
            WireAction::ForwardEngineState { engine: engine.0, phase: phase as i32 }
        }
        Action::ForwardEngineTerminal { engine } => {
            WireAction::ForwardEngineTerminal { engine: engine.0 }
        }
        Action::UpdateEngineDropProtection { engine, on } => {
            WireAction::UpdateEngineDropProtection { engine: engine.0, on }
        }
        Action::UpdateEngineEgress { engine, disabled } => {
            WireAction::UpdateEngineEgress { engine: engine.0, disabled }
        }
        Action::RerouteDropProtectionChanged => WireAction::RerouteDropProtectionChanged,
        Action::RestoreWithoutEngineIfHeld => WireAction::RestoreWithoutEngineIfHeld,
        Action::ShutdownFinish { release_network, active, stopping } => {
            WireAction::ShutdownFinish {
                release_network,
                active: active.map(|e| e.0),
                stopping: stopping.map(|e| e.0),
            }
        }
    }
}

fn snapshot_state(sm: &SessionHandover) -> WireState {
    WireState {
        active_engine: sm.active_engine().map(|e| e.0),
        stopping_engine: sm.stopping_engine().map(|e| e.0),
        engine_active: sm.engine_active(),
        is_idle: sm.is_idle(),
        drop_protection: sm.drop_protection(),
        egress_active: sm.egress_active(),
        user_released: sm.user_released(),
        active_server: sm.active_params().map(|p| p.server.clone()),
        active_relay_pin: sm.active_params().map(|p| p.relay_server_pin.clone()),
    }
}

#[no_mangle]
pub extern "C" fn ac_handover_new(
    drop_protection: u32,
    egress_active: u32,
) -> *mut SessionHandoverHandle {
    Box::into_raw(Box::new(SessionHandoverHandle {
        sm: SessionHandover::new(drop_protection != 0, egress_active != 0),
    }))
}

#[no_mangle]
pub extern "C" fn ac_handover_free(handle: *mut SessionHandoverHandle) {
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle)) };
    }
}

#[no_mangle]
pub extern "C" fn ac_handover_step(
    handle: *mut SessionHandoverHandle,
    event_json: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return std::ptr::null_mut();
    };
    let actions = if let Some(text) = c_str(event_json) {
        if let Ok(wire) = serde_json::from_str::<WireEvent>(&text) {
            let event = match wire {
                WireEvent::Connect {
                    req,
                    server,
                    group,
                    username,
                    password_tag,
                    relay_gateway_ip,
                    relay_server_pin,
                } => Some(Event::Connect {
                    req: ConnectReqId(req),
                    params: ConnectParams {
                        server,
                        group,
                        username,
                        password_tag,
                        relay_gateway_ip,
                        relay_server_pin,
                    },
                }),
                WireEvent::Disconnect { reason } => {
                    Some(Event::Disconnect { reason: reason_from_u32(reason) })
                }
                WireEvent::StartLoginHolder => Some(Event::StartLoginHolder),
                WireEvent::LoginPreparationFailed => Some(Event::LoginPreparationFailed),
                WireEvent::Shutdown { release_network } => Some(Event::Shutdown { release_network }),
                WireEvent::EngineStopped { tx, engine, engine_was_abandoned } => {
                    Some(Event::EngineStopped {
                        tx: StopTxId(tx),
                        engine: EngineId(engine),
                        engine_was_abandoned,
                    })
                }
                WireEvent::WaitTimeout { tx } => Some(Event::WaitTimeout { tx: StopTxId(tx) }),
                WireEvent::ForceKillDone { tx, engine } => Some(Event::ForceKillDone {
                    tx: StopTxId(tx),
                    engine: EngineId(engine),
                }),
                WireEvent::EngineStateChanged { engine, phase } => {
                    EnginePhase::from_code(phase)
                        .map(|phase| Event::EngineStateChanged { engine: EngineId(engine), phase })
                }
                WireEvent::EngineTerminal { engine } => {
                    Some(Event::EngineTerminal { engine: EngineId(engine) })
                }
                WireEvent::StartEngineFailed { engine } => {
                    Some(Event::StartEngineFailed { engine: EngineId(engine) })
                }
                WireEvent::SetDropProtection { on } => Some(Event::SetDropProtection { on }),
                WireEvent::SetEgressActive { active } => Some(Event::SetEgressActive { active }),
            };
            event.map(|e| h.sm.handle(e)).unwrap_or_default()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let response = WireStepResponse {
        actions: actions.into_iter().map(to_wire_action).collect(),
        state: snapshot_state(&h.sm),
    };
    owned(serde_json::to_string(&response).unwrap_or_else(|_| "{}".into()))
}
