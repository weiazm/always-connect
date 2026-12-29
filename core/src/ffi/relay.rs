//! Certificate relay streams and gateway selection.

use super::{c_list, c_str};
use crate::relay::{self, Stream};
use std::ffi::{c_char, CString};
use std::net::Ipv4Addr;
use std::os::raw::c_int;

/// One relay log line (the App writes relay.log).
pub type AcRelayLog = extern "C" fn(line: *const c_char);

/// The plaintext side of relayed connection `pair` to `gateway_ip`.
/// Null on a bad address. Used from one queue at a time.
#[no_mangle]
pub extern "C" fn ac_relay_stream_new(pair: u32, gateway_ip: *const c_char, log: Option<AcRelayLog>) -> *mut Stream {
    let Some(gateway) = c_str(gateway_ip).and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
        return std::ptr::null_mut();
    };
    // No callback: the relay log itself (crate::relay_log).
    let log: relay::Log = match log {
        Some(f) => std::sync::Arc::new(move |line: &str| {
            if let Ok(c) = CString::new(line) {
                f(c.as_ptr());
            }
        }),
        None => std::sync::Arc::new(crate::relay_log::write),
    };
    Box::into_raw(Box::new(Stream::new(pair, gateway, Some(log))))
}

/// The gateway connection's local IPv4 and/or interface name (either may
/// be null): the DTLS channel leaves through the same interface.
#[no_mangle]
pub extern "C" fn ac_relay_stream_set_path(s: *mut Stream, local_ip: *const c_char, interface: *const c_char) {
    if let Some(s) = unsafe { s.as_mut() } {
        s.set_path(c_str(local_ip).as_deref(), c_str(interface).as_deref());
    }
}

#[no_mangle]
pub extern "C" fn ac_relay_handshake_uses_old_route(interfaces: *const c_char, gateways: *const c_char,
                                                   new_interfaces: *const c_char, new_gateways: *const c_char) -> bool {
    relay::handshake_uses_old_route(
        c_str(interfaces).as_deref().unwrap_or_default(), c_str(gateways).as_deref().unwrap_or_default(),
        c_str(new_interfaces).as_deref().unwrap_or_default(), c_str(new_gateways).as_deref().unwrap_or_default(),
    )
}

/// One read from openconnect (`from_client`) or the gateway. Returns the
/// number of chunks to send, each as its own write (read them with
/// ac_relay_stream_batch before the next feed in the same direction);
/// -1 = not CSTP / bad request, -2 = oversized.
#[no_mangle]
pub extern "C" fn ac_relay_stream_feed(s: *mut Stream, from_client: u32, data: *const u8, len: usize) -> c_int {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let from_client = from_client != 0;
    let Some(s) = (unsafe { s.as_mut() }) else { return -1 };
    let bytes = if data.is_null() || len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(data, len) } };
    match s.feed(bytes, from_client) {
        Ok(n) => n as c_int,
        Err(relay::FramingError::Invalid) => -1,
        Err(relay::FramingError::Oversized) => -2,
    }
}

/// Chunk `index` of the last feed in that direction; its length, with
/// `*data` pointing at bytes owned by the stream.
#[no_mangle]
pub extern "C" fn ac_relay_stream_chunk(s: *const Stream, from_client: u32, index: usize, data: *mut *const u8) -> usize {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let from_client = from_client != 0;
    let Some(s) = (unsafe { s.as_ref() }) else { return 0 };
    let chunks = &s.out[if from_client { 0 } else { 1 }];
    if index >= chunks.len() || data.is_null() {
        return 0;
    }
    let chunk = chunks.get(index);
    unsafe { *data = chunk.as_ptr() };
    chunk.len()
}

/// Borrow the previous read as one byte buffer until the next feed in this direction.
#[no_mangle]
pub extern "C" fn ac_relay_stream_batch(s: *const Stream, from_client: u32, data: *mut *const u8) -> usize {
    let (Some(s), Some(data)) = (unsafe { s.as_ref() }, unsafe { data.as_mut() }) else { return 0 };
    let bytes = s.out[usize::from(from_client == 0)].batch();
    *data = bytes.as_ptr();
    bytes.len()
}

/// True once the gateway has answered 200 to `CONNECT /CSCOSSLC/tunnel`.
#[no_mangle]
pub extern "C" fn ac_relay_stream_in_tunnel(s: *const Stream) -> bool {
    unsafe { s.as_ref() }.is_some_and(Stream::in_tunnel)
}

/// Stops the DTLS channel; the counters for the close line (free with
/// ac_string_free).
#[no_mangle]
pub extern "C" fn ac_relay_datagram_flow(s: *const Stream) -> *mut c_char {
    unsafe { s.as_ref() }.and_then(Stream::datagram_flow)
        .and_then(|f| serde_json::to_string(f).ok()).and_then(|s| CString::new(s).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

#[no_mangle]
pub extern "C" fn ac_relay_stream_close(s: *mut Stream) -> *mut c_char {
    let Some(s) = (unsafe { s.as_mut() }) else { return std::ptr::null_mut() };
    CString::new(s.close()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_relay_stream_free(s: *mut Stream) {
    if !s.is_null() {
        unsafe { drop(Box::from_raw(s)) };
    }
}

/// The gateway address for this session (§30.6) from comma-separated
/// `addresses`; `prefer` / `avoid` may be null. Null when none.
#[no_mangle]
pub extern "C" fn ac_relay_pick(addresses: *const c_char, prefer: *const c_char, avoid: *const c_char) -> *mut c_char {
    let list = c_list(addresses, ',');
    let (prefer, avoid) = (c_str(prefer), c_str(avoid));
    relay::pick(&list, prefer.as_deref(), avoid.as_deref())
        .and_then(|a| CString::new(a.as_str()).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// One line into the relay log (relay.log, bounded; §32.9).
#[no_mangle]
pub extern "C" fn ac_relay_log(line: *const c_char) {
    if let Some(line) = c_str(line) {
        crate::relay_log::write(&line);
    }
}
