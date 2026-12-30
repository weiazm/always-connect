//! C ABI for the Swift app and background service.
//!
//! Submodules group the entry points by responsibility. Their re-exports
//! preserve the Rust paths used by callers of this module.

use std::ffi::{c_char, c_void, CStr, CString};

mod app_policy;
mod cisco_import;
mod diagnostics;
mod dns;
mod dns_picker;
mod engine;
mod handover;
mod network;
mod oc;
mod proxy;
mod relay;

pub use self::{
    app_policy::*, cisco_import::*, diagnostics::*, dns::*, dns_picker::*, engine::*, handover::*, network::*, oc::*, proxy::*,
    relay::*,
};

#[cfg(test)]
mod tests;

fn c_str(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(str::to_string)
}

fn c_list(p: *const c_char, separator: char) -> Vec<String> {
    c_str(p)
        .map(|s| s.split(separator).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

fn owned(s: String) -> *mut c_char {
    CString::new(s).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            drop(CString::from_raw(s));
        }
    }
}

struct Ctx(*mut c_void, extern "C" fn(*mut c_void));
unsafe impl Send for Ctx {}
unsafe impl Sync for Ctx {}
impl Drop for Ctx {
    fn drop(&mut self) {
        (self.1)(self.0)
    }
}

/// Takes a malloc'd C string, wiping it before it is freed.
fn take_malloced(p: *mut c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let value = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe {
        let len = libc::strlen(p);
        std::ptr::write_bytes(p, 0, len);
        libc::free(p as *mut c_void);
    }
    Some(value)
}

fn cstring(s: &str) -> CString {
    CString::new(s.replace('\0', "")).unwrap_or_default()
}
