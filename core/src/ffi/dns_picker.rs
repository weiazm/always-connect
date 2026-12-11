//! Settings-only DNS measurements.

use super::{c_str, owned, ProxyOnlyHandle};
use std::ffi::c_char;

/// Capture a picker probe on the session queue. Running it consumes the job.
#[no_mangle]
pub extern "C" fn ac_dns_candidate_job(engine: *const crate::oc_engine::Engine,
    standalone: *const ProxyOnlyHandle, request: *const c_char) -> *mut crate::dns_forwarder::candidate::CandidateJob {
    use crate::dns_forwarder::candidate::CandidateJob;
    let job = (|| {
        let request = serde_json::from_str(&c_str(request).filter(|s| s.len() <= 2048)?).ok()?;
        let source = if let Some(engine) = unsafe { engine.as_ref() } {
            engine.candidate_dns_source()?
        } else {
            unsafe { standalone.as_ref() }?.candidate_dns_source()
        };
        CandidateJob::prepare(source, !engine.is_null(), request)
    })();
    job.map_or(std::ptr::null_mut(), |job| Box::into_raw(Box::new(job)))
}

#[no_mangle]
pub extern "C" fn ac_dns_candidate_run(job: *mut crate::dns_forwarder::candidate::CandidateJob) -> *mut c_char {
    if job.is_null() { return std::ptr::null_mut(); }
    owned(unsafe { Box::from_raw(job) }.run())
}
