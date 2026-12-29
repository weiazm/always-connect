use super::*;

fn into_string(text: String) -> *mut c_char {
    CString::new(text).map_or(std::ptr::null_mut(), CString::into_raw)
}

// The Swift declarations pass borrowed, NUL-terminated UTF-8 strings.
fn string_ptr<T>(pointer: *const c_char, f: impl FnOnce(&str) -> T) -> Option<T> {
    if pointer.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(pointer) }.to_str().ok().map(f)
}

fn gateway(host: *const c_char, port: u16) -> Option<Gateway> {
    string_ptr(host, |host| Gateway::new(host, port)).flatten()
}

#[no_mangle]
extern "C" fn ac_login_cache_lookup(
    dir: *const c_char,
    host: *const c_char,
    port: u32,
) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let peers = string_ptr(dir, |dir| {
        string_ptr(host, |host| checked_lookup(Path::new(dir), host, port).ok()).flatten()
    })
    .flatten();
    peers.map(|values| into_string(values.join(","))).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
extern "C" fn ac_login_cache_remember(
    dir: *const c_char,
    host: *const c_char,
    port: u32,
    address: *const c_char,
) -> bool {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let result = string_ptr(dir, |dir| {
        string_ptr(host, |host| {
            string_ptr(address, |address| {
                let list: Vec<&str> = address
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                remember_all(Path::new(dir), host, port, &list).is_ok()
            })
        })
    });
    result.flatten().flatten().unwrap_or(false)
}

#[no_mangle]
extern "C" fn ac_login_cache_forget(
    dir: *const c_char,
    host: *const c_char,
    port: u32,
    address: *const c_char,
) -> bool {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let result = string_ptr(dir, |dir| {
        string_ptr(host, |host| {
            string_ptr(address, |address| {
                forget(Path::new(dir), host, port, address).unwrap_or(false)
            })
        })
    });
    result.flatten().flatten().unwrap_or(false)
}

#[no_mangle]
extern "C" fn ac_login_preparation_new() -> *mut Preparation {
    Box::into_raw(Box::new(Preparation::default()))
}

#[no_mangle]
extern "C" fn ac_login_preparation_free(preparation: *mut Preparation) {
    if !preparation.is_null() {
        unsafe { drop(Box::from_raw(preparation)) };
    }
}

#[no_mangle]
extern "C" fn ac_login_preparation_confirm_direct(preparation: *mut Preparation) {
    if let Some(preparation) = unsafe { preparation.as_mut() } {
        preparation.confirm_direct();
    }
}

#[no_mangle]
extern "C" fn ac_login_preparation_begin(
    preparation: *mut Preparation,
    host: *const c_char,
    port: u32,
    direct_login: u32,
) -> u64 {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let (Some(preparation), Some(gateway)) = (unsafe { preparation.as_mut() }, gateway(host, port))
    else {
        return 0;
    };
    let now = Instant::now();
    if direct_login == 1 {
        preparation.begin_with_budget(gateway, now, DIRECT_LOGIN_BUDGET)
    } else {
        preparation.begin(gateway, now)
    }
    .unwrap_or(0)
}

#[no_mangle]
extern "C" fn ac_login_preparation_status(
    preparation: *const Preparation,
    host: *const c_char,
    port: u32,
) -> i32 {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let (Some(preparation), Some(gateway)) = (unsafe { preparation.as_ref() }, gateway(host, port))
    else {
        return PreparationStatus::Idle as i32;
    };
    preparation.status(&gateway, Instant::now()) as i32
}

#[no_mangle]
extern "C" fn ac_login_preparation_parse_redirect(
    bytes: *const u8,
    len: usize,
    current_host: *const c_char,
    current_port: u32,
    out_port: *mut u32,
) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    if bytes.is_null() || len == 0 {
        return std::ptr::null_mut();
    }
    let Some(current) = gateway(current_host, current_port as u16) else {
        return std::ptr::null_mut();
    };
    let slice = unsafe { std::slice::from_raw_parts(bytes, len.min(8192)) };
    let Some(next) = parse_https_redirect(slice, &current) else {
        return std::ptr::null_mut();
    };
    if let Some(port) = unsafe { out_port.as_mut() } {
        *port = next.port as u32;
    }
    into_string(next.host)
}

#[no_mangle]
extern "C" fn ac_login_preparation_finish(
    preparation: *mut Preparation,
    request: u64,
    address: *const c_char,
    landing_host: *const c_char,
    landing_port: u32,
    certificate_rejected: u32,
) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let certificate_rejected = certificate_rejected != 0;
    if let Some(preparation) = unsafe { preparation.as_mut() } {
        let result = if certificate_rejected {
            Some(PreparedGateway::CertificateRejected)
        } else {
            string_ptr(address, |raw| {
                let mut ips: Vec<IpAddr> = Vec::new();
                for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let ip = parse_address(token)?;
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
                ips.truncate(MAX_ADDRESSES);
                (!ips.is_empty()).then_some(ips)
            })
            .flatten()
            .map(|ips| match gateway(landing_host, landing_port as u16) {
                Some(landing) => PreparedGateway::Redirect {
                    ip: ips[0],
                    extras: ips[1..].to_vec(),
                    landing,
                },
                None if ips.len() == 1 => PreparedGateway::Address(ips[0]),
                None => PreparedGateway::Addresses(ips),
            })
        };
        preparation.finish(request, result, Instant::now());
    }
}

#[no_mangle]
extern "C" fn ac_login_preparation_transport_failure(preparation: *mut Preparation, request: u64, timed_out: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let timed_out = timed_out != 0;
    if let Some(preparation) = unsafe { preparation.as_mut() } {
        let reason = if timed_out { PreparedGateway::TimedOut } else { PreparedGateway::DnsFailed };
        preparation.finish(request, Some(reason), Instant::now());
    }
}

#[no_mangle]
extern "C" fn ac_login_preparation_take_result_for_intent(
    preparation: *mut Preparation,
    host: *const c_char,
    port: u32,
    certificate_rejected: *mut bool,
    out_server: *mut *mut c_char,
) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let result = unsafe { preparation.as_mut() }.and_then(|preparation| {
        preparation.take_for_intent(gateway(host, port).as_ref(), Instant::now())
    });
    if let Some(output) = unsafe { certificate_rejected.as_mut() } {
        *output = result == Some(PreparedGateway::CertificateRejected);
    }
    if let Some(server) = unsafe { out_server.as_mut() } {
        *server = match &result {
            Some(PreparedGateway::Redirect { landing, .. }) => into_string(landing.server_string()),
            _ => std::ptr::null_mut(),
        };
    }
    let peers = result.as_ref().map(PreparedGateway::peers).unwrap_or_default();
    if peers.is_empty() {
        std::ptr::null_mut()
    } else {
        let csv = peers
            .into_iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",");
        into_string(csv)
    }
}
