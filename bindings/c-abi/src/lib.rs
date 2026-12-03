//! Stable C ABI exposing the XShare Rust engine to Windows (P/Invoke) and Apple (Swift).

use std::ffi::{c_char, c_void, CStr, CString};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;
use xsp_engine::{EngineConfig, XShareEngine};

pub type EventCallback = extern "C" fn(*const c_char, *mut c_void);

pub struct XShareHandle {
    runtime: Runtime,
    engine: Arc<XShareEngine>,
}

fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr).to_str().ok().map(|s| s.to_owned()) }
}

fn to_c_string(s: &str) -> *mut c_char {
    CString::new(s).map(|c| c.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn xshare_engine_create(config_json: *const c_char) -> *mut XShareHandle {
    let Some(raw) = cstr_to_string(config_json) else {
        return std::ptr::null_mut();
    };
    let Ok(cfg) = serde_json::from_str::<EngineConfig>(&raw) else {
        return std::ptr::null_mut();
    };
    let Ok(runtime) = Runtime::new() else {
        return std::ptr::null_mut();
    };
    let Ok(engine) = XShareEngine::new(cfg) else {
        return std::ptr::null_mut();
    };
    Box::into_raw(Box::new(XShareHandle { runtime, engine }))
}

#[no_mangle]
pub extern "C" fn xshare_engine_destroy(handle: *mut XShareHandle) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[no_mangle]
pub extern "C" fn xshare_engine_start(
    handle: *mut XShareHandle,
    callback: Option<EventCallback>,
    user_data: *mut c_void,
    out_quic_port: *mut u16,
    out_tcp_port: *mut u16,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let h = unsafe { &*handle };
    let res = h.runtime.block_on(h.engine.start_services());
    let Ok((quic_addr, tcp_addr)) = res else {
        return -2;
    };
    unsafe {
        if !out_quic_port.is_null() {
            *out_quic_port = quic_addr.port();
        }
        if !out_tcp_port.is_null() {
            *out_tcp_port = tcp_addr.port();
        }
    }
    if let Some(cb) = callback {
        let mut rx = h.engine.subscribe();
        let user_ptr = user_data as usize;
        h.runtime.spawn(async move {
            while let Ok(evt) = rx.recv().await {
                if let Ok(json) = serde_json::to_string(&evt) {
                    if let Ok(cstr) = CString::new(json) {
                        cb(cstr.as_ptr(), user_ptr as *mut c_void);
                    }
                }
            }
        });
    }
    0
}

#[no_mangle]
pub extern "C" fn xshare_engine_get_device_id_hex(handle: *mut XShareHandle) -> *mut c_char {
    if handle.is_null() {
        return std::ptr::null_mut();
    }
    let h = unsafe { &*handle };
    to_c_string(&h.engine.device_id_hex())
}

#[no_mangle]
pub extern "C" fn xshare_engine_list_peers_json(handle: *mut XShareHandle) -> *mut c_char {
    if handle.is_null() {
        return std::ptr::null_mut();
    }
    let h = unsafe { &*handle };
    let peers = h.runtime.block_on(async { h.engine.registry.read().await.list() });
    let json = serde_json::to_string(&peers).unwrap_or_else(|_| "[]".to_owned());
    to_c_string(&json)
}

#[no_mangle]
pub extern "C" fn xshare_engine_send_files(
    handle: *mut XShareHandle,
    peer_ids_json: *const c_char,
    file_paths_json: *const c_char,
    out_transfer_id_hex: *mut *mut c_char,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let Some(peers_str) = cstr_to_string(peer_ids_json) else { return -2 };
    let Some(paths_str) = cstr_to_string(file_paths_json) else { return -3 };
    let Ok(peer_hexes) = serde_json::from_str::<Vec<String>>(&peers_str) else { return -4 };
    let Ok(paths) = serde_json::from_str::<Vec<PathBuf>>(&paths_str) else { return -5 };

    let mut peer_ids = Vec::with_capacity(peer_hexes.len());
    for hx in peer_hexes {
        if hx.len() != 32 {
            return -6;
        }
        let mut id = [0u8; 16];
        for (i, b) in id.iter_mut().enumerate() {
            let Ok(v) = u8::from_str_radix(&hx[i * 2..i * 2 + 2], 16) else { return -6 };
            *b = v;
        }
        peer_ids.push(id);
    }

    let h = unsafe { &*handle };
    match h.runtime.block_on(h.engine.send_files_to_peers(&peer_ids, paths)) {
        Ok(tid) => {
            if !out_transfer_id_hex.is_null() {
                let hex = xsp_security::identity::encode_hex(&tid);
                unsafe {
                    *out_transfer_id_hex = to_c_string(&hex);
                }
            }
            0
        }
        Err(_) => -7,
    }
}

#[no_mangle]
pub extern "C" fn xshare_engine_respond_offer(
    handle: *mut XShareHandle,
    transfer_id_hex: *const c_char,
    accept: u8,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let Some(tid) = cstr_to_string(transfer_id_hex) else { return -2 };
    let h = unsafe { &*handle };
    let found = h.runtime.block_on(h.engine.respond_to_offer(&tid, accept != 0));
    if found { 0 } else { -3 }
}

#[no_mangle]
pub extern "C" fn xshare_engine_set_paused(
    handle: *mut XShareHandle,
    transfer_id_hex: *const c_char,
    paused: u8,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let Some(tid) = cstr_to_string(transfer_id_hex) else { return -2 };
    let h = unsafe { &*handle };
    let found = h.runtime.block_on(h.engine.set_transfer_paused(&tid, paused != 0));
    if found { 0 } else { -3 }
}

#[no_mangle]
pub extern "C" fn xshare_engine_inject_peer(
    handle: *mut XShareHandle,
    device_id_hex: *const c_char,
    device_name: *const c_char,
    ip_port: *const c_char,
    is_quic: u8,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let Some(id_hex) = cstr_to_string(device_id_hex) else { return -2 };
    let Some(name) = cstr_to_string(device_name) else { return -3 };
    let Some(addr_str) = cstr_to_string(ip_port) else { return -4 };
    let Ok(addr) = addr_str.parse::<SocketAddr>() else { return -5 };
    if id_hex.len() != 32 {
        return -6;
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        let Ok(v) = u8::from_str_radix(&id_hex[i * 2..i * 2 + 2], 16) else { return -6 };
        *b = v;
    }
    let h = unsafe { &*handle };
    h.engine.inject_direct_peer(id, name, addr, is_quic != 0);
    0
}

#[no_mangle]
pub extern "C" fn xshare_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}
