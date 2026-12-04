//! Android JNI bridge connecting Kotlin/Jetpack Compose UI to the Rust XShareEngine.

use jni::objects::{GlobalRef, JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jlong};
use jni::{JNIEnv, JavaVM};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;
use xsp_engine::{EngineConfig, XShareEngine};
use xsp_protocol::OsType;

struct AndroidHandle {
    runtime: Runtime,
    engine: Arc<XShareEngine>,
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeCreate(
    mut env: JNIEnv,
    _cls: JClass,
    config_json: JString,
) -> jlong {
    let Ok(cfg_str): Result<String, _> = env.get_string(&config_json).map(Into::into) else {
        return 0;
    };
    let Ok(cfg) = serde_json::from_str::<EngineConfig>(&cfg_str) else {
        return 0;
    };
    let Ok(runtime) = Runtime::new() else {
        return 0;
    };
    let Ok(engine) = XShareEngine::new(cfg) else {
        return 0;
    };
    Box::into_raw(Box::new(AndroidHandle { runtime, engine })) as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeStart(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    callback_obj: jni::objects::JObject,
) -> jboolean {
    if handle == 0 {
        return 0;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    if h.runtime.block_on(h.engine.start_services()).is_err() {
        return 0;
    }
    if let (Ok(vm), Ok(global_cb)) = (env.get_java_vm(), env.new_global_ref(callback_obj)) {
        let mut rx = h.engine.subscribe();
        h.runtime.spawn(async move {
            dispatch_events(&vm, global_cb, &mut rx).await;
        });
    }
    1
}

async fn dispatch_events(
    vm: &JavaVM,
    cb: GlobalRef,
    rx: &mut tokio::sync::broadcast::Receiver<xsp_engine::EngineEvent>,
) {
    while let Ok(evt) = rx.recv().await {
        let Ok(json) = serde_json::to_string(&evt) else { continue };
        if let Ok(mut env) = vm.attach_current_thread() {
            if let Ok(jstr) = env.new_string(&json) {
                let _ = env.call_method(
                    cb.as_obj(),
                    "onEngineEvent",
                    "(Ljava/lang/String;)V",
                    &[(&jstr).into()],
                );
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeSendFiles(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    peer_ids_json: JString,
    paths_json: JString,
) -> jni::sys::jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let peers: Vec<String> = env
        .get_string(&peer_ids_json)
        .ok()
        .and_then(|s| serde_json::from_str(&String::from(s)).ok())
        .unwrap_or_default();
    let paths: Vec<PathBuf> = env
        .get_string(&paths_json)
        .ok()
        .and_then(|s| serde_json::from_str(&String::from(s)).ok())
        .unwrap_or_default();

    let mut ids = Vec::new();
    for hx in peers {
        if hx.len() == 32 {
            let mut id = [0u8; 16];
            if (0..16).all(|i| {
                u8::from_str_radix(&hx[i * 2..i * 2 + 2], 16)
                    .map(|v| id[i] = v)
                    .is_ok()
            }) {
                ids.push(id);
            }
        }
    }
    let res = h
        .runtime
        .block_on(h.engine.send_files_to_peers(&ids, paths))
        .map(|tid| xsp_security::identity::encode_hex(&tid))
        .unwrap_or_default();
    env.new_string(res)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeRespondOffer(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    transfer_id_hex: JString,
    accept: jboolean,
) -> jboolean {
    if handle == 0 {
        return 0;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(tid): Result<String, _> = env.get_string(&transfer_id_hex).map(Into::into) else {
        return 0;
    };
    u8::from(h.runtime.block_on(h.engine.respond_to_offer(&tid, accept != 0)))
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeInjectPeer(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    device_id_hex: JString,
    device_name: JString,
    ip_port: JString,
    is_quic: jboolean,
) {
    if handle == 0 {
        return;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(id_hex): Result<String, _> = env.get_string(&device_id_hex).map(Into::into) else { return };
    let Ok(name): Result<String, _> = env.get_string(&device_name).map(Into::into) else { return };
    let Ok(addr_s): Result<String, _> = env.get_string(&ip_port).map(Into::into) else { return };
    let Ok(addr) = addr_s.parse::<SocketAddr>() else { return };
    if id_hex.len() != 32 {
        return;
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        let Ok(v) = u8::from_str_radix(&id_hex[i * 2..i * 2 + 2], 16) else { return };
        *b = v;
    }
    h.engine.inject_direct_peer(id, name, addr, is_quic != 0);
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeConnectPeer(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    peer_id_hex: JString,
) -> jboolean {
    let pin = match env.new_string("") {
        Ok(s) => s,
        Err(_) => return 0,
    };
    Java_com_xshare_app_nativebridge_XShareNative_nativeConnectPeerWithPin(
        env,
        _cls,
        handle,
        peer_id_hex,
        pin,
    )
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeConnectPeerWithPin(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    peer_id_hex: JString,
    pin_4digit: JString,
) -> jboolean {
    if handle == 0 {
        return 0;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(hx): Result<String, _> = env.get_string(&peer_id_hex).map(Into::into) else {
        return 0;
    };
    let Ok(pin): Result<String, _> = env.get_string(&pin_4digit).map(Into::into) else {
        return 0;
    };
    if hx.len() != 32 {
        return 0;
    }
    let mut id = [0u8; 16];
    if !(0..16).all(|i| {
        u8::from_str_radix(&hx[i * 2..i * 2 + 2], 16)
            .map(|v| id[i] = v)
            .is_ok()
    }) {
        return 0;
    }
    let eng = h.engine.clone();
    u8::from(h.runtime.block_on(eng.connect_peer(id, &pin)).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeGetPairPin(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jni::sys::jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let pin = h.runtime.block_on(h.engine.pair_pin());
    env.new_string(pin)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeRegeneratePairPin(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jni::sys::jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let pin = h.runtime.block_on(h.engine.regenerate_pair_pin());
    env.new_string(pin)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeInjectBlePeer(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    device_id_hex: JString,
    device_name: JString,
    os_type: jint,
    ble_address: JString,
    wifi_ip_port: JString,
    signal_quality: jint,
) {
    if handle == 0 {
        return;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(id_hex): Result<String, _> = env.get_string(&device_id_hex).map(Into::into) else { return };
    let Ok(name): Result<String, _> = env.get_string(&device_name).map(Into::into) else { return };
    let Ok(ble_addr): Result<String, _> = env.get_string(&ble_address).map(Into::into) else { return };
    let wifi_str: String = env.get_string(&wifi_ip_port).map(Into::into).unwrap_or_default();
    if id_hex.len() != 32 {
        return;
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        let Ok(v) = u8::from_str_radix(&id_hex[i * 2..i * 2 + 2], 16) else { return };
        *b = v;
    }
    let wifi_addr = wifi_str.parse::<SocketAddr>().ok();
    h.engine.inject_ble_peer(
        id,
        name,
        OsType::from(os_type.clamp(0, 255) as u8),
        ble_addr,
        wifi_addr,
        signal_quality.clamp(1, 100) as u8,
    );
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeOnBleServerConnected(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    ble_address: JString,
) {
    if handle == 0 {
        return;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(addr): Result<String, _> = env.get_string(&ble_address).map(Into::into) else { return };
    h.runtime.block_on(h.engine.clone().on_ble_server_connected(addr));
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeOnBleDataReceived(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    ble_address: JString,
    as_server: jboolean,
    data: JByteArray,
) {
    if handle == 0 {
        return;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(addr): Result<String, _> = env.get_string(&ble_address).map(Into::into) else { return };
    let Ok(bytes) = env.convert_byte_array(&data) else { return };
    h.runtime
        .block_on(h.engine.on_ble_data_received(&addr, as_server != 0, bytes));
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeOnBleDisconnected(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    ble_address: JString,
    as_server: jboolean,
) {
    if handle == 0 {
        return;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(addr): Result<String, _> = env.get_string(&ble_address).map(Into::into) else { return };
    h.runtime
        .block_on(h.engine.on_ble_disconnected(&addr, as_server != 0));
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeDisconnectPeer(
    _env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    if handle == 0 {
        return;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    h.runtime.block_on(h.engine.disconnect_peer());
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeSetLocalIps(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    ips_json: JString,
) {
    if handle == 0 {
        return;
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    let Ok(raw): Result<String, _> = env.get_string(&ips_json).map(Into::into) else {
        return;
    };
    let strs: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
    let parsed: Vec<IpAddr> = strs.into_iter().filter_map(|s| s.parse().ok()).collect();
    h.runtime.block_on(h.engine.set_local_ips(parsed));
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeGetDeviceIdHex(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jni::sys::jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    let h = unsafe { &*(handle as *const AndroidHandle) };
    env.new_string(h.engine.device_id_hex())
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_xshare_app_nativebridge_XShareNative_nativeDestroy(
    _env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    if handle != 0 {
        unsafe {
            drop(Box::from_raw(handle as *mut AndroidHandle));
        }
    }
}
