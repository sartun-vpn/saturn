//! C-ABI and Android JNI bindings for embedding SATURN v1.0 across mobile & desktop apps.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString};
use std::net::SocketAddr;
use std::os::raw::{c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use rustls::pki_types::CertificateDer;
use saturn_core::auth::{decode_hex_32, encode_hex_32, generate_signing_key, verifying_key_bytes};
use saturn_core::routing::{exclude_cidrs, Cidr};
use saturn_core::uri::{SaturnUri, TransportMode};
use saturn_node::client_proxy::start_socks5_listener;
use saturn_node::config::ClientConfig;
use saturn_node::events;
use saturn_node::tls::ServerCertMode;
use saturn_node::tun::{CallbackPacketIo, PacketIo};
use saturn_node::tunnel::{ProtectSocketFn, SessionPool, SessionPoolConfig};

#[cfg(target_os = "android")]
mod android_jni;

pub const SATURN_STATE_DISCONNECTED: i32 = 0;
pub const SATURN_STATE_CONNECTING: i32 = 1;
pub const SATURN_STATE_CONNECTED: i32 = 2;
pub const SATURN_STATE_RECONNECTING: i32 = 3;
pub const SATURN_STATE_FAILED: i32 = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SaturnStats {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub active_streams: u32,
    pub rtt_ms: u64,
    pub state: i32,
    pub transport: u8,
}

pub type SaturnStateCallback =
    Option<extern "C" fn(ctx: *mut c_void, state: i32, detail: *const c_char)>;
pub type SaturnLogCallback =
    Option<extern "C" fn(ctx: *mut c_void, level: i32, message: *const c_char)>;
pub type SaturnProtectSocketCallback = Option<extern "C" fn(ctx: *mut c_void, fd: i32) -> bool>;
pub type SaturnPacketOutCallback =
    Option<extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize)>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SaturnCallbacks {
    pub ctx: *mut c_void,
    pub on_state: SaturnStateCallback,
    pub on_log: SaturnLogCallback,
    pub protect_socket: SaturnProtectSocketCallback,
    pub on_packet_out: SaturnPacketOutCallback,
}

unsafe impl Send for SaturnCallbacks {}
unsafe impl Sync for SaturnCallbacks {}

impl Default for SaturnCallbacks {
    fn default() -> Self {
        Self {
            ctx: std::ptr::null_mut(),
            on_state: None,
            on_log: None,
            protect_socket: None,
            on_packet_out: None,
        }
    }
}

pub struct SaturnHandle {
    rt: tokio::runtime::Runtime,
    cfg: ClientConfig,
    pool: Arc<SessionPool>,
    callbacks: SaturnCallbacks,
    state: Arc<AtomicI32>,
    stop: Arc<AtomicBool>,
    packet_io: Mutex<Option<Arc<CallbackPacketIo>>>,
    tun_io: Mutex<Option<Arc<dyn PacketIo>>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    log_listener_id: Option<usize>,
}

impl Drop for SaturnHandle {
    fn drop(&mut self) {
        if let Some(id) = self.log_listener_id.take() {
            events::unregister_log_listener(id);
        }
    }
}

fn c_str_to_rust(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr).to_str().ok().map(|s| s.to_owned()) }
}

fn rust_to_c_str(s: String) -> *mut c_char {
    CString::new(s)
        .map(|c| c.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn emit_state(cb: &SaturnCallbacks, state_cell: &AtomicI32, state: i32, detail: &str) {
    state_cell.store(state, Ordering::Relaxed);
    if let Some(f) = cb.on_state {
        if let Ok(c) = CString::new(detail) {
            f(cb.ctx, state, c.as_ptr());
        }
    }
}

fn push_tracked_task(
    tasks: &Mutex<Vec<tokio::task::JoinHandle<()>>>,
    task: tokio::task::JoinHandle<()>,
) {
    let mut guard = tasks.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|t| !t.is_finished());
    guard.push(task);
}

#[no_mangle]
pub extern "C" fn saturn_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// # Safety
/// `ptr` must have been returned by a `saturn_*` function allocating a C string.
#[no_mangle]
pub unsafe extern "C" fn saturn_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

#[no_mangle]
pub extern "C" fn saturn_generate_keypair() -> *mut c_char {
    let key = generate_signing_key();
    let json = serde_json::json!({
        "private_key": encode_hex_32(&key.to_bytes()),
        "public_key": encode_hex_32(&verifying_key_bytes(&key)),
    });
    rust_to_c_str(json.to_string())
}

#[no_mangle]
pub extern "C" fn saturn_derive_pubkey(private_key_hex: *const c_char) -> *mut c_char {
    let Some(hex_s) = c_str_to_rust(private_key_hex) else {
        return std::ptr::null_mut();
    };
    let Ok(raw) = decode_hex_32(&hex_s) else {
        return std::ptr::null_mut();
    };
    let key = SigningKey::from_bytes(&raw);
    rust_to_c_str(encode_hex_32(&verifying_key_bytes(&key)))
}

#[no_mangle]
pub extern "C" fn saturn_parse_uri_to_json(uri: *const c_char) -> *mut c_char {
    let Some(u) = c_str_to_rust(uri) else {
        return std::ptr::null_mut();
    };
    let Ok(parsed) = SaturnUri::parse(&u) else {
        return std::ptr::null_mut();
    };
    let cfg = ClientConfig::from_uri(&parsed);
    serde_json::to_string(&cfg)
        .map(rust_to_c_str)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn saturn_exclude_cidrs_json(
    included_json: *const c_char,
    excluded_json: *const c_char,
) -> *mut c_char {
    let Some(inc_s) = c_str_to_rust(included_json) else {
        return std::ptr::null_mut();
    };
    let exc_s = c_str_to_rust(excluded_json).unwrap_or_else(|| "[]".into());
    let Ok(inc_list) = serde_json::from_str::<Vec<String>>(&inc_s) else {
        return std::ptr::null_mut();
    };
    let Ok(exc_list) = serde_json::from_str::<Vec<String>>(&exc_s) else {
        return std::ptr::null_mut();
    };
    let inc: Vec<Cidr> = inc_list.iter().filter_map(|s| s.parse().ok()).collect();
    let exc: Vec<Cidr> = exc_list.iter().filter_map(|s| s.parse().ok()).collect();
    let res: Vec<String> = exclude_cidrs(&inc, &exc)
        .into_iter()
        .map(|c| c.to_string())
        .collect();
    serde_json::to_string(&res)
        .map(rust_to_c_str)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn saturn_client_create(
    config_json: *const c_char,
    callbacks: SaturnCallbacks,
) -> *mut SaturnHandle {
    let Some(raw) = c_str_to_rust(config_json) else {
        return std::ptr::null_mut();
    };
    let Ok(cfg) = ClientConfig::from_json(&raw) else {
        return std::ptr::null_mut();
    };
    let Some(key_hex) = cfg.server.device_key.as_ref() else {
        return std::ptr::null_mut();
    };
    let Ok(key_raw) = decode_hex_32(key_hex) else {
        return std::ptr::null_mut();
    };
    let device_key = SigningKey::from_bytes(&key_raw);

    let normalized_pin = cfg
        .server
        .pin_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let normalized_cert_file = cfg
        .server
        .pin_cert_file
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty());

    let cert_mode = if let Some(pin_hex) = normalized_pin {
        let Ok(pin_raw) = decode_hex_32(pin_hex) else {
            return std::ptr::null_mut();
        };
        ServerCertMode::PinnedSha256(pin_raw)
    } else if let Some(pf) = normalized_cert_file {
        let Ok(bytes) = std::fs::read(pf) else {
            return std::ptr::null_mut();
        };
        if bytes.is_empty() {
            return std::ptr::null_mut();
        }
        ServerCertMode::PinnedDer(CertificateDer::from(bytes))
    } else if cfg.server.use_webpki {
        ServerCertMode::WebPki
    } else {
        return std::ptr::null_mut();
    };

    let enroll_grant = match cfg.server.enroll_grant.as_ref() {
        Some(b64) if !b64.trim().is_empty() => {
            let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64.trim())
            else {
                return std::ptr::null_mut();
            };
            Some(decoded)
        }
        _ => None,
    };

    let Ok(transport) = TransportMode::parse(&cfg.server.transport) else {
        return std::ptr::null_mut();
    };
    let protect_socket: Option<ProtectSocketFn> = callbacks.protect_socket.map(|cb_fn| {
        let ctx_addr = callbacks.ctx as usize;
        Arc::new(move |fd: i32| cb_fn(ctx_addr as *mut c_void, fd)) as ProtectSocketFn
    });

    // Compact 2-worker runtime to stay well within iOS 50 MB NetworkExtension ceiling.
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return std::ptr::null_mut();
    };

    let pool = SessionPool::new(SessionPoolConfig {
        addresses: cfg.server.addresses.clone(),
        sni: cfg.server.sni.clone(),
        cert_mode,
        device_key,
        enroll_grant,
        transport,
        stealth: cfg.server.stealth,
        padding: cfg.server.padding,
        keepalive: Duration::from_secs(cfg.server.keepalive_secs.max(5)),
        idle_timeout: Duration::from_secs(cfg.server.idle_timeout_secs.max(20)),
        protect_socket,
    });

    let log_listener_id = callbacks.on_log.map(|log_fn| {
        let ctx_addr = callbacks.ctx as usize;
        events::register_log_listener(Arc::new(move |level: &str, msg: &str| {
            let code = match level {
                "debug" => 0,
                "info" => 1,
                "warn" => 2,
                "error" => 3,
                _ => 1,
            };
            if let Ok(c_msg) = CString::new(msg) {
                log_fn(ctx_addr as *mut c_void, code, c_msg.as_ptr());
            }
        }))
    });

    Box::into_raw(Box::new(SaturnHandle {
        rt,
        cfg,
        pool,
        callbacks,
        state: Arc::new(AtomicI32::new(SATURN_STATE_DISCONNECTED)),
        stop: Arc::new(AtomicBool::new(false)),
        packet_io: Mutex::new(None),
        tun_io: Mutex::new(None),
        tasks: Mutex::new(Vec::new()),
        log_listener_id,
    }))
}

#[no_mangle]
pub extern "C" fn saturn_client_start_packet_io(handle: *mut SaturnHandle) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let h = unsafe { &*handle };
    {
        let mut tun_guard = h.tun_io.lock().unwrap_or_else(|e| e.into_inner());
        if tun_guard.is_some() {
            return -1;
        }
        let cb = h.callbacks;
        let ctx_addr = cb.ctx as usize;
        let out_fn = cb.on_packet_out;
        let pkt_io = CallbackPacketIo::new(Arc::new(move |data: &[u8]| {
            if let Some(f) = out_fn {
                f(ctx_addr as *mut c_void, data.as_ptr(), data.len());
            }
        }));
        *h.packet_io.lock().unwrap_or_else(|e| e.into_inner()) = Some(pkt_io.clone());
        *tun_guard = Some(pkt_io.clone());
    }

    let pkt_io = h
        .packet_io
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .expect("packet_io initialized");
    let cb = h.callbacks;
    let pool = h.pool.clone();
    let stop = h.stop.clone();
    let state = h.state.clone();
    let mtu = h.cfg.listener.tun.mtu;
    stop.store(false, Ordering::Relaxed);
    emit_state(&cb, &state, SATURN_STATE_CONNECTING, "connecting");

    let task = h.rt.spawn(async move {
        if let Err(e) = pool.get_or_connect().await {
            emit_state(&cb, &state, SATURN_STATE_FAILED, &e.to_string());
            return;
        }
        emit_state(&cb, &state, SATURN_STATE_CONNECTED, "connected");
        let _ = saturn_node::tun::stack::run_tun_stack(pkt_io, pool, mtu, stop).await;
        emit_state(&cb, &state, SATURN_STATE_DISCONNECTED, "stopped");
    });
    push_tracked_task(&h.tasks, task);
    0
}

#[no_mangle]
pub extern "C" fn saturn_client_push_packet(
    handle: *mut SaturnHandle,
    data: *const u8,
    len: usize,
) -> i32 {
    if handle.is_null() || data.is_null() || len == 0 || len > 65_535 {
        return -1;
    }
    let h = unsafe { &*handle };
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    if let Some(ref io) = *h.packet_io.lock().unwrap_or_else(|e| e.into_inner()) {
        if io.push_inbound(slice.to_vec()) {
            0
        } else {
            -2
        }
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn saturn_client_start_tun_fd(handle: *mut SaturnHandle, tun_fd: i32) -> i32 {
    #[cfg(unix)]
    {
        if handle.is_null() || tun_fd < 0 {
            return -1;
        }
        let h = unsafe { &*handle };
        let io = {
            let mut tun_guard = h.tun_io.lock().unwrap_or_else(|e| e.into_inner());
            if tun_guard.is_some() {
                return -1;
            }
            let io = saturn_node::tun::os_tun::TunFdPacketIo::from_raw_fd(tun_fd);
            *tun_guard = Some(io.clone());
            io
        };
        let cb = h.callbacks;
        let pool = h.pool.clone();
        let stop = h.stop.clone();
        let state = h.state.clone();
        let mtu = h.cfg.listener.tun.mtu;
        stop.store(false, Ordering::Relaxed);
        emit_state(&cb, &state, SATURN_STATE_CONNECTING, "connecting");
        let task = h.rt.spawn(async move {
            if let Err(e) = pool.get_or_connect().await {
                emit_state(&cb, &state, SATURN_STATE_FAILED, &e.to_string());
                return;
            }
            emit_state(&cb, &state, SATURN_STATE_CONNECTED, "connected");
            let _ = saturn_node::tun::stack::run_tun_stack(io, pool, mtu, stop).await;
            emit_state(&cb, &state, SATURN_STATE_DISCONNECTED, "stopped");
        });
        push_tracked_task(&h.tasks, task);
        0
    }
    #[cfg(not(unix))]
    {
        let _ = (handle, tun_fd);
        -1
    }
}

#[no_mangle]
pub extern "C" fn saturn_client_start_socks(
    handle: *mut SaturnHandle,
    listen_addr: *const c_char,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let Some(addr_str) = c_str_to_rust(listen_addr) else {
        return -1;
    };
    let Ok(addr) = addr_str.parse::<SocketAddr>() else {
        return -1;
    };
    let h = unsafe { &*handle };
    let pool = h.pool.clone();
    let cb = h.callbacks;
    let state = h.state.clone();
    emit_state(&cb, &state, SATURN_STATE_CONNECTING, "connecting");
    let res: Result<tokio::task::JoinHandle<()>, (i32, String)> = h.rt.block_on(async {
        let socks = start_socks5_listener(addr, pool.clone(), true, 512)
            .await
            .map_err(|e| (-2, format!("socks bind failed: {e}")))?;
        if let Err(e) = pool.get_or_connect().await {
            socks.task.abort();
            return Err((-3, e.to_string()));
        }
        Ok(socks.task)
    });
    match res {
        Ok(t) => {
            push_tracked_task(&h.tasks, t);
            emit_state(&cb, &state, SATURN_STATE_CONNECTED, "connected");
            0
        }
        Err((code, msg)) => {
            emit_state(&cb, &state, SATURN_STATE_FAILED, &msg);
            code
        }
    }
}

#[no_mangle]
pub extern "C" fn saturn_client_notify_network_change(handle: *mut SaturnHandle, available: bool) {
    if handle.is_null() {
        return;
    }
    let h = unsafe { &*handle };
    if available {
        let pool = h.pool.clone();
        let cb = h.callbacks;
        let state = h.state.clone();
        let task = h.rt.spawn(async move {
            emit_state(&cb, &state, SATURN_STATE_RECONNECTING, "network changed");
            match pool.reconnect().await {
                Ok(_) => emit_state(&cb, &state, SATURN_STATE_CONNECTED, "reconnected"),
                Err(e) => emit_state(&cb, &state, SATURN_STATE_RECONNECTING, &e.to_string()),
            }
        });
        push_tracked_task(&h.tasks, task);
    } else {
        emit_state(&h.callbacks, &h.state, SATURN_STATE_RECONNECTING, "offline");
    }
}

#[no_mangle]
pub extern "C" fn saturn_client_notify_sleep(handle: *mut SaturnHandle) {
    let _ = handle;
}

#[no_mangle]
pub extern "C" fn saturn_client_notify_wake(handle: *mut SaturnHandle) {
    saturn_client_notify_network_change(handle, true);
}

#[no_mangle]
pub extern "C" fn saturn_client_get_stats(
    handle: *mut SaturnHandle,
    out_stats: *mut SaturnStats,
) -> i32 {
    if handle.is_null() || out_stats.is_null() {
        return -1;
    }
    let h = unsafe { &*handle };
    let transport = h.pool.current_transport_atomic();
    unsafe {
        *out_stats = SaturnStats {
            bytes_up: h.pool.bytes_up.load(Ordering::Relaxed),
            bytes_down: h.pool.bytes_down.load(Ordering::Relaxed),
            active_streams: h.pool.active_streams.load(Ordering::Relaxed) as u32,
            rtt_ms: h.pool.rtt_ms.load(Ordering::Relaxed),
            state: h.state.load(Ordering::Relaxed),
            transport,
        };
    }
    0
}

#[no_mangle]
pub extern "C" fn saturn_client_stop(handle: *mut SaturnHandle) {
    if handle.is_null() {
        return;
    }
    let h = unsafe { &*handle };
    h.stop.store(true, Ordering::Relaxed);
    h.pool.mark_closed();
    if let Some(io) = h.tun_io.lock().unwrap_or_else(|e| e.into_inner()).take() {
        io.shutdown();
    }
    if let Some(io) = h.packet_io.lock().unwrap_or_else(|e| e.into_inner()).take() {
        io.shutdown();
    }
    let tasks: Vec<_> = h
        .tasks
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain(..)
        .collect();
    for t in &tasks {
        t.abort();
    }
    let pool = h.pool.clone();
    if tokio::runtime::Handle::try_current().is_ok() {
        h.rt.spawn(async move {
            pool.close().await;
        });
    } else {
        h.rt.block_on(async move {
            pool.close().await;
            for t in tasks {
                let _ = t.await;
            }
        });
    }
    emit_state(&h.callbacks, &h.state, SATURN_STATE_DISCONNECTED, "stopped");
}

#[no_mangle]
pub extern "C" fn saturn_client_destroy(handle: *mut SaturnHandle) {
    if handle.is_null() {
        return;
    }
    saturn_client_stop(handle);
    unsafe {
        drop(Box::from_raw(handle));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn ffi_keypair_uri_and_cidr_helpers_work() {
        let kp_ptr = saturn_generate_keypair();
        assert!(!kp_ptr.is_null());
        let kp_str = unsafe { CStr::from_ptr(kp_ptr).to_str().unwrap().to_owned() };
        unsafe { saturn_free_string(kp_ptr) };
        let v: serde_json::Value = serde_json::from_str(&kp_str).unwrap();
        let priv_hex = v["private_key"].as_str().unwrap();
        let pub_hex = v["public_key"].as_str().unwrap();
        assert_eq!(priv_hex.len(), 64);
        assert_eq!(pub_hex.len(), 64);

        let priv_c = CString::new(priv_hex).unwrap();
        let derived_ptr = saturn_derive_pubkey(priv_c.as_ptr());
        let derived = unsafe { CStr::from_ptr(derived_ptr).to_str().unwrap().to_owned() };
        unsafe { saturn_free_string(derived_ptr) };
        assert_eq!(derived, pub_hex);

        let uri_c = CString::new(format!(
            "saturn://v1?addr=1.2.3.4:443&sni=cdn.example.com&key={priv_hex}#Demo"
        ))
        .unwrap();
        let json_ptr = saturn_parse_uri_to_json(uri_c.as_ptr());
        assert!(!json_ptr.is_null());
        let json_s = unsafe { CStr::from_ptr(json_ptr).to_str().unwrap().to_owned() };
        unsafe { saturn_free_string(json_ptr) };
        assert!(json_s.contains("1.2.3.4:443"));

        let inc = CString::new(r#"["10.0.0.0/22"]"#).unwrap();
        let exc = CString::new(r#"["10.0.1.0/24"]"#).unwrap();
        let out_ptr = saturn_exclude_cidrs_json(inc.as_ptr(), exc.as_ptr());
        let out_s = unsafe { CStr::from_ptr(out_ptr).to_str().unwrap().to_owned() };
        unsafe { saturn_free_string(out_ptr) };
        assert_eq!(out_s, r#"["10.0.0.0/24","10.0.2.0/23"]"#);
    }

    #[test]
    fn ffi_create_rejects_missing_pin_without_webpki_and_accepts_empty_pin_with_webpki() {
        let key = generate_signing_key();
        let priv_hex = encode_hex_32(&key.to_bytes());
        let no_pin = serde_json::json!({
            "server": {
                "addresses": ["127.0.0.1:4433"],
                "sni": "localhost",
                "pin_sha256": "",
                "use_webpki": false,
                "device_key": priv_hex
            }
        });
        let c1 = CString::new(no_pin.to_string()).unwrap();
        assert!(saturn_client_create(c1.as_ptr(), SaturnCallbacks::default()).is_null());

        let with_webpki = serde_json::json!({
            "server": {
                "addresses": ["127.0.0.1:4433"],
                "sni": "localhost",
                "pin_sha256": "",
                "use_webpki": true,
                "device_key": priv_hex
            }
        });
        let c2 = CString::new(with_webpki.to_string()).unwrap();
        let h = saturn_client_create(c2.as_ptr(), SaturnCallbacks::default());
        assert!(!h.is_null());
        saturn_client_destroy(h);
    }

    struct CallbackTestCtx {
        handle: AtomicI32,
        handle_ptr: Mutex<*mut SaturnHandle>,
        stats_calls: AtomicUsize,
        log_calls: AtomicUsize,
        failed_in_worker: AtomicBool,
        state_tx: Mutex<std::sync::mpsc::Sender<i32>>,
    }

    extern "C" fn on_state_cb(ctx: *mut c_void, state: i32, _detail: *const c_char) {
        let tc = unsafe { &*(ctx as *const CallbackTestCtx) };
        tc.handle.store(state, Ordering::Relaxed);
        let h = *tc.handle_ptr.lock().unwrap();
        if !h.is_null() {
            let mut st = SaturnStats::default();
            if saturn_client_get_stats(h, &mut st) == 0 {
                tc.stats_calls.fetch_add(1, Ordering::Relaxed);
            }
            if state == SATURN_STATE_FAILED {
                if tokio::runtime::Handle::try_current().is_ok() {
                    tc.failed_in_worker.store(true, Ordering::Relaxed);
                }
                saturn_client_stop(h);
            }
        }
        let _ = tc.state_tx.lock().unwrap().send(state);
    }

    extern "C" fn on_log_cb(ctx: *mut c_void, _level: i32, _msg: *const c_char) {
        let tc = unsafe { &*(ctx as *const CallbackTestCtx) };
        tc.log_calls.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn ffi_callbacks_are_safe_for_get_stats_stop_and_on_log() {
        let key = generate_signing_key();
        let priv_hex = encode_hex_32(&key.to_bytes());
        let cfg = serde_json::json!({
            "server": {
                "addresses": ["127.0.0.1:1"],
                "sni": "localhost",
                "transport": "tcp",
                "use_webpki": true,
                "device_key": priv_hex
            }
        });
        let (state_tx, state_rx) = std::sync::mpsc::channel();
        let ctx_box = Box::new(CallbackTestCtx {
            handle: AtomicI32::new(-1),
            handle_ptr: Mutex::new(std::ptr::null_mut()),
            stats_calls: AtomicUsize::new(0),
            log_calls: AtomicUsize::new(0),
            failed_in_worker: AtomicBool::new(false),
            state_tx: Mutex::new(state_tx),
        });
        let ctx_ptr = Box::into_raw(ctx_box);
        let cbs = SaturnCallbacks {
            ctx: ctx_ptr as *mut c_void,
            on_state: Some(on_state_cb),
            on_log: Some(on_log_cb),
            protect_socket: None,
            on_packet_out: None,
        };
        let c_cfg = CString::new(cfg.to_string()).unwrap();
        let h = saturn_client_create(c_cfg.as_ptr(), cbs);
        assert!(!h.is_null());
        *unsafe { &*ctx_ptr }.handle_ptr.lock().unwrap() = h;

        // Start packet IO against closed port -> emits FAILED on Tokio worker thread,
        // callback calls get_stats + stop without panicking!
        assert_eq!(saturn_client_start_packet_io(h), 0);
        // Double start must fail cleanly without leaking.
        assert_eq!(saturn_client_start_packet_io(h), -1);

        // Emit a log event and verify on_log fires.
        events::emit_log("info", "ffi log check");
        assert!(unsafe { &*ctx_ptr }.log_calls.load(Ordering::Relaxed) >= 1);

        // Wait deterministically for SATURN_STATE_FAILED from the Tokio worker callback.
        let mut saw_failed = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) {
            match state_rx.recv_timeout(rem) {
                Ok(SATURN_STATE_FAILED) => {
                    saw_failed = true;
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        assert!(saw_failed, "expected SATURN_STATE_FAILED callback");
        assert!(unsafe { &*ctx_ptr }
            .failed_in_worker
            .load(Ordering::Relaxed));
        assert!(unsafe { &*ctx_ptr }.stats_calls.load(Ordering::Relaxed) >= 1);

        saturn_client_destroy(h);
        unsafe { drop(Box::from_raw(ctx_ptr)) };
    }
}
