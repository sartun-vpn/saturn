//! Structured event emitter (`json` or `text`) for desktop/mobile supervisors.

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::Serialize;

static JSON_MODE: AtomicBool = AtomicBool::new(false);
static NEXT_LOG_LISTENER_ID: AtomicUsize = AtomicUsize::new(1);

pub type LogListener = Arc<dyn Fn(&str, &str) + Send + Sync>;

static LOG_LISTENERS: OnceLock<Mutex<HashMap<usize, LogListener>>> = OnceLock::new();

fn listeners_map() -> &'static Mutex<HashMap<usize, LogListener>> {
    LOG_LISTENERS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn register_log_listener(listener: LogListener) -> usize {
    let id = NEXT_LOG_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
    listeners_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, listener);
    id
}

pub fn unregister_log_listener(id: usize) {
    listeners_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
}

pub fn set_json_mode(enabled: bool) {
    JSON_MODE.store(enabled, Ordering::Relaxed);
}

pub fn is_json_mode() -> bool {
    JSON_MODE.load(Ordering::Relaxed)
}

fn write_stdout_line(line: &str) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = writeln!(lock, "{line}");
    let _ = lock.flush();
}

fn write_stderr_line(line: &str) {
    let stderr = std::io::stderr();
    let mut lock = stderr.lock();
    let _ = writeln!(lock, "{line}");
    let _ = lock.flush();
}

#[derive(Serialize)]
struct StateEvent<'a> {
    event: &'static str,
    state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

#[derive(Serialize)]
struct ListenerEvent<'a> {
    event: &'static str,
    kind: &'a str,
    addr: &'a str,
}

#[derive(Serialize)]
struct StatsEvent<'a> {
    event: &'static str,
    bytes_up: u64,
    bytes_down: u64,
    active_streams: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<&'a str>,
}

#[derive(Serialize)]
struct AuthErrorEvent<'a> {
    event: &'static str,
    reason: &'a str,
    detail: &'a str,
}

#[derive(Serialize)]
struct LogEvent<'a> {
    event: &'static str,
    level: &'a str,
    message: &'a str,
}

pub fn emit_state(state: &str, transport: Option<&str>, detail: Option<&str>) {
    if is_json_mode() {
        let line = serde_json::to_string(&StateEvent {
            event: "state",
            state,
            transport,
            detail,
        })
        .unwrap_or_default();
        write_stdout_line(&line);
    } else {
        match (transport, detail) {
            (Some(t), Some(d)) => write_stdout_line(&format!("state={state} transport={t} ({d})")),
            (Some(t), None) => write_stdout_line(&format!("state={state} transport={t}")),
            (None, Some(d)) => write_stdout_line(&format!("state={state} ({d})")),
            (None, None) => write_stdout_line(&format!("state={state}")),
        }
    }
}

pub fn emit_listener(kind: &str, addr: &str) {
    if is_json_mode() {
        let line = serde_json::to_string(&ListenerEvent {
            event: "listener",
            kind,
            addr,
        })
        .unwrap_or_default();
        write_stdout_line(&line);
    } else {
        write_stdout_line(&format!("saturn-client {kind} listening on {addr}"));
    }
}

pub fn emit_stats(
    bytes_up: u64,
    bytes_down: u64,
    active_streams: u32,
    rtt_ms: Option<u64>,
    transport: Option<&str>,
) {
    if is_json_mode() {
        let line = serde_json::to_string(&StatsEvent {
            event: "stats",
            bytes_up,
            bytes_down,
            active_streams,
            rtt_ms,
            transport,
        })
        .unwrap_or_default();
        write_stdout_line(&line);
    }
}

pub fn emit_auth_error(reason: &str, detail: &str) {
    if is_json_mode() {
        let line = serde_json::to_string(&AuthErrorEvent {
            event: "auth_error",
            reason,
            detail,
        })
        .unwrap_or_default();
        write_stdout_line(&line);
    } else {
        write_stderr_line(&format!("auth_error={reason}: {detail}"));
    }
}

pub fn emit_log(level: &str, message: &str) {
    let listeners: Vec<LogListener> = listeners_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    for listener in listeners {
        listener(level, message);
    }

    if is_json_mode() {
        let line = serde_json::to_string(&LogEvent {
            event: "log",
            level,
            message,
        })
        .unwrap_or_default();
        write_stdout_line(&line);
    } else if level == "error" || level == "warn" {
        write_stderr_line(&format!("[{level}] {message}"));
    } else {
        write_stdout_line(&format!("[{level}] {message}"));
    }
}
