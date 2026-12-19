//! In-memory log buffer + broadcast, with a `log` crate adapter.
use crate::models::{now_time, LogEntry, LogLevel};
use std::sync::OnceLock;
use tokio::sync::broadcast;

static LOG_TX: OnceLock<broadcast::Sender<LogEntry>> = OnceLock::new();
static BUFFER: OnceLock<std::sync::Mutex<Vec<LogEntry>>> = OnceLock::new();

const MAX_LOGS: usize = 500;

pub fn init(tx: broadcast::Sender<LogEntry>) {
    let _ = LOG_TX.set(tx);
    let _ = BUFFER.set(std::sync::Mutex::new(Vec::new()));
}

fn buffer() -> &'static std::sync::Mutex<Vec<LogEntry>> {
    BUFFER.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Record a log entry (buffer + broadcast to the UI).
pub fn record(level: LogLevel, module: &str, message: impl Into<String>) {
    let entry = LogEntry {
        id: format!("log-{}-{}", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0), uuid::Uuid::new_v4()),
        timestamp: now_time(),
        level,
        module: module.to_string(),
        message: message.into(),
    };
    if let Ok(mut buf) = buffer().lock() {
        if buf.len() >= MAX_LOGS {
            buf.remove(0);
        }
        buf.push(entry.clone());
    }
    if let Some(tx) = LOG_TX.get() {
        let _ = tx.send(entry);
    }
}

pub fn snapshot() -> Vec<LogEntry> {
    buffer()
        .lock()
        .map(|b| b.clone())
        .unwrap_or_default()
}

pub fn clear() {
    if let Ok(mut buf) = buffer().lock() {
        buf.clear();
    }
}

/// Bridge the `log` facade into `record`.
struct LogFacade;

impl log::Log for LogFacade {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        let level = match record.level() {
            log::Level::Error => LogLevel::Error,
            log::Level::Warn => LogLevel::Warn,
            log::Level::Info => LogLevel::Info,
            _ => LogLevel::Debug,
        };
        let module = record
            .module_path()
            .and_then(|m| m.split("::").nth(1))
            .unwrap_or("app");
        crate::logs::record(level, module, record.args().to_string());    }
    fn flush(&self) {}
}

pub fn install_logger() {
    static LOGGER: LogFacade = LogFacade;
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Debug);
    }
}