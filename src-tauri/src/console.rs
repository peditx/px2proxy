//! Isolated console core.
//!
//! The console feature deliberately does not run inside the main tunnel
//! engine. When (and only when) the user enables it, the desktop process
//! spawns this same executable with `--px2-console-core`; that child owns
//! its own LAN HTTP-proxy and DNS listeners and dials only the selected
//! node's already-created local SOCKS5 endpoint. Disabling it kills only
//! that child. It never changes routes, WinDivert rules, TUN state, core
//! configs, or the main connection.
//!
//! HTTP proxying is TCP-only and DNS is name resolution only: neither can
//! carry console gameplay UDP. The UI says this explicitly.

use crate::logs;
use crate::models::LogLevel;
use crate::remote::candidate_hosts;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::Manager;

pub const CHILD_FLAG: &str = "--px2-console-core";
const MAX_HTTP_CLIENTS: usize = 128;
const MAX_DNS_CLIENTS: usize = 128;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleStatus {
    pub enabled: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub http_port: u16,
    pub dns_port: u16,
    pub dns_running: bool,
    pub hosts: Vec<String>,
    pub selected_node_id: String,
    pub selected_node_name: String,
    pub socks_port: Option<u16>,
    pub upstream_ready: bool,
    pub error: Option<String>,
    pub firewall: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Desired {
    http_port: u16,
    dns_port: u16,
    socks_port: u16,
    node_id: String,
    node_name: String,
    resolver: String,
}

struct Runtime {
    child: Child,
    desired: Desired,
    status_file: PathBuf,
    firewall: Option<String>,
}

static RUNTIME: Mutex<Option<Runtime>> = Mutex::new(None);
/// Serializes sync() so two concurrent reconciles cannot both spawn
/// a child and orphan one outside RUNTIME.
static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Bumped by stop(): a sync that was spawning while stop() ran must
/// kill its child instead of registering it after the stop.
static SYNC_EPOCH: AtomicU64 = AtomicU64::new(0);
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChildStatus {
    http_running: bool,
    dns_udp_running: bool,
    dns_tcp_running: bool,
    error: Option<String>,
}

fn set_error(error: Option<String>) {
    if let Ok(mut slot) = LAST_ERROR.lock() {
        *slot = error;
    }
}

fn last_error() -> Option<String> {
    LAST_ERROR.lock().ok().and_then(|slot| slot.clone())
}

fn resolver_from_direct_dns(value: &str) -> String {
    let value = value.trim();
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return addr.to_string();
    }
    if value.parse::<IpAddr>().is_ok() {
        return format!("{value}:53");
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if host.parse::<IpAddr>().is_ok() && port.parse::<u16>().is_ok_and(|p| p > 0) {
            return value.to_string();
        }
    }
    "1.1.1.1:53".into()
}

async fn desired(app: &tauri::AppHandle) -> Option<Desired> {
    let state = app.state::<AppState>();
    let (settings, nodes, active_id, mut ports) = {
        let store = state.store.read().await;
        (
            store.settings.clone(),
            store.nodes.clone(),
            store.active_node_id.clone(),
            store.node_socks_ports.clone(),
        )
    };
    if !settings.console_enabled {
        return None;
    }
    let selected_id = if settings.console_node_id.trim().is_empty() {
        active_id
    } else {
        settings.console_node_id.trim().to_string()
    };
    let node = nodes.iter().find(|node| node.id == selected_id)?;
    // The persisted assignment is stable. If an imported/reset store has
    // not allocated it yet, derive the same first slot the store repair
    // would use; the next main connect repairs/persists assignments.
    let socks_port = ports
        .remove(&node.id)
        .unwrap_or_else(|| settings.local_port.saturating_add(200));
    Some(Desired {
        http_port: settings.console_port,
        dns_port: settings.console_dns_port,
        socks_port,
        node_id: node.id.clone(),
        node_name: node.name.clone(),
        resolver: resolver_from_direct_dns(&settings.direct_dns),
    })
}

fn stop_runtime() -> bool {
    let runtime = RUNTIME.lock().ok().and_then(|mut slot| slot.take());
    if let Some(mut runtime) = runtime {
        let _ = runtime.child.kill();
        let _ = runtime.child.wait();
        true
    } else {
        false
    }
}

pub fn stop() {
    SYNC_EPOCH.fetch_add(1, Ordering::SeqCst);
    if stop_runtime() {
        logs::record(LogLevel::Info, "console", "isolated console core stopped");
    }
}

/// Reconcile the child process with persisted settings. This is the only
/// entry point that can spawn it, and it returns immediately while the
/// feature is off.
pub async fn sync(app: tauri::AppHandle) {
    let _guard = SYNC_LOCK.lock().await;
    let epoch = SYNC_EPOCH.load(Ordering::SeqCst);
    let Some(want) = desired(&app).await else {
        let was_running = stop_runtime();
        set_error(None);
        if was_running {
            cleanup_firewall_rules(None).await;
            logs::record(LogLevel::Info, "console", "isolated console core stopped");
        }
        return;
    };

    let already = {
        let mut slot = match RUNTIME.lock() {
            Ok(slot) => slot,
            Err(_) => return,
        };
        if let Some(runtime) = slot.as_mut() {
            match runtime.child.try_wait() {
                Ok(None) if runtime.desired == want => true,
                Ok(None) => false,
                Ok(Some(status)) => {
                    set_error(Some(format!("console core exited with {status}")));
                    *slot = None;
                    false
                }
                Err(error) => {
                    set_error(Some(format!("console core status failed: {error}")));
                    *slot = None;
                    false
                }
            }
        } else {
            false
        }
    };
    if already {
        return;
    }

    stop_runtime();
    let state = app.state::<AppState>();
    let data_dir = state.data_dir.clone();
    let status_file = data_dir.join("console-core-status.json");
    let log_file = data_dir.join("console-core.log");
    let _ = std::fs::remove_file(&status_file);

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            set_error(Some(format!("cannot locate px2proxy executable: {error}")));
            return;
        }
    };
    let stdout = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_file)
        .ok();
    let stderr = stdout.as_ref().and_then(|file| file.try_clone().ok());
    let mut command = Command::new(exe);
    command
        .arg(CHILD_FLAG)
        .arg("--http-port")
        .arg(want.http_port.to_string())
        .arg("--dns-port")
        .arg(want.dns_port.to_string())
        .arg("--socks-port")
        .arg(want.socks_port.to_string())
        .arg("--resolver")
        .arg(&want.resolver)
        .arg("--status-file")
        .arg(&status_file)
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(stdout.map(Stdio::from).unwrap_or_else(Stdio::null))
        .stderr(stderr.map(Stdio::from).unwrap_or_else(Stdio::null));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    match command.spawn() {
        Ok(mut child) => {
            // Give bind failures a chance to surface without blocking the
            // settings command for long.
            tokio::time::sleep(Duration::from_millis(180)).await;
            match child.try_wait() {
                Ok(Some(status)) => {
                    let detail = std::fs::read_to_string(&log_file)
                        .ok()
                        .and_then(|text| text.lines().last().map(str::to_string))
                        .unwrap_or_default();
                    set_error(Some(format!(
                        "console core exited with {status}{}",
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(": {detail}")
                        }
                    )));
                }
                Ok(None) => {
                    if SYNC_EPOCH.load(Ordering::SeqCst) != epoch {
                        // stop() ran while spawning: do not register
                        // (and orphan) this child after the stop.
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                    let firewall = ensure_firewall_rules(want.http_port, want.dns_port).await;
                    if SYNC_EPOCH.load(Ordering::SeqCst) != epoch {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                    if let Ok(mut slot) = RUNTIME.lock() {
                        *slot = Some(Runtime {
                            child,
                            desired: want.clone(),
                            status_file,
                            firewall,
                        });
                    }
                    set_error(None);
                    logs::record(
                        LogLevel::Info,
                        "console",
                        format!(
                            "isolated console core started for {} via SOCKS 127.0.0.1:{} (HTTP {}, DNS {})",
                            want.node_name, want.socks_port, want.http_port, want.dns_port
                        ),
                    );
                }
                Err(error) => set_error(Some(format!("console core status failed: {error}"))),
            }
        }
        Err(error) => set_error(Some(format!("cannot start console core: {error}"))),
    }
}

#[tauri::command]
pub async fn get_console_status(app: tauri::AppHandle) -> ConsoleStatus {
    sync(app.clone()).await;
    status(&app).await
}

pub async fn status(app: &tauri::AppHandle) -> ConsoleStatus {
    let state = app.state::<AppState>();
    let (settings, nodes, active_id, ports) = {
        let store = state.store.read().await;
        (
            store.settings.clone(),
            store.nodes.clone(),
            store.active_node_id.clone(),
            store.node_socks_ports.clone(),
        )
    };
    let selected_id = if settings.console_node_id.trim().is_empty() {
        active_id
    } else {
        settings.console_node_id.trim().to_string()
    };
    let selected = nodes.iter().find(|node| node.id == selected_id);
    let socks_port = selected.and_then(|node| ports.get(&node.id).copied());
    let upstream_ready = match (selected, socks_port) {
        (Some(node), Some(port)) => state
            .tunnel
            .lock()
            .await
            .as_ref()
            .is_some_and(|tunnel| tunnel.node_socks.get(&node.id) == Some(&port)),
        _ => false,
    };

    let (running, pid, dns_running, firewall, child_error) = {
        let mut slot = RUNTIME
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(runtime) = slot.as_mut() {
            match runtime.child.try_wait() {
                Ok(None) => {
                    let child_status = read_child_status(&runtime.status_file);
                    (
                        child_status.http_running,
                        Some(runtime.child.id()),
                        child_status.dns_udp_running && child_status.dns_tcp_running,
                        runtime.firewall.clone(),
                        child_status.error,
                    )
                }
                Ok(Some(status)) => {
                    let error = format!("console core exited with {status}");
                    *slot = None;
                    (false, None, false, None, Some(error))
                }
                Err(error) => (false, None, false, None, Some(error.to_string())),
            }
        } else {
            (false, None, false, None, None)
        }
    };

    let mut error = child_error.or_else(last_error);
    if settings.console_enabled && selected.is_none() {
        error = Some("Select a config for the console core first.".into());
    } else if settings.console_enabled && running && !upstream_ready {
        error = Some(
            "Console core is running, but the selected config SOCKS is not up yet. Connect px2proxy with that config active/assigned."
                .into(),
        );
    }

    ConsoleStatus {
        enabled: settings.console_enabled,
        running,
        pid,
        http_port: settings.console_port,
        dns_port: settings.console_dns_port,
        dns_running,
        hosts: candidate_hosts(),
        selected_node_id: selected_id,
        selected_node_name: selected.map(|node| node.name.clone()).unwrap_or_default(),
        socks_port,
        upstream_ready,
        error,
        firewall,
    }
}

fn read_child_status(path: &Path) -> ChildStatus {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

async fn cleanup_firewall_rules(keep: Option<(u16, u16)>) {
    #[cfg(windows)]
    {
        let _ = tokio::task::spawn_blocking(move || {
            let run = |args: &[String]| crate::proc::std_command("netsh").args(args).output();
            if let Ok(out) = run(&[
                "advfirewall".into(),
                "firewall".into(),
                "show".into(),
                "rule".into(),
                "name=all".into(),
            ]) {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut names = Vec::new();
                for line in text.lines() {
                    if let Some((_, value)) = line.split_once(':') {
                        let value = value.trim();
                        if value.starts_with("px2proxy-console-")
                            && !names.iter().any(|name| name == value)
                        {
                            names.push(value.to_string());
                        }
                    }
                }
                for name in names {
                    let keep_name = keep.is_some_and(|(http, dns)| {
                        name == format!("px2proxy-console-http-{http}")
                            || name == format!("px2proxy-console-dns-{dns}")
                    });
                    if !keep_name {
                        let _ = run(&[
                            "advfirewall".into(),
                            "firewall".into(),
                            "delete".into(),
                            "rule".into(),
                            format!("name={name}"),
                        ]);
                    }
                }
            }
        })
        .await;
    }
    #[cfg(not(windows))]
    let _ = keep;
}

async fn ensure_firewall_rules(http_port: u16, dns_port: u16) -> Option<String> {
    cleanup_firewall_rules(Some((http_port, dns_port))).await;
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()
            .map(|path| path.to_string_lossy().to_string())
            .unwrap_or_default();
        let result = tokio::task::spawn_blocking(move || {
            let run = |args: &[String]| crate::proc::std_command("netsh").args(args).output();
            let rules = [
                (
                    format!("px2proxy-console-http-{http_port}"),
                    "TCP",
                    http_port,
                ),
                (format!("px2proxy-console-dns-{dns_port}"), "UDP", dns_port),
                (format!("px2proxy-console-dns-{dns_port}"), "TCP", dns_port),
            ];
            let mut failures = Vec::new();
            for (name, protocol, port) in rules {
                let out = run(&[
                    "advfirewall".into(),
                    "firewall".into(),
                    "add".into(),
                    "rule".into(),
                    format!("name={name}"),
                    "dir=in".into(),
                    "action=allow".into(),
                    format!("protocol={protocol}"),
                    format!("localport={port}"),
                    "profile=any".into(),
                    "remoteip=localsubnet".into(),
                    format!("program={exe}"),
                    "enable=yes".into(),
                ]);
                match out {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        failures.push(String::from_utf8_lossy(&out.stdout).trim().to_string())
                    }
                    Err(error) => failures.push(error.to_string()),
                }
            }
            failures
        })
        .await;
        match result {
            Ok(failures) if failures.is_empty() => Some(format!(
                "Windows Firewall: allow console HTTP TCP {http_port} and DNS UDP/TCP {dns_port} from local subnet"
            )),
            Ok(failures) => Some(format!(
                "Windows Firewall console rule failed: {}",
                failures.join("; ")
            )),
            Err(error) => Some(format!("Windows Firewall console rule failed: {error}")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (http_port, dns_port);
        None
    }
}

// ---------------------------------------------------------------------------
// Child process
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChildConfig {
    http_port: u16,
    dns_port: u16,
    socks_port: u16,
    resolver: String,
    status_file: Option<PathBuf>,
    parent_pid: Option<u32>,
}

fn parse_child_args(args: &[String]) -> Result<ChildConfig, String> {
    let mut values = HashMap::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == CHILD_FLAG {
            continue;
        }
        if let Some(key) = arg.strip_prefix("--") {
            let value = iter
                .next()
                .ok_or_else(|| format!("missing value for --{key}"))?;
            values.insert(key.to_string(), value.clone());
        }
    }
    let port = |key: &str| -> Result<u16, String> {
        values
            .get(key)
            .ok_or_else(|| format!("missing --{key}"))?
            .parse::<u16>()
            .map_err(|_| format!("invalid --{key}"))
            .and_then(|port| {
                if port == 0 {
                    Err(format!("invalid --{key}"))
                } else {
                    Ok(port)
                }
            })
    };
    Ok(ChildConfig {
        http_port: port("http-port")?,
        dns_port: port("dns-port")?,
        socks_port: port("socks-port")?,
        resolver: values
            .get("resolver")
            .cloned()
            .unwrap_or_else(|| "1.1.1.1:53".into()),
        status_file: values.get("status-file").map(PathBuf::from),
        parent_pid: values
            .get("parent-pid")
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|pid| *pid > 0),
    })
}

/// Returns Some(exit code) when this process was launched as the isolated
/// console child; None for the normal desktop app.
pub fn run_child_if_requested() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.iter().any(|arg| arg == CHILD_FLAG) {
        return None;
    }
    let config = match parse_child_args(&args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("px2proxy console core: {error}");
            return Some(2);
        }
    };
    Some(run_child(config))
}

fn write_child_status(
    path: Option<&Path>,
    http: bool,
    dns_udp: bool,
    dns_tcp: bool,
    error: Option<String>,
) {
    let Some(path) = path else { return };
    let body = serde_json::json!({
        "httpRunning": http,
        "dnsUdpRunning": dns_udp,
        "dnsTcpRunning": dns_tcp,
        "error": error,
    })
    .to_string();
    let _ = std::fs::write(path, body);
}

fn parent_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: OpenProcess returns null on failure; a non-null handle
        // is closed exactly once here.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                false
            } else {
                CloseHandle(handle);
                true
            }
        }
    }
    #[cfg(not(windows))]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
}

fn run_child(config: ChildConfig) -> i32 {
    if let Some(parent_pid) = config.parent_pid {
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            if !parent_alive(parent_pid) {
                // Never orphan the LAN listeners if the desktop app
                // crashes or an elevated instance takes over.
                std::process::exit(0);
            }
        });
    }
    let http = match TcpListener::bind(("0.0.0.0", config.http_port)) {
        Ok(listener) => listener,
        Err(error) => {
            let message = format!("bind console HTTP {}: {error}", config.http_port);
            eprintln!("px2proxy console core: {message}");
            write_child_status(
                config.status_file.as_deref(),
                false,
                false,
                false,
                Some(message),
            );
            return 1;
        }
    };

    let dns_udp = UdpSocket::bind(("0.0.0.0", config.dns_port));
    let dns_tcp = TcpListener::bind(("0.0.0.0", config.dns_port));
    let dns_error = match (&dns_udp, &dns_tcp) {
        (Ok(_), Ok(_)) => None,
        (Err(error), _) => Some(format!(
            "DNS UDP {} unavailable ({error}); HTTP proxy still runs. Port 53 may need admin rights or be used by another service.",
            config.dns_port
        )),
        (_, Err(error)) => Some(format!(
            "DNS TCP {} unavailable ({error}); HTTP proxy still runs.",
            config.dns_port
        )),
    };
    write_child_status(
        config.status_file.as_deref(),
        true,
        dns_udp.is_ok(),
        dns_tcp.is_ok(),
        dns_error.clone(),
    );
    if let Some(error) = dns_error {
        eprintln!("px2proxy console core: {error}");
    }
    println!(
        "px2proxy console core: HTTP {} DNS {} via SOCKS 127.0.0.1:{}",
        config.http_port, config.dns_port, config.socks_port
    );

    if let Ok(socket) = dns_udp {
        let cfg = config.clone();
        std::thread::spawn(move || serve_dns_udp(socket, cfg));
    }
    if let Ok(listener) = dns_tcp {
        let cfg = config.clone();
        std::thread::spawn(move || serve_dns_tcp(listener, cfg));
    }
    serve_http(http, config);
    0
}

struct ClientGate {
    active: AtomicUsize,
    max: usize,
}

impl ClientGate {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            active: AtomicUsize::new(0),
            max,
        })
    }
    fn enter(self: &Arc<Self>) -> Option<GatePermit> {
        let current = self.active.fetch_add(1, Ordering::SeqCst);
        if current >= self.max {
            self.active.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(GatePermit(self.clone()))
        }
    }
}

struct GatePermit(Arc<ClientGate>);
impl Drop for GatePermit {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_http(listener: TcpListener, config: ChildConfig) {
    let gate = ClientGate::new(MAX_HTTP_CLIENTS);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let Some(permit) = gate.enter() else {
            let mut stream = stream;
            let _ =
                stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n");
            continue;
        };
        let cfg = config.clone();
        std::thread::spawn(move || {
            let _permit = permit;
            let _ = handle_http_client(stream, &cfg);
        });
    }
}

fn read_http_head(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            return Ok(head);
        }
        if head.len() > 65_536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP request head too large",
            ));
        }
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
}

fn split_host_port(value: &str) -> Result<(String, Option<u16>), String> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "bad IPv6 literal".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(port.parse().map_err(|_| "bad port".to_string())?),
            None if tail.is_empty() => None,
            _ => return Err("bad host:port".into()),
        };
        return Ok((host.to_string(), port));
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => Ok((
            host.to_string(),
            Some(port.parse().map_err(|_| "bad port".to_string())?),
        )),
        _ if !value.is_empty() => Ok((value.to_string(), None)),
        _ => Err("empty target".into()),
    }
}

fn handle_http_client(mut stream: TcpStream, config: &ChildConfig) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let head = match read_http_head(&mut stream) {
        Ok(head) => head,
        Err(error) => {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
            return Err(error);
        }
    };
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut parts = text.lines().next().unwrap_or_default().split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let target = parts.next().unwrap_or_default().to_string();

    // Closure so `?` on the upstream dial lands in `result` and can be
    // answered with 502, instead of exiting and closing silently
    // (PS5/Xbox showed a generic network error when the tunnel was down).
    let mut responded = false;
    let result = (|| -> std::io::Result<()> {
        if method == "CONNECT" {
            let (host, port) = split_host_port(&target).map_err(invalid_data)?;
            check_console_target(&host)?;
            let mut upstream = socks5_dial(config.socks_port, &host, port.unwrap_or(443))?;
            stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            responded = true;
            relay(&mut stream, &mut upstream)
        } else if matches!(
            method.as_str(),
            "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
        ) {
            let rest = target.strip_prefix("http://").ok_or_else(|| {
                invalid_data("plain HTTP proxy expects an http:// absolute URI".into())
            })?;
            let (origin, path) = match rest.split_once('/') {
                Some((origin, path)) => (origin, format!("/{path}")),
                None => (rest, "/".into()),
            };
            let (host, port) = split_host_port(origin).map_err(invalid_data)?;
            check_console_target(&host)?;
            let mut upstream = socks5_dial(config.socks_port, &host, port.unwrap_or(80))?;
            let mut rewritten = format!("{method} {path} HTTP/1.1\r\n");
            for line in text.lines().skip(1) {
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
                    continue;
                }
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
            rewritten.push_str("\r\n");
            upstream.write_all(rewritten.as_bytes())?;
            responded = true;
            relay(&mut stream, &mut upstream)
        } else {
            stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")?;
            responded = true;
            Ok(())
        }
    })();

    if let Err(error) = result {
        if !responded {
            let (code, label) = match error.kind() {
                std::io::ErrorKind::PermissionDenied => (403, "Forbidden"),
                std::io::ErrorKind::InvalidData => (400, "Bad Request"),
                _ => (502, "Bad Gateway"),
            };
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {code} {label}\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nconsole core upstream failed: {error}\n"
                )
                .as_bytes(),
            );
        }
        return Err(error);
    }
    Ok(())
}

/// LAN console clients are unauthenticated: they must not use the PC
/// as a jump host into loopback/private/link-local targets. Public
/// hostnames still resolve at the SOCKS exit; IP literals and local
/// names are refused here with 403.
fn check_console_target(host: &str) -> std::io::Result<()> {
    let host_l = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let local_name = host_l == "localhost"
        || [".localhost", ".local", ".lan", ".home", ".internal", ".intranet"]
            .iter()
            .any(|suffix| host_l.ends_with(suffix));
    let private_ip = host.parse::<IpAddr>().is_ok_and(|ip| match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_private() || v4.is_loopback() || v4.is_link_local()
                })
        }
    });
    if local_name || private_ip {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "console proxy refuses private/loopback targets",
        ));
    }
    Ok(())
}

fn invalid_data(message: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn relay(client: &mut TcpStream, upstream: &mut TcpStream) -> std::io::Result<()> {
    client.set_read_timeout(None)?;
    client.set_write_timeout(None)?;
    upstream.set_read_timeout(None)?;
    upstream.set_write_timeout(None)?;
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let upload = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(upstream, client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = upload.join();
    Ok(())
}

fn socks5_dial(socks_port: u16, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [0x05, 0x00] {
        return Err(invalid_data(
            "selected config SOCKS rejected no-auth".into(),
        ));
    }
    let mut request = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(ip) => {
                request.push(0x01);
                request.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                request.push(0x04);
                request.extend_from_slice(&ip.octets());
            }
        }
    } else {
        if host.len() > 255 {
            return Err(invalid_data("target hostname too long".into()));
        }
        request.push(0x03);
        request.push(host.len() as u8);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply)?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(invalid_data(format!(
            "selected config SOCKS connect failed with code {}",
            reply[1]
        )));
    }
    match reply[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest)?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest)?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest)?;
        }
        other => {
            return Err(invalid_data(format!(
                "bad SOCKS reply address type {other}"
            )))
        }
    }
    Ok(stream)
}

fn dns_forward(config: &ChildConfig, query: &[u8]) -> std::io::Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return Err(invalid_data("DNS query too large".into()));
    }
    let (host, port) = split_host_port(&config.resolver).map_err(invalid_data)?;
    let mut upstream = socks5_dial(config.socks_port, &host, port.unwrap_or(53))?;
    upstream.write_all(&(query.len() as u16).to_be_bytes())?;
    upstream.write_all(query)?;
    let mut len = [0u8; 2];
    upstream.read_exact(&mut len)?;
    let mut response = vec![0u8; u16::from_be_bytes(len) as usize];
    upstream.read_exact(&mut response)?;
    Ok(response)
}

fn serve_dns_udp(socket: UdpSocket, config: ChildConfig) {
    let socket = Arc::new(socket);
    let gate = ClientGate::new(MAX_DNS_CLIENTS);
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let Some(permit) = gate.enter() else { continue };
        let query = buf[..len].to_vec();
        let socket = socket.clone();
        let cfg = config.clone();
        std::thread::spawn(move || {
            let _permit = permit;
            if let Ok(response) = dns_forward(&cfg, &query) {
                let _ = socket.send_to(&response, peer);
            }
        });
    }
}

fn serve_dns_tcp(listener: TcpListener, config: ChildConfig) {
    let gate = ClientGate::new(MAX_DNS_CLIENTS);
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let Some(permit) = gate.enter() else { continue };
        let cfg = config.clone();
        std::thread::spawn(move || {
            let _permit = permit;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
            loop {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).is_err() {
                    break;
                }
                let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                if stream.read_exact(&mut query).is_err() {
                    break;
                }
                let Ok(response) = dns_forward(&cfg, &query) else {
                    break;
                };
                if stream
                    .write_all(&(response.len() as u16).to_be_bytes())
                    .is_err()
                    || stream.write_all(&response).is_err()
                {
                    break;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_args_are_explicit_and_validated() {
        let args = [
            CHILD_FLAG,
            "--http-port",
            "9292",
            "--dns-port",
            "53",
            "--socks-port",
            "2280",
            "--resolver",
            "1.1.1.1:53",
        ]
        .map(str::to_string);
        let config = parse_child_args(&args).unwrap();
        assert_eq!(config.http_port, 9292);
        assert_eq!(config.dns_port, 53);
        assert_eq!(config.socks_port, 2280);
        assert!(parse_child_args(&[CHILD_FLAG.to_string()]).is_err());
    }

    #[test]
    fn resolver_falls_back_to_cloudflare() {
        assert_eq!(resolver_from_direct_dns("8.8.8.8"), "8.8.8.8:53");
        assert_eq!(resolver_from_direct_dns("8.8.8.8:5353"), "8.8.8.8:5353");
        assert_eq!(resolver_from_direct_dns("not a resolver"), "1.1.1.1:53");
    }

    #[test]
    fn target_parser_handles_ipv6() {
        assert_eq!(
            split_host_port("[::1]:443").unwrap(),
            ("::1".into(), Some(443))
        );
        assert_eq!(
            split_host_port("example.com").unwrap(),
            ("example.com".into(), None)
        );
    }

    /// Fake selected-config SOCKS that records the requested target and
    /// then acts as an echo server. Proves the console HTTP listener
    /// really dials through SOCKS instead of directly.
    fn fake_socks_echo() -> (u16, Arc<Mutex<Vec<(String, u16)>>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_thread = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let seen = seen_thread.clone();
                std::thread::spawn(move || {
                    let mut greeting = [0u8; 3];
                    stream.read_exact(&mut greeting).unwrap();
                    stream.write_all(&[0x05, 0x00]).unwrap();
                    let mut head = [0u8; 4];
                    stream.read_exact(&mut head).unwrap();
                    let host = match head[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            stream.read_exact(&mut ip).unwrap();
                            Ipv4Addr::from(ip).to_string()
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            stream.read_exact(&mut len).unwrap();
                            let mut name = vec![0u8; len[0] as usize];
                            stream.read_exact(&mut name).unwrap();
                            String::from_utf8(name).unwrap()
                        }
                        _ => panic!("unexpected atyp"),
                    };
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut port).unwrap();
                    seen.lock().unwrap().push((host, u16::from_be_bytes(port)));
                    stream
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .unwrap();
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                // DNS-over-TCP test payload is length-prefixed;
                                // echo it back in the same framing. Plain
                                // payloads are echoed verbatim.
                                if stream.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    #[test]
    fn http_connect_and_dns_go_through_selected_socks() {
        let (socks_port, seen) = fake_socks_echo();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let http_port = listener.local_addr().unwrap().port();
        let config = ChildConfig {
            http_port,
            dns_port: 5353,
            socks_port,
            resolver: "1.1.1.1:53".into(),
            status_file: None,
            parent_pid: None,
        };
        let server_config = config.clone();
        std::thread::spawn(move || serve_http(listener, server_config));

        let mut client = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nping")
            .unwrap();
        let mut response = Vec::new();
        let mut buf = [0u8; 128];
        while !(String::from_utf8_lossy(&response).contains("200 Connection Established")
            && String::from_utf8_lossy(&response).contains("ping"))
        {
            let n = client.read(&mut buf).unwrap();
            assert!(n > 0, "connection closed before full response");
            response.extend_from_slice(&buf[..n]);
        }
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.contains("200 Connection Established"),
            "{response}"
        );
        assert!(response.contains("ping"), "{response}");

        let dns = dns_forward(&config, &[0x12, 0x34, 0x01, 0x00]).unwrap();
        assert_eq!(dns, vec![0x12, 0x34, 0x01, 0x00]);
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![("example.com".into(), 443), ("1.1.1.1".into(), 53),]
        );
    }

    #[test]
    fn console_targets_block_private_and_loopback() {
        for host in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.1.1", "100.64.0.1", "::1", "fe80::1", "fd00::1", "localhost", "router.local", "nas.lan"] {
            assert_eq!(check_console_target(host).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied, "{host}");
        }
        for host in ["example.com", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(check_console_target(host).is_ok(), "{host}");
        }
    }

    #[test]
    fn tunnel_down_connect_gets_502_not_silent_close() {
        // No SOCKS listener on this port: dial fails before any response.
        let dead = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let http_port = listener.local_addr().unwrap().port();
        let config = ChildConfig {
            http_port,
            dns_port: 5353,
            socks_port: dead_port,
            resolver: "1.1.1.1:53".into(),
            status_file: None,
            parent_pid: None,
        };
        std::thread::spawn(move || serve_http(listener, config));
        let mut client = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.contains("502 Bad Gateway"), "{response}");
    }
}
