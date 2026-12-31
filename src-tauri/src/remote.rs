//! LAN Remote: the full px2proxy UI served from an embedded server on a
//! user-chosen port, with `/api/<command>` bridged to the exact same
//! backend command functions the desktop webview calls. No second state,
//! no second implementation.
//!
//! HTTPS (optional, default off): a locally generated CA + server certificate
//! (persisted under `<data_dir>/remote-tls/`) make the Remote UI a
//! secure context on the phone — required for PWA install — once the
//! user installs the CA on the device. One port serves both protocols:
//! the first byte decides (TLS ClientHello 0x16 -> rustls, anything
//! else -> plain HTTP). Plain HTTP stays as the bootstrap/fallback
//! path: it serves the CA download at `/px2proxy-ca.crt` (a phone
//! cannot fetch the CA over HTTPS it does not trust yet) and the same
//! UI for devices where the CA is not installed. QR/URLs point at
//! HTTPS whenever it is enabled.
//!
//! Trust model (PeDram's call): the LAN/router is the security boundary,
//! so the token is OPTIONAL. When set, it guards `/api/*` (the data and
//! control surface); the static UI shell carries no data and stays
//! loadable so QR links with `?token=` can bootstrap the session.

use crate::commands;
use crate::logs;
use crate::models::*;
use crate::state::AppState;
use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::Manager;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

mod assets {
    include!(concat!(env!("OUT_DIR"), "/remote_assets.rs"));
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteStatus {
    pub enabled: bool,
    pub running: bool,
    pub port: u16,
    /// Ready-to-open LAN URLs (empty while disabled/stopped).
    pub urls: Vec<String>,
    /// Detected candidate hosts: LAN IPs, then hostname.local, hostname.
    pub hosts: Vec<String>,
    /// Persisted user-chosen fixed address ("" = not chosen yet).
    /// Never changed automatically once set.
    pub chosen_host: String,
    /// Stable URL from the chosen host (first detected host until chosen).
    pub chosen_url: String,
    /// False when the chosen host is no longer detected: warn, keep it.
    pub chosen_available: bool,
    /// HTTPS (locally generated CA) on the same port. `urls` and
    /// `chosen_url` follow this scheme; plain HTTP remains available
    /// on the port as CA bootstrap / fallback either way.
    pub https: bool,
    /// Plain-HTTP CA download URL (`http://<host>:<port>/px2proxy-ca.crt`)
    /// to open on the phone before the HTTPS address will verify.
    /// Empty while HTTPS is off.
    pub ca_url: String,
    pub token_required: bool,
    pub error: Option<String>,
    pub firewall: Option<String>,
    /// Human-readable reachability diagnostics (bind, self-test,
    /// chosen-host ranking, last client seen) for the Remote tab.
    pub diagnostics: Vec<String>,
    /// Last LAN client that reached the server ("" = none yet).
    pub last_client: String,
}

struct Runtime {
    task: Option<tokio::task::JoinHandle<()>>,
    status: RemoteStatus,
    /// SAN fingerprint the running server certificate was issued for
    /// (empty while HTTPS is off / not running). A changed LAN address
    /// or chosen host changes the desired fingerprint, which forces a
    /// listener restart + certificate regeneration on the next sync.
    sans_fingerprint: String,
}

/// Plain-HTTP path that serves the local CA certificate for install on
/// phones. Also answered over HTTPS (harmless; the CA cert is public).
pub const CA_PATH: &str = "/px2proxy-ca.crt";

fn scheme(https: bool) -> &'static str {
    if https {
        "https"
    } else {
        "http"
    }
}

fn remote_url(https: bool, host: &str, port: u16) -> String {
    format!("{}://{host}:{port}/", scheme(https))
}

/// The CA bootstrap is always plain HTTP: the phone does not trust the
/// CA yet, so it cannot fetch it over the HTTPS it is about to enable.
fn ca_download_url(host: &str, port: u16) -> String {
    format!("http://{host}:{port}{CA_PATH}")
}

/// TLS records start with content type 0x16 (handshake); plain HTTP
/// starts with an ASCII method letter. That one byte is the whole
/// dual-protocol demultiplexer on the shared port.
fn is_tls_client_hello(first_byte: u8) -> bool {
    first_byte == 0x16
}

static RUNTIME: Mutex<Option<Runtime>> = Mutex::new(None);

fn blank_status() -> RemoteStatus {
    RemoteStatus {
        enabled: false,
        running: false,
        port: 9191,
        urls: Vec::new(),
        hosts: Vec::new(),
        chosen_host: String::new(),
        chosen_url: String::new(),
        chosen_available: true,
        https: false,
        ca_url: String::new(),
        token_required: false,
        error: None,
        firewall: None,
        diagnostics: Vec::new(),
        last_client: String::new(),
    }
}

static LAST_CLIENT: Mutex<String> = Mutex::new(String::new());

#[tauri::command]
pub fn get_remote_status() -> RemoteStatus {
    status()
}

pub fn status() -> RemoteStatus {
    let mut st = RUNTIME
        .lock()
        .unwrap()
        .as_ref()
        .map(|r| r.status.clone())
        .unwrap_or_else(blank_status);
    // Re-detect candidates on every read (DHCP/interface changes), but the
    // user-chosen address is FIXED: it is only ever reported, with
    // chosen_available=false when it vanished — never silently switched.
    st.hosts = candidate_hosts();
    if st.running {
        st.urls = st
            .hosts
            .iter()
            .map(|h| remote_url(st.https, h, st.port))
            .chain(std::iter::once(remote_url(st.https, "127.0.0.1", st.port)))
            .collect();
    }
    let effective = if !st.chosen_host.is_empty() {
        st.chosen_host.clone()
    } else {
        st.hosts.first().cloned().unwrap_or_default()
    };
    st.chosen_available =
        st.chosen_host.is_empty() || st.hosts.iter().any(|h| h == &st.chosen_host);
    st.chosen_url = if effective.is_empty() {
        String::new()
    } else {
        remote_url(st.https, &effective, st.port)
    };
    st.ca_url = if st.https && !effective.is_empty() {
        ca_download_url(&effective, st.port)
    } else {
        String::new()
    };
    st.last_client = LAST_CLIENT.lock().unwrap().clone();
    if st.running {
        let stored = std::mem::take(&mut st.diagnostics);
        st.diagnostics = stored.into_iter().chain(build_diagnostics(&st)).collect();
    }
    st
}

fn build_diagnostics(st: &RemoteStatus) -> Vec<String> {
    let mut out = vec![format!(
        "listening on 0.0.0.0:{} ({})",
        st.port,
        if st.https { "HTTPS + HTTP fallback" } else { "HTTP" }
    )];
    if let Some(fw) = &st.firewall {
        out.push(fw.clone());
    }
    if !st.chosen_host.is_empty() && !st.chosen_available {
        out.push(format!(
            "chosen address {} is not detected on this PC right now",
            st.chosen_host
        ));
    } else if let Some(first) = st.hosts.first() {
        if !st.chosen_host.is_empty() && &st.chosen_host != first {
            out.push(format!(
                "chosen address {} is not the top-ranked LAN address ({first}); if the phone cannot connect, pick {first}",
                st.chosen_host
            ));
        }
    }
    if st.https {
        out.push(
            "HTTPS is on: phones without the CA installed get a certificate warning; plain HTTP on the same port still works as fallback"
                .to_string(),
        );
    }
    if st.token_required {
        out.push("token is set: open the QR link (it carries the token) or enter it when asked".to_string());
    }
    if st.last_client.is_empty() {
        out.push("no phone/client has reached the server yet".to_string());
    } else {
        out.push(format!("last client seen: {}", st.last_client));
    }
    out
}

/// Candidate fixed addresses: private LAN IPs first (most reliable), then
/// `<hostname>.local` (mDNS/Bonjour/LLMNR where available) and the bare
/// Windows hostname (NetBIOS/LLMNR on the LAN).
pub fn candidate_hosts() -> Vec<String> {
    // Memoized: status() polls every ~2s and ipconfig/hostname spawns
    // are blocking; 10s staleness is fine for DHCP/interface changes.
    static CACHE: Mutex<Option<(std::time::Instant, Vec<String>)>> = Mutex::new(None);
    if let Ok(guard) = CACHE.lock() {
        if let Some((at, hosts)) = guard.as_ref() {
            if at.elapsed() < std::time::Duration::from_secs(10) {
                return hosts.clone();
            }
        }
    }
    let hosts = candidate_hosts_uncached();
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((std::time::Instant::now(), hosts.clone()));
    }
    hosts
}

fn candidate_hosts_uncached() -> Vec<String> {
    let mut hosts: Vec<String> = lan_ipv4s().iter().map(|ip| ip.to_string()).collect();
    if let Some(name) = machine_hostname() {
        hosts.push(format!("{name}.local"));
        hosts.push(name);
    }
    let mut seen = std::collections::HashSet::new();
    hosts.retain(|h| seen.insert(h.clone()));
    hosts
}

fn machine_hostname() -> Option<String> {
    let raw = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            crate::proc::std_command("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })?;
    let name = raw.trim().trim_end_matches(".local").to_ascii_lowercase();
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    ok.then_some(name)
}

fn set_status(
    status: RemoteStatus,
    task: Option<tokio::task::JoinHandle<()>>,
    sans_fingerprint: String,
) {
    let mut guard = RUNTIME.lock().unwrap();
    if let Some(old) = guard.as_mut().and_then(|r| r.task.take()) {
        old.abort();
    }
    *guard = Some(Runtime {
        task,
        status,
        sans_fingerprint,
    });
}

/// Reconcile the server with persisted settings: start, stop, or restart
/// on a new port/token. Called at startup and after every settings save.
///
/// Returns a boxed `Send` future on purpose: the call graph is recursive
/// (handle_conn -> dispatch -> update_settings -> sync -> spawn
/// handle_conn), and an unboxed async fn makes that whole cycle one
/// opaque future type whose `Send`-ness the compiler cannot prove
/// (Windows build: "future cannot be sent between threads" at the
/// tokio::spawn in the accept loop). Boxing here is the recursion
/// boundary; everything inside still runs on the same runtime.
pub fn sync(
    app: tauri::AppHandle,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(sync_inner(app))
}

async fn sync_inner(app: tauri::AppHandle) {
    // Preselect the first detected LAN address as the fixed default the
    // first time Remote is seen (fresh install / never chosen). Once
    // persisted it never changes automatically; the user can pick
    // another address in the Remote tab at any time.
    {
        let state = app.state::<AppState>();
        let mut preselected = false;
        {
            let mut store = state.store.write().await;
            if store.settings.remote_host.trim().is_empty() {
                if let Some(first) = candidate_hosts().into_iter().next() {
                    store.settings.remote_host = first;
                    preselected = true;
                }
            }
        }
        if preselected {
            let _ = state.save_store().await;
        }
    }
    let (settings, data_dir) = {
        let state = app.state::<AppState>();
        let store = state.store.read().await;
        (store.settings.clone(), state.data_dir.clone())
    };
    if !settings.remote_enabled {
        cleanup_firewall_rules(None).await;
        set_status(
            RemoteStatus {
                port: settings.remote_port,
                chosen_host: settings.remote_host.trim().to_string(),
                https: settings.remote_https,
                token_required: !settings.remote_token.is_empty(),
                ..blank_status()
            },
            None,
            String::new(),
        );
        return;
    }
    // Desired certificate SANs (HTTPS only). Recomputed on every sync
    // so a DHCP move or a new chosen host is picked up at the next
    // settings save / app start and the server cert is re-issued for
    // the new set; the CA itself is persisted and never rotates, so
    // phones that installed it keep trusting the new server cert.
    let sans = if settings.remote_https {
        desired_sans(
            settings.remote_host.trim(),
            &lan_ipv4s(),
            machine_hostname().as_deref(),
        )
    } else {
        Vec::new()
    };
    let fingerprint = sans_fingerprint(&sans);
    // Already serving on this port with this scheme and certificate:
    // token/host are read live from the store per request, so only
    // refresh the reported status and keep the listener. (Binding
    // again first would fail AddrInUse against our own listener on
    // every settings save.) Toggling HTTPS, changing the port, or a
    // changed SAN set falls through to a full restart below.
    {
        let mut guard = RUNTIME.lock().unwrap();
        if let Some(rt) = guard.as_mut() {
            if rt.status.running
                && rt.status.port == settings.remote_port
                && rt.status.https == settings.remote_https
                && rt.sans_fingerprint == fingerprint
            {
                rt.status.enabled = true;
                rt.status.chosen_host = settings.remote_host.trim().to_string();
                rt.status.token_required = !settings.remote_token.is_empty();
                rt.status.error = None;
                return;
            }
            // Port/scheme/certificate changed (or not running): stop
            // the old listener before binding the new one.
            if let Some(old) = rt.task.take() {
                old.abort();
            }
            rt.status.running = false;
        }
    }
    // Retry briefly: on restart/upgrade the previous instance (or its
    // listener in TIME_WAIT) can hold the port for a moment, and a
    // single failed bind used to leave Remote dead until toggled.
    let mut bind_result = tokio::net::TcpListener::bind(("0.0.0.0", settings.remote_port)).await;
    for _ in 0..10 {
        if bind_result.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        bind_result = tokio::net::TcpListener::bind(("0.0.0.0", settings.remote_port)).await;
    }
    let listener = match bind_result {
        Ok(l) => l,
        Err(e) => {
            let msg = format!(
                "remote: cannot listen on port {}: {e}. Another program (or an old px2proxy) may hold it — close it or change the Remote port.",
                settings.remote_port
            );
            logs::record(LogLevel::Error, "remote", msg.clone());
            set_status(
                RemoteStatus {
                    enabled: true,
                    running: false,
                    port: settings.remote_port,
                    urls: Vec::new(),
                    chosen_host: settings.remote_host.trim().to_string(),
                    https: settings.remote_https,
                    token_required: !settings.remote_token.is_empty(),
                    error: Some(msg),
                    firewall: None,
                    ..blank_status()
                },
                None,
                String::new(),
            );
            return;
        }
    };
    // TLS material: load or generate the persisted CA + server cert.
    // Failure is reported and the listener dropped — never a silent
    // downgrade to plain HTTP when the user asked for HTTPS.
    let (acceptor, ca_pem): (Option<tokio_rustls::TlsAcceptor>, Option<Arc<str>>) =
        if settings.remote_https {
            let dir = data_dir.clone();
            let sans2 = sans.clone();
            let result = tokio::task::spawn_blocking(move || ensure_tls(&dir, &sans2))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);
            match result {
                Ok(material) => (
                    Some(material.acceptor),
                    Some(Arc::from(material.ca_pem.as_str())),
                ),
                Err(e) => {
                    let msg = format!("remote: HTTPS setup failed: {e}");
                    logs::record(LogLevel::Error, "remote", msg.clone());
                    drop(listener);
                    set_status(
                        RemoteStatus {
                            enabled: true,
                            running: false,
                            port: settings.remote_port,
                            urls: Vec::new(),
                            chosen_host: settings.remote_host.trim().to_string(),
                            https: true,
                            token_required: !settings.remote_token.is_empty(),
                            error: Some(msg),
                            firewall: None,
                            ..blank_status()
                        },
                        None,
                        String::new(),
                    );
                    return;
                }
            }
        } else {
            // HTTPS off: still serve a previously generated CA at
            // CA_PATH if one exists (phones may install it ahead of
            // re-enabling HTTPS); never generate one while off.
            let existing = std::fs::read_to_string(tls_dir(&data_dir).join("ca.crt"))
                .ok()
                .filter(|pem| pem.contains("BEGIN CERTIFICATE"));
            (None, existing.map(|pem| Arc::from(pem.as_str())))
        };
    let port = settings.remote_port;
    let https = settings.remote_https;
    let firewall = ensure_firewall_rule(port).await;
    let urls = lan_urls(port, https);
    logs::record(
        LogLevel::Info,
        "remote",
        format!(
            "remote UI listening on 0.0.0.0:{port} ({}; {})",
            if https {
                "HTTPS + HTTP bootstrap/fallback on the same port"
            } else {
                "HTTP only"
            },
            urls.join(", ")
        ),
    );
    let app2 = app.clone();
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    use std::sync::atomic::{AtomicUsize, Ordering};
                    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
                    if ACTIVE.load(Ordering::SeqCst) >= 32 {
                        drop(stream);
                        continue;
                    }
                    ACTIVE.fetch_add(1, Ordering::SeqCst);
                    *LAST_CLIENT.lock().unwrap() = peer.to_string();
                    let app = app2.clone();
                    let acceptor = acceptor.clone();
                    let ca_pem = ca_pem.clone();
                    tokio::spawn(async move {
                        handle_stream(app, stream, acceptor, ca_pem).await;
                        ACTIVE.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) => {
                    logs::record(LogLevel::Warn, "remote", format!("accept failed: {e}"));
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });
    // Loopback self-test: prove the listener actually answers HTTP
    // before reporting "running" (a bound-but-dead server looked
    // identical to a working one in the UI).
    let self_test = self_test(port).await;
    match &self_test {
        Ok(()) => logs::record(
            LogLevel::Info,
            "remote",
            format!("remote self-test OK on 127.0.0.1:{port}"),
        ),
        Err(e) => logs::record(
            LogLevel::Error,
            "remote",
            format!("remote self-test FAILED on 127.0.0.1:{port}: {e}"),
        ),
    }
    set_status(
        RemoteStatus {
            enabled: true,
            running: true,
            port,
            urls,
            chosen_host: settings.remote_host.trim().to_string(),
            https,
            token_required: !settings.remote_token.is_empty(),
            error: self_test.as_ref().err().cloned(),
            firewall,
            diagnostics: match &self_test {
                Ok(()) => vec![format!("self-test OK: http://127.0.0.1:{port}/ answers")],
                Err(e) => vec![format!("self-test FAILED: {e}")],
            },
            ..blank_status()
        },
        Some(task),
        fingerprint,
    );
}

/// Plain-HTTP GET / against our own listener (works in both modes:
/// HTTP is always served on the port as fallback/bootstrap).
async fn self_test(port: u16) -> Result<(), String> {
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| "connect timed out".to_string())?
    .map_err(|e| format!("connect: {e}"))?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf))
        .await
        .map_err(|_| "read timed out".to_string())?
        .map_err(|e| format!("read: {e}"))?;
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    if head.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(format!("unexpected response: {}", head.lines().next().unwrap_or("")))
    }
}

/// Windows: allow inbound TCP on the chosen port, Private profile,
/// local subnet only, scoped to this exe. Best-effort — the app runs
/// elevated, so this normally succeeds; failure is reported, not hidden.
/// Delete px2proxy-remote-* firewall rules except `keep_port`
/// (None = all). Prevents accumulation on port change / disable.
async fn cleanup_firewall_rules(keep_port: Option<u16>) {
    #[cfg(windows)]
    {
        let _ = tokio::task::spawn_blocking(move || {
            let run = |args: &[String]| crate::proc::std_command("netsh").args(args).output();
            if let Ok(out) = run(&[
                "advfirewall".into(), "firewall".into(), "show".into(),
                "rule".into(), "name=all".into(),
            ]) {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut names: Vec<String> = Vec::new();
                for line in text.lines() {
                    if let Some((_, v)) = line.split_once(':') {
                        let v = v.trim();
                        if v.starts_with("px2proxy-remote-") && !names.iter().any(|n| n == v) {
                            names.push(v.to_string());
                        }
                    }
                }
                for name in names {
                    let p: Option<u16> = name.rsplit('-').next().and_then(|s| s.parse().ok());
                    if p != keep_port {
                        let _ = run(&[
                            "advfirewall".into(), "firewall".into(), "delete".into(),
                            "rule".into(), format!("name={name}"),
                        ]);
                    }
                }
            }
        })
        .await;
    }
    #[cfg(not(windows))]
    let _ = keep_port;
}

async fn ensure_firewall_rule(port: u16) -> Option<String> {
    cleanup_firewall_rules(Some(port)).await;
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let name = format!("px2proxy-remote-{port}");
        let result = tokio::task::spawn_blocking(move || {
            let run = |args: &[String]| {
                crate::proc::std_command("netsh")
                    .args(args)
                    .output()
            };
            let _ = run(&[
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={name}"),
            ]);
            run(&[
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={name}"),
                "dir=in".into(),
                "action=allow".into(),
                "protocol=TCP".into(),
                format!("localport={port}"),
                // NOT private-only: many home PCs sit on a Public
                // network profile, and a private-only rule then never
                // applies — the phone simply cannot connect. The
                // localsubnet restriction keeps it LAN-only either way.
                "profile=any".into(),
                "remoteip=localsubnet".into(),
                format!("program={exe}"),
                "enable=yes".into(),
            ])
        })
        .await;
        match result {
            Ok(Ok(out)) if out.status.success() => Some(format!(
                "Windows Firewall: allow TCP {port} from local subnet (any network profile)"
            )),
            Ok(Ok(out)) => Some(format!(
                "Windows Firewall rule failed: {}",
                String::from_utf8_lossy(&out.stdout).trim()
            )),
            Ok(Err(e)) => Some(format!("Windows Firewall rule failed: {e}")),
            Err(e) => Some(format!("Windows Firewall rule failed: {e}")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        None
    }
}

/// One network adapter from `ipconfig`: name, IPv4, has-default-gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LanAdapter {
    name: String,
    ip: Ipv4Addr,
    has_gateway: bool,
}

/// Virtual/TUN/VPN adapters whose address a phone on the real LAN can
/// never reach. Preselecting one of these as the fixed Remote address
/// (the old numeric sort happily put 172.19.x TUN / 192.168.56.x
/// VirtualBox first) made Remote unreachable while looking "running".
fn is_virtual_adapter(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "virtual", "vmware", "virtualbox", "hyper-v", "vethernet",
        "tailscale", "wintun", "wireguard", "zerotier", "hamachi",
        "docker", "wsl", "loopback", "bluetooth", "tap-", "tun",
        "vpn", "sing-box", "clash", "meta tunnel",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Rank: real adapter with a default gateway first, then gateway,
/// then real, virtual last; inside a tier prefer 192.168, 10, 172.
fn adapter_rank(a: &LanAdapter) -> (u8, u8) {
    let tier = match (a.has_gateway, is_virtual_adapter(&a.name)) {
        (true, false) => 0,
        (true, true) => 1,
        (false, false) => 2,
        (false, true) => 3,
    };
    let octets = a.ip.octets();
    let range = match octets[0] {
        192 => 0,
        10 => 1,
        _ => 2,
    };
    (tier, range)
}

fn rank_adapters(mut adapters: Vec<LanAdapter>) -> Vec<Ipv4Addr> {
    adapters.retain(|a| a.ip.is_private());
    adapters.sort_by_key(adapter_rank);
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for a in adapters {
        if !out.contains(&a.ip) {
            out.push(a.ip);
        }
    }
    out
}

/// Private IPv4 addresses of this machine, best (phone-reachable)
/// first. Best-effort per platform.
pub fn lan_ipv4s() -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(outp) = crate::proc::std_command("ipconfig").output() {
            out = rank_adapters(parse_ipconfig_adapters(
                &String::from_utf8_lossy(&outp.stdout),
            ));
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(outp) = crate::proc::std_command("hostname").arg("-I").output() {
            for tok in String::from_utf8_lossy(&outp.stdout).split_whitespace() {
                if let Ok(ip) = tok.parse::<Ipv4Addr>() {
                    out.push(ip);
                }
            }
            out = rank_adapters(
                out.into_iter()
                    .map(|ip| LanAdapter { name: String::new(), ip, has_gateway: false })
                    .collect(),
            );
        }
    }
    if out.is_empty() {
        // Primary-interface address via a UDP "connect" (sends nothing).
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("8.8.8.8:80").is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    if let std::net::IpAddr::V4(ip) = addr.ip() {
                        if ip.is_private() {
                            out.push(ip);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Parse `ipconfig` sections: adapter header line (no leading space,
/// ends with ':'), then indented IPv4 / Default Gateway lines.
fn parse_ipconfig_adapters(text: &str) -> Vec<LanAdapter> {
    let mut adapters: Vec<LanAdapter> = Vec::new();
    let mut current_name = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !line.starts_with([' ', '\t']) && trimmed.ends_with(':') && !trimmed.is_empty() {
            current_name = trimmed.trim_end_matches(':').to_string();
            continue;
        }
        if line.contains("IPv4") {
            if let Some((_, rest)) = line.rsplit_once(':') {
                if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                    adapters.push(LanAdapter {
                        name: current_name.clone(),
                        ip,
                        has_gateway: false,
                    });
                }
            }
        } else if line.contains("Default Gateway") {
            if let Some((_, rest)) = line.rsplit_once(':') {
                if rest.trim().parse::<Ipv4Addr>().is_ok() {
                    if let Some(last) = adapters
                        .iter_mut()
                        .rev()
                        .find(|a| a.name == current_name)
                    {
                        last.has_gateway = true;
                    }
                }
            }
        }
    }
    adapters
}

fn parse_ipconfig(text: &str) -> Vec<Ipv4Addr> {
    parse_ipconfig_adapters(text).into_iter().map(|a| a.ip).collect()
}

fn lan_urls(port: u16, https: bool) -> Vec<String> {
    let mut urls: Vec<String> = lan_ipv4s()
        .iter()
        .map(|ip| remote_url(https, &ip.to_string(), port))
        .collect();
    urls.push(remote_url(https, "127.0.0.1", port));
    urls
}

// ---------------------------------------------------------------------------
// HTTPS: locally generated CA + server certificate, persisted under
// `<data_dir>/remote-tls/` (ca.crt/ca.key, server.crt/server.key,
// sans.txt). The CA is created once and kept forever — phones install
// it once; the server certificate is re-issued whenever the SAN set
// (chosen host, LAN IPs, hostname) changes or expiry approaches.
// ---------------------------------------------------------------------------

/// Server certificate lifetime. Apple platforms reject TLS server
/// certificates valid longer than 825 days; stay under that.
const SERVER_CERT_DAYS: i64 = 800;
/// CA lifetime: long, so the one-time phone install keeps working.
const CA_CERT_DAYS: i64 = 3650;
/// Re-issue the server certificate when fewer than this many seconds
/// of validity remain, instead of letting it expire under the user.
const SERVER_CERT_RENEW_BEFORE_SEC: i64 = 7 * 24 * 3600;

fn tls_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("remote-tls")
}

/// Every name/address the server certificate must be valid for: the
/// user-chosen fixed host first, then all detected LAN IPs, the
/// hostname and its `.local` form, and loopback. Sorted + deduped so
/// the fingerprint is stable across detection order changes.
fn desired_sans(chosen_host: &str, lan_ips: &[Ipv4Addr], hostname: Option<&str>) -> Vec<String> {
    let mut sans: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        let s = raw.trim().to_ascii_lowercase();
        if !s.is_empty() && !sans.contains(&s) {
            sans.push(s);
        }
    };
    push(chosen_host);
    for ip in lan_ips {
        push(&ip.to_string());
    }
    if let Some(name) = hostname {
        push(name);
        push(&format!("{name}.local"));
    }
    push("localhost");
    push("127.0.0.1");
    sans.sort();
    sans
}

fn sans_fingerprint(sans: &[String]) -> String {
    sans.join("\n")
}

/// `sans.txt`: first line `expires=<unix>`, then one SAN per line.
/// This is the fingerprint the persisted server certificate is
/// checked against on every start.
fn sans_file_contents(sans: &[String], expires_unix: i64) -> String {
    format!("expires={expires_unix}\n{}\n", sans_fingerprint(sans))
}

fn parse_sans_file(text: &str) -> Option<(i64, Vec<String>)> {
    let mut lines = text.lines();
    let expires: i64 = lines
        .next()?
        .strip_prefix("expires=")?
        .trim()
        .parse()
        .ok()?;
    let mut sans: Vec<String> = lines
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();
    sans.sort();
    sans.dedup();
    Some((expires, sans))
}

/// True when the persisted server certificate already covers exactly
/// the desired SAN set and is not near expiry.
fn server_cert_fresh(stored: Option<(i64, Vec<String>)>, sans: &[String], now_unix: i64) -> bool {
    match stored {
        Some((expires, stored_sans)) => {
            stored_sans == sans && expires > now_unix + SERVER_CERT_RENEW_BEFORE_SEC
        }
        None => false,
    }
}

fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let body: String = pem
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

/// Write via a temp file + rename so a crash mid-write never leaves a
/// torn certificate/key behind. Keys are owner-only on Unix; on
/// Windows they live in the user's app-data directory.
fn write_atomic(path: &Path, contents: &str, secret: bool) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = secret;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

fn date_offset(days: i64) -> (i32, u8, u8) {
    use chrono::Datelike;
    let d = (chrono::Utc::now() + chrono::Duration::days(days)).date_naive();
    (d.year(), d.month() as u8, d.day() as u8)
}

struct TlsMaterial {
    acceptor: tokio_rustls::TlsAcceptor,
    ca_pem: String,
}

/// Load the persisted CA, or create it on first use. Returns
/// `(ca_cert_pem, ca_key_pem, created)`. A corrupt/unparseable pair
/// is regenerated (phones must then re-install the CA) rather than
/// bricking HTTPS forever.
fn load_or_create_ca(dir: &Path) -> Result<(String, String, bool), String> {
    let crt_path = dir.join("ca.crt");
    let key_path = dir.join("ca.key");
    if let (Ok(crt), Ok(key)) = (
        std::fs::read_to_string(&crt_path),
        std::fs::read_to_string(&key_path),
    ) {
        // Both must parse, and the certificate must parse as an issuer,
        // before we trust the pair to sign a server certificate.
        let parses = rcgen::KeyPair::from_pem(&key)
            .ok()
            .and_then(|k| rcgen::Issuer::from_ca_cert_pem(&crt, k).ok())
            .is_some();
        if parses {
            return Ok((crt, key, false));
        }
        logs::record(
            LogLevel::Warn,
            "remote",
            "remote-tls CA is unreadable/corrupt; generating a new CA (phones must re-install it)"
                .to_string(),
        );
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("generate CA key: {e}"))?;
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "px2proxy Remote CA");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "px2proxy");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let (y, m, d) = date_offset(-1);
    params.not_before = rcgen::date_time_ymd(y, m, d);
    let (y, m, d) = date_offset(CA_CERT_DAYS);
    params.not_after = rcgen::date_time_ymd(y, m, d);
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("self-sign CA: {e}"))?;
    let crt_pem = cert.pem();
    let key_pem = key.serialize_pem();
    write_atomic(&crt_path, &crt_pem, false)?;
    write_atomic(&key_path, &key_pem, true)?;
    logs::record(
        LogLevel::Info,
        "remote",
        "generated local CA for Remote HTTPS (install ca.crt on phones once)".to_string(),
    );
    Ok((crt_pem, key_pem, true))
}

/// Ensure CA + server certificate for `sans` exist on disk and build
/// the rustls acceptor. Blocking file/crypto work: call via
/// `spawn_blocking`.
// ring provider on purpose (matches reqwest, avoids the aws-lc-rs C
// build); rustls deprecates it only over post-quantum key exchange,
// which a LAN UI does not need.
#[allow(deprecated)]
fn ensure_tls(data_dir: &Path, sans: &[String]) -> Result<TlsMaterial, String> {
    let dir = tls_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let (ca_pem, ca_key_pem, ca_created) = load_or_create_ca(&dir)?;

    let server_crt_path = dir.join("server.crt");
    let server_key_path = dir.join("server.key");
    let sans_path = dir.join("sans.txt");
    let now_unix = chrono::Utc::now().timestamp();
    let stored = std::fs::read_to_string(&sans_path)
        .ok()
        .and_then(|text| parse_sans_file(&text));
    let existing = (
        std::fs::read_to_string(&server_crt_path).ok(),
        std::fs::read_to_string(&server_key_path).ok(),
    );
    let reuse = !ca_created
        && server_cert_fresh(stored, sans, now_unix)
        && matches!(&existing, (Some(crt), Some(key))
            if pem_to_der(crt).is_some() && rcgen::KeyPair::from_pem(key).is_ok());
    let (server_pem, server_key_pem) = if reuse {
        (existing.0.unwrap(), existing.1.unwrap())
    } else {
        let ca_key =
            rcgen::KeyPair::from_pem(&ca_key_pem).map_err(|e| format!("load CA key: {e}"))?;
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, ca_key)
            .map_err(|e| format!("parse CA certificate: {e}"))?;
        let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("generate server key: {e}"))?;
        let mut params = rcgen::CertificateParams::new(sans.to_vec())
            .map_err(|e| format!("certificate SANs {sans:?}: {e}"))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "px2proxy Remote");
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let (y, m, d) = date_offset(-1);
        params.not_before = rcgen::date_time_ymd(y, m, d);
        let (y, m, d) = date_offset(SERVER_CERT_DAYS);
        params.not_after = rcgen::date_time_ymd(y, m, d);
        let cert = params
            .signed_by(&server_key, &issuer)
            .map_err(|e| format!("sign server certificate: {e}"))?;
        let crt_pem = cert.pem();
        let key_pem = server_key.serialize_pem();
        write_atomic(&server_crt_path, &crt_pem, false)?;
        write_atomic(&server_key_path, &key_pem, true)?;
        let expires = now_unix + SERVER_CERT_DAYS * 24 * 3600;
        write_atomic(&sans_path, &sans_file_contents(sans, expires), false)?;
        logs::record(
            LogLevel::Info,
            "remote",
            format!(
                "issued Remote HTTPS server certificate for SANs: {}",
                sans.join(", ")
            ),
        );
        (crt_pem, key_pem)
    };

    let cert_chain = vec![
        rustls::pki_types::CertificateDer::from(
            pem_to_der(&server_pem).ok_or("server certificate PEM is corrupt")?,
        ),
        rustls::pki_types::CertificateDer::from(
            pem_to_der(&ca_pem).ok_or("CA certificate PEM is corrupt")?,
        ),
    ];
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(
        pem_to_der(&server_key_pem).ok_or("server key PEM is corrupt")?,
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol versions: {e}"))?
    .with_no_client_auth()
    .with_single_cert(cert_chain, key_der.into())
    .map_err(|e| format!("TLS certificate/key mismatch: {e}"))?;
    Ok(TlsMaterial {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        ca_pem,
    })
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 (one request per connection, Connection: close).
// Generic over the stream so the exact same handler serves plain
// TcpStream and rustls TlsStream connections.
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Request, u16> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 65_536 {
            return Err(400);
        }
        let n = stream.read(&mut chunk).await.map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next().ok_or(400u16)?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or(400u16)?.to_string();
    let target = parts.next().ok_or(400u16)?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > 8 * 1024 * 1024 {
        return Err(413);
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await.map_err(|_| 400u16)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (target, HashMap::new()),
    };
    Ok(Request {
        method,
        path: percent_decode(&path),
        query,
        headers,
        body,
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

async fn respond<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    content_type: &str,
    body: &[u8],
) {
    respond_ex(stream, code, content_type, body, "").await
}

/// `extra_headers` is pre-formatted `Name: value\r\n` lines (used for
/// the CA download's Content-Disposition attachment header).
async fn respond_ex<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &str,
) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Cache-Control: no-cache\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        // PWA manifest must not fall back to octet-stream or browsers
        // refuse to treat the Remote UI as installable.
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn token_ok(req: &Request, expected: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    let given = req
        .headers
        .get("x-px2-token")
        .cloned()
        .or_else(|| {
            req.headers
                .get("authorization")
                .and_then(|v| v.strip_prefix("Bearer ").map(|s| s.to_string()))
        })
        .or_else(|| req.query.get("token").cloned())
        .unwrap_or_default();
    // Constant-time-ish compare; LAN scope, but no reason to leak length
    // through early exit either.
    let (a, b) = (given.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One accepted connection on the shared port: peek (without
/// consuming) at the first byte and route TLS ClientHellos to rustls,
/// everything else to the plain-HTTP handler (CA bootstrap + fallback
/// UI). With HTTPS off, a TLS attempt is dropped immediately.
async fn handle_stream(
    app: tauri::AppHandle,
    stream: tokio::net::TcpStream,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    ca_pem: Option<Arc<str>>,
) {
    let mut first = [0u8; 1];
    let peeked =
        tokio::time::timeout(std::time::Duration::from_secs(10), stream.peek(&mut first)).await;
    match peeked {
        Ok(Ok(1)) => {}
        _ => return,
    }
    if is_tls_client_hello(first[0]) {
        let Some(acceptor) = acceptor else {
            return;
        };
        let accepted =
            tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(stream)).await;
        if let Ok(Ok(tls_stream)) = accepted {
            handle_conn(app, tls_stream, ca_pem).await;
        }
    } else {
        handle_conn(app, stream, ca_pem).await;
    }
}

async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin>(
    app: tauri::AppHandle,
    mut stream: S,
    ca_pem: Option<Arc<str>>,
) {
    let req = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        read_request(&mut stream),
    )
    .await
    {
        Ok(Ok(req)) => req,
        Ok(Err(code)) => {
            respond(
                &mut stream,
                code,
                "application/json",
                if code == 413 {
                    b"{\"error\":\"request body too large (max 8 MB)\"}".as_slice()
                } else {
                    b"{\"error\":\"bad request\"}".as_slice()
                },
            )
            .await;
            return;
        }
        Err(_) => return,
    };
    // CA bootstrap download: intentionally reachable over plain HTTP
    // (that is the point — the phone does not trust the CA yet) and
    // not token-guarded (a CA certificate is public material; the
    // private key never leaves the PC).
    if req.path == CA_PATH {
        if req.method != "GET" {
            respond(&mut stream, 405, "text/plain", b"GET only").await;
        } else if let Some(pem) = ca_pem.as_deref() {
            respond_ex(
                &mut stream,
                200,
                "application/x-x509-ca-cert",
                pem.as_bytes(),
                "Content-Disposition: attachment; filename=\"px2proxy-ca.crt\"\r\n",
            )
            .await;
        } else {
            respond(
                &mut stream,
                404,
                "text/plain",
                b"no CA generated yet: enable HTTPS in the Remote settings first",
            )
            .await;
        }
        return;
    }
    if let Some(cmd) = req.path.strip_prefix("/api/") {
        if req.method != "POST" {
            respond(
                &mut stream,
                405,
                "application/json",
                b"{\"error\":\"POST only\"}",
            )
            .await;
            return;
        }
        let token = {
            let state = app.state::<AppState>();
            let store = state.store.read().await;
            store.settings.remote_token.clone()
        };
        if !token_ok(&req, &token) {
            respond(
                &mut stream,
                401,
                "application/json",
                b"{\"error\":\"remote token required\"}",
            )
            .await;
            return;
        }
        let args: serde_json::Value = if req.body.is_empty() {
            serde_json::json!({})
        } else {
            match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    let body = serde_json::json!({ "error": format!("bad JSON: {e}") });
                    respond(
                        &mut stream,
                        400,
                        "application/json",
                        body.to_string().as_bytes(),
                    )
                    .await;
                    return;
                }
            }
        };
        match dispatch(&app, cmd, &args).await {
            Ok(value) => {
                let body = serde_json::json!({ "result": value });
                respond(
                    &mut stream,
                    200,
                    "application/json",
                    body.to_string().as_bytes(),
                )
                .await;
            }
            Err(e) => {
                let body = serde_json::json!({ "error": e });
                respond(
                    &mut stream,
                    400,
                    "application/json",
                    body.to_string().as_bytes(),
                )
                .await;
            }
        }
        return;
    }
    if req.method != "GET" {
        respond(&mut stream, 405, "text/plain", b"GET only").await;
        return;
    }
    let path = if req.path == "/" {
        "/index.html"
    } else {
        req.path.as_str()
    };
    if let Some((_, bytes)) = assets::ASSETS.iter().find(|(p, _)| *p == path) {
        respond(&mut stream, 200, mime(path), bytes).await;
    } else if let Some((_, bytes)) = assets::ASSETS.iter().find(|(p, _)| *p == "/index.html") {
        // SPA fallback for client-side routes.
        respond(&mut stream, 200, mime("/index.html"), bytes).await;
    } else {
        respond(
            &mut stream,
            404,
            "text/plain",
            b"frontend assets not embedded in this build",
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// Command bridge: /api/<name> with a JSON args object, same names and
// camelCase argument keys as the Tauri invoke surface in src/api.ts.
// ---------------------------------------------------------------------------

fn arg<T: serde::de::DeserializeOwned>(args: &serde_json::Value, key: &str) -> Result<T, String> {
    let v = args
        .get(key)
        .cloned()
        .ok_or_else(|| format!("missing argument: {key}"))?;
    serde_json::from_value(v).map_err(|e| format!("argument {key}: {e}"))
}

fn opt_arg<T: serde::de::DeserializeOwned>(
    args: &serde_json::Value,
    key: &str,
) -> Result<Option<T>, String> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|e| format!("argument {key}: {e}")),
    }
}

fn to_value<T: Serialize>(v: T) -> Result<serde_json::Value, String> {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

fn desktop_only(cmd: &str) -> String {
    format!("{cmd} is only available in the desktop app (file dialogs / admin actions)")
}

async fn dispatch(
    app: &tauri::AppHandle,
    cmd: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let state = app.state::<AppState>();
    match cmd {
        "get_remote_status" => to_value(status()),
        "get_console_status" => {
            to_value(crate::console::get_console_status(app.clone()).await)
        }
        "get_state" => to_value(commands::get_state(state).await?),
        "get_status" => to_value(commands::get_status(state).await?),
        "get_logs" => to_value(commands::get_logs()),
        "clear_logs" => {
            commands::clear_logs().await;
            Ok(serde_json::Value::Null)
        }
        "save_node" => to_value(commands::save_node(app.clone(), state, arg(args, "node")?).await?),
        "delete_node" => {
            to_value(commands::delete_node(app.clone(), state, arg(args, "id")?).await?)
        }
        "set_active_node" => {
            to_value(commands::set_active_node(app.clone(), state, arg(args, "id")?).await?)
        }
        "import_text" => {
            to_value(commands::import_text(app.clone(), state, arg(args, "text")?).await?)
        }
        "add_subscription" => to_value(
            commands::add_subscription(
                app.clone(),
                state,
                arg(args, "url")?,
                opt_arg(args, "name")?,
                arg(args, "userAgent")?,
                opt_arg(args, "intervalHours")?,
            )
            .await?,
        ),
        "sync_subscription" => {
            to_value(commands::sync_subscription(app.clone(), state, arg(args, "subId")?).await?)
        }
        "delete_subscription" => {
            to_value(commands::delete_subscription(app.clone(), state, arg(args, "subId")?).await?)
        }
        "set_subscription_country" => to_value(
            commands::set_subscription_country(state, arg(args, "subId")?, opt_arg(args, "country")?)
                .await?,
        ),
        "connect" => {
            to_value(commands::connect(app.clone(), state, opt_arg(args, "nodeId")?).await?)
        }
        "disconnect" => to_value(commands::disconnect(state).await?),
        "force_disconnect" => {
            to_value(commands::force_disconnect(app.clone(), state).await?)
        }
        "health_check" => to_value(commands::health_check(state).await?),
        "probe_node_cmd" => to_value(commands::probe_node_cmd(app.clone(), state, arg(args, "nodeId")?).await?),
        "probe_all" => to_value(commands::probe_all(app.clone(), state).await?),
        "probe_progress" => to_value(commands::probe_progress(state).await?),
        "cancel_probe" => to_value(commands::cancel_probe(state).await?),
        "ping_reference" => to_value(commands::ping_reference(state).await?),
        "set_app_rule" => to_value(
            commands::set_app_rule(
                app.clone(),
                state,
                arg(args, "id")?,
                arg(args, "action")?,
                opt_arg(args, "udpBoost")?,
                opt_arg(args, "nodeId")?,
                opt_arg(args, "routingMode")?,
                opt_arg(args, "tcpRoute")?,
                opt_arg(args, "udpRoute")?,
                opt_arg(args, "tcpNodeId")?,
                opt_arg(args, "udpNodeId")?,
            )
            .await?,
        ),
        "bulk_app_rule" => to_value(
            commands::bulk_app_rule(app.clone(), state, arg(args, "ids")?, arg(args, "action")?)
                .await?,
        ),
        "add_custom_app" => to_value(commands::add_custom_app(state, arg(args, "app")?).await?),
        "delete_custom_app" => {
            to_value(commands::delete_custom_app(app.clone(), state, arg(args, "id")?).await?)
        }
        "detect_apps" => to_value(commands::detect_apps(arg(args, "catalog")?).await?),
        "toggle_favorite" => to_value(commands::toggle_favorite(state, arg(args, "id")?).await?),
        "add_favorites" => to_value(commands::add_favorites(state, arg(args, "ids")?).await?),
        "toggle_node_favorite" => to_value(commands::toggle_node_favorite(state, arg(args, "id")?).await?),
        "add_rule" => to_value(commands::add_rule(app.clone(), state, arg(args, "rule")?).await?),
        "delete_rule" => {
            to_value(commands::delete_rule(app.clone(), state, arg(args, "id")?).await?)
        }
        "update_settings" => {
            to_value(commands::update_settings(app.clone(), state, arg(args, "patch")?).await?)
        }
        "reset_defaults" => to_value(commands::reset_defaults(app.clone(), state).await?),
        "install_core_cmd" => {
            to_value(commands::install_core_cmd(app.clone(), state, arg(args, "engine")?).await?)
        }
        "core_status" => to_value(commands::core_status(app.clone(), state).await?),
        "import_core_bytes" => to_value(
            commands::import_core_bytes(app.clone(), state, arg(args, "engine")?, arg(args, "fileName")?, arg(args, "dataBase64")?).await?,
        ),
        "check_core_update" => to_value(
            commands::check_core_update(state, arg(args, "engine")?).await?,
        ),
        "update_core" => to_value(
            commands::update_core(app.clone(), state, arg(args, "engine")?).await?,
        ),
        "load_icon_cache" => to_value(commands::load_icon_cache(state).await?),
        "cache_icons" => to_value(
            commands::cache_icons(state, arg(args, "entries")?, arg(args, "force")?).await?,
        ),
        "fetch_artwork" => to_value(
            commands::fetch_artwork(state, arg(args, "id")?, arg(args, "urls")?, opt_arg(args, "wikiTitle")?, opt_arg(args, "name")?, opt_arg(args, "domain")?, opt_arg(args, "steamAppId")?).await?,
        ),
        "get_custom_artwork" => to_value(commands::get_custom_artwork(state).await?),
        "set_custom_artwork" => to_value(commands::set_custom_artwork(state, arg(args,"id")?, arg(args,"kind")?, arg(args,"dataBase64")?, arg(args,"url")?).await?),
        "reset_custom_artwork" => { commands::reset_custom_artwork(state, arg(args,"id")?, arg(args,"kind")?).await?; Ok(serde_json::Value::Null) }
        "set_catalog" => {
            commands::set_catalog(state, arg(args, "services")?).await?;
            Ok(serde_json::Value::Null)
        }
        "get_engine_stats" => to_value(commands::get_engine_stats(state).await?),
        "is_admin" => to_value(commands::is_admin()),
        "check_updates" => to_value(commands::check_updates().await?),
        "run_diagnostics" => to_value(commands::run_diagnostics(state).await?),
        "get_diagnostics_bundle" => to_value(commands::get_diagnostics_bundle(state).await?),
        // Desktop-only: native file dialogs / paths / elevation. The
        // remote UI hides or gracefully errors on these.
        "import_file" | "scan_folder" | "export_backup" | "import_backup"
        | "export_diagnostics" | "restart_as_admin" | "open_external_url" => Err(desktop_only(cmd)),
        other => Err(format!("unknown command: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipconfig_ipv4_lines() {
        let text = "Wireless LAN adapter Wi-Fi:\r\n   IPv4 Address. . . . . . . . . . . : 192.168.1.50\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\nEthernet adapter:\r\n   IPv4 Address. . . . . . . . . . . : 10.1.1.142\r\n";
        assert_eq!(
            parse_ipconfig(text),
            vec![Ipv4Addr::new(192, 168, 1, 50), Ipv4Addr::new(10, 1, 1, 142)]
        );
    }

    #[test]
    fn lan_ranking_prefers_gateway_adapter_over_virtual() {
        let text = "Ethernet adapter vEthernet (WSL):\r\n   IPv4 Address. . . . . . . . . . . : 172.19.0.1\r\n   Default Gateway . . . . . . . . . :\r\nWireless LAN adapter Wi-Fi:\r\n   IPv4 Address. . . . . . . . . . . : 192.168.1.50\r\n   Default Gateway . . . . . . . . . : 192.168.1.1\r\nEthernet adapter VirtualBox Host-Only Network:\r\n   IPv4 Address. . . . . . . . . . . : 192.168.56.1\r\n   Default Gateway . . . . . . . . . :\r\n";
        let ranked = rank_adapters(parse_ipconfig_adapters(text));
        assert_eq!(ranked[0], Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(ranked[ranked.len() - 1], Ipv4Addr::new(172, 19, 0, 1));
    }

    #[test]
    fn token_is_optional_and_exact() {
        let mut req = Request {
            method: "POST".into(),
            path: "/api/get_state".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        };
        assert!(token_ok(&req, ""));
        assert!(!token_ok(&req, "secret"));
        req.headers.insert("x-px2-token".into(), "secret".into());
        assert!(token_ok(&req, "secret"));
        assert!(!token_ok(&req, "secreu"));
        assert!(!token_ok(&req, "secret2"));
    }

    #[test]
    fn pwa_asset_mime_types() {
        assert_eq!(mime("/manifest.webmanifest"), "application/manifest+json");
        assert_eq!(mime("/sw.js"), "text/javascript; charset=utf-8");
        assert_eq!(mime("/icons/icon-512.png"), "image/png");
        assert_eq!(mime("/icons/apple-touch-icon.png"), "image/png");
    }

    #[test]
    fn chosen_address_stays_fixed_when_detection_changes() {
        // Simulate: user picked 192.168.1.50, later detection no longer
        // lists it. status() must keep chosen_host/url and flag it.
        set_status(
            RemoteStatus {
                enabled: true,
                running: true,
                port: 9191,
                chosen_host: "192.168.1.50".into(),
                https: false,
                ..blank_status()
            },
            None,
            String::new(),
        );
        let st = status();
        assert_eq!(st.chosen_host, "192.168.1.50");
        assert_eq!(st.chosen_url, "http://192.168.1.50:9191/");
        assert_eq!(st.ca_url, "");
        assert!(st.urls.iter().all(|u| u.starts_with("http://")));
        assert_eq!(
            st.chosen_available,
            st.hosts.iter().any(|h| h == "192.168.1.50")
        );
        // Hostname candidates are well-formed when present.
        for h in &st.hosts {
            assert!(!h.contains(['/', ':', ' ']), "bad host {h}");
        }
        // Same fixed address with HTTPS on: URLs switch scheme, the CA
        // bootstrap URL stays plain HTTP on the same port.
        set_status(
            RemoteStatus {
                enabled: true,
                running: true,
                port: 9191,
                chosen_host: "192.168.1.50".into(),
                https: true,
                ..blank_status()
            },
            None,
            String::new(),
        );
        let st = status();
        assert_eq!(st.chosen_url, "https://192.168.1.50:9191/");
        assert_eq!(st.ca_url, "http://192.168.1.50:9191/px2proxy-ca.crt");
        assert!(st.urls.iter().all(|u| u.starts_with("https://")));
        set_status(blank_status(), None, String::new());
    }

    #[test]
    fn scheme_and_urls_follow_https_setting() {
        assert_eq!(scheme(true), "https");
        assert_eq!(scheme(false), "http");
        assert_eq!(
            remote_url(true, "mypc.local", 9191),
            "https://mypc.local:9191/"
        );
        assert_eq!(
            remote_url(false, "mypc.local", 9191),
            "http://mypc.local:9191/"
        );
        // CA bootstrap is HTTP even when the UI itself is HTTPS.
        assert_eq!(
            ca_download_url("192.168.1.50", 9191),
            "http://192.168.1.50:9191/px2proxy-ca.crt"
        );
    }

    #[test]
    fn tls_client_hello_detection() {
        assert!(is_tls_client_hello(0x16));
        assert!(!is_tls_client_hello(b'G'));
        assert!(!is_tls_client_hello(b'P'));
        assert!(!is_tls_client_hello(0));
    }

    #[test]
    fn sans_cover_chosen_lan_hostname_and_loopback() {
        let sans = desired_sans(
            "192.168.1.50",
            &[Ipv4Addr::new(10, 1, 1, 142), Ipv4Addr::new(192, 168, 1, 50)],
            Some("mypc"),
        );
        assert_eq!(
            sans,
            vec![
                "10.1.1.142",
                "127.0.0.1",
                "192.168.1.50",
                "localhost",
                "mypc",
                "mypc.local",
            ]
        );
        // No chosen host / no hostname: LAN IPs + loopback only, and a
        // custom chosen hostname is lowercased for the certificate.
        let sans = desired_sans("MyPC.local", &[Ipv4Addr::new(192, 168, 0, 2)], None);
        assert_eq!(
            sans,
            vec!["127.0.0.1", "192.168.0.2", "localhost", "mypc.local"]
        );
    }

    #[test]
    fn sans_file_roundtrip_and_freshness() {
        let sans = desired_sans("192.168.1.50", &[], Some("mypc"));
        let expires = 2_000_000_000;
        let text = sans_file_contents(&sans, expires);
        let parsed = parse_sans_file(&text).unwrap();
        assert_eq!(parsed, (expires, sans.clone()));
        let now = expires - 30 * 24 * 3600;
        assert!(server_cert_fresh(Some(parsed.clone()), &sans, now));
        // SAN set changed (new LAN IP): must re-issue.
        let changed = desired_sans("192.168.1.51", &[], Some("mypc"));
        assert!(!server_cert_fresh(Some(parsed.clone()), &changed, now));
        // Near expiry: must re-issue even with identical SANs.
        assert!(!server_cert_fresh(Some(parsed), &sans, expires - 3600));
        assert!(!server_cert_fresh(None, &sans, now));
        assert!(parse_sans_file("garbage").is_none());
        assert!(parse_sans_file("expires=soon\nlocalhost\n").is_none());
    }

    #[test]
    fn pem_to_der_roundtrip() {
        use base64::Engine;
        let der: Vec<u8> = (0u8..=255).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            b64.as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert_eq!(pem_to_der(&pem).unwrap(), der);
        assert!(pem_to_der("not a pem").is_none());
    }

    #[test]
    fn percent_decoding_and_query() {
        assert_eq!(percent_decode("/assets/a%20b.js"), "/assets/a b.js");
        let q = parse_query("token=a%2Bb&x=1");
        assert_eq!(q.get("token").map(String::as_str), Some("a+b"));
    }
}
