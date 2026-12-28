//! LAN Remote: the full px2proxy UI served from an embedded HTTP server
//! on a user-chosen port, with `/api/<command>` bridged to the exact same
//! backend command functions the desktop webview calls. No second state,
//! no second implementation.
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
use std::sync::Mutex;
use tauri::Manager;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    pub token_required: bool,
    pub error: Option<String>,
    pub firewall: Option<String>,
}

struct Runtime {
    task: Option<tokio::task::JoinHandle<()>>,
    status: RemoteStatus,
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
        token_required: false,
        error: None,
        firewall: None,
    }
}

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
            .map(|h| format!("http://{h}:{}/", st.port))
            .chain(std::iter::once(format!("http://127.0.0.1:{}/", st.port)))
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
        format!("http://{effective}:{}/", st.port)
    };
    st
}

/// Candidate fixed addresses: private LAN IPs first (most reliable), then
/// `<hostname>.local` (mDNS/Bonjour/LLMNR where available) and the bare
/// Windows hostname (NetBIOS/LLMNR on the LAN).
pub fn candidate_hosts() -> Vec<String> {
    let mut hosts: Vec<String> = lan_ipv4s().iter().map(|ip| ip.to_string()).collect();
    if let Some(name) = machine_hostname() {
        hosts.push(format!("{name}.local"));
        hosts.push(name);
    }
    hosts.dedup();
    hosts
}

fn machine_hostname() -> Option<String> {
    let raw = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::process::Command::new("hostname")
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

fn set_status(status: RemoteStatus, task: Option<tokio::task::JoinHandle<()>>) {
    let mut guard = RUNTIME.lock().unwrap();
    if let Some(old) = guard.as_mut().and_then(|r| r.task.take()) {
        old.abort();
    }
    *guard = Some(Runtime { task, status });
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
    let settings = {
        let state = app.state::<AppState>();
        let store = state.store.read().await;
        store.settings.clone()
    };
    if !settings.remote_enabled {
        set_status(
            RemoteStatus {
                port: settings.remote_port,
                chosen_host: settings.remote_host.trim().to_string(),
                token_required: !settings.remote_token.is_empty(),
                ..blank_status()
            },
            None,
        );
        return;
    }
    // Already serving on this port: token/host are read live from the
    // store per request, so only refresh the reported status and keep
    // the listener. (Binding again first would fail AddrInUse against
    // our own listener on every settings save.)
    {
        let mut guard = RUNTIME.lock().unwrap();
        if let Some(rt) = guard.as_mut() {
            if rt.status.running && rt.status.port == settings.remote_port {
                rt.status.enabled = true;
                rt.status.chosen_host = settings.remote_host.trim().to_string();
                rt.status.token_required = !settings.remote_token.is_empty();
                rt.status.error = None;
                return;
            }
            // Port changed (or not running): stop the old listener
            // before binding the new one.
            if let Some(old) = rt.task.take() {
                old.abort();
            }
            rt.status.running = false;
        }
    }
    let listener = match tokio::net::TcpListener::bind(("0.0.0.0", settings.remote_port)).await {
        Ok(l) => l,
        Err(e) => {
            let msg = format!(
                "remote: cannot listen on port {}: {e}",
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
                    token_required: !settings.remote_token.is_empty(),
                    error: Some(msg),
                    firewall: None,
                    ..blank_status()
                },
                None,
            );
            return;
        }
    };
    let port = settings.remote_port;
    let firewall = ensure_firewall_rule(port).await;
    let urls = lan_urls(port);
    logs::record(
        LogLevel::Info,
        "remote",
        format!(
            "remote UI listening on 0.0.0.0:{port} ({})",
            urls.join(", ")
        ),
    );
    let app2 = app.clone();
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _peer)) => {
                    let app = app2.clone();
                    tokio::spawn(async move {
                        let _ = handle_conn(app, stream).await;
                    });
                }
                Err(e) => {
                    logs::record(LogLevel::Warn, "remote", format!("accept failed: {e}"));
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });
    set_status(
        RemoteStatus {
            enabled: true,
            running: true,
            port,
            urls,
            chosen_host: settings.remote_host.trim().to_string(),
            token_required: !settings.remote_token.is_empty(),
            error: None,
            firewall,
            ..blank_status()
        },
        Some(task),
    );
}

/// Windows: allow inbound TCP on the chosen port, Private profile,
/// local subnet only, scoped to this exe. Best-effort — the app runs
/// elevated, so this normally succeeds; failure is reported, not hidden.
async fn ensure_firewall_rule(port: u16) -> Option<String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let name = format!("px2proxy-remote-{port}");
        let result = tokio::task::spawn_blocking(move || {
            use std::os::windows::process::CommandExt;
            let run = |args: &[String]| {
                std::process::Command::new("netsh")
                    .args(args)
                    .creation_flags(0x0800_0000)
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
                "profile=private".into(),
                "remoteip=localsubnet".into(),
                format!("program={exe}"),
                "enable=yes".into(),
            ])
        })
        .await;
        match result {
            Ok(Ok(out)) if out.status.success() => Some(format!(
                "Windows Firewall: private/local-subnet rule for TCP {port}"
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

/// Private IPv4 addresses of this machine, best-effort per platform.
pub fn lan_ipv4s() -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(outp) = std::process::Command::new("ipconfig").output() {
            out.extend(parse_ipconfig(&String::from_utf8_lossy(&outp.stdout)));
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(outp) = std::process::Command::new("hostname").arg("-I").output() {
            for tok in String::from_utf8_lossy(&outp.stdout).split_whitespace() {
                if let Ok(ip) = tok.parse::<Ipv4Addr>() {
                    out.push(ip);
                }
            }
        }
    }
    if out.is_empty() {
        // Primary-interface address via a UDP "connect" (sends nothing).
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("8.8.8.8:80").is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    if let std::net::IpAddr::V4(ip) = addr.ip() {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out.retain(|ip| ip.is_private());
    out.sort();
    out.dedup();
    out
}

fn parse_ipconfig(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.contains("IPv4") {
            if let Some((_, rest)) = line.rsplit_once(':') {
                if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                    out.push(ip);
                }
            }
        }
    }
    out
}

fn lan_urls(port: u16) -> Vec<String> {
    let mut urls: Vec<String> = lan_ipv4s()
        .iter()
        .map(|ip| format!("http://{ip}:{port}/"))
        .collect();
    urls.push(format!("http://127.0.0.1:{port}/"));
    urls
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 (one request per connection, Connection: close)
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<Request> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 65_536 {
            return None;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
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
        return None;
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await.ok()?;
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
    Some(Request {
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

async fn respond(stream: &mut tokio::net::TcpStream, code: u16, content_type: &str, body: &[u8]) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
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

async fn handle_conn(app: tauri::AppHandle, mut stream: tokio::net::TcpStream) {
    let Some(req) = read_request(&mut stream).await else {
        return;
    };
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
        "connect" => {
            to_value(commands::connect(app.clone(), state, opt_arg(args, "nodeId")?).await?)
        }
        "disconnect" => to_value(commands::disconnect(state).await?),
        "health_check" => to_value(commands::health_check(state).await?),
        "probe_node_cmd" => to_value(commands::probe_node_cmd(state, arg(args, "nodeId")?).await?),
        "probe_all" => to_value(commands::probe_all(state).await?),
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
        "add_rule" => to_value(commands::add_rule(app.clone(), state, arg(args, "rule")?).await?),
        "delete_rule" => {
            to_value(commands::delete_rule(app.clone(), state, arg(args, "id")?).await?)
        }
        "update_settings" => {
            to_value(commands::update_settings(app.clone(), state, arg(args, "patch")?).await?)
        }
        "reset_defaults" => to_value(commands::reset_defaults(app.clone(), state).await?),
        "install_core_cmd" => {
            to_value(commands::install_core_cmd(state, arg(args, "engine")?).await?)
        }
        "core_status" => to_value(commands::core_status(state).await?),
        "load_icon_cache" => to_value(commands::load_icon_cache(state).await?),
        "cache_icons" => to_value(
            commands::cache_icons(state, arg(args, "entries")?, arg(args, "force")?).await?,
        ),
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
                ..blank_status()
            },
            None,
        );
        let st = status();
        assert_eq!(st.chosen_host, "192.168.1.50");
        assert_eq!(st.chosen_url, "http://192.168.1.50:9191/");
        assert_eq!(
            st.chosen_available,
            st.hosts.iter().any(|h| h == "192.168.1.50")
        );
        // Hostname candidates are well-formed when present.
        for h in &st.hosts {
            assert!(!h.contains(['/', ':', ' ']), "bad host {h}");
        }
        set_status(blank_status(), None);
    }

    #[test]
    fn percent_decoding_and_query() {
        assert_eq!(percent_decode("/assets/a%20b.js"), "/assets/a b.js");
        let q = parse_query("token=a%2Bb&x=1");
        assert_eq!(q.get("token").map(String::as_str), Some("a+b"));
    }
}
