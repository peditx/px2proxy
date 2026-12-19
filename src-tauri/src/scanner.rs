//! Node latency probing + running/installed app detection.
use crate::models::{DetectedApp, ProbeResult, ProxyNode, ServiceApp};
use crate::proxy::{socks5, Upstream};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Probe one node. Connected node → real tunnel latency; others → TCP connect
/// latency to the server (reachability + base RTT).
pub async fn probe_node(
    node: &ProxyNode,
    connected_node_id: Option<&str>,
    upstream: &Upstream,
    timeout: Duration,
) -> ProbeResult {
    let start = Instant::now();
    let outcome: anyhow::Result<()> = if connected_node_id == Some(node.id.as_str()) {
        socks5::dial_upstream(upstream, &(node.host.clone(), node.port))
            .await
            .map(|_| ())
    } else {
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect((node.host.as_str(), node.port))).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(anyhow::Error::new(e)),
            Err(_) => Err(anyhow::anyhow!("timeout")),
        }
    };
    match outcome {
        Ok(()) => ProbeResult {
            node_id: node.id.clone(),
            latency_ms: (start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0,
            loss_percent: 0.0,
            ok: true,
            error: None,
        },
        Err(e) => ProbeResult {
            node_id: node.id.clone(),
            latency_ms: 0.0,
            loss_percent: 100.0,
            ok: false,
            error: Some(e.to_string()),
        },
    }
}

/// Probe many nodes with bounded parallelism.
pub async fn probe_all(
    nodes: &[ProxyNode],
    connected_node_id: Option<&str>,
    upstream: &Upstream,
    timeout: Duration,
    concurrency: usize,
) -> Vec<ProbeResult> {
    use tokio::sync::Semaphore;
    let sem = std::sync::Arc::new(Semaphore::new(concurrency.max(1)));
    let mut handles = Vec::new();
    for node in nodes {
        let node = node.clone();
        let cid = connected_node_id.map(String::from);
        let up = upstream.clone();
        let permit = sem.clone().acquire_owned().await.ok();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            probe_node(&node, cid.as_deref(), &up, timeout).await
        }));
    }
    let mut results = Vec::new();
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    results
}

// ---------------------------------------------------------------------------
// App / process detection
// ---------------------------------------------------------------------------

/// Running processes as (image name, pid).
pub fn running_processes() -> Vec<(String, Option<u32>)> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Ok(output) = std::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(0x0800_0000)
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let fields: Vec<String> = line
                    .split(',')
                    .map(|s| s.trim_matches('"').to_string())
                    .collect();
                if fields.len() >= 2 {
                    let name = fields[0].clone();
                    let pid = fields[1].parse().ok();
                    out.push((name, pid));
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(output) = std::process::Command::new("ps").args(["-eo", "comm=,pid="]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let mut it = line.split_whitespace();
                if let (Some(name), Some(pid)) = (it.next(), it.next()) {
                    out.push((name.to_string(), pid.parse().ok()));
                }
            }
        }
    }
    out
}

fn strip_exe(name: &str) -> String {
    name.to_lowercase()
        .trim_end_matches(".exe")
        .trim()
        .to_string()
}

/// Scan Program Files (Windows) for installed executables, depth + count capped.
pub fn installed_executables() -> Vec<(String, String)> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        let mut roots = vec![
            std::path::PathBuf::from(r"C:\Program Files"),
            std::path::PathBuf::from(r"C:\Program Files (x86)"),
        ];
        if let Ok(localappdata) = std::env::var("LOCALAPPDATA") {
            roots.push(std::path::PathBuf::from(localappdata).join("Programs"));
        }
        for root in roots {
            scan_dir(&root, 0, 3, &mut out, 500);
            if out.len() >= 500 {
                break;
            }
        }
    }
    out.truncate(500);
    out
}

#[cfg(windows)]
fn scan_dir(dir: &std::path::Path, depth: usize, max_depth: usize, out: &mut Vec<(String, String)>, cap: usize) {
    if depth > max_depth || out.len() >= cap {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_dir(&path, depth + 1, max_depth, out, cap);
        } else if path.extension().map(|e| e == "exe").unwrap_or(false) {
            if let Some(stem) = path.file_stem().map(|s| s.to_string_lossy().to_string()) {
                out.push((stem, path.to_string_lossy().to_string()));
            }
        }
        if out.len() >= cap {
            return;
        }
    }
}

/// Match running + installed apps against the service catalog.
pub fn detect_apps(catalog: &[ServiceApp]) -> Vec<DetectedApp> {
    // executable-stem (lowercase, no ext) → catalog app
    let mut by_exe: HashMap<String, &ServiceApp> = HashMap::new();
    for app in catalog {
        for exe in &app.executables {
            by_exe.insert(strip_exe(exe), app);
        }
        by_exe.insert(strip_exe(&app.name), app);
    }

    let mut seen: HashMap<String, DetectedApp> = HashMap::new();

    // Running processes first (they carry pids).
    for (name, pid) in running_processes() {
        let key = strip_exe(&name);
        if let Some(app) = by_exe.get(&key) {
            seen.entry(key.clone()).or_insert(DetectedApp {
                id: format!("det-{}", app.id),
                name: app.name.clone(),
                executable: name.clone(),
                path: None,
                category: format!("{:?}", app.category),
                running: true,
                pid,
                matched_service_id: Some(app.id.clone()),
            });
        }
    }

    // Installed executables.
    for (stem, path) in installed_executables() {
        let key = stem.to_lowercase();
        if let Some(app) = by_exe.get(&key) {
            seen.entry(key).or_insert(DetectedApp {
                id: format!("det-{}", app.id),
                name: app.name.clone(),
                executable: format!("{stem}.exe"),
                path: Some(path),
                category: format!("{:?}", app.category),
                running: false,
                pid: None,
                matched_service_id: Some(app.id.clone()),
            });
        }
    }

    seen.into_values().collect()
}