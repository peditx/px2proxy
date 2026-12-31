//! Node latency probing + running/installed app detection.
use crate::models::{DetectedApp, ProbeResult, ProxyNode, ServiceApp};
use crate::proxy::socks5;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn round_ms(ms: f64) -> f64 {
    (ms * 10.0).round() / 10.0
}

/// Stability rounds per profile test. One fast sample proved nothing in
/// the field: Discord showed green, then its UDP association died and
/// voice ping hit 5000 ms. A config is only "stable" after every SOCKS
/// round below AND a sustained UDP association stay healthy.
pub const STABILITY_ROUNDS: u32 = 5;
const STABILITY_ROUND_GAP: Duration = Duration::from_millis(750);
const UDP_STABILITY_PACKETS: u32 = 12;
const UDP_STABILITY_INTERVAL: Duration = Duration::from_millis(500);
/// Bulk profile test is intentionally lighter than a single-node test:
/// 105 configs x the full 5-round/6-second probe saturated the uplink and
/// disturbed the connected node. Three rounds + a 1.5 s UDP association
/// still expose dead/unstable configs; a single test keeps full depth.
pub const BULK_STABILITY_ROUNDS: u32 = 3;
const BULK_ROUND_GAP: Duration = Duration::from_millis(200);
const BULK_UDP_PACKETS: u32 = 6;
const BULK_UDP_INTERVAL: Duration = Duration::from_millis(250);
/// Dead-config fast fail: this many opening SOCKS rounds failing with
/// zero successes ends the test immediately (the IPv6
/// "invalid argument" shape fails instantly in the core, yet the old
/// test still burned all 5 rounds plus the 6 s UDP probe per config,
/// so a 105-node subscription test crawled). One success anywhere
/// disables fast fail: a flaky-but-alive config gets the full
/// stability measurement and is judged unstable, not dead.
const FAST_FAIL_ROUNDS: u32 = 2;

fn should_fast_fail(failed_rounds: u32, successful_rounds: usize) -> bool {
    successful_rounds == 0 && failed_rounds >= FAST_FAIL_ROUNDS
}

/// Bulk rounds use a short 2 s timeout for speed, so a slow-but-alive
/// config can fail every bulk round. Before bulk may persist it as
/// dead, one confirmation round with a generous timeout must also
/// fail; a success there reports the node alive-but-unstable.
fn bulk_needs_confirmation(bulk: bool, successful_rounds: usize) -> bool {
    bulk && successful_rounds == 0
}
const BULK_CONFIRM_TIMEOUT: Duration = Duration::from_secs(6);

fn stability_verdict(
    expected_rounds: u32,
    round_medians: &[f64],
    socks_loss_percent: f64,
    udp: Option<crate::proxy::socks5::UdpStability>,
) -> (bool, f64, f64, bool) {
    let jitter = if round_medians.len() > 1 {
        round_medians.iter().cloned().fold(f64::MIN, f64::max)
            - round_medians.iter().cloned().fold(f64::MAX, f64::min)
    } else {
        0.0
    };
    let median = crate::health::median_ms(round_medians).unwrap_or(0.0);
    let (udp_ok, udp_loss) = match udp {
        Some(u) => (u.received > 0, u.loss_percent),
        None => (false, 100.0),
    };
    // Jitter allowance scales with the path: a 400 ms Berlin-WS tunnel is
    // slow (shown poor/red by latency) but not automatically "unstable"
    // for ±80 ms; a 60 ms path swinging by 300 ms is.
    let jitter_limit = (median * 0.75).max(80.0);
    let stable = round_medians.len() == expected_rounds as usize
        && socks_loss_percent <= 10.0
        && jitter <= jitter_limit
        && udp_loss <= 10.0;
    (stable, jitter, udp_loss, udp_ok)
}

/// Probe one node.
///
/// Running node (`running_socks_port` = its own core SOCKS inbound):
/// [`STABILITY_ROUNDS`] warm SOCKS RTT rounds spaced over several
/// seconds, in parallel with a sustained UDP association probe
/// ([`socks5::udp_stability_probe`]). `stable` requires all rounds,
/// low loss/jitter and sustained UDP; anything less is reported as
/// unstable instead of a flattering green. TCPing is measured alongside
/// only as a neutral reference and never drives ok/stable/colour.
///
/// Non-running node: no number at all. Direct TCPing to the server is
/// deliberately NOT a profile ping — it can be green while the config
/// itself is dead. Callers that want a real value start an ephemeral
/// core and probe through its SOCKS port.
pub async fn probe_node(node: &ProxyNode, running_socks_port: Option<u16>, timeout: Duration) -> ProbeResult {
    probe_node_mode(node, running_socks_port, timeout, false).await
}

pub async fn probe_node_mode(
    node: &ProxyNode,
    running_socks_port: Option<u16>,
    timeout: Duration,
    bulk: bool,
) -> ProbeResult {
    let rounds = if bulk { BULK_STABILITY_ROUNDS } else { STABILITY_ROUNDS };
    let tcping = async {
        crate::health::tcp_probe_stats(&node.host, node.port, timeout)
            .await
            .ok()
            .map(|stats| round_ms(stats.median_ms))
    };
    if let Some(port) = running_socks_port {
        let round_timeout = timeout.min(if bulk { Duration::from_secs(2) } else { Duration::from_secs(3) });
        // Spawned so a dead config can abort the 6 s UDP probe and the
        // exit lookup instead of waiting them out (fast fail below).
        let udp_handle = tokio::spawn(async move {
            socks5::udp_stability_probe(port, if bulk { BULK_UDP_PACKETS } else { UDP_STABILITY_PACKETS }, if bulk { BULK_UDP_INTERVAL } else { UDP_STABILITY_INTERVAL })
                .await
                .ok()
        });
        // Auto country grouping comes from the real exit IP through
        // this config, measured in parallel so the stability test does
        // not get longer. Failure keeps the previously detected value.
        let need_exit = !bulk || node.detected_country.is_none();
        let exit_handle = tokio::spawn(async move {
            if need_exit {
                crate::health::exit_info_via_socks(port, if bulk { Duration::from_millis(2500) } else { Duration::from_secs(5) }).await.ok()
            } else { None }
        });
        let tcping_handle = {
            let host = node.host.clone();
            let node_port = node.port;
            tokio::spawn(async move {
                crate::health::tcp_probe_stats(&host, node_port, timeout)
                    .await
                    .ok()
                    .map(|stats| round_ms(stats.median_ms))
            })
        };
        let mut medians = Vec::new();
        let mut failed_samples = 0.0f64;
        let mut failed_rounds = 0u32;
        let mut last_err = String::new();
        for round in 0..rounds {
            if round > 0 {
                tokio::time::sleep(if bulk { BULK_ROUND_GAP } else { STABILITY_ROUND_GAP }).await;
            }
            match crate::health::probe_via_socks_stats(port, round_timeout).await {
                Ok(stats) => {
                    medians.push(stats.median_ms);
                    failed_samples += stats.loss_percent / 100.0
                        * crate::health::RTT_SAMPLES as f64;
                }
                Err(e) => {
                    last_err = format!("{e:#}");
                    failed_samples += crate::health::RTT_SAMPLES as f64;
                    failed_rounds += 1;
                    if !bulk && should_fast_fail(failed_rounds, medians.len()) {
                        break;
                    }
                }
            }
        }
        if bulk_needs_confirmation(bulk, medians.len()) {
            match crate::health::probe_via_socks_stats(port, BULK_CONFIRM_TIMEOUT).await {
                Ok(stats) => {
                    medians.push(stats.median_ms);
                    // Count the confirmation as one successful round;
                    // the failed bulk rounds stay in the loss figure,
                    // so the verdict is alive-but-unstable, never green.
                    failed_samples = (rounds as f64 - 1.0) * crate::health::RTT_SAMPLES as f64
                        + stats.loss_percent / 100.0 * crate::health::RTT_SAMPLES as f64;
                }
                Err(e) => {
                    last_err = format!("{e:#}");
                }
            }
        }
        let total = (rounds as usize * crate::health::RTT_SAMPLES) as f64;
        let socks_loss = failed_samples * 100.0 / total;
        let (udp, exit) = if medians.is_empty() {
            // Dead config: do not wait out the UDP/exit probes.
            udp_handle.abort();
            exit_handle.abort();
            (None, None)
        } else {
            (
                udp_handle.await.ok().flatten(),
                exit_handle.await.ok().flatten(),
            )
        };
        let tcping_ms = tcping_handle.await.ok().flatten();
        let (exit_ip, detected_country) = match exit {
            Some((ip, country)) => (Some(ip), country),
            None => (None, None),
        };
        let (stable, jitter, udp_loss, udp_ok) =
            stability_verdict(rounds, &medians, socks_loss, udp);
        if medians.is_empty() {
            return ProbeResult {
                node_id: node.id.clone(),
                latency_ms: 0.0,
                loss_percent: 100.0,
                ok: false,
                error: Some(if last_err.is_empty() {
                    "stability probe: every SOCKS round failed".into()
                } else {
                    last_err
                }),
                udp_ok,
                stable: false,
                jitter_ms: round_ms(jitter),
                udp_loss_percent: round_ms(udp_loss),
                stability_rounds: rounds,
                tcping_ms,
                exit_ip,
                detected_country,
            };
        }
        let median = crate::health::median_ms(&medians).unwrap_or(0.0);
        return ProbeResult {
            node_id: node.id.clone(),
            latency_ms: round_ms(median),
            loss_percent: round_ms(socks_loss),
            ok: true,
            error: (!stable).then(|| {
                format!(
                    "unstable: {}/{} SOCKS rounds, jitter {:.0} ms, UDP loss {:.0}%",
                    medians.len(),
                    rounds,
                    jitter,
                    udp_loss
                )
            }),
            udp_ok,
            stable,
            jitter_ms: round_ms(jitter),
            udp_loss_percent: round_ms(udp_loss),
            stability_rounds: rounds,
            tcping_ms,
            exit_ip,
            detected_country,
        };
    }
    ProbeResult {
        node_id: node.id.clone(),
        latency_ms: 0.0,
        loss_percent: 100.0,
        ok: false,
        error: Some("config core is not running; end-to-end SOCKS probe unavailable".into()),
        udp_ok: false,
        stable: false,
        jitter_ms: 0.0,
        udp_loss_percent: 100.0,
        stability_rounds: 0,
        tcping_ms: tcping.await,
        exit_ip: None,
        detected_country: None,
    }
}

#[cfg(test)]
mod stability_tests {
    use super::*;

    fn udp(received: u32) -> Option<crate::proxy::socks5::UdpStability> {
        Some(crate::proxy::socks5::UdpStability {
            sent: 12,
            received,
            loss_percent: (12 - received) as f64 * 100.0 / 12.0,
            median_ms: Some(90.0),
            jitter_ms: 10.0,
        })
    }

    #[test]
    fn one_fast_round_is_never_stable() {
        assert!(!stability_verdict(STABILITY_ROUNDS, &[40.0], 0.0, udp(12)).0);
    }

    #[test]
    fn sustained_udp_loss_is_unstable() {
        assert!(!stability_verdict(STABILITY_ROUNDS, &[80.0, 82.0, 81.0, 83.0, 80.0], 0.0, udp(6)).0);
    }

    #[test]
    fn dead_config_fast_fails_but_flaky_alive_does_not() {
        assert!(!should_fast_fail(1, 0));
        assert!(should_fast_fail(2, 0));
        assert!(!should_fast_fail(2, 1));
        assert!(!should_fast_fail(5, 3));
    }

    #[test]
    fn bulk_dead_verdict_needs_long_confirmation() {
        assert!(bulk_needs_confirmation(true, 0));
        assert!(!bulk_needs_confirmation(true, 1));
        assert!(!bulk_needs_confirmation(false, 0));
        assert!(BULK_CONFIRM_TIMEOUT > Duration::from_secs(2));
    }

    #[test]
    fn jitter_spike_is_unstable_but_steady_path_is_stable() {
        assert!(!stability_verdict(STABILITY_ROUNDS, &[60.0, 65.0, 900.0, 62.0, 61.0], 0.0, udp(12)).0);
        assert!(stability_verdict(STABILITY_ROUNDS, &[80.0, 85.0, 82.0, 88.0, 84.0], 0.0, udp(12)).0);
    }
}

/// Probe many running nodes with bounded parallelism. `node_socks_map`
/// maps node id → its running core SOCKS port; absent nodes fail closed
/// (never direct TCPing). Results are returned in input order.
/// results (including `gaming_ready = udp_ok`) into the store is the
/// caller's job.
pub async fn probe_all(
    nodes: &[ProxyNode],
    node_socks_map: &HashMap<String, u16>,
    timeout: Duration,
    concurrency: usize,
    bulk: bool,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicUsize>,
) -> Vec<ProbeResult> {
    use tokio::sync::Semaphore;
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for node in nodes {
        if cancel.load(Ordering::SeqCst) { break; }
        let node = node.clone();
        let running_port = node_socks_map.get(&node.id).copied();
        let sem = sem.clone();
        let cancel = cancel.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            if cancel.load(Ordering::SeqCst) { return None; }
            Some(probe_node_mode(&node, running_port, timeout, bulk).await)
        });
    }
    let mut results = Vec::new();
    while let Some(joined) = set.join_next().await {
        if cancel.load(Ordering::SeqCst) { set.abort_all(); break; }
        if let Ok(Some(r)) = joined { done.fetch_add(1, Ordering::SeqCst); results.push(r); }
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
        if let Ok(output) = crate::proc::std_command("tasklist")
            .args(["/FO", "CSV", "/NH"])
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
        if let Ok(output) = crate::proc::std_command("ps").args(["-eo", "comm=,pid="]).output() {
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

/// Scan common install locations for executables (per-user apps first — they
/// carry the highest signal — then Program Files). Depth + count capped.
pub fn installed_executables() -> Vec<(String, String)> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        let mut roots: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(localappdata) = std::env::var("LOCALAPPDATA") {
            roots.push(std::path::PathBuf::from(localappdata).join("Programs"));
        }
        for p in [r"C:\Program Files", r"C:\Program Files (x86)"] {
            roots.push(std::path::PathBuf::from(p));
        }
        for root in roots {
            scan_dir(&root, 0, 4, &mut out, 1000);
            if out.len() >= 1000 {
                break;
            }
        }
    }
    out.truncate(1000);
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

// ---------------------------------------------------------------------------
// Steam libraries / game detection (Windows)
// ---------------------------------------------------------------------------

/// Quoted segments of one VDF line: `"1" "D:\\SteamLibrary"` → ["1", "D:\\SteamLibrary"].
fn quoted_segments(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        match after.find('"') {
            Some(end) => {
                out.push(after[..end].to_string());
                rest = &after[end + 1..];
            }
            None => break,
        }
    }
    out
}

/// First quoted value following `"key"` (acf manifests).
fn vdf_value(text: &str, key: &str) -> Option<String> {
    let idx = text.find(&format!("\"{key}\""))? + key.len() + 2;
    let rest = &text[idx..];
    let start = rest.find('"')? + 1;
    let end = start + rest[start..].find('"')?;
    Some(rest[start..end].replace("\\\\", "\\"))
}

/// All Steam library roots: registry InstallPath + libraryfolders.vdf + defaults.
#[cfg(windows)]
fn steam_libraries() -> Vec<String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    let mut roots: Vec<String> = Vec::new();
    for (hive, path) in [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam"),
        (HKEY_CURRENT_USER, r"Software\Valve\Steam"),
    ] {
        if let Ok(key) = winreg::RegKey::predef(hive).open_subkey(path) {
            if let Ok(install) = key.get_value::<String, _>("InstallPath") {
                roots.push(install);
            }
        }
    }
    for p in [
        r"C:\Program Files (x86)\Steam",
        r"C:\Program Files\Steam",
        r"D:\Steam",
        r"D:\SteamLibrary",
    ] {
        roots.push(p.to_string());
    }

    let mut libs: Vec<String> = Vec::new();
    for root in roots {
        let root_path = std::path::PathBuf::from(&root);
        if root_path.join("steamapps").is_dir() {
            let s = root_path.to_string_lossy().to_string();
            if !libs.iter().any(|l| l.eq_ignore_ascii_case(&s)) {
                libs.push(s);
            }
        }
        // Extra libraries declared in libraryfolders.vdf.
        let vdf = root_path.join("steamapps").join("libraryfolders.vdf");
        if let Ok(vdf) = std::fs::read_to_string(&vdf) {
            for line in vdf.lines() {
                if let Some(value) = quoted_segments(line).get(1) {
                    let pb = std::path::PathBuf::from(value);
                    if pb.join("steamapps").is_dir() {
                        let s = pb.to_string_lossy().to_string();
                        if !libs.iter().any(|l| l.eq_ignore_ascii_case(&s)) {
                            libs.push(s);
                        }
                    }
                }
            }
        }
    }
    libs
}

fn is_redist_exe(name: &str) -> bool {
    let n = name.to_lowercase();
    ["vcredist", "uninstall", "dxsetup", "crashhandler", "reporter", "eac", "battleye", "redist"]
        .iter()
        .any(|&k| n.contains(k))
}

/// Most likely main executable of a game folder (first non-redist exe).
#[cfg(windows)]
fn game_main_exe(gamedir: &std::path::Path) -> Option<(String, String)> {
    let entries = std::fs::read_dir(gamedir).ok()?;
    let mut exes: Vec<(String, String)> = entries
        .flatten()
        .filter(|e| e.path().is_file())
        .filter(|e| e.path().extension().map(|x| x == "exe").unwrap_or(false))
        .map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            (name, e.path().to_string_lossy().to_string())
        })
        .filter(|(name, _)| !is_redist_exe(name))
        .collect();
    exes.sort();
    exes.into_iter().next()
}

/// One `appmanifest_*.acf` → DetectedApp (matched to the catalog by app id,
/// or unmatched so the user can still route it as a custom app).
#[cfg(windows)]
fn manifest_detected(
    text: &str,
    catalog: &[ServiceApp],
    steamapps: &std::path::Path,
) -> Option<DetectedApp> {
    let appid = vdf_value(text, "appid")?.parse::<u32>().ok()?;
    let name = vdf_value(text, "name").unwrap_or_else(|| format!("Steam App {appid}"));
    let installdir = vdf_value(text, "installdir").unwrap_or_default();
    let matched = catalog.iter().find(|a| a.steam_app_id == Some(appid));
    let (executable, path) = if installdir.is_empty() {
        (format!("{name}.exe"), None)
    } else {
        match game_main_exe(&steamapps.join("common").join(&installdir)) {
            Some((exe, p)) => (exe, Some(p)),
            None => (format!("{installdir}.exe"), None),
        }
    };
    Some(DetectedApp {
        id: format!("steam-{appid}"),
        name: matched.map(|m| m.name.clone()).unwrap_or(name),
        executable,
        path,
        category: "games".to_string(),
        running: false,
        pid: None,
        matched_service_id: matched.map(|m| m.id.clone()),
    })
}

/// Installed Steam games across every library.
#[cfg(windows)]
pub fn installed_steam_games(catalog: &[ServiceApp]) -> Vec<DetectedApp> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    'libs: for lib in steam_libraries() {
        let steamapps = std::path::Path::new(&lib).join("steamapps");
        let Ok(entries) = std::fs::read_dir(&steamapps) else {
            continue;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if !(fname.starts_with("appmanifest_") && fname.ends_with(".acf")) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            if let Some(det) = manifest_detected(&text, catalog, &steamapps) {
                if seen.insert(det.id.clone()) {
                    out.push(det);
                    if out.len() >= 300 {
                        break 'libs;
                    }
                }
            }
        }
    }
    out
}

/// Scan a user-chosen folder: Steam manifests + catalog-matched executables.
#[cfg(windows)]
pub fn scan_folder(root: &str, catalog: &[ServiceApp]) -> Vec<DetectedApp> {
    let mut by_exe: HashMap<String, &ServiceApp> = HashMap::new();
    for app in catalog {
        for exe in &app.executables {
            by_exe.insert(strip_exe(exe), app);
        }
        by_exe.insert(strip_exe(&app.name), app);
    }
    let mut out: Vec<DetectedApp> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    scan_walk(
        std::path::Path::new(root),
        0,
        4,
        catalog,
        &by_exe,
        &mut out,
        &mut seen,
    );
    out
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn scan_walk(
    dir: &std::path::Path,
    depth: usize,
    max_depth: usize,
    catalog: &[ServiceApp],
    by_exe: &HashMap<String, &ServiceApp>,
    out: &mut Vec<DetectedApp>,
    seen: &mut std::collections::HashSet<String>,
) {
    if depth > max_depth || out.len() >= 1200 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_walk(&path, depth + 1, max_depth, catalog, by_exe, out, seen);
        } else {
            let fname = entry.file_name().to_string_lossy().to_string();
            let lower = fname.to_lowercase();
            if lower.starts_with("appmanifest_") && lower.ends_with(".acf") {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    // The manifest's own directory is the steamapps dir.
                    let steamapps = path
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    if let Some(det) = manifest_detected(&text, catalog, &steamapps) {
                        if seen.insert(det.id.clone()) {
                            out.push(det);
                        }
                    }
                }
            } else if lower.ends_with(".exe") {
                if let Some(app) = by_exe.get(&strip_exe(&fname)) {
                    let key = format!("exe-{}", app.id);
                    if seen.insert(key.clone()) {
                        out.push(DetectedApp {
                            id: key,
                            name: app.name.clone(),
                            executable: fname.clone(),
                            path: Some(path.to_string_lossy().to_string()),
                            category: format!("{:?}", app.category),
                            running: false,
                            pid: None,
                            matched_service_id: Some(app.id.clone()),
                        });
                    }
                }
            }
        }
        if out.len() >= 1200 {
            return;
        }
    }
}

/// Folder scanning is Windows-only (the app targets Windows).
#[cfg(not(windows))]
pub fn scan_folder(_root: &str, _catalog: &[ServiceApp]) -> Vec<DetectedApp> {
    Vec::new()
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

    // Steam libraries: installed games — matched to the catalog by app id,
    // and unmatched ones too (the user can route them as custom apps).
    #[cfg(windows)]
    {
        let routed: std::collections::HashSet<String> = seen
            .values()
            .filter_map(|d| d.matched_service_id.clone())
            .collect();
        for det in installed_steam_games(catalog) {
            let already = det
                .matched_service_id
                .as_deref()
                .map(|id| routed.contains(id))
                .unwrap_or(false);
            if !already {
                seen.insert(det.id.clone(), det);
            }
        }
    }

    seen.into_values().collect()
}