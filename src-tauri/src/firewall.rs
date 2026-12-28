//! Firewall kill switch (Windows): `netsh advfirewall` outbound block
//! rules for the executables of proxied apps, so their traffic cannot
//! leak direct when the tunnel drops.
//!
//! Design notes (why it works this way):
//! - Rules are *armed* for the whole session but only *blocking* while
//!   the tunnel is not verified-connected (Connecting / Reconnecting /
//!   dropped). A permanently-enabled per-program block would also block
//!   the app while connected: Windows Firewall authorizes the connect
//!   (ALE layer) before WinDivert/sing-box ever sees the packet, so the
//!   proxied app could never connect at all. Arming + toggling
//!   `enable=yes/no` on gate pass/drop gives the same leak protection
//!   without breaking the tunnel it protects.
//! - Rules are scoped per proxied-app program path, never global: a
//!   global outbound or DNS (port 53) block cannot carve out the cores
//!   (an explicit block beats any allow rule), so it would break core
//!   bootstrap DNS — including the reconnect that is supposed to heal
//!   the tunnel — and direct apps' DNS. Per-program rules cover DNS
//!   too; explicit per-program UDP/TCP 53 rules are added alongside the
//!   full block so the DNS intent is visible in the firewall console.
//! - Only known full paths can be blocked (`program=` needs one; the
//!   catalog mostly lists bare exe names). Paths are collected from
//!   catalog/custom entries that carry a full path, running processes,
//!   and the scanner (installed + Steam). If none are known, nothing is
//!   armed and the limitation is logged — never a fake "protected".
//! - Core binaries, px2proxy itself and Windows system binaries are
//!   never blocked, so this can never take the machine offline.
//! - Created rule names are recorded in `firewall-backup.json` BEFORE
//!   the rules are added, so a crash mid-apply or mid-session can be
//!   cleaned up on the next connect/disconnect/status poll. If the
//!   backup file itself is lost, leftover `px2proxy-ks-*` rules are
//!   found by scanning `netsh ... show rule name=all`.
//!
//! Non-Windows: every operation is a no-op reporting "not armed".

use crate::logs;
use crate::models::{AppRoutingMode, LogLevel, ProtocolRoute, RoutingAction, ServiceApp, Store};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Cap on blocked programs: each program costs 3 netsh rules (full
/// block + DNS UDP + DNS TCP), and netsh calls are sequential.
pub const MAX_PROGRAMS: usize = 12;

const RULE_PREFIX: &str = "px2proxy-ks-";

/// Record of the rules we created, for exact cleanup after a crash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallBackup {
    pub version: u32,
    pub rules: Vec<String>,
    pub programs: Vec<String>,
    pub created_at_ms: i64,
}

pub fn backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join("firewall-backup.json")
}

/// Outcome of an apply attempt; `armed` is the honest truth the status
/// payload reports as `killSwitchActive`.
#[derive(Debug, Clone, Default)]
pub struct ApplyOutcome {
    pub armed: bool,
    pub programs: usize,
    pub note: Option<String>,
}

/// One netsh rule to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    pub name: String,
    pub args: Vec<String>,
}

fn fnv1a_hex(s: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", (hash ^ (hash >> 32)) as u32)
}

/// Build the rule set for `programs` (already capped/filtered). Pure:
/// the same programs always produce the same rule names, so cleanup by
/// name works even without the backup file.
pub fn rule_specs(programs: &[String]) -> Vec<RuleSpec> {
    let mut out = Vec::new();
    for (i, program) in programs.iter().enumerate() {
        let hash = fnv1a_hex(&program.to_lowercase());
        let base = |name: String, extra: &[&str]| {
            let mut args = vec![
                "advfirewall".to_string(),
                "firewall".to_string(),
                "add".to_string(),
                "rule".to_string(),
                format!("name={name}"),
                "dir=out".to_string(),
                "action=block".to_string(),
                format!("program={program}"),
                "enable=yes".to_string(),
                "profile=any".to_string(),
                "remoteip=any".to_string(),
            ];
            args.extend(extra.iter().map(|s| s.to_string()));
            RuleSpec { name, args }
        };
        out.push(base(format!("{RULE_PREFIX}{i}-{hash}"), &[]));
        out.push(base(
            format!("{RULE_PREFIX}dns-udp-{i}-{hash}"),
            &["protocol=UDP", "remoteport=53"],
        ));
        out.push(base(
            format!("{RULE_PREFIX}dns-tcp-{i}-{hash}"),
            &["protocol=TCP", "remoteport=53"],
        ));
    }
    out
}

/// File names that must never be blocked: our cores, px2proxy itself,
/// and Windows system processes (blocking any of these could take the
/// machine or the tunnel offline).
const NEVER_BLOCK: &[&str] = &[
    "px2proxy.exe",
    "sing-box-extended.exe",
    "sing-box.exe",
    "xray.exe",
    "xray-pattn.exe",
    "aether.exe",
    "svchost.exe",
    "explorer.exe",
    "dllhost.exe",
    "conhost.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "winlogon.exe",
    "wininit.exe",
    "spoolsv.exe",
    "dwm.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "smss.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
];

/// True when `path` is a full Windows exe path we may block: absolute,
/// `.exe`, not under the Windows directory, not a core/system binary.
pub fn is_blockable_path(path: &str) -> bool {
    let p = path.trim().replace('/', "\\");
    let lower = p.to_lowercase();
    if !lower.ends_with(".exe") {
        return false;
    }
    // Absolute: drive-letter (C:\...) or UNC (\\server\share\...).
    let bytes = p.as_bytes();
    let drive_abs =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if !drive_abs && !p.starts_with("\\\\") {
        return false;
    }
    // Never anything inside the Windows directory itself.
    let windir = std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".to_string())
        .to_lowercase()
        .replace('/', "\\");
    if lower.starts_with(&format!("{windir}\\")) || lower.contains("\\windows\\system32\\") {
        return false;
    }
    let file_name = lower.rsplit('\\').next().unwrap_or("");
    if NEVER_BLOCK.contains(&file_name) {
        return false;
    }
    // Never our own executable, whatever it was renamed to.
    if let Ok(exe) = std::env::current_exe() {
        if exe.to_string_lossy().to_lowercase().replace('/', "\\") == lower {
            return false;
        }
    }
    true
}

/// True when a rule actually sends traffic through the tunnel (so a
/// drop could leak it). Direct+UDP-boost keeps TCP direct on purpose
/// and Custom with both protocols direct proxies nothing — blocking
/// those programs wholesale would break intentional direct traffic.
pub fn rule_is_proxied(rule: &crate::models::AppRuleState) -> bool {
    if rule.action != RoutingAction::Proxy {
        return false;
    }
    match rule.routing_mode {
        AppRoutingMode::Custom => {
            rule.tcp_route == ProtocolRoute::Config || rule.udp_route == ProtocolRoute::Config
        }
        AppRoutingMode::Full | AppRoutingMode::Shunt | AppRoutingMode::GameplayDirect => true,
    }
}

/// Collect full executable paths of proxied services, best signal
/// first: catalog/custom full paths, running processes, scanner
/// matches (installed + Steam), installed-executable scan. Blocking
/// disk/process scans — call from `spawn_blocking`.
pub fn collect_program_paths(store: &Store, catalog: &[ServiceApp]) -> Vec<String> {
    let proxied_ids: HashSet<&str> = store
        .app_rules
        .iter()
        .filter(|(_, r)| rule_is_proxied(r))
        .map(|(id, _)| id.as_str())
        .collect();
    if proxied_ids.is_empty() {
        return Vec::new();
    }
    // All services the UI knows about, plus custom ones from the store
    // (the catalog snapshot should already contain them; belt and braces).
    let mut services: Vec<&ServiceApp> = catalog.iter().collect();
    for svc in &store.custom_services {
        if !services.iter().any(|s| s.id == svc.id) {
            services.push(svc);
        }
    }
    let mut wanted_exes: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |path: &str, out: &mut Vec<String>| {
        let normalized = path.trim().replace('/', "\\");
        if is_blockable_path(&normalized) && seen.insert(normalized.to_lowercase()) {
            out.push(normalized);
        }
    };
    for svc in services
        .iter()
        .filter(|s| proxied_ids.contains(s.id.as_str()))
    {
        for exe in &svc.executables {
            let exe = exe.trim();
            if exe.contains('\\') || exe.contains('/') {
                push(exe, &mut out);
                if let Some(name) = exe.rsplit(['\\', '/']).next() {
                    wanted_exes.insert(name.to_lowercase());
                }
            } else if !exe.is_empty() {
                wanted_exes.insert(exe.to_lowercase());
            }
        }
    }
    #[cfg(windows)]
    {
        for path in running_process_paths(&wanted_exes) {
            push(&path, &mut out);
        }
        for app in crate::scanner::detect_apps(catalog) {
            if let (Some(sid), Some(path)) = (&app.matched_service_id, &app.path) {
                if proxied_ids.contains(sid.as_str()) {
                    push(path, &mut out);
                }
            }
        }
        for (stem, path) in crate::scanner::installed_executables() {
            if wanted_exes.contains(&format!("{}.exe", stem.to_lowercase())) {
                push(&path, &mut out);
            }
        }
    }
    out
}

/// Full paths of running processes whose image name is in `wanted`
/// (lower-case exe names), via ToolHelp + QueryFullProcessImageNameW.
#[cfg(windows)]
fn running_process_paths(wanted: &HashSet<String>) -> Vec<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if wanted.is_empty() {
        return Vec::new();
    }
    let own_pid = std::process::id();
    let mut out = Vec::new();
    // SAFETY: standard ToolHelp iteration; every handle is closed.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap as isize == -1 {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut entry) != 0;
        while ok {
            let pid = entry.th32ProcessID;
            if pid != own_pid && pid != 0 && pid != 4 {
                let name_len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]).to_lowercase();
                if wanted.contains(&name) {
                    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !handle.is_null() {
                        let mut buf = [0u16; 1024];
                        let mut len = buf.len() as u32;
                        let got = QueryFullProcessImageNameW(
                            handle,
                            PROCESS_NAME_WIN32,
                            buf.as_mut_ptr(),
                            &mut len,
                        );
                        CloseHandle(handle);
                        if got != 0 {
                            out.push(String::from_utf16_lossy(&buf[..len as usize]));
                        }
                    }
                }
            }
            ok = Process32NextW(snap, &mut entry) != 0;
        }
        CloseHandle(snap);
    }
    out
}

/// Programs of the currently armed rules, if any (lets reconnect
/// attempts reuse them instead of rescanning the disk each time).
pub fn armed_programs(data_dir: &Path) -> Option<Vec<String>> {
    read_backup(data_dir)
        .map(|b| b.programs)
        .filter(|p| !p.is_empty())
}

fn read_backup(data_dir: &Path) -> Option<FirewallBackup> {
    std::fs::read_to_string(backup_path(data_dir))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
}

fn write_backup(data_dir: &Path, backup: &FirewallBackup) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let body = serde_json::to_string_pretty(backup)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(backup_path(data_dir), body)
}

/// Run one netsh command hidden, with a timeout. Windows only in
/// effect; other platforms report failure without spawning anything.
#[cfg(windows)]
async fn netsh(args: &[String]) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new("netsh");
    cmd.args(args);
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    match tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).to_string()),
        Ok(Ok(out)) => Err(format!(
            "netsh {} failed: {}",
            args.get(2).map(String::as_str).unwrap_or(""),
            String::from_utf8_lossy(&out.stdout).trim()
        )),
        Ok(Err(e)) => Err(format!("could not run netsh: {e}")),
        Err(_) => Err("netsh timed out".to_string()),
    }
}

#[cfg(not(windows))]
async fn netsh(_args: &[String]) -> Result<String, String> {
    Err("kill switch is only supported on Windows".to_string())
}

async fn delete_rules(names: &[String]) -> bool {
    let mut all_ok = true;
    for name in names {
        let args = vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "delete".to_string(),
            "rule".to_string(),
            format!("name={name}"),
        ];
        if let Err(e) = netsh(&args).await {
            // "No rules match" after a partial cleanup is fine.
            if !e.to_lowercase().contains("no rules match") {
                all_ok = false;
                logs::record(
                    LogLevel::Warn,
                    "kill-switch",
                    format!("could not delete firewall rule {name}: {e}"),
                );
            }
        }
    }
    all_ok
}

/// Arm the kill switch for `programs` (blocking immediately — callers
/// disable blocking once the tunnel is verified-connected). Reuses
/// existing rules when the program set is unchanged. On any failure
/// everything created is rolled back and `armed` is false.
pub async fn apply(data_dir: &Path, programs: &[String]) -> ApplyOutcome {
    if !cfg!(windows) {
        logs::record(
            LogLevel::Warn,
            "kill-switch",
            "kill switch is enabled but only supported on Windows — not armed",
        );
        return ApplyOutcome {
            armed: false,
            programs: 0,
            note: Some("kill switch is only supported on Windows".into()),
        };
    }
    let mut programs: Vec<String> = programs
        .iter()
        .filter(|p| is_blockable_path(p))
        .cloned()
        .collect();
    if programs.len() > MAX_PROGRAMS {
        logs::record(
            LogLevel::Warn,
            "kill-switch",
            format!(
                "{} proxied program paths known; blocking the first {MAX_PROGRAMS} only",
                programs.len()
            ),
        );
        programs.truncate(MAX_PROGRAMS);
    }
    if programs.is_empty() {
        // Never leave a previous session's rules blocking.
        remove(data_dir, true).await;
        // No global fallback: a global/DNS block would break core
        // bootstrap and direct DNS (see module docs). Say so honestly.
        logs::record(
            LogLevel::Warn,
            "kill-switch",
            "kill switch enabled but no proxied app executable paths are known \
             (catalog lists bare exe names and none were found running/installed) — \
             not armed; launch or install a proxied app, or add it as a custom app \
             with its full path",
        );
        return ApplyOutcome {
            armed: false,
            programs: 0,
            note: Some("no proxied app executable paths known".into()),
        };
    }
    // Same program set as the live rules: just (re-)enable blocking.
    if let Some(existing) = read_backup(data_dir) {
        let mut a: Vec<String> = existing.programs.iter().map(|p| p.to_lowercase()).collect();
        let mut b: Vec<String> = programs.iter().map(|p| p.to_lowercase()).collect();
        a.sort();
        b.sort();
        if a == b {
            // Verify the rules really still exist (deleted externally
            // would make "armed" a lie); recreate when they do not.
            let exists = match existing.rules.first() {
                Some(name) => netsh(&[
                    "advfirewall".to_string(),
                    "firewall".to_string(),
                    "show".to_string(),
                    "rule".to_string(),
                    format!("name={name}"),
                ])
                .await
                .is_ok(),
                None => false,
            };
            if exists {
                set_blocking(data_dir, true).await;
                return ApplyOutcome {
                    armed: true,
                    programs: programs.len(),
                    note: None,
                };
            }
            logs::record(
                LogLevel::Warn,
                "kill-switch",
                "armed rules missing from the firewall — recreating them",
            );
        }
        // Different set: remove the old rules before arming the new.
        remove(data_dir, true).await;
    }
    // Delete any leftover/duplicate rules with our prefix first:
    // netsh allows duplicate names and set/delete then hit only one.
    remove(data_dir, true).await;
    let specs = rule_specs(&programs);
    let backup = FirewallBackup {
        version: 1,
        rules: specs.iter().map(|s| s.name.clone()).collect(),
        programs: programs.clone(),
        created_at_ms: crate::models::now_ms(),
    };
    // Backup first: a crash after this point still cleans up by name.
    if let Err(e) = write_backup(data_dir, &backup) {
        logs::record(
            LogLevel::Error,
            "kill-switch",
            format!("could not write firewall backup, not arming: {e}"),
        );
        return ApplyOutcome {
            armed: false,
            programs: 0,
            note: Some(format!("firewall backup failed: {e}")),
        };
    }
    let mut created: Vec<String> = Vec::new();
    for spec in &specs {
        match netsh(&spec.args).await {
            Ok(_) => created.push(spec.name.clone()),
            Err(e) => {
                logs::record(
                    LogLevel::Error,
                    "kill-switch",
                    format!(
                        "could not create firewall rule {} ({e}) — rolling back; \
                         kill switch NOT armed (admin rights required?)",
                        spec.name
                    ),
                );
                delete_rules(&created).await;
                let _ = std::fs::remove_file(backup_path(data_dir));
                return ApplyOutcome {
                    armed: false,
                    programs: 0,
                    note: Some(e),
                };
            }
        }
    }
    logs::record(
        LogLevel::Info,
        "kill-switch",
        format!(
            "armed: {} firewall rule(s) blocking {} proxied program(s) while the tunnel is down",
            specs.len(),
            programs.len()
        ),
    );
    ApplyOutcome {
        armed: true,
        programs: programs.len(),
        note: None,
    }
}

/// Enable/disable blocking on the armed rules. Returns true when every
/// rule was toggled (or there is nothing armed).
pub async fn set_blocking(data_dir: &Path, blocking: bool) -> bool {
    let Some(backup) = read_backup(data_dir) else {
        return true;
    };
    if !cfg!(windows) {
        return true;
    }
    let mut all_ok = true;
    for name in &backup.rules {
        let args = vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "set".to_string(),
            "rule".to_string(),
            format!("name={name}"),
            "new".to_string(),
            format!("enable={}", if blocking { "yes" } else { "no" }),
        ];
        if let Err(e) = netsh(&args).await {
            all_ok = false;
            logs::record(
                LogLevel::Error,
                "kill-switch",
                format!(
                    "could not {} firewall rule {name}: {e}",
                    if blocking { "enable" } else { "disable" }
                ),
            );
        }
    }
    if !all_ok && !blocking {
        // A rule we cannot disable must not keep blocking proxied
        // apps while the tunnel is verified: delete them outright.
        logs::record(LogLevel::Warn, "kill-switch", "could not disable kill-switch rules — deleting them so proxied apps are not blocked while connected");
        return remove(data_dir, true).await;
    }
    if all_ok {
        logs::record(
            LogLevel::Info,
            "kill-switch",
            if blocking {
                "blocking proxied apps (tunnel not verified)"
            } else {
                "proxied apps unblocked (tunnel verified)"
            },
        );
    }
    all_ok
}

/// Delete the armed rules and the backup. With `scan_if_no_backup`,
/// leftover `px2proxy-ks-*` rules are also found by scanning netsh
/// output (backup file lost). Returns true when nothing is left.
pub async fn remove(data_dir: &Path, scan_if_no_backup: bool) -> bool {
    if !cfg!(windows) {
        let _ = std::fs::remove_file(backup_path(data_dir));
        return true;
    }
    let names = match read_backup(data_dir) {
        Some(backup) => backup.rules,
        None if scan_if_no_backup => scan_leftover_rule_names().await,
        None => Vec::new(),
    };
    let ok = delete_rules(&names).await;
    if ok {
        let _ = std::fs::remove_file(backup_path(data_dir));
        if !names.is_empty() {
            logs::record(
                LogLevel::Info,
                "kill-switch",
                format!("removed {} firewall rule(s)", names.len()),
            );
        }
    }
    ok
}

/// Crash recovery: delete leftover kill-switch rules from a previous
/// run. Callers must only invoke this when no live session owns the
/// rules (disconnected status + not armed in state).
pub async fn cleanup_leftover(data_dir: &Path) -> bool {
    if read_backup(data_dir).is_none() && !cfg!(windows) {
        return true;
    }
    let had_backup = backup_path(data_dir).exists();
    let ok = remove(data_dir, true).await;
    if ok && had_backup {
        logs::record(
            LogLevel::Info,
            "kill-switch",
            "cleaned up leftover kill-switch rules from a previous session",
        );
    }
    ok
}

/// Parse `netsh advfirewall firewall show rule name=all` for our rule
/// names. Pure over the output text so it is unit-testable.
pub fn parse_leftover_rule_names(show_output: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in show_output.lines() {
        let line = line.trim();
        // Localized netsh still prints "Rule Name:" in en-US; other
        // locales differ, so also accept any line whose value after
        // the first ':' is exactly one of our rule names.
        let Some((_, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.starts_with(RULE_PREFIX)
            && !value.contains(char::is_whitespace)
            && !names.iter().any(|n| n == value)
        {
            names.push(value.to_string());
        }
    }
    names
}

#[cfg(windows)]
async fn scan_leftover_rule_names() -> Vec<String> {
    let args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "show".to_string(),
        "rule".to_string(),
        "name=all".to_string(),
    ];
    match netsh(&args).await {
        Ok(out) => parse_leftover_rule_names(&out),
        Err(e) => {
            logs::record(
                LogLevel::Warn,
                "kill-switch",
                format!("could not scan for leftover firewall rules: {e}"),
            );
            Vec::new()
        }
    }
}

#[cfg(not(windows))]
async fn scan_leftover_rule_names() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AppRuleState;

    #[test]
    fn rule_specs_are_deterministic_and_scoped() {
        let programs = vec![
            r"C:\Games\Overwatch.exe".to_string(),
            r"D:\Steam\steamapps\common\CS2\cs2.exe".to_string(),
        ];
        // Delete any leftover/duplicate rules with our prefix first:
    // netsh allows duplicate names and set/delete then hit only one.
    remove(data_dir, true).await;
    let specs = rule_specs(&programs);
        assert_eq!(specs.len(), 6);
        assert_eq!(specs, rule_specs(&programs));
        for spec in &specs {
            assert!(spec.name.starts_with("px2proxy-ks-"), "{}", spec.name);
            assert!(spec.args.iter().any(|a| a == "dir=out"));
            assert!(spec.args.iter().any(|a| a == "action=block"));
            assert!(spec.args.iter().any(|a| a.starts_with("program=")));
        }
        // Full block has no port restriction; DNS rules pin port 53.
        assert!(!specs[0].args.iter().any(|a| a.starts_with("remoteport")));
        assert!(specs[1].args.iter().any(|a| a == "protocol=UDP"));
        assert!(specs[1].args.iter().any(|a| a == "remoteport=53"));
        assert!(specs[2].args.iter().any(|a| a == "protocol=TCP"));
        // Unique names.
        let mut names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), specs.len());
    }

    #[test]
    fn blockable_path_rejects_system_core_and_relative() {
        assert!(is_blockable_path(r"C:\Games\Overwatch.exe"));
        assert!(is_blockable_path(r"D:\Program Files (x86)\Steam\steam.exe"));
        assert!(!is_blockable_path("Overwatch.exe"));
        assert!(!is_blockable_path(r"Games\Overwatch.exe"));
        assert!(!is_blockable_path(r"C:\Windows\System32\svchost.exe"));
        assert!(!is_blockable_path(r"C:\Windows\explorer.exe"));
        assert!(!is_blockable_path(
            r"C:\Users\x\AppData\px2proxy\cores\sing-box.exe"
        ));
        assert!(!is_blockable_path(r"C:\Apps\px2proxy.exe"));
        assert!(!is_blockable_path(r"C:\Games\readme.txt"));
    }

    #[test]
    fn proxied_rule_detection() {
        let mut rule = AppRuleState {
            action: RoutingAction::Proxy,
            ..Default::default()
        };
        assert!(rule_is_proxied(&rule));
        rule.routing_mode = AppRoutingMode::Custom;
        rule.tcp_route = ProtocolRoute::Direct;
        rule.udp_route = ProtocolRoute::Direct;
        assert!(!rule_is_proxied(&rule));
        rule.udp_route = ProtocolRoute::Config;
        assert!(rule_is_proxied(&rule));
        rule.action = RoutingAction::Direct;
        rule.udp_boost = true;
        assert!(!rule_is_proxied(&rule));
        rule.action = RoutingAction::Block;
        assert!(!rule_is_proxied(&rule));
    }

    #[test]
    fn backup_roundtrip_and_leftover_parse() {
        let backup = FirewallBackup {
            version: 1,
            rules: vec!["px2proxy-ks-0-abcd1234".into()],
            programs: vec![r"C:\Games\Overwatch.exe".into()],
            created_at_ms: 42,
        };
        let body = serde_json::to_string(&backup).unwrap();
        let back: FirewallBackup = serde_json::from_str(&body).unwrap();
        assert_eq!(backup, back);

        let show = "\
Rule Name:                            px2proxy-ks-0-abcd1234
Enabled:                              Yes
Rule Name:                            Core Networking - DNS (UDP-Out)
Rule Name:                            px2proxy-ks-dns-udp-0-abcd1234
Rule Name:                            px2proxy-ks-0-abcd1234
";
        assert_eq!(
            parse_leftover_rule_names(show),
            vec![
                "px2proxy-ks-0-abcd1234".to_string(),
                "px2proxy-ks-dns-udp-0-abcd1234".to_string()
            ]
        );
    }
}
