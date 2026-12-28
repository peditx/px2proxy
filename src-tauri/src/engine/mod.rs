//! Core engine lifecycle: locate/install xray & sing-box, generate config,
//! spawn the managed child process, wait for its local port, and tear it down.
use crate::config;
use crate::models::{CoreEngine, ProxyNode, ProxySettings, ServiceApp, Store};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::{Child, Command};

#[derive(Debug, Clone, Copy)]
pub struct CoreSpec {
    pub engine: CoreEngine,
    /// File name stored in `{data_dir}/cores` (also used for the PATH lookup).
    pub bin_name: &'static str,
    /// File name inside the downloaded release archive. Differs from
    /// `bin_name` for PattN, whose archive ships `xray.exe` but is stored
    /// under a distinct name so it never collides with stock Xray.
    pub archive_name: &'static str,
    pub repo: &'static str,
    /// Substring that identifies the Windows x64 asset in the release.
    pub asset_hint: &'static str,
    /// Pinned release tag this app's config generation was validated
    /// against (sing-box check / xray run -test matrix, 2026-12-28).
    /// Cores are NEVER fetched as "latest": upstream removes config
    /// formats between releases (Xray 26.12.22 dropped settings.vnext,
    /// sing-box 1.13 dropped the block outbound), and an unpinned core
    /// silently broke every non-Hysteria node on a real machine.
    pub pinned_tag: &'static str,
    /// Substring expected in the binary's version output.
    pub version_marker: &'static str,
}

pub const XRAY: CoreSpec = CoreSpec {
    engine: CoreEngine::Xray,
    bin_name: "xray.exe",
    archive_name: "xray.exe",
    repo: "XTLS/Xray-core",
    asset_hint: "windows-64.zip",
    pinned_tag: "v26.12.22",
    version_marker: "26.12.22",
};

pub const SINGBOX: CoreSpec = CoreSpec {
    engine: CoreEngine::SingBox,
    // sing-box-extended: upstream sing-box has no XHTTP transport. Stored
    // under its own name so an already installed stock core is not reused.
    bin_name: "sing-box-extended.exe",
    archive_name: "sing-box.exe",
    repo: "shtorm-7/sing-box-extended",
    asset_hint: "windows-amd64.zip",
    pinned_tag: "v1.14.10-extended-2.7.6",
    version_marker: "1.14.10-extended-2.7.6",
};

/// Aether — userspace Cloudflare WARP client (MASQUE over HTTP/3). Serves a
/// local SOCKS5 proxy; registers its own identity, needs no server config.
pub const AETHER: CoreSpec = CoreSpec {
    engine: CoreEngine::Aether,
    bin_name: "aether.exe",
    archive_name: "aether.exe",
    repo: "CluvexStudio/Aether",
    asset_hint: "windows-x86_64.zip",
    pinned_tag: "v2.5.0",
    version_marker: "2.5.0",
};

/// PattN — patterniha's patched Xray-core fork (unencrypted VLESS/Trojan for
/// public addresses, cipherSuites). Same config as Xray; stored under its own
/// binary name so installing it never overwrites a stock Xray install.
pub const PATTN: CoreSpec = CoreSpec {
    engine: CoreEngine::PattN,
    bin_name: "xray-pattn.exe",
    archive_name: "xray.exe",
    repo: "patterniha/Xray-core",
    asset_hint: "windows-64.zip",
    pinned_tag: "v26.12.27",
    version_marker: "26.12.27",
};

pub fn spec_for(engine: CoreEngine) -> Option<CoreSpec> {
    match engine {
        CoreEngine::Xray => Some(XRAY),
        CoreEngine::SingBox | CoreEngine::Hysteria2 | CoreEngine::Wireguard => Some(SINGBOX),
        CoreEngine::Aether => Some(AETHER),
        CoreEngine::PattN => Some(PATTN),
    }
}

fn cores_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("cores")
}

/// Locate an already-installed core binary.
pub fn find_core(spec: &CoreSpec, data_dir: &Path, resource_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.push(cores_dir(data_dir).join(spec.bin_name));
    if let Some(rd) = resource_dir {
        candidates.push(rd.join("cores").join(spec.bin_name));
    }
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    // Fall back to PATH.
    if let Ok(out) = std::process::Command::new("where")
        .arg(spec.bin_name.trim_end_matches(".exe"))
        .output()
    {
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

/// Download + extract the PINNED release core binary into
/// `{data_dir}/cores`. An existing binary whose version does not match
/// the pin is replaced — that is how a machine that fetched an unpinned
/// "latest" core (with a config format this app does not speak) heals.
pub async fn install_core(spec: &CoreSpec, data_dir: &Path) -> Result<PathBuf> {
    let dest_dir = cores_dir(data_dir);
    std::fs::create_dir_all(&dest_dir)?;
    let dest = dest_dir.join(spec.bin_name);
    // Aether's Psiphon layer needs the pt/ companions from the same archive;
    // installs predating that extraction must re-fetch once to get them.
    let pt_present = !matches!(spec.engine, CoreEngine::Aether)
        || dest_dir
            .join("pt")
            .join("psiphon-tunnel-core.exe")
            .is_file();
    if dest.is_file() && pt_present {
        match core_version(&dest, spec.engine).await {
            Some(v) if v.contains(spec.version_marker) => return Ok(dest),
            Some(v) => log::warn!(
                "{} is '{v}' but px2proxy is validated against {} — reinstalling the pinned core",
                spec.bin_name,
                spec.pinned_tag
            ),
            None => log::warn!(
                "{} version could not be read — reinstalling the pinned core {}",
                spec.bin_name,
                spec.pinned_tag
            ),
        }
    }

    log::info!("installing core {} {} …", spec.bin_name, spec.pinned_tag);
    let client = reqwest::Client::builder()
        .user_agent("px2proxy")
        .timeout(std::time::Duration::from_secs(120))
        .build()?;

    // Resolve the pinned release assets via the GitHub API.
    let api = format!(
        "https://api.github.com/repos/{}/releases/tags/{}",
        spec.repo, spec.pinned_tag
    );
    let release: serde_json::Value = client
        .get(&api)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let assets = release
        .get("assets")
        .and_then(|a| a.as_array())
        .context("release has no assets")?;
    let name_of = |a: &serde_json::Value| {
        a.get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    // Exact suffix match first (skips .zip.dgst signature files), then any
    // windows .zip as fallback. Never grab an arbitrary first .zip — upstream
    // releases carry macOS/linux archives too.
    let asset = assets
        .iter()
        .find(|a| name_of(a).ends_with(spec.asset_hint))
        .or_else(|| {
            assets
                .iter()
                .find(|a| name_of(a).contains("windows") && name_of(a).ends_with(".zip"))
        })
        .context("no matching Windows asset in pinned release")?;
    let url = asset
        .get("browser_download_url")
        .and_then(|u| u.as_str())
        .context("asset has no download url")?;

    let bytes = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    extract_exe(&bytes, spec.archive_name, &dest)?;
    Ok(dest)
}

fn extract_exe(zip_bytes: &[u8], bin_name: &str, dest: &Path) -> Result<()> {
    let reader = std::io::Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(reader)?;
    // Find the target exe (case-insensitive), prefer top-level.
    let mut found: Option<usize> = None;
    for i in 0..archive.len() {
        let file = archive.by_index(i)?;
        let name = file.name().to_ascii_lowercase();
        if name.ends_with(&bin_name.to_ascii_lowercase()) {
            found = Some(i);
            // Prefer a shallow path.
            if name.matches('/').count() <= 1 {
                break;
            }
        }
    }
    let idx = found.context("{bin_name} not found in archive")?;
    {
        // Scoped so the ZipFile's borrow of `archive` ends before the pt/
        // companion loop below re-borrows the archive.
        let mut src = archive.by_index(idx)?;
        let mut out = std::fs::File::create(dest)?;
        std::io::copy(&mut src, &mut out)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))?;
    }
    // Companion files: the Aether archive ships pt/ (psiphon-tunnel-core +
    // lyrebird) beside the binary — without them --psiphon dies on spawn.
    // Extract pt/* under the cores dir; anything trying to escape is skipped.
    if let Some(cores) = dest.parent() {
        for i in 0..archive.len() {
            let mut file = archive.by_index(i)?;
            let name = file.name();
            if !name.to_ascii_lowercase().starts_with("pt/") || file.is_dir() {
                continue;
            }
            let rel = &name[3..];
            if rel.is_empty() || rel.contains("..") || rel.starts_with('/') || rel.contains('\\') {
                continue;
            }
            let out_path = cores.join("pt").join(rel);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut dst = std::fs::File::create(&out_path)?;
            std::io::copy(&mut file, &mut dst)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    Ok(())
}

pub struct StartedCore {
    pub child: Child,
    pub engine: CoreEngine,
    pub socks_port: u16,
    pub http_port: u16,
    pub config_path: PathBuf,
    pub log_tail: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
}

/// Locate a core binary or fail with the install hint.
fn require_core(spec: &CoreSpec, data_dir: &Path, resource_dir: Option<&Path>) -> Result<PathBuf> {
    find_core(spec, data_dir, resource_dir).context(format!(
        "{} is not installed — install the {} core first",
        spec.bin_name,
        engine_label(spec.engine)
    ))
}

/// Wintun TUN mode: copy wintun.dll next to the sing-box binary. sing-box
/// looks for wintun.dll in the same directory as its executable.
fn ensure_wintun_dll(bin: &Path, resource_dir: Option<&Path>) -> Result<()> {
    if let Some(rd) = resource_dir {
        let src = rd.join("wintun").join("wintun.dll");
        if let Some(parent) = bin.parent() {
            let dst = parent.join("wintun.dll");
            if src.is_file() && !dst.is_file() {
                std::fs::copy(&src, &dst).context("copying wintun.dll next to core")?;
                log::info!("wintun.dll copied to {}", dst.display());
            }
        }
    }
    Ok(())
}

/// Validate a generated config with the core itself before spawning
/// (`xray run -test`, `sing-box check`). Upstream cores remove config
/// formats between releases (Xray 26.12.22 dropped settings.vnext);
/// catching that here turns a buried exit-23 into a clear, immediate
/// error naming the core, its version and the exact complaint.
async fn validate_config(bin: &Path, engine: CoreEngine, config_path: &Path) -> Result<()> {
    let args: Vec<String> = match engine {
        CoreEngine::Xray | CoreEngine::PattN => vec![
            "run".into(),
            "-test".into(),
            "-c".into(),
            config_path.to_string_lossy().to_string(),
        ],
        CoreEngine::SingBox | CoreEngine::Hysteria2 | CoreEngine::Wireguard => vec![
            "check".into(),
            "-c".into(),
            config_path.to_string_lossy().to_string(),
        ],
        CoreEngine::Aether => return Ok(()),
    };
    let mut cmd = Command::new(bin);
    cmd.args(&args)
        .current_dir(dest_parent(bin))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| anyhow::anyhow!("{} config check timed out", engine_label(engine)))?
        .with_context(|| format!("run {} config check", bin.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let mut text = String::from_utf8_lossy(&out.stderr).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stdout));
    let tail: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).rev().take(4).collect();
    bail!(
        "{} rejected the generated config ({}): {} — the installed core may be newer than this app's config format; update px2proxy or reinstall the core",
        engine_label(engine),
        out.status,
        tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
    )
}

/// Best-effort core version string for logs/diagnostics.
pub async fn core_version(bin: &Path, engine: CoreEngine) -> Option<String> {
    let arg = match engine {
        CoreEngine::Aether => "--version",
        _ => "version",
    };
    let mut cmd = Command::new(bin);
    cmd.arg(arg).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().next().map(|l| l.trim().to_string()).filter(|l| !l.is_empty())
}

/// Spawn a core process and wait until it serves (or dies trying).
async fn spawn_core(
    bin: &Path,
    engine: CoreEngine,
    cmd_args: Vec<String>,
    config_path: PathBuf,
    socks_port: u16,
    http_port: u16,
    wait_secs: u64,
    // Every SOCKS port this process must serve (multi-node sing-box has
    // one inbound per node; all of them are verified, not just the first).
    verify_ports: &[u16],
) -> Result<StartedCore> {
    if let Some(v) = core_version(bin, engine).await {
        log::info!("starting {} — {v}", engine_label(engine));
        if let Some(spec) = spec_for(engine) {
            if !v.contains(spec.version_marker) {
                log::warn!(
                    "{} version '{v}' differs from the pinned {} this app is validated against — if nodes fail, reinstall the core from Settings",
                    engine_label(engine),
                    spec.pinned_tag
                );
            }
        }
    }
    validate_config(bin, engine, &config_path).await?;
    let log_tail = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let tail = log_tail.clone();

    let mut cmd = Command::new(bin);
    cmd.args(cmd_args);
    cmd.current_dir(dest_parent(bin));
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn {}", bin.display()))?;

    // Drain stdout/stderr into the tail buffer + app log.
    if let Some(stderr) = child.stderr.take() {
        spawn_drain(stderr, tail.clone(), "stderr");
    }
    if let Some(stdout) = child.stdout.take() {
        spawn_drain(stdout, tail.clone(), "stdout");
    }

    // Wait until every SOCKS port actually speaks SOCKS5 (see
    // wait_for_socks_ports). Fail fast (with the core's last log lines) if
    // the child dies instead of hanging. No ports = TUN-only sing-box:
    // just make sure the process survives its first moments.
    if verify_ports.is_empty() {
        wait_child_alive(&mut child, std::time::Duration::from_secs(2), &log_tail).await?;
    } else {
        wait_for_socks_ports(
            verify_ports,
            std::time::Duration::from_secs(wait_secs),
            &mut child,
            &log_tail,
        )
        .await?;
    }

    Ok(StartedCore {
        child,
        engine,
        socks_port,
        http_port,
        config_path,
        log_tail,
    })
}

/// Start the ONE main sing-box process: every sing-box-family node gets its
/// own outbound + mixed SOCKS inbound on its assigned port, external
/// (Xray/Aether) nodes get socks outbounds for TUN routing, and in Wintun
/// mode this process owns the TUN. Returns the started core plus which
/// nodes were included/skipped while generating the config.
#[allow(clippy::too_many_arguments)]
pub async fn start_singbox_multi(
    nodes: &[(ProxyNode, u16)],
    external: &[(String, u16)],
    active_id: &str,
    settings: &ProxySettings,
    data_dir: &Path,
    resource_dir: Option<&Path>,
    store: &Store,
    catalog: &[ServiceApp],
) -> Result<(StartedCore, Vec<String>, Vec<(String, String)>)> {
    let spec = SINGBOX;
    let bin = require_core(&spec, data_dir, resource_dir)?;
    let tun = matches!(settings.tun_mode, crate::models::TunMode::Wintun);
    if tun {
        ensure_wintun_dll(&bin, resource_dir)?;
    }
    let multi =
        config::singbox::config_multi(nodes, external, active_id, settings, tun, store, catalog);
    let cfg_dir = data_dir.join("configs");
    std::fs::create_dir_all(&cfg_dir)?;
    let config_path = cfg_dir.join("singbox-multi.json");
    std::fs::write(&config_path, serde_json::to_string_pretty(&multi.value)?)?;
    // Verify EVERY included node's SOCKS inbound, not just the first: a
    // port squatted by another program must not pass as this node's.
    let verify_ports: Vec<u16> = nodes
        .iter()
        .filter(|(n, _)| multi.included.contains(&n.id))
        .map(|(_, p)| *p)
        .collect();
    let wait_port = verify_ports.first().copied().unwrap_or(0);
    let started = spawn_core(
        &bin,
        CoreEngine::SingBox,
        vec![
            "run".into(),
            "-c".into(),
            config_path.to_string_lossy().to_string(),
        ],
        config_path,
        wait_port,
        wait_port,
        20,
        &verify_ports,
    )
    .await?;
    Ok((started, multi.included, multi.skipped))
}

/// Start one external-core node (Xray/PattN/Aether) as its own process on
/// its assigned SOCKS port (HTTP neighbour at socks+1, reserved by the
/// port allocator). Safe to run concurrently for several nodes.
pub async fn start_external_node(
    node: &ProxyNode,
    settings: &ProxySettings,
    data_dir: &Path,
    resource_dir: Option<&Path>,
    socks_port: u16,
) -> Result<StartedCore> {
    let engine = config::engine_for_node(node);
    let spec = spec_for(engine).context("this protocol needs an external core not yet wired")?;
    let bin = require_core(&spec, data_dir, resource_dir)?;
    let http_port = socks_port.saturating_add(1);
    let cfg_dir = data_dir.join("configs");
    std::fs::create_dir_all(&cfg_dir)?;

    let (config_path, cmd_args, wait_secs): (PathBuf, Vec<String>, u64) = if engine
        == CoreEngine::Aether
    {
        // One identity per Aether node, so several Aether configs can run
        // side by side. Migrate the old single identity on first use.
        let safe_id: String = node
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let identity = cfg_dir.join(format!("aether-{safe_id}.toml"));
        let legacy = cfg_dir.join("aether.toml");
        if !identity.is_file() && legacy.is_file() {
            // Move (not copy) so a second Aether node does not clone the
            // same WARP identity and fight over it.
            if std::fs::rename(&legacy, &identity).is_err() {
                let _ = std::fs::copy(&legacy, &identity);
            }
        }
        let a = node.aether.clone().unwrap_or_default();
        fn nonempty(s: &Option<String>) -> Option<&str> {
            s.as_deref().map(str::trim).filter(|t| !t.is_empty())
        }
        // --psiphon needs the pt/ companion binaries (psiphon-tunnel-core
        // + lyrebird) that ship beside aether.exe in the release archive.
        // Installs predating that extraction die on spawn with a cryptic
        // error — fetch them once, then fail honestly if still missing.
        if a.psiphon == Some(true) {
            let pt_bin = cores_dir(data_dir)
                .join("pt")
                .join("psiphon-tunnel-core.exe");
            if !pt_bin.is_file() {
                log::info!("psiphon requested but pt/ is missing — installing Aether companions …");
                install_core(&spec, data_dir).await?;
            }
            if !pt_bin.is_file() {
                bail!("the Psiphon layer needs psiphon-tunnel-core, which the Aether archive did not provide — reinstall the Aether core or turn Psiphon off");
            }
        }
        // Explicit protocol/scan flags: without them Aether asks
        // interactive questions on first run, which hangs a GUI-spawned
        // child. Every knob below maps 1:1 to a verified Aether CLI flag.
        let mut args: Vec<String> = vec![match a.protocol.as_deref() {
            Some("wg") => "--wg",
            Some("gool") => "--gool",
            Some("mim") => "--mim",
            _ => "--masque",
        }
        .into()];
        // --handshake-via is not compatible with --h2 or -6/--ip v6, so a
        // set helper forces HTTP/3 and leaves the IP family at default.
        // --h2 is a MASQUE-transport flag only — never sent for wg/gool/mim.
        let via = nonempty(&a.handshake_via);
        let is_masque = !matches!(
            a.protocol.as_deref(),
            Some("wg") | Some("gool") | Some("mim")
        );
        if via.is_some() {
            args.push("--h3".into());
        } else if is_masque && a.transport.as_deref() == Some("h2") {
            args.push("--h2".into());
        }
        args.push("--scan".into());
        args.push(a.scan.clone().unwrap_or_else(|| "balanced".into()));
        if via.is_none() {
            args.push("--ip".into());
            args.push(a.ip.clone().unwrap_or_else(|| "v4".into()));
        }
        if let Some(p) = nonempty(&a.peer) {
            args.push("--peer".into());
            args.push(p.into());
        }
        // Obfuscation: only passed when explicitly chosen, so Aether's own
        // per-protocol default (firewall for MASQUE, balanced for WG/gool)
        // applies otherwise.
        if let Some(n) = nonempty(&a.noize).filter(|n| *n != "auto") {
            args.push("--noize".into());
            args.push(n.into());
        }
        // HTTP/3 handshake prefix (networks that cut plain UDP flows).
        if let Some(o) = nonempty(&a.opener).filter(|o| *o != "auto") {
            args.push("--opener".into());
            args.push(o.into());
        }
        // Exit-country filter (e.g. "DE,SE" allow-only, or "!IR,RU" block).
        if let Some(e) = nonempty(&a.exit_loc) {
            args.push("--exit-loc".into());
            args.push(e.into());
        }
        if let Some(v) = via {
            args.push("--handshake-via".into());
            args.push(v.into());
        }
        if let Some(r) = nonempty(&a.route_direct) {
            args.push("--route-direct".into());
            args.push(r.into());
        }
        if a.tor == Some(true) {
            args.push("--tor".into());
        }
        if a.psiphon == Some(true) {
            args.push("--psiphon".into());
        }
        if a.fragment == Some(true) {
            args.push("--fragment".into());
        }
        // Relay through an existing local proxy: on networks where
        // Cloudflare's WARP API is cut (Iran), registration and all dials
        // go through this. Verified: masque + socks5 relay → WARP exit DE.
        if let Some(u) = nonempty(&a.upstream) {
            args.push("--upstream".into());
            args.push(u.into());
        }
        // Raw escape hatch for parity with anything the curated fields
        // don't cover. Appended BEFORE the app-owned flags below, so
        // --bind/--http-proxy/--config always win even if repeated here.
        if let Some(extra) = nonempty(&a.extra_args) {
            args.extend(extra.split_whitespace().map(str::to_string));
        }
        args.push("--bind".into());
        args.push(format!("127.0.0.1:{socks_port}"));
        args.push("--http-proxy".into());
        args.push(format!("127.0.0.1:{http_port}"));
        args.push("--config".into());
        args.push(identity.to_string_lossy().to_string());
        (identity, args, 60)
    } else {
        let cfg = config::xray::config(node, settings, socks_port)?;
        let config_path = cfg_dir.join(format!("{}.json", node.id));
        std::fs::write(&config_path, serde_json::to_string_pretty(&cfg)?)?;
        (
            config_path.clone(),
            vec![
                "run".into(),
                "-c".into(),
                config_path.to_string_lossy().to_string(),
            ],
            20,
        )
    };

    spawn_core(
        &bin,
        engine,
        cmd_args,
        config_path,
        socks_port,
        http_port,
        wait_secs,
        &[socks_port],
    )
    .await
}

/// Legacy single-node start, kept for compatibility: the node on the old
/// internal core port (local+100).
pub async fn start_core(
    node: &ProxyNode,
    settings: &ProxySettings,
    data_dir: &Path,
    resource_dir: Option<&Path>,
    store: &Store,
    catalog: &[ServiceApp],
) -> Result<StartedCore> {
    let socks_port = settings.local_port.saturating_add(100);
    if config::is_singbox_family(node) {
        let (started, included, skipped) = start_singbox_multi(
            &[(node.clone(), socks_port)],
            &[],
            &node.id,
            settings,
            data_dir,
            resource_dir,
            store,
            catalog,
        )
        .await?;
        if !included.contains(&node.id) {
            let why = skipped
                .into_iter()
                .find(|(id, _)| id == &node.id)
                .map(|(_, w)| w)
                .unwrap_or_else(|| "node was skipped".to_string());
            bail!(why);
        }
        Ok(started)
    } else {
        start_external_node(node, settings, data_dir, resource_dir, socks_port).await
    }
}

fn dest_parent(p: &Path) -> PathBuf {
    p.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
}

fn spawn_drain<R>(
    reader: R,
    tail: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
    _tag: &'static str,
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim().is_empty() {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.contains("error") || lower.contains("fatal") || lower.contains("failed") {
                log::error!("core: {line}");
            } else if lower.contains("warn") {
                log::warn!("core: {line}");
            } else {
                log::info!("core: {line}");
            }
            let mut t = tail.lock().await;
            if t.len() >= 200 {
                t.remove(0);
            }
            t.push(line);
        }
    });
}

/// One SOCKS5 no-auth greeting; true only when the listener answers as a
/// SOCKS5 server. A bare TCP connect proves nothing about identity: if the
/// port was already squatted by another program (or a stale core), the new
/// core dies on bind while connects to the squatter keep succeeding, and
/// the node would be reported running on someone else's proxy.
pub async fn socks5_handshake_ok(port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        stream.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.ok()?;
        // VER=5, METHOD=0 (no auth) — every inbound we generate is no-auth.
        Some(reply == [0x05, 0x00])
    };
    tokio::time::timeout(std::time::Duration::from_millis(700), probe)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// Poll until every port passes the SOCKS5 handshake, the child dies, or
/// the timeout elapses.
pub async fn wait_for_socks_ports(
    ports: &[u16],
    timeout: std::time::Duration,
    child: &mut Child,
    tail: &std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut pending: Vec<u16> = ports.to_vec();
    loop {
        // Fail fast with the core's own last words instead of hanging.
        if let Ok(Some(status)) = child.try_wait() {
            let lines = tail.lock().await;
            let last: Vec<&str> = lines.iter().rev().take(4).map(|s| s.as_str()).collect();
            bail!(
                "core exited early ({status}){}",
                if last.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", last.join(" | "))
                }
            );
        }
        if tokio::time::Instant::now() >= deadline {
            let lines = tail.lock().await;
            let last: Vec<&str> = lines.iter().rev().take(4).map(|s| s.as_str()).collect();
            bail!(
                "core did not serve SOCKS5 on port(s) {pending:?} within {}s{}",
                timeout.as_secs(),
                if last.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", last.join(" | "))
                }
            );
        }
        let mut still = Vec::new();
        for port in pending {
            if !socks5_handshake_ok(port).await {
                still.push(port);
            }
        }
        pending = still;
        if pending.is_empty() {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
}

/// For cores with no inbound to poll (TUN-only sing-box): fail fast if the
/// process dies in its first moments, with its last log lines.
pub async fn wait_child_alive(
    child: &mut Child,
    window: std::time::Duration,
    tail: &std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + window;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let lines = tail.lock().await;
            let last: Vec<&str> = lines.iter().rev().take(4).map(|s| s.as_str()).collect();
            bail!(
                "core exited early ({status}){}",
                if last.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", last.join(" | "))
                }
            );
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
}

/// Terminate a core child (process tree on Windows).
pub async fn stop_core(mut child: Child) {
    #[cfg(windows)]
    {
        if let Some(pid) = child.id() {
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .creation_flags(0x0800_0000)
                .output()
                .await;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

pub fn engine_label(engine: CoreEngine) -> &'static str {
    match engine {
        CoreEngine::Xray => "Xray",
        CoreEngine::SingBox => "sing-box",
        CoreEngine::Hysteria2 => "sing-box (Hysteria2)",
        CoreEngine::Wireguard => "sing-box (WireGuard)",
        CoreEngine::Aether => "Aether (WARP)",
        CoreEngine::PattN => "PattN (Xray)",
    }
}
/// Kills core processes left behind by a previous run that died without
/// cleanup (crash, task-manager kill, forced exit): any process whose image
/// file lives in `{data_dir}/cores`. Called at startup so an orphaned
/// xray/sing-box/aether can never hold the tunnel ports hostage.
#[cfg(windows)]
pub fn kill_orphan_cores(data_dir: &Path) {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let cores = cores_dir(data_dir);
    let cores_prefix: String = cores.to_string_lossy().to_lowercase();
    let own_pid = std::process::id();

    // SAFETY: standard ToolHelp iteration; handles closed on every path.
    let orphans: Vec<u32> = unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap as isize == -1 {
            Vec::new()
        } else {
            let mut found = Vec::new();
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e) != 0;
            while ok {
                let pid = e.th32ProcessID;
                if pid != own_pid && pid != 0 && pid != 4 {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !h.is_null() {
                        let mut buf = [0u16; 1024];
                        let mut len = buf.len() as u32;
                        let got = QueryFullProcessImageNameW(
                            h,
                            PROCESS_NAME_WIN32,
                            buf.as_mut_ptr(),
                            &mut len,
                        );
                        CloseHandle(h);
                        if got != 0 {
                            let path =
                                String::from_utf16_lossy(&buf[..len as usize]).to_lowercase();
                            if path.starts_with(&cores_prefix) {
                                found.push(pid);
                            }
                        }
                    }
                }
                ok = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
            found
        }
    };

    for pid in orphans {
        log::warn!("killing orphaned core process {pid} from a previous run");
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::socks5_handshake_ok;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn handshake_rejects_non_socks_listener() {
        // A squatter that accepts TCP but does not speak SOCKS5 must fail.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 3];
                let _ = s.read_exact(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            }
        });
        assert!(!socks5_handshake_ok(port).await);

        // A real SOCKS5 no-auth greeting passes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 3];
                let _ = s.read_exact(&mut buf).await;
                let _ = s.write_all(&[0x05, 0x00]).await;
            }
        });
        assert!(socks5_handshake_ok(port).await);
    }
}
