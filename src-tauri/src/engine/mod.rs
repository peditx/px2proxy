//! Core engine lifecycle: locate/install xray & sing-box, generate config,
//! spawn the managed child process, wait for its local port, and tear it down.
use crate::config;
use crate::models::{AetherOptions, CoreEngine, ProxyNode, ProxySettings, ServiceApp, Store};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Child;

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
    /// Exact release asset file name (direct download URL, no API needed).
    pub asset_name: &'static str,
    /// SHA-256 of the pinned release archive; verified after download so
    /// mirror fallbacks cannot substitute a different archive.
    pub archive_sha256: &'static str,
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
    asset_name: "Xray-windows-64.zip",
    archive_sha256: "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d",
    pinned_tag: "v26.12.22",
    version_marker: "26.12.22",
};

pub const SINGBOX: CoreSpec = CoreSpec {
    engine: CoreEngine::SingBox,
    // sing-box-extended (XHTTP nodes route to Xray; see engine_for_node). Stored
    // under its own name so an already installed stock core is not reused.
    bin_name: "sing-box-extended.exe",
    archive_name: "sing-box.exe",
    repo: "shtorm-7/sing-box-extended",
    asset_hint: "windows-amd64.zip",
    asset_name: "sing-box-1.14.10-extended-2.7.6-windows-amd64.zip",
    archive_sha256: "09177788088dae87eee6bd20b6d4a663c14d3c8ff72f9bc18f28536c6b08bb5e",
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
    asset_name: "aether-windows-x86_64.zip",
    archive_sha256: "5e1200abf0c4ad0ed26677d4af8622b08aa4adb8005abd9bd28ed1e03102ed0e",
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
    asset_name: "Xray-windows-64.zip",
    archive_sha256: "d141fefbebfa3e298067407c23f7685fba2aaf5ddbfbd04b1348d4f637d2b05b",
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

/// Marker recording a core version the USER explicitly chose (Settings
/// "Update core" / import-from-file). Without it, ensure_core saw a
/// non-pinned version on the next connect and silently reinstalled the
/// pinned core — the update never took effect. An explicit pinned
/// reinstall (install_core with force) clears the marker.
fn user_core_marker(spec: &CoreSpec, data_dir: &Path) -> PathBuf {
    cores_dir(data_dir).join(format!("{}.user-chosen", spec.bin_name))
}

pub fn user_chosen_version(spec: &CoreSpec, data_dir: &Path) -> Option<String> {
    std::fs::read_to_string(user_core_marker(spec, data_dir))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn record_user_chosen(spec: &CoreSpec, data_dir: &Path, version: &str) {
    let _ = std::fs::create_dir_all(cores_dir(data_dir));
    if let Err(e) = std::fs::write(user_core_marker(spec, data_dir), version) {
        log::warn!(
            "could not record user-chosen {} version: {e}",
            spec.bin_name
        );
    }
}

/// True when `version` is acceptable to run: the pinned build, or the
/// exact build the user explicitly updated/imported to.
pub fn version_acceptable(spec: &CoreSpec, data_dir: &Path, version: &str) -> bool {
    version.contains(spec.version_marker)
        || user_chosen_version(spec, data_dir)
            .is_some_and(|v| version.contains(&v) || v.contains(version.trim()))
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
    if let Ok(out) = crate::proc::std_command("where")
        .arg(spec.bin_name.trim_end_matches(".exe"))
        .output()
    {
        if out.status.success() {
            // `where` prints one match per line; only the first is a path
            // (the whole blob as a PathBuf never exists).
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(path) = text
                .lines()
                .map(|l| l.trim().trim_matches('"'))
                .find(|l| !l.is_empty())
            {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

/// First-run: copy bundled Xray/sing-box (+wintun.dll) from installer
/// resources into the data cores dir so Settings shows them installed
/// immediately, before any connect/update. Existing files are kept
/// (user-updated/imported cores win). Returns count copied.
pub fn install_bundled_cores(data_dir: &Path, resource_dir: Option<&Path>) -> usize {
    let Some(rd) = resource_dir else { return 0 };
    let src_dir = rd.join("cores");
    let dest_dir = cores_dir(data_dir);
    let _ = std::fs::create_dir_all(&dest_dir);
    let mut copied = 0;
    for name in [XRAY.bin_name, SINGBOX.bin_name, "wintun.dll"] {
        let (src, dest) = (src_dir.join(name), dest_dir.join(name));
        if src.is_file() && !dest.is_file() && std::fs::copy(&src, &dest).is_ok() {
            copied += 1;
            log::info!("installed bundled core {name} (preinstalled, no download)");
        }
    }
    copied
}

/// Download + extract the PINNED release core binary into
/// `{data_dir}/cores`. An existing binary whose version does not match
/// the pin is replaced — that is how a machine that fetched an unpinned
/// "latest" core (with a config format this app does not speak) heals.
/// Serialises core installs: several external nodes of the same engine
/// start in parallel and must not download/extract over each other.
fn install_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// `force_pinned`: explicit user reinstall from Settings — replace even a
/// user-chosen updated core and clear its marker. Internal repair calls
/// pass false so a user update is never silently reverted.
pub async fn install_core(spec: &CoreSpec, data_dir: &Path, force_pinned: bool) -> Result<PathBuf> {
    let _guard = install_lock().lock().await;
    // Bounded but generous: githubusercontent is heavily throttled on
    // some networks (a 35 MB core at ~50 KB/s needs ~12 min). Downloads
    // resume from the .part file, so a timeout is not lost progress.
    match tokio::time::timeout(
        std::time::Duration::from_secs(20 * 60),
        install_core_inner(spec, data_dir, force_pinned),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => bail!(
            "downloading the {} core ({}) timed out after 20 min — progress is kept and the next attempt resumes; check the connection and retry, or copy the core manually into the cores folder (Settings shows the path)",
            engine_label(spec.engine),
            spec.pinned_tag
        ),
    }
}

async fn install_core_inner(
    spec: &CoreSpec,
    data_dir: &Path,
    force_pinned: bool,
) -> Result<PathBuf> {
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
            Some(v) if !force_pinned && version_acceptable(spec, data_dir, &v) => return Ok(dest),
            Some(v) if v.contains(spec.version_marker) && !force_pinned => return Ok(dest),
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
        .no_proxy()
        .user_agent("px2proxy")
        .connect_timeout(std::time::Duration::from_secs(20))
        // No total-request timeout: a throttled 35 MB archive legitimately
        // takes many minutes. Stall detection is per-chunk instead.
        .build()?;

    let bytes = download_core_archive(&client, spec, &dest_dir).await?;
    extract_exe(&bytes, spec.archive_name, &dest)?;
    let _ = std::fs::remove_file(user_core_marker(spec, data_dir));
    log::info!(
        "installed core {} {} at {}",
        spec.bin_name,
        spec.pinned_tag,
        dest.display()
    );
    Ok(dest)
}

/// Candidate URLs for the pinned archive: direct GitHub first, then
/// public GitHub mirrors (safe: the archive SHA-256 is pinned in the
/// spec and verified before extraction), then a user mirror prefix from
/// PX2PROXY_CORE_MIRROR (e.g. "https://mirror.example/").
fn core_download_urls(spec: &CoreSpec) -> Vec<String> {
    let direct = format!(
        "https://github.com/{}/releases/download/{}/{}",
        spec.repo, spec.pinned_tag, spec.asset_name
    );
    let mut urls = vec![direct.clone()];
    if let Ok(prefix) = std::env::var("PX2PROXY_CORE_MIRROR") {
        let prefix = prefix.trim();
        if !prefix.is_empty() {
            urls.push(format!("{}{}", prefix.trim_end_matches('/'), direct));
        }
    }
    for mirror in ["https://ghfast.top/", "https://gh-proxy.com/"] {
        urls.push(format!("{mirror}{direct}"));
    }
    urls
}

/// Download the pinned archive with resume + retries + progress.
/// Progress lives in `{cores}/.downloads/<asset>.part` and survives
/// failures/timeouts/app restarts; a Range request continues where the
/// previous attempt stopped. Each source gets several attempts with
/// exponential backoff; a stalled stream (no chunk for 60s) is aborted
/// and retried instead of hanging. The final archive must match the
/// pinned SHA-256 or it is discarded with an exact error.
async fn download_core_archive(
    client: &reqwest::Client,
    spec: &CoreSpec,
    dest_dir: &Path,
) -> Result<Vec<u8>> {
    let dl_dir = dest_dir.join(".downloads");
    std::fs::create_dir_all(&dl_dir)?;
    // PattN and Xray share the asset name; keep their partials apart.
    let part = dl_dir.join(format!(
        "{}-{}.part",
        engine_label(spec.engine).replace(' ', "-"),
        spec.asset_name
    ));
    let mut last_err: Option<anyhow::Error> = None;
    for (src_idx, url) in core_download_urls(spec).iter().enumerate() {
        for attempt in 1..=4u32 {
            match download_once(client, spec, url, &part).await {
                Ok(bytes) => {
                    let _ = std::fs::remove_file(&part);
                    return Ok(bytes);
                }
                Err(e) => {
                    let have = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
                    log::warn!(
                        "core download {} source {} attempt {attempt}/4 failed ({e:#}); {} KiB kept for resume",
                        spec.asset_name,
                        src_idx + 1,
                        have / 1024
                    );
                    last_err = Some(e);
                    if attempt < 4 {
                        let backoff = std::time::Duration::from_secs(2u64.pow(attempt));
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no download source")))
        .with_context(|| {
            format!(
                "downloading {} {} ({}) from GitHub/mirrors failed — githubusercontent may be throttled on this network; retry (progress resumes) or copy {} manually into {}",
                engine_label(spec.engine),
                spec.pinned_tag,
                spec.asset_name,
                spec.bin_name,
                dest_dir.display()
            )
        })
}

async fn download_once(
    client: &reqwest::Client,
    spec: &CoreSpec,
    url: &str,
    part: &Path,
) -> Result<Vec<u8>> {
    use std::io::{Read as _, Write as _};
    let mut have = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    let mut req = client.get(url);
    if have > 0 {
        req = req.header(reqwest::header::RANGE, format!("bytes={have}-"));
    }
    let mut resp = req
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
        // Partial is complete or stale; verify what we have.
        let bytes = std::fs::read(part)?;
        return verify_archive(spec, bytes, part);
    }
    if !status.is_success() {
        bail!("GET {url} -> HTTP {status}");
    }
    let resumed = status == reqwest::StatusCode::PARTIAL_CONTENT && have > 0;
    if !resumed {
        have = 0;
    }
    let total = resp
        .content_length()
        .map(|n| if resumed { have + n } else { n });
    log::info!(
        "downloading {} {}: {} ({} KiB already present{})",
        spec.asset_name,
        spec.pinned_tag,
        url,
        have / 1024,
        total
            .map(|t| format!(", total {} KiB", t / 1024))
            .unwrap_or_default()
    );
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(!resumed)
        .append(resumed)
        .open(part)?;
    let mut done = have;
    let mut last_logged_pct: i64 = -1;
    loop {
        // Stall guard: throttled-but-alive is fine, silent is not.
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(60), resp.chunk())
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "download stalled: no data for 60s at {} KiB{}",
                    done / 1024,
                    total
                        .map(|t| format!(" of {} KiB", t / 1024))
                        .unwrap_or_default()
                )
            })?
            .with_context(|| format!("reading {url} at {} KiB", done / 1024))?;
        let Some(chunk) = chunk else { break };
        file.write_all(&chunk)?;
        done += chunk.len() as u64;
        if let Some(t) = total.filter(|t| *t > 0) {
            let pct = (done * 100 / t) as i64;
            if pct >= last_logged_pct + 5 {
                last_logged_pct = pct;
                log::info!(
                    "downloading {}: {pct}% ({} / {} KiB)",
                    spec.asset_name,
                    done / 1024,
                    t / 1024
                );
            }
        }
    }
    file.flush()?;
    drop(file);
    if let Some(t) = total {
        if done < t {
            bail!(
                "download incomplete: {} of {} KiB received (kept for resume)",
                done / 1024,
                t / 1024
            );
        }
    }
    let mut bytes = Vec::with_capacity(done as usize);
    std::fs::File::open(part)?.read_to_end(&mut bytes)?;
    verify_archive(spec, bytes, part)
}

fn verify_archive(spec: &CoreSpec, bytes: Vec<u8>, part: &Path) -> Result<Vec<u8>> {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(&bytes);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    if hex != spec.archive_sha256 {
        // Corrupt/substituted archive: never extract, never resume onto it.
        let _ = std::fs::remove_file(part);
        bail!(
            "{} SHA-256 mismatch: got {hex}, expected {} ({} bytes) — discarded",
            spec.asset_name,
            spec.archive_sha256,
            bytes.len()
        );
    }
    log::info!(
        "downloaded {} ({} KiB, SHA-256 verified)",
        spec.asset_name,
        bytes.len() / 1024
    );
    Ok(bytes)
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
    // Xray/sing-box archives ship DLLs (wintun.dll etc.) the exe loads at
    // startup. Extract pt/* under the cores dir and every *.dll beside
    // the exe (basename only); anything trying to escape is skipped.
    if let Some(cores) = dest.parent() {
        for i in 0..archive.len() {
            let mut file = archive.by_index(i)?;
            let name = file.name().to_string();
            let lower = name.to_ascii_lowercase();
            if file.is_dir() || name.contains("..") || name.contains('\\') {
                continue;
            }
            let out_path = if lower.starts_with("pt/") {
                let rel = &name[3..];
                if rel.is_empty() || rel.starts_with('/') {
                    continue;
                }
                cores.join("pt").join(rel)
            } else if lower.ends_with(".dll") {
                let base = name.rsplit('/').next().unwrap_or(&name);
                if base.is_empty() {
                    continue;
                }
                cores.join(base)
            } else {
                continue;
            };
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


/// Import a core from a user-supplied file (release .zip or bare .exe),
/// e.g. downloaded elsewhere when GitHub is unreachable. Validates that
/// the binary reports a version; a version different from the pin is
/// accepted with a warning (user's explicit choice), garbage is not.
pub async fn import_core_bytes(spec: &CoreSpec, data_dir: &Path, file_name: &str, bytes: &[u8]) -> Result<PathBuf> {
    let _guard = install_lock().lock().await;
    let dest_dir = cores_dir(data_dir);
    std::fs::create_dir_all(&dest_dir)?;
    let dest = dest_dir.join(spec.bin_name);
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".zip") || bytes.starts_with(b"PK\x03\x04") {
        extract_exe(bytes, spec.archive_name, &dest)
            .with_context(|| format!("{} not found in {file_name}", spec.archive_name))?;
    } else if lower.ends_with(".exe") || bytes.starts_with(b"MZ") {
        std::fs::write(&dest, bytes)?;
    } else {
        bail!("unsupported core file {file_name}: choose the release .zip or the .exe");
    }
    match core_version(&dest, spec.engine).await {
        Some(v) => {
            if !v.contains(spec.version_marker) {
                log::warn!("imported {} is '{v}', px2proxy is validated against {}", spec.bin_name, spec.pinned_tag);
            }
            record_user_chosen(spec, data_dir, &v);
            log::info!("imported core {} ({v}) from {file_name}", spec.bin_name);
            Ok(dest)
        }
        None => {
            let _ = std::fs::remove_file(&dest);
            bail!("{file_name} does not look like a {} core (no version reported) — not installed", engine_label(spec.engine))
        }
    }
}

/// Latest upstream release tag for a core (GitHub API).
pub async fn latest_core_tag(spec: &CoreSpec) -> Result<String> {
    let client = reqwest::Client::builder().no_proxy().user_agent("px2proxy")
        .connect_timeout(std::time::Duration::from_secs(20)).build()?;
    let url = format!("https://api.github.com/repos/{}/releases/latest", spec.repo);
    let v: serde_json::Value = client.get(&url).send().await?.error_for_status()?.json().await?;
    v.get("tag_name").and_then(|t| t.as_str()).map(|t| t.to_string())
        .context("latest release has no tag_name")
}

/// User-triggered core update: download the newest upstream release
/// asset (matching the pinned asset hint) and install it. Only ever
/// runs from the Settings "Update core" button, never automatically,
/// because config formats change between core releases.
pub async fn update_core(spec: &CoreSpec, data_dir: &Path) -> Result<PathBuf> {
    let _guard = install_lock().lock().await;
    let client = reqwest::Client::builder().no_proxy().user_agent("px2proxy")
        .connect_timeout(std::time::Duration::from_secs(20)).build()?;
    let url = format!("https://api.github.com/repos/{}/releases/latest", spec.repo);
    let v: serde_json::Value = client.get(&url).send().await?.error_for_status()?.json().await?;
    let tag = v.get("tag_name").and_then(|t| t.as_str()).unwrap_or("latest").to_string();
    let asset = v.get("assets").and_then(|a| a.as_array())
        .and_then(|assets| assets.iter().find(|a| a.get("name").and_then(|n| n.as_str())
            .is_some_and(|n| n.to_ascii_lowercase().contains(&spec.asset_hint.to_ascii_lowercase()))))
        .context("no matching Windows asset in latest release")?;
    let dl = asset.get("browser_download_url").and_then(|u| u.as_str()).context("asset has no download url")?;
    log::info!("updating core {} to {tag} from {dl}", spec.bin_name);
    let bytes = client.get(dl).send().await?.error_for_status()?.bytes().await?;
    let dest_dir = cores_dir(data_dir);
    std::fs::create_dir_all(&dest_dir)?;
    let dest = dest_dir.join(spec.bin_name);
    extract_exe(&bytes, spec.archive_name, &dest)?;
    match core_version(&dest, spec.engine).await {
        Some(ver) => { record_user_chosen(spec, data_dir, &ver); log::info!("updated core {} to {ver}", spec.bin_name); Ok(dest) }
        None => bail!("updated {} did not report a version", spec.bin_name),
    }
}

pub struct StartedCore {
    pub child: Child,
    pub engine: CoreEngine,
    pub socks_port: u16,
    pub http_port: u16,
    pub config_path: PathBuf,
    pub log_tail: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
}

/// Locate the pinned core, auto-repairing on connect: a matching
/// installed/bundled/PATH binary is used as-is (no download, works
/// offline); a missing or wrong-version core is (re)installed from the
/// pinned release, and a failed download is a clear error naming both
/// versions — never a silent run on a core this app was not validated
/// against, and never an unbounded hang (install_core times out).
async fn ensure_core(
    spec: &CoreSpec,
    data_dir: &Path,
    resource_dir: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(found) = find_core(spec, data_dir, resource_dir) {
        match core_version(&found, spec.engine).await {
            Some(v) if version_acceptable(spec, data_dir, &v) => {
                if !v.contains(spec.version_marker) {
                    log::info!("using user-chosen {} '{v}' (pinned is {})", spec.bin_name, spec.pinned_tag);
                    return Ok(found);
                }
                // Bundled core (Xray/sing-box ship in the installer):
                // copy into the data cores dir on first use so updates
                // and manual replacement have one canonical place and
                // no download is ever needed for the pinned version.
                let dest = cores_dir(data_dir).join(spec.bin_name);
                if found != dest {
                    if let Ok(()) = std::fs::create_dir_all(cores_dir(data_dir)) {
                        if std::fs::copy(&found, &dest).is_ok() {
                            if let Some(parent) = found.parent() {
                                let dll = parent.join("wintun.dll");
                                if dll.is_file() {
                                    let _ = std::fs::copy(&dll, cores_dir(data_dir).join("wintun.dll"));
                                }
                            }
                            log::info!("installed bundled core {} {} (no download)", spec.bin_name, spec.pinned_tag);
                            return Ok(dest);
                        }
                    }
                }
                return Ok(found);
            }
            Some(v) => {
                log::warn!(
                    "{} at {} is '{v}', px2proxy is validated against {} — repairing",
                    spec.bin_name,
                    found.display(),
                    spec.pinned_tag
                );
                return install_core(spec, data_dir, false).await.map_err(|e| {
                    anyhow::anyhow!(
                        "the installed {} core is '{v}' but px2proxy needs {} and the pinned core could not be downloaded ({e:#}) — connect to the internet once or reinstall the core from Settings",
                        engine_label(spec.engine),
                        spec.pinned_tag
                    )
                });
            }
            None => {
                log::warn!(
                    "{} at {} did not report a version — repairing",
                    spec.bin_name,
                    found.display()
                );
                return install_core(spec, data_dir, false).await.map_err(|e| {
                    anyhow::anyhow!(
                        "the installed {} core did not report a version and the pinned core {} could not be downloaded ({e:#})",
                        engine_label(spec.engine),
                        spec.pinned_tag
                    )
                });
            }
        }
    }
    log::info!(
        "{} core is not installed — downloading pinned {}",
        engine_label(spec.engine),
        spec.pinned_tag
    );
    install_core(spec, data_dir, false).await.map_err(|e| {
        anyhow::anyhow!(
            "the {} core is not installed and the pinned core {} could not be downloaded ({e:#}) — connect to the internet once or install it from Settings",
            engine_label(spec.engine),
            spec.pinned_tag
        )
    })
}

/// Wintun TUN mode: copy wintun.dll next to the sing-box binary. sing-box
/// looks for wintun.dll in the same directory as its executable.
fn ensure_wintun_dll(bin: &Path, resource_dir: Option<&Path>) -> Result<()> {
    let Some(parent) = bin.parent() else {
        bail!("cannot locate the sing-box directory for wintun.dll");
    };
    let dst = parent.join("wintun.dll");
    if let Some(rd) = resource_dir {
        let src = rd.join("wintun").join("wintun.dll");
        if src.is_file() {
            // Refresh a stale DLL too, not just a missing one: an old
            // wintun.dll beside a new core is a silent TUN failure.
            let stale = match (std::fs::metadata(&src), std::fs::metadata(&dst)) {
                (Ok(a), Ok(b)) => a.len() != b.len(),
                _ => true,
            };
            if stale {
                std::fs::copy(&src, &dst).with_context(|| {
                    format!("copying wintun.dll next to core ({})", dst.display())
                })?;
                log::info!("wintun.dll refreshed at {}", dst.display());
            }
            return Ok(());
        }
    }
    if dst.is_file() {
        return Ok(());
    }
    // Loud, not silent: without wintun.dll sing-box TUN dies at startup
    // with a buried loader error.
    bail!(
        "wintun.dll is missing next to {} and was not found in the app resources — reinstall px2proxy or the sing-box core",
        bin.display()
    )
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
    let mut cmd = crate::proc::tokio_command(bin);
    cmd.args(&args)
        .current_dir(dest_parent(bin))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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
    let mut cmd = crate::proc::tokio_command(bin);
    cmd.arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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

    let mut cmd = crate::proc::tokio_command(bin);
    cmd.args(cmd_args);
    cmd.current_dir(dest_parent(bin));
    // stdin null for every core: an interactive prompt (Aether's
    // transport/scan menu, a reconnect question) must hit EOF and fail
    // loudly, never hang a GUI-spawned child forever.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);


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
    let wait_result = if verify_ports.is_empty() {
        wait_child_alive(&mut child, std::time::Duration::from_secs(2), &log_tail).await
    } else {
        wait_for_socks_ports(
            verify_ports,
            std::time::Duration::from_secs(wait_secs),
            &mut child,
            &log_tail,
        )
        .await
    };
    if let Err(e) = wait_result {
        // kill_on_drop would end only the core; its children
        // (psiphon/lyrebird) must not survive holding the SOCKS port.
        stop_core(child).await;
        return Err(e);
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
    external: &[(String, u16, String)],
    active_id: &str,
    settings: &ProxySettings,
    data_dir: &Path,
    resource_dir: Option<&Path>,
    store: &Store,
    catalog: &[ServiceApp],
) -> Result<(StartedCore, Vec<String>, Vec<(String, String)>)> {
    let spec = SINGBOX;
    let bin = ensure_core(&spec, data_dir, resource_dir).await?;
    let tun = matches!(settings.tun_mode, crate::models::TunMode::Wintun);
    if tun {
        ensure_wintun_dll(&bin, resource_dir)?;
    }
    // A non-active node's SOCKS port squatted by another program must
    // not kill the whole sing-box (bind failure is fatal to the process,
    // taking the active node with it). Pre-check: squatted non-active
    // nodes are excluded with a warning; the active node keeps its port
    // and fails honestly if it is the squatted one.
    let mut pre_skipped: Vec<(String, String)> = Vec::new();
    let usable: Vec<(ProxyNode, u16)> = nodes
        .iter()
        .filter(|(n, port)| {
            if n.id == active_id {
                return true;
            }
            match std::net::TcpListener::bind(("127.0.0.1", *port)) {
                Ok(listener) => {
                    drop(listener);
                    true
                }
                Err(e) => {
                    log::warn!(
                        "sing-box: node {} SOCKS port {port} is unavailable ({e}); \
                         skipping it, other configs keep running",
                        n.name
                    );
                    pre_skipped.push((
                        n.id.clone(),
                        format!("SOCKS port {port} is already in use by another program"),
                    ));
                    false
                }
            }
        })
        .cloned()
        .collect();
    let multi =
        config::singbox::config_multi(&usable, external, active_id, settings, tun, store, catalog);
    let cfg_dir = data_dir.join("configs");
    std::fs::create_dir_all(&cfg_dir)?;
    let config_path = cfg_dir.join("singbox-multi.json");
    std::fs::write(&config_path, serde_json::to_string_pretty(&multi.value)?)?;
    // Strictly verify the ACTIVE node's inbound (a squatter must not
    // pass as this node). Non-active inbounds are checked afterwards
    // and downgraded to a warning + node error, never a connect failure.
    let active_port = usable
        .iter()
        .find(|(n, _)| n.id == active_id && multi.included.contains(&n.id))
        .map(|(_, p)| *p);
    let verify_ports: Vec<u16> = match active_port {
        Some(port) => vec![port],
        // Active node is external (or skipped): TUN-only / assigned-node
        // sing-box just needs to stay alive.
        None => Vec::new(),
    };
    let wait_port = active_port.unwrap_or(0);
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
    let mut included = multi.included;
    let mut skipped = multi.skipped;
    skipped.extend(pre_skipped);
    // Downgrade check for non-active inbounds.
    let mut downgraded: Vec<String> = Vec::new();
    for (n, port) in &usable {
        if n.id == active_id || !included.contains(&n.id) {
            continue;
        }
        if !socks5_handshake_ok(*port).await {
            log::warn!(
                "sing-box: node {} SOCKS port {port} did not answer after startup; \
                 marking it unavailable, other configs keep running",
                n.name
            );
            downgraded.push(n.id.clone());
            skipped.push((
                n.id.clone(),
                format!("SOCKS port {port} did not answer after sing-box startup"),
            ));
        }
    }
    included.retain(|id| !downgraded.contains(id));
    Ok((started, included, skipped))
}


/// Build the Aether 2.5.0 argument list for one node, enforcing the
/// flag matrix from `aether --help` (invalid combos exit 1):
/// - protocol is always explicit (--masque/--wg/--gool/--mim), as are
///   scan and IP family, so Aether never asks interactive questions;
/// - --h2/--h3 and --opener are MASQUE-family only (masque/gool/mim),
///   never sent for WireGuard, which has no HTTP/3 handshake;
/// - --handshake-via is MASQUE-family only (WireGuard: dropped with a
///   warning), forces --h3, and suppresses --ip (not with -6);
/// - --fragment applies to every mode (it also fragments WARP API calls);
/// - --noize applies to every mode; invalid values are dropped;
/// - Tor/Psiphon inside the tunnel become the node's actual exit: their
///   SOCKS binds to the node's assigned port (HTTP neighbour at +1) and
///   the WARP proxy moves to `internal_port`. Without this the app routed
///   via the WARP exit while Tor/Psiphon sat unused on fixed ports
///   1820/1821. Both on: Psiphon is the node exit, Tor is served on
///   `internal_port`'s neighbour and a warning says so. Tor/Psiphon are
///   TCP-only — no UDP, no gaming;
/// - --quick-reconnect always (identity + last gateway persist in the
///   per-node config; without it Aether asks before reusing a gateway).
/// Returns (args, warnings) — warnings are logged by the caller.
pub fn aether_args(
    a: &AetherOptions,
    socks_port: u16,
    http_port: u16,
    internal_port: u16,
    identity: &Path,
) -> (Vec<String>, Vec<String>) {
    fn nonempty(s: &Option<String>) -> Option<&str> {
        s.as_deref().map(str::trim).filter(|t| !t.is_empty())
    }
    let mut warnings: Vec<String> = Vec::new();
    let protocol = nonempty(&a.protocol)
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_else(|| "masque".into());
    let protocol = match protocol.as_str() {
        "wg" | "wireguard" | "warp" => "wg",
        "gool" | "wiw" => "gool",
        "mim" | "masque-in-masque" => "mim",
        "masque" => "masque",
        other => {
            warnings.push(format!(
                "unknown Aether protocol {other:?}; using masque"
            ));
            "masque"
        }
    };
    let masque_family = protocol != "wg";
    let mut args: Vec<String> = vec![format!("--{protocol}")];

    // Handshake-via: MASQUE-family only.
    let via = nonempty(&a.handshake_via).filter(|_v| {
        if masque_family {
            true
        } else {
            warnings.push(
                "handshake-via needs a MASQUE-family protocol (masque/gool/mim); \
                 it was dropped for WireGuard — switch protocol or clear handshake-via"
                    .into(),
            );
            false
        }
    });

    // Transport: always explicit for MASQUE-family so the interactive
    // MASQUE transport menu can never appear; never for WireGuard.
    if masque_family {
        if via.is_some() {
            if a.transport.as_deref() == Some("h2") {
                warnings.push(
                    "handshake-via forces HTTP/3; the HTTP/2 transport choice was ignored"
                        .into(),
                );
            }
            args.push("--h3".into());
        } else if a.transport.as_deref() == Some("h2") {
            args.push("--h2".into());
        } else {
            args.push("--h3".into());
        }
    } else if a.transport.as_deref() == Some("h2") {
        warnings.push("HTTP/2 transport is MASQUE-only; ignored for WireGuard".into());
    }

    let scan = nonempty(&a.scan)
        .map(|v| v.to_ascii_lowercase())
        .filter(|v| {
            ["turbo", "balanced", "thorough", "verified", "ironclad"].contains(&v.as_str())
        })
        .unwrap_or_else(|| {
            if nonempty(&a.scan).is_some() {
                warnings.push(format!(
                    "unknown Aether scan {:?}; using balanced",
                    a.scan.as_deref().unwrap_or_default()
                ));
            }
            "balanced".into()
        });
    args.push("--scan".into());
    args.push(scan);

    if via.is_none() {
        let ip = nonempty(&a.ip)
            .map(|v| v.to_ascii_lowercase())
            .filter(|v| ["v4", "v6", "both"].contains(&v.as_str()))
            .unwrap_or_else(|| "v4".into());
        args.push("--ip".into());
        args.push(ip);
    } else if matches!(a.ip.as_deref(), Some("v6") | Some("both")) {
        warnings.push("handshake-via does not work with IPv6; IP version ignored".into());
    }

    if let Some(peer) = nonempty(&a.peer) {
        if peer.parse::<std::net::SocketAddr>().is_ok() {
            args.push("--peer".into());
            args.push(peer.into());
        } else {
            warnings.push(format!(
                "forced gateway {peer:?} is not ip:port; ignored (scanning instead)"
            ));
        }
    }

    if let Some(noize) = nonempty(&a.noize).filter(|n| *n != "auto") {
        let noize = noize.to_ascii_lowercase();
        if ["off", "light", "firewall", "balanced", "gfw", "aggressive"]
            .contains(&noize.as_str())
        {
            args.push("--noize".into());
            args.push(noize);
        } else {
            warnings.push(format!("unknown Aether noize {noize:?}; using default"));
        }
    }

    if let Some(opener) = nonempty(&a.opener).filter(|o| *o != "auto") {
        let opener = opener.to_ascii_lowercase();
        if !masque_family {
            warnings.push(
                "handshake prefix (opener) is HTTP/3-only; ignored for WireGuard".into(),
            );
        } else if ["stun", "quic-v2", "off"].contains(&opener.as_str()) {
            args.push("--opener".into());
            args.push(opener);
        } else {
            warnings.push(format!("unknown Aether opener {opener:?}; using auto"));
        }
    }

    if let Some(exit) = nonempty(&a.exit_loc) {
        let exit = exit.trim().to_ascii_uppercase();
        let body = exit.strip_prefix('!').unwrap_or(&exit);
        let valid = !body.is_empty()
            && body
                .split(',')
                .all(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()));
        if valid {
            args.push("--exit-loc".into());
            args.push(exit);
        } else {
            warnings.push(format!(
                "exit country filter {exit:?} is not like DE,SE or !IR,RU; ignored"
            ));
        }
    }

    if let Some(v) = via {
        args.push("--handshake-via".into());
        args.push(v.into());
    }
    if let Some(r) = nonempty(&a.route_direct) {
        args.push("--route-direct".into());
        args.push(r.into());
    }

    let tor = a.tor == Some(true);
    let psiphon = a.psiphon == Some(true);
    // The layer that owns the node's SOCKS port. Psiphon wins when both
    // are on (country selection, faster bootstrap); Tor still runs.
    let primary = if psiphon {
        Some("psiphon")
    } else if tor {
        Some("tor")
    } else {
        None
    };
    if tor && psiphon {
        warnings.push(
            "Tor and Psiphon are both on: this node's traffic exits via Psiphon; \
             Tor runs beside it but is not routed — enable only one for a single exit"
                .into(),
        );
    }
    if tor {
        args.push("--tor".into());
        if a.tor_bridges == Some(true) {
            args.push("--tor-bridges".into());
        }
        let tor_port = if primary == Some("tor") {
            socks_port
        } else {
            internal_port.saturating_add(1)
        };
        args.push("--tor-bind".into());
        args.push(format!("127.0.0.1:{tor_port}"));
        if primary == Some("tor") {
            args.push("--tor-http".into());
            args.push(format!("127.0.0.1:{http_port}"));
        }
        // Per-node Tor state beside the identity, so several Aether
        // nodes never share a Tor directory cache.
        args.push("--tor-dir".into());
        args.push(
            identity
                .with_extension("")
                .to_string_lossy()
                .to_string()
                + "-tor",
        );
    } else if a.tor_bridges == Some(true) {
        warnings.push("Tor bridges requested but Tor is off; ignored".into());
    }
    if psiphon {
        args.push("--psiphon".into());
        args.push("--psiphon-bind".into());
        args.push(format!("127.0.0.1:{socks_port}"));
        args.push("--psiphon-http".into());
        args.push(format!("127.0.0.1:{http_port}"));
        if let Some(region) = nonempty(&a.psiphon_region) {
            let region = region.trim().to_ascii_uppercase();
            if region.len() == 2 && region.chars().all(|c| c.is_ascii_alphabetic()) {
                args.push("--psiphon-region".into());
                args.push(region);
            } else {
                warnings.push(format!(
                    "Psiphon region {region:?} is not a country code; ignored"
                ));
            }
        }
        if let Some(mode) = nonempty(&a.psiphon_mode) {
            let mode = mode.to_ascii_lowercase();
            if ["auto", "cdn", "direct"].contains(&mode.as_str()) {
                if mode != "auto" {
                    args.push("--psiphon-mode".into());
                    args.push(mode);
                }
            } else {
                warnings.push(format!("unknown Psiphon mode {mode:?}; using auto"));
            }
        }
        args.push("--psiphon-dir".into());
        args.push(
            identity
                .with_extension("")
                .to_string_lossy()
                .to_string()
                + "-psiphon",
        );
    } else if nonempty(&a.psiphon_region).is_some() || nonempty(&a.psiphon_mode).is_some() {
        warnings.push("Psiphon region/mode set but Psiphon is off; ignored".into());
    }

    // Fragment ON by default: registration to cloudflareclient.com is
    // SNI-reset in Iran without it; only an explicit false disables.
    if a.fragment != Some(false) {
        args.push("--fragment".into());
    }
    if let Some(u) = nonempty(&a.upstream) {
        if u.starts_with("socks5://") || u.starts_with("http://") {
            if tor && u.starts_with("http://") {
                warnings.push(
                    "Tor can only dial through a socks5 upstream; with an http upstream \
                     Tor bootstrap may fail — use socks5:// for the upstream proxy"
                        .into(),
                );
            }
            args.push("--upstream".into());
            args.push(u.into());
        } else {
            warnings.push(format!(
                "upstream proxy {u:?} must start with socks5:// or http://; ignored"
            ));
        }
    }

    // Extra args: escape hatch, but app-managed bind/config flags are
    // stripped (with their values) so they can never hijack the node's
    // assigned ports or identity.
    let mut extra: Vec<String> = Vec::new();
    if let Some(raw) = nonempty(&a.extra_args) {
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        let mut i = 0;
        while i < tokens.len() {
            let token = tokens[i];
            let flag = token.split('=').next().unwrap_or(token);
            if [
                "--bind",
                "--http-proxy",
                "--config",
                "--wg-config",
                "--masque-config",
                "--tor-bind",
                "--tor-http",
                "--psiphon-bind",
                "--psiphon-http",
            ]
            .contains(&flag)
            {
                warnings.push(format!(
                    "extra argument {flag} is managed by px2proxy; dropped"
                ));
                i += if token.contains('=') { 1 } else { 2 };
                continue;
            }
            extra.push(token.to_string());
            i += 1;
        }
    }
    if !extra
        .iter()
        .any(|t| t == "--quick-reconnect" || t == "--no-quick-reconnect")
    {
        args.push("--quick-reconnect".into());
    }
    args.extend(extra);

    // App-owned binds last. With a Tor/Psiphon primary the WARP proxy
    // itself moves to the internal port; otherwise it IS the node exit.
    let warp_port = if primary.is_some() {
        internal_port
    } else {
        socks_port
    };
    args.push("--bind".into());
    args.push(format!("127.0.0.1:{warp_port}"));
    if primary.is_none() {
        args.push("--http-proxy".into());
        args.push(format!("127.0.0.1:{http_port}"));
    }
    args.push("--config".into());
    args.push(identity.to_string_lossy().to_string());
    (args, warnings)
}

/// True when this Aether node needs the pt/ Psiphon companions: the
/// Psiphon layer itself, or a region handshake-via (which starts
/// Psiphon in that region).
pub fn aether_needs_psiphon_bin(a: &AetherOptions) -> bool {
    if a.psiphon == Some(true) {
        return true;
    }
    let masque_family = !matches!(
        a.protocol.as_deref().map(|p| p.to_ascii_lowercase()).as_deref(),
        Some("wg" | "wireguard" | "warp")
    );
    masque_family
        && a.handshake_via
            .as_deref()
            .map(str::trim)
            .is_some_and(|v| v.len() == 2 && v.chars().all(|c| c.is_ascii_alphabetic()))
}

/// Any identity file for this node (base or protocol-suffixed variants).
fn aether_identity_exists(identity: &Path) -> bool {
    if identity.is_file() {
        return true;
    }
    let stem = identity.with_extension("");
    ["-masque.toml", "-wg.toml", "-gool.toml", "-secondary.toml"]
        .iter()
        .any(|s| PathBuf::from(format!("{}{s}", stem.to_string_lossy())).is_file())
}

/// Pre-register a missing WARP identity through Psiphon (--psiphon-reverse):
/// in Iran the WARP API itself is TLS-reset, so direct registration never
/// completes and no identity is ever saved — every start repeats it.
/// Psiphon's CDN fronting usually reaches the API; once registered the
/// identity persists and the tunnel itself runs direct. Best-effort.
async fn aether_preregister(
    bin: &Path,
    a: &AetherOptions,
    identity: &Path,
    data_dir: &Path,
) {
    let protocol = a
        .protocol
        .as_deref()
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_else(|| "masque".into());
    let which = match protocol.as_str() {
        "wg" | "wireguard" | "warp" => "wg",
        "gool" | "wiw" => "gool",
        "mim" | "masque-in-masque" => "mim",
        _ => "masque",
    };
    log::info!(
        "aether: no WARP identity yet — registering via Psiphon first (direct WARP API is filtered on this network); this can take a few minutes once"
    );
    let mut cmd = crate::proc::tokio_command(bin);
    cmd.args([
        "--register",
        which,
        "--psiphon-reverse",
        "--fragment",
        "--psiphon-dir",
    ])
    .arg(
        identity
            .with_extension("")
            .to_string_lossy()
            .to_string()
            + "-psiphon",
    )
    .arg("--config")
    .arg(identity)
    .current_dir(cores_dir(data_dir))
    .stdin(std::process::Stdio::null());

    cmd.kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("aether: pre-registration could not run: {e}; trying direct start");
            return;
        }
    };
    let pid = child.id();
    match tokio::time::timeout(std::time::Duration::from_secs(240), child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let text = strip_ansi(&format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
            for line in text.lines().rev().take(4).collect::<Vec<_>>().into_iter().rev() {
                if !line.trim().is_empty() {
                    log::info!("core: {}", line.trim());
                }
            }
            if out.status.success() && aether_identity_exists(identity) {
                log::info!("aether: WARP identity registered and saved — future starts skip registration");
            } else {
                log::warn!(
                    "aether: Psiphon registration did not complete ({}); trying direct start — if it fails, set 'Dial via existing proxy' to a working config's SOCKS or 'Handshake via' to DE",
                    out.status
                );
            }
        }
        Ok(Err(e)) => log::warn!("aether: pre-registration could not run: {e}; trying direct start"),
        Err(_) => {
            // wait_with_output was dropped: kill_on_drop ends aether but
            // NOT its psiphon/lyrebird children, which would keep the
            // identity/psiphon dirs and ports hostage for the next start.
            kill_process_tree(pid);
            log::warn!("aether: Psiphon registration timed out after 240s; trying direct start");
        }
    }
}

/// A free loopback port for Aether's internal WARP bind when Tor or
/// Psiphon owns the node's assigned port.
fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(1819)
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
    start_external_node_capped(node, settings, data_dir, resource_dir, socks_port, true).await
}

/// `bootstrap` = this node is the active one: only then may Aether spend
/// minutes pre-registering identity / waiting for registration. A merely
/// app-assigned Aether must never hold the whole connect (and the tunnel
/// lock) hostage for up to 480s while the active config waits behind it.
pub async fn start_external_node_capped(
    node: &ProxyNode,
    settings: &ProxySettings,
    data_dir: &Path,
    resource_dir: Option<&Path>,
    socks_port: u16,
    bootstrap: bool,
) -> Result<StartedCore> {
    let engine = config::engine_for_node(node);
    let spec = spec_for(engine).context("this protocol needs an external core not yet wired")?;
    let bin = ensure_core(&spec, data_dir, resource_dir).await?;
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
        // Identity reuse: a recreated/re-imported Aether node gets a new
        // id and would re-register from scratch (impossible where the
        // WARP API is filtered). Copy the newest existing identity.
        if !aether_identity_exists(&identity) {
            if let Ok(entries) = std::fs::read_dir(&cfg_dir) {
                let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("aether-") && n.ends_with(".toml"))
                    })
                    .filter_map(|p| {
                        std::fs::metadata(&p)
                            .and_then(|m| m.modified())
                            .ok()
                            .map(|t| (t, p))
                    })
                    .collect();
                candidates.sort();
                if let Some((_, src)) = candidates.pop() {
                    if std::fs::copy(&src, &identity).is_ok() {
                        log::info!(
                            "aether: reusing existing WARP identity from {}",
                            src.display()
                        );
                    }
                }
            }
        }
        let identity_missing = !aether_identity_exists(&identity);
        // --psiphon (and a region --handshake-via, which starts Psiphon
        // there) needs the pt/ companions beside aether.exe. Installs
        // predating that extraction die on spawn with a cryptic error —
        // fetch them once, then fail honestly if still missing.
        if aether_needs_psiphon_bin(&a) || identity_missing {
            let pt_bin = cores_dir(data_dir)
                .join("pt")
                .join("psiphon-tunnel-core.exe");
            if !pt_bin.is_file() {
                log::info!(
                    "psiphon companions (pt/) are missing — installing them with the Aether core …"
                );
                install_core(&spec, data_dir, false).await?;
            }
            if !pt_bin.is_file() && aether_needs_psiphon_bin(&a) {
                bail!("Psiphon needs psiphon-tunnel-core from the Aether archive's pt/ folder, which is missing — reinstall the Aether core from Settings or turn Psiphon / handshake-via off");
            }
        }
        // First start ever: register the identity through Psiphon, since
        // direct WARP API calls are TLS-reset in Iran and would otherwise
        // retry forever without ever saving an identity. Skipped when the
        // user already routes via an upstream proxy.
        if bootstrap
            && identity_missing
            && a.upstream.as_deref().map(str::trim).unwrap_or("").is_empty()
            && cores_dir(data_dir)
                .join("pt")
                .join("psiphon-tunnel-core.exe")
                .is_file()
        {
            aether_preregister(&bin, &a, &identity, data_dir).await;
        }
        let internal_port = free_loopback_port();
        let (args, warnings) = aether_args(&a, socks_port, http_port, internal_port, &identity);
        for warning in warnings {
            log::warn!("aether node {}: {warning}", node.name);
        }
        // 90s normally; 240s when identity still missing (registration
        // retries on a filtered network) so it is not cut mid-retry.
        (identity, args, if bootstrap && identity_missing { 240 } else if bootstrap { 90 } else { 20 })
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


/// Strip ANSI CSI escape sequences (sing-box colourises FATAL/WARN even
/// when piped) so UI logs and error messages stay readable.
pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ params final-byte; also swallow a lone ESC x.
            match chars.next() {
                Some('[') => {
                    for c in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&c) {
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn spawn_drain<R>(
    mut reader: R,
    tail: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
    _tag: &'static str,
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        // Chunked reads, not lines(): an interactive prompt without a
        // trailing newline (Aether's menu) must surface in the log
        // within a second, not sit in a line buffer until EOF.
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 1024];
        async fn emit(raw: &[u8], tail: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>) {
            let line = strip_ansi(&String::from_utf8_lossy(raw));
            let line = line.trim().to_string();
            if line.is_empty() {
                return;
            }
            // Throttle identical repeated core lines (inject spam).
            {
                use std::sync::Mutex as StdMutex;
                static LAST: StdMutex<Option<(String, std::time::Instant, u32)>> =
                    StdMutex::new(None);
                if let Ok(mut g) = LAST.lock() {
                    match g.as_mut() {
                        Some((prev, at, n)) if *prev == line => {
                            *n += 1;
                            if at.elapsed() < std::time::Duration::from_secs(5) {
                                return;
                            }
                            *at = std::time::Instant::now();
                        }
                        _ => *g = Some((line.clone(), std::time::Instant::now(), 1)),
                    }
                }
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
        loop {
            match tokio::time::timeout(
                std::time::Duration::from_millis(700),
                reader.read(&mut chunk),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = buf.drain(..=pos).collect();
                        emit(&line, tail.clone()).await;
                    }
                }
                Err(_) => {
                    // Idle with a partial line buffered: flush it (prompt).
                    if !buf.is_empty() {
                        let line = std::mem::take(&mut buf);
                        emit(&line, tail.clone()).await;
                    }
                }
            }
        }
        if !buf.is_empty() {
            emit(&buf, tail.clone()).await;
        }
    });
}

/// Last `n` tail lines in chronological order, after a short grace
/// period so the drain tasks can flush the core's final words (exit
/// races the drain; without the grace the error loses its reason, and
/// without re-reversing it reads backwards).
async fn tail_suffix(
    tail: &std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
    n: usize,
) -> String {
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    let lines = tail.lock().await;
    let start = lines.len().saturating_sub(n);
    let last: Vec<&str> = lines[start..].iter().map(|s| s.as_str()).collect();
    if last.is_empty() {
        String::new()
    } else {
        format!(" — {}", last.join(" | "))
    }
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
    let started = tokio::time::Instant::now();
    let deadline = started + timeout;
    let mut pending: Vec<u16> = ports.to_vec();
    let mut last_progress = started;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            bail!("core exited early ({status}){}", tail_suffix(tail, 6).await);
        }
        if tokio::time::Instant::now() >= deadline {
            let suffix = tail_suffix(tail, 6).await;
            // Name the likely hang when the tail shows it.
            let lower = suffix.to_ascii_lowercase();
            let hint = if lower.contains("registration") {
                " (WARP registration is being filtered — set Aether 'Dial via existing proxy' to a working config's SOCKS, e.g. socks5://127.0.0.1:<port>, or 'Handshake via' to DE, then connect once to save the identity)"
            } else if lower.contains("psiphon") && lower.contains("waiting") {
                " (Psiphon is still bootstrapping inside the tunnel)"
            } else if lower.contains("tor is waiting") || lower.contains("tor") && lower.contains("waiting") {
                " (Tor is still bootstrapping inside the tunnel)"
            } else if suffix.contains('?') {
                " (the core appears to be waiting at an interactive prompt)"
            } else {
                ""
            };
            bail!(
                "core did not serve SOCKS5 on port(s) {pending:?} within {}s{hint}{suffix}",
                timeout.as_secs()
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
        // Progress lines during a long start (Aether scan / Tor /
        // Psiphon bootstrap): the user sees it is alive and what the
        // core last said, instead of a silent Connecting spinner.
        if last_progress.elapsed() >= std::time::Duration::from_secs(15) {
            last_progress = tokio::time::Instant::now();
            let lines = tail.lock().await;
            let last = lines.last().cloned().unwrap_or_default();
            log::info!(
                "still waiting for core SOCKS5 on {pending:?} ({}s elapsed){}",
                started.elapsed().as_secs(),
                if last.is_empty() {
                    String::new()
                } else {
                    format!(" — last core line: {last}")
                }
            );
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
            bail!("core exited early ({status}){}", tail_suffix(tail, 6).await);
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
}

/// Kill a process and its children (Aether spawns psiphon/lyrebird;
/// killing only the parent leaves them holding ports and state dirs).
fn kill_process_tree(pid: Option<u32>) {
    #[cfg(windows)]
    if let Some(pid) = pid {
        let _ = crate::proc::std_command("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .output();
    }
    #[cfg(not(windows))]
    let _ = pid;
}

/// Terminate a core child (process tree on Windows).
pub async fn stop_core(mut child: Child) {
    kill_process_tree(child.id());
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
    let cores_prefix: String = format!("{}\\", cores.to_string_lossy().trim_end_matches('\\').to_lowercase());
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
        let _ = crate::proc::std_command("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::{core_download_urls, record_user_chosen, socks5_handshake_ok, version_acceptable, AETHER, PATTN, SINGBOX, XRAY};


    #[test]
    fn user_chosen_core_version_is_accepted_not_reverted() {
        let dir = std::env::temp_dir().join(format!("px2proxy-core-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(version_acceptable(&XRAY, &dir, "Xray 26.12.22"));
        assert!(!version_acceptable(&XRAY, &dir, "Xray 99.0.0"));
        record_user_chosen(&XRAY, &dir, "Xray 99.0.0 (windows/amd64)");
        assert!(version_acceptable(&XRAY, &dir, "Xray 99.0.0 (windows/amd64)"));
        assert!(!version_acceptable(&XRAY, &dir, "Xray 98.0.0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_download_urls_are_pinned_direct_then_mirrors() {
        for spec in [XRAY, SINGBOX, AETHER, PATTN] {
            let urls = core_download_urls(&spec);
            assert_eq!(
                urls[0],
                format!(
                    "https://github.com/{}/releases/download/{}/{}",
                    spec.repo, spec.pinned_tag, spec.asset_name
                )
            );
            assert!(urls.len() >= 3, "mirror fallbacks present");
            assert_eq!(spec.archive_sha256.len(), 64);
            assert!(spec.archive_sha256.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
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
    #[test]
    fn strip_ansi_removes_colour_codes() {
        assert_eq!(
            super::strip_ansi("\u{1b}[31mFATAL\u{1b}[0m[0000] boom\r"),
            "FATAL[0000] boom"
        );
    }

    fn aether_opts(protocol: &str) -> crate::models::AetherOptions {
        crate::models::AetherOptions {
            protocol: Some(protocol.into()),
            transport: Some("h2".into()),
            scan: Some("balanced".into()),
            ip: Some("v6".into()),
            peer: Some("162.159.192.1:443".into()),
            noize: Some("gfw".into()),
            opener: Some("stun".into()),
            exit_loc: Some("de,se".into()),
            handshake_via: Some("DE".into()),
            route_direct: Some("example.com".into()),
            tor: Some(true),
            psiphon: Some(true),
            psiphon_region: Some("de".into()),
            psiphon_mode: Some("cdn".into()),
            tor_bridges: Some(true),
            fragment: Some(true),
            upstream: Some("socks5://127.0.0.1:1080".into()),
            extra_args: Some("--bind 127.0.0.1:1 --dns 1.1.1.1".into()),
        }
    }

    #[test]
    fn aether_arg_matrix_no_invalid_combos() {
        let identity = std::path::Path::new("/tmp/aether-test.toml");
        for protocol in ["masque", "wg", "gool", "mim"] {
            let (args, warnings) = super::aether_args(
                &aether_opts(protocol),
                2280,
                2281,
                19001,
                identity,
            );
            let has = |flag: &str| args.iter().any(|a| a == flag);
            let value_of = |flag: &str| {
                args.iter()
                    .position(|a| a == flag)
                    .and_then(|i| args.get(i + 1))
                    .cloned()
            };
            // Protocol always explicit; quick-reconnect always on.
            assert!(has(&format!("--{protocol}")), "{protocol}: {args:?}");
            assert!(has("--quick-reconnect"), "{protocol}");
            // App-managed extra --bind stripped; the real bind is last.
            assert_eq!(value_of("--bind").as_deref(), Some("127.0.0.1:19001"), "{protocol}");
            assert!(warnings.iter().any(|w| w.contains("--bind")), "{protocol}");
            // Psiphon is the node exit in every mode; Tor beside it.
            assert_eq!(value_of("--psiphon-bind").as_deref(), Some("127.0.0.1:2280"), "{protocol}");
            assert_eq!(value_of("--psiphon-http").as_deref(), Some("127.0.0.1:2281"), "{protocol}");
            assert_eq!(value_of("--psiphon-region").as_deref(), Some("DE"), "{protocol}");
            assert_eq!(value_of("--psiphon-mode").as_deref(), Some("cdn"), "{protocol}");
            assert!(has("--tor") && has("--tor-bridges"), "{protocol}");
            assert!(has("--fragment") && has("--noize"), "{protocol}");
            if protocol == "wg" {
                // The exact exit-1 combo: handshake-via + WireGuard.
                assert!(!has("--handshake-via"), "{args:?}");
                assert!(!has("--h2") && !has("--h3"), "{args:?}");
                assert!(!has("--opener"), "{args:?}");
                assert!(warnings.iter().any(|w| w.contains("handshake-via")), "{warnings:?}");
                assert_eq!(value_of("--ip").as_deref(), Some("v6"));
            } else {
                // MASQUE-family: via forces h3, suppresses ip, opener ok.
                assert!(has("--handshake-via"), "{protocol}");
                assert!(has("--h3") && !has("--h2"), "{protocol}: {args:?}");
                assert!(!has("--ip"), "{protocol}");
                assert!(has("--opener"), "{protocol}");
            }
        }
    }

    #[test]
    fn aether_transport_defaults_and_tor_only_exit() {
        let identity = std::path::Path::new("/tmp/aether-test.toml");
        // Default masque: explicit --h3 (no interactive menu), WARP bind
        // is the node port, HTTP neighbour present.
        let (args, _) = super::aether_args(
            &crate::models::AetherOptions::default(),
            2280,
            2281,
            19001,
            identity,
        );
        assert!(args.iter().any(|a| a == "--masque"));
        assert!(args.iter().any(|a| a == "--h3"));
        assert!(args.windows(2).any(|w| w == ["--bind", "127.0.0.1:2280"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--http-proxy", "127.0.0.1:2281"]));
        // h2 chosen, no via: --h2 for masque/gool/mim.
        for protocol in ["masque", "gool", "mim"] {
            let opts = crate::models::AetherOptions {
                protocol: Some(protocol.into()),
                transport: Some("h2".into()),
                ..Default::default()
            };
            let (args, _) = super::aether_args(&opts, 2280, 2281, 19001, identity);
            assert!(args.iter().any(|a| a == "--h2"), "{protocol}: {args:?}");
            assert!(!args.iter().any(|a| a == "--h3"), "{protocol}");
        }
        // Tor only: Tor owns the node port, WARP moves internal.
        let opts = crate::models::AetherOptions {
            protocol: Some("wg".into()),
            tor: Some(true),
            ..Default::default()
        };
        let (args, _) = super::aether_args(&opts, 2280, 2281, 19001, identity);
        assert!(args.windows(2).any(|w| w == ["--tor-bind", "127.0.0.1:2280"]));
        assert!(args.windows(2).any(|w| w == ["--tor-http", "127.0.0.1:2281"]));
        assert!(args.windows(2).any(|w| w == ["--bind", "127.0.0.1:19001"]));
        assert!(!args.iter().any(|a| a == "--http-proxy"));
        // Psiphon companion need: layer or region via (masque-family).
        assert!(super::aether_needs_psiphon_bin(&crate::models::AetherOptions {
            psiphon: Some(true),
            ..Default::default()
        }));
        assert!(super::aether_needs_psiphon_bin(&crate::models::AetherOptions {
            handshake_via: Some("DE".into()),
            ..Default::default()
        }));
        assert!(!super::aether_needs_psiphon_bin(&crate::models::AetherOptions {
            protocol: Some("wg".into()),
            handshake_via: Some("DE".into()),
            ..Default::default()
        }));
    }
}
