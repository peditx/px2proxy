fn collect_assets(
    dir: &std::path::Path,
    root: &std::path::Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_assets(&path, root, out);
        } else if let Ok(rel) = path.strip_prefix(root) {
            out.push((
                format!("/{}", rel.to_string_lossy().replace('\\', "/")),
                path,
            ));
        }
    }
}

fn embed_frontend() {
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist = manifest.parent().unwrap().join("dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    let mut assets = Vec::new();
    collect_assets(&dist, &dist, &mut assets);
    assets.sort_by(|a, b| a.0.cmp(&b.0));
    let mut code = String::from("pub static ASSETS: &[(&str, &[u8])] = &[\n");
    for (url, path) in assets {
        code.push_str(&format!("    ({url:?}, include_bytes!({path:?})),\n"));
    }
    code.push_str("];\n");
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("remote_assets.rs");
    std::fs::write(out, code).expect("write embedded frontend asset table");
}

fn sha256_hex(path: &std::path::Path) -> String {
    use sha2::Digest as _;
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)
        .unwrap_or_else(|e| panic!("bundling cores: cannot open {}: {e}", path.display()));
    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .unwrap_or_else(|e| panic!("bundling cores: cannot read {}: {e}", path.display()));
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn extract_zip(zip_path: &std::path::Path, dest_dir: &std::path::Path) {
    let file = std::fs::File::open(zip_path)
        .unwrap_or_else(|e| panic!("bundling cores: cannot open {}: {e}", zip_path.display()));
    let mut archive = zip::ZipArchive::new(file)
        .unwrap_or_else(|e| panic!("bundling cores: bad zip {}: {e}", zip_path.display()));
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .unwrap_or_else(|e| panic!("bundling cores: zip entry {i}: {e}"));
        let Some(rel) = entry.enclosed_name() else {
            continue; // skip entries that would escape dest_dir
        };
        let out = dest_dir.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out).expect("create extract dir");
        } else {
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent).expect("create extract parent dir");
            }
            let mut f = std::fs::File::create(&out).expect("create extracted file");
            std::io::copy(&mut entry, &mut f).expect("extract file");
        }
    }
}

/// Bundle the pinned Xray + sing-box-extended (+ wintun.dll) into the
/// installer so a fresh install works with NO core download (GitHub is
/// throttled/blocked on some networks). PattN/Aether stay download-only.
/// Windows target only: fetch the pinned archives with curl, verify the
/// pinned SHA-256, extract into resources/cores/ (gitignored, cached
/// between builds). A failed fetch FAILS the release build loudly
/// rather than shipping an installer without cores.
fn bundle_cores() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let cores = manifest.join("resources").join("cores");
    std::fs::create_dir_all(&cores).expect("create resources/cores");
    // (repo, tag, asset, sha256, archive exe, stored name)
    let specs = [
        ("XTLS/Xray-core", "v26.12.22", "Xray-windows-64.zip",
         "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d", "xray.exe", "xray.exe"),
        ("shtorm-7/sing-box-extended", "v1.14.10-extended-2.7.6", "sing-box-1.14.10-extended-2.7.6-windows-amd64.zip",
         "09177788088dae87eee6bd20b6d4a663c14d3c8ff72f9bc18f28536c6b08bb5e", "sing-box.exe", "sing-box-extended.exe"),
    ];
    for (repo, tag, asset, sha, archive_exe, stored) in specs {
        let dest = cores.join(stored);
        let marker = cores.join(format!(".{stored}.{tag}"));
        if dest.is_file() && marker.is_file() {
            continue;
        }
        let url = format!("https://github.com/{repo}/releases/download/{tag}/{asset}");
        let zip = cores.join(asset);
        let run = |prog: &str, args: &[String]| {
            let st = std::process::Command::new(prog).args(args).status()
                .unwrap_or_else(|e| panic!("bundling cores: cannot run {prog}: {e}"));
            assert!(st.success(), "bundling cores: {prog} {args:?} failed");
        };
        run("curl.exe", &["-fL".into(), "--retry".into(), "5".into(), "-o".into(),
            zip.to_string_lossy().into(), url]);
        // Verify pinned SHA-256 in pure Rust (no PowerShell/Get-FileHash,
        // which is missing on some builder images).
        let got = sha256_hex(&zip);
        assert_eq!(
            got, sha,
            "bundling cores: {asset} sha256 mismatch: got {got}, expected {sha}"
        );
        let tmp = cores.join(".extract");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create extract dir");
        extract_zip(&zip, &tmp);
        // Find exe + wintun.dll anywhere in the archive tree.
        fn find(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
            for e in std::fs::read_dir(dir).ok()?.flatten() {
                let path = e.path();
                if path.is_dir() {
                    if let Some(f) = find(&path, name) { return Some(f); }
                } else if path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(name)) {
                    return Some(path);
                }
            }
            None
        }
        let exe = find(&tmp, archive_exe).unwrap_or_else(|| panic!("bundling cores: {archive_exe} not in {asset}"));
        std::fs::copy(&exe, &dest).expect("copy bundled core");
        if let Some(dll) = find(&tmp, "wintun.dll") {
            let _ = std::fs::copy(&dll, cores.join("wintun.dll"));
        }
        std::fs::write(&marker, tag).expect("write core marker");
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_file(&zip);
        println!("cargo:warning=bundled core {stored} {tag}");
    }
    // wintun fallback: the repo already ships resources/wintun/wintun.dll.
    if !cores.join("wintun.dll").is_file() {
        let src = manifest.join("resources").join("wintun").join("wintun.dll");
        if src.is_file() {
            let _ = std::fs::copy(&src, cores.join("wintun.dll"));
        }
    }
}

fn main() {
    bundle_cores();
    embed_frontend();
    // WinDivert's kernel driver needs an elevated process, so the app must run as
    // Administrator. Branding the exe with requireAdministrator makes Windows show
    // the UAC prompt on every launch (double-click included) and hand it an elevated
    // token — no more silently running un-elevated with a dead engine.
    //
    // The manifest keeps the default Common-Controls v6 dependency (themed controls)
    // and only adds the elevated requestedExecutionLevel. The app icon is still
    // picked up from the bundle config because window_icon_path stays unset.
    let windows = tauri_build::WindowsAttributes::new().app_manifest(
        r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#,
    );
    let attrs = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attrs).expect("failed to run build script");
}
