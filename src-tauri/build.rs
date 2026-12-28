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

fn main() {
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
