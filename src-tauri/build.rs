fn main() {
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
