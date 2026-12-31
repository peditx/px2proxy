mod commands;
mod console;
mod config;
mod diagnostics;
// Not windows-gated: doh.rs is platform-independent and the ungated
// prewarm_region_domains in commands.rs calls it on every OS (gating
// this broke the Linux build).
mod doh;
mod engine;
mod health;
mod import;
mod logs;
mod models;
mod proc;
mod proxy;
mod remote;
mod scanner;
mod shunt;
mod state;
mod store;
#[cfg(windows)]
mod windivert;

use state::AppState;

pub fn run_console_child_if_requested() -> Option<i32> {
    console::run_child_if_requested()
}
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // "Restart as Admin" marks the elevated relaunch: that instance must take
    // over instead of handing off to this (non-elevated) one through the
    // single-instance plugin, which would silently kill it.
    let elevated_relaunch = std::env::var_os("PX2_ELEVATED_RELAUNCH").is_some();
    std::env::remove_var("PX2_ELEVATED_RELAUNCH");
    #[cfg(windows)]
    let takeover = windows_startup(elevated_relaunch);
    #[cfg(not(windows))]
    let _ = elevated_relaunch;
    #[cfg(not(windows))]
    let takeover = false;

    let builder = tauri::Builder::default();
    let builder = if takeover {
        builder
    } else {
        builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            // Second launch: never a second process/tray/cores — restore
            // and focus the existing window (incl. minimized / tray-hidden).
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
    };

    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            // Capture the handle up front: `app` is a &mut App and later
            // setup steps (tray) borrow it, so spawned tasks clone this.
            let app_handle = app.handle().clone();
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            std::fs::create_dir_all(data_dir.join("cores"))?;
            std::fs::create_dir_all(data_dir.join("configs"))?;

            // Preinstalled cores: copy bundled Xray/sing-box into the
            // data dir at first run so they show installed immediately.
            engine::install_bundled_cores(&data_dir, app.path().resource_dir().ok().as_deref());
            let state = AppState::new(data_dir.clone());
            logs::install_logger();
            app.manage(state);

            // A previous run that died without cleanup (crash, task-manager
            // kill) can leave its core process holding the tunnel ports.
            #[cfg(windows)]
            {
                std::thread::spawn(move || engine::kill_orphan_cores(&data_dir));
                // Upgrade leftovers renamed aside by the installer
                // (*.px2old<N>) are deleted here, best-effort, instead of
                // the installer scheduling them for reboot deletion -
                // which made NSIS prompt for a reboot after upgrading.
                // Still-locked ones (driver not yet unloaded) simply stay
                // and are retried on the next startup.
                std::thread::spawn(cleanup_px2old_leftovers);
            }

            // Window close: honor minimize-to-tray; otherwise shut down
            // cleanly (kill the core, stop the engine) so nothing is orphaned.
            if let Some(w) = app.get_webview_window("main") {
                install_close_handler(app_handle.clone(), w);
            }

            // System tray (best-effort; non-fatal on headless/dev).
            if let Err(e) = build_tray(&*app) {
                logs::record(
                    models::LogLevel::Warn,
                    "tray",
                    format!("tray unavailable: {e}"),
                );
            }

            logs::record(models::LogLevel::Info, "app", "px2proxy started");
            // Isolated console core: sync is a no-op while disabled
            // (the default); it only spawns its child when enabled.
            let console_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                console::sync(console_handle).await;
            });
            // LAN Remote web UI, if the user left it enabled.
            let remote_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                remote::sync(remote_handle).await;
            });
            // Subscription auto-update scheduler: check every 5 minutes
            // (first pass shortly after startup for overdue/legacy subs).
            let sched_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                loop {
                    commands::run_due_subscription_updates(&sched_handle).await;
                    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_state,
            commands::get_status,
            commands::get_logs,
            commands::clear_logs,
            commands::save_node,
            commands::delete_node,
            commands::set_active_node,
            commands::import_text,
            commands::import_file,
            commands::add_subscription,
            commands::sync_subscription,
            commands::delete_subscription,
            commands::set_subscription_country,
            commands::connect,
            commands::disconnect,
            commands::force_disconnect,
            commands::health_check,
            commands::probe_node_cmd,
            commands::probe_all,
            commands::probe_progress,
            commands::cancel_probe,
            commands::ping_reference,
            commands::set_app_rule,
            commands::bulk_app_rule,
            commands::add_custom_app,
            commands::delete_custom_app,
            commands::detect_apps,
            commands::scan_folder,
            commands::toggle_favorite,
            commands::add_favorites,
            commands::toggle_node_favorite,
            commands::add_rule,
            commands::delete_rule,
            commands::update_settings,
            commands::export_backup,
            commands::import_backup,
            commands::reset_defaults,
            commands::install_core_cmd,
            commands::import_core_from_file,
            commands::import_core_bytes,
            commands::check_core_update,
            commands::update_core,
            commands::core_status,
            commands::open_external_url,
            commands::load_icon_cache,
            commands::cache_icons,
            commands::fetch_artwork,
            commands::get_custom_artwork,
            commands::set_custom_artwork,
            commands::reset_custom_artwork,
            commands::set_catalog,
            commands::get_engine_stats,
            commands::is_admin,
            commands::restart_as_admin,
            commands::check_updates,
            commands::run_diagnostics,
            commands::export_diagnostics,
            commands::get_diagnostics_bundle,
            remote::get_remote_status,
            console::get_console_status,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

/// True for installer rename-aside leftovers: `<name>.px2old<N>`.
#[cfg(windows)]
fn is_px2old_name(name: &str) -> bool {
    match name.rsplit_once(".px2old") {
        Some((_, suffix)) => !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// Best-effort deletion of `*.px2old<N>` leftovers next to the exe and in
/// the windivert/wintun folders. Silent on failure: a still-loaded driver
/// keeps its file locked and it is retried next startup. Never reboots,
/// never prompts.
#[cfg(windows)]
fn cleanup_px2old_leftovers() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    for sub in [dir.to_path_buf(), dir.join("windivert"), dir.join("wintun")] {
        let Ok(entries) = std::fs::read_dir(&sub) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if is_px2old_name(&name.to_string_lossy()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(all(test, windows))]
mod px2old_tests {
    use super::is_px2old_name;

    #[test]
    fn matches_only_rename_aside_leftovers() {
        assert!(is_px2old_name("WinDivert64.sys.px2old1"));
        assert!(is_px2old_name("px2proxy.exe.px2old20"));
        assert!(!is_px2old_name("WinDivert64.sys"));
        assert!(!is_px2old_name("WinDivert64.sys.px2old"));
        assert!(!is_px2old_name("WinDivert64.sys.px2old1.bak"));
        assert!(!is_px2old_name("px2old1"));
    }
}

/// Close button: hide to tray (the default, like every VPN client) or run a
/// clean shutdown. Never lets the process die with a live core child.
fn install_close_handler(app: tauri::AppHandle, w: tauri::WebviewWindow) {
    let w2 = w.clone();
    w.on_window_event(move |event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            let minimize = app
                .try_state::<AppState>()
                .map(|s| {
                    s.store
                        .try_read()
                        .map(|g| g.settings.minimize_to_tray)
                        .unwrap_or(true)
                })
                .unwrap_or(true);
            if minimize {
                let _ = w2.hide();
            } else {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    console::stop();
                    if let Some(state) = handle.try_state::<AppState>() {
                        let _ = commands::disconnect(state).await;
                    }
                    // Handles are closed by disconnect; unload the driver
                    // service too so WinDivert64.sys is not locked for the
                    // next upgrade install.
                    #[cfg(windows)]
                    windivert::wd::stop_driver_service();
                    handle.exit(0);
                });
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Windows: elevation takeover + watcher
// ---------------------------------------------------------------------------

/// Runs the Windows startup dance: singleton mutex, takeover-flag watcher.
/// Returns true when this process is an elevated instance taking over from a
/// running non-elevated one — it must skip the single-instance plugin, which
/// would otherwise hand off to the old instance and kill us (making "run as
/// administrator" a silent no-op).
#[cfg(windows)]
fn windows_startup(elevated_relaunch: bool) -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    // Hold the singleton mutex for the lifetime of the process.
    let name: Vec<u16> = "Local\\px2proxy-singleton"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: NUL-terminated name; the handle is intentionally leaked so the
    // mutex lives exactly as long as this process.
    unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    let already_running = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let elevated = commands::admin_flag();

    start_takeover_watcher();

    if elevated && elevated_relaunch && already_running {
        // Signal the running instance to shut down cleanly, then run
        // without the single-instance plugin.
        let _ = std::fs::write(takeover_flag_path(), std::process::id().to_string());
        logs::record(
            models::LogLevel::Info,
            "app",
            "elevated instance taking over from a running non-elevated one",
        );
        return true;
    }
    false
}

#[cfg(windows)]
fn takeover_flag_path() -> std::path::PathBuf {
    std::env::temp_dir().join("px2proxy-elevated-takeover.flag")
}

/// Every instance watches for the takeover flag. A non-elevated instance
/// yields to an elevated one: it kills its core child and exits (the OS closes
/// its WinDivert handles with the process, so the network recovers at once).
#[cfg(windows)]
fn start_takeover_watcher() {
    std::thread::Builder::new()
        .name("px2proxy-elevate".into())
        .spawn(|| {
            let elevated = commands::admin_flag();
            loop {
                std::thread::sleep(std::time::Duration::from_millis(700));
                let path = takeover_flag_path();
                if !path.exists() {
                    continue;
                }
                // Consume the flag. Stale flags (>15s, e.g. written by an
                // instance that found no runner) are ignored, not acted on.
                let fresh = std::fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .map(|t| {
                        std::time::SystemTime::now()
                            .duration_since(t)
                            .map(|d| d < std::time::Duration::from_secs(15))
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                let _ = std::fs::remove_file(&path);
                if !fresh || elevated {
                    continue;
                }
                // Kill ALL core processes (main sing-box + external nodes).
                for pid in commands::core_child_pids() {
                    if pid != 0 {
                                    let _ = crate::proc::std_command("taskkill")
                            .args(["/F", "/T", "/PID", &pid.to_string()])
                            .status();
                    }
                }
                crate::console::stop();
                std::process::exit(0);
            }
        })
        .ok();
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::TrayIconBuilder;

    let connect = MenuItem::with_id(app, "connect", "Connect", true, None::<&str>)?;
    let disconnect = MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
    let show = MenuItem::with_id(app, "show", "Show window", true, None::<&str>)?;
    let hide = MenuItem::with_id(app, "hide", "Hide", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit px2proxy", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&connect, &disconnect, &show, &hide, &quit])?;

    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .tooltip("px2proxy")
        .on_menu_event(|app, event| match event.id.as_ref() {
            // Connect/disconnect run natively (same command logic as the UI),
            // so the tray works even while the window is hidden.
            "connect" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = handle.state::<AppState>();
                    if let Err(e) = commands::connect(handle.clone(), state, None).await {
                        logs::record(
                            models::LogLevel::Error,
                            "tray",
                            format!("connect failed: {e}"),
                        );
                    }
                });
            }
            "disconnect" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = handle.state::<AppState>();
                    if let Err(e) = commands::disconnect(state).await {
                        logs::record(
                            models::LogLevel::Error,
                            "tray",
                            format!("disconnect failed: {e}"),
                        );
                    }
                });
            }
            "show" => {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
            "hide" => {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            // Clean shutdown: disconnect (kill core, stop engine) then exit —
            // never leave an orphaned core holding the tunnel ports.
            "quit" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    console::stop();
                    if let Some(state) = handle.try_state::<AppState>() {
                        let _ = commands::disconnect(state).await;
                    }
                    // Handles are closed by disconnect; unload the driver
                    // service too so WinDivert64.sys is not locked for the
                    // next upgrade install.
                    #[cfg(windows)]
                    windivert::wd::stop_driver_service();
                    handle.exit(0);
                });
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}
