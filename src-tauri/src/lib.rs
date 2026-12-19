mod commands;
mod config;
mod engine;
mod health;
mod import;
mod logs;
mod models;
mod proxy;
mod scanner;
mod state;
mod store;
#[cfg(windows)]
mod windivert;

use state::AppState;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            std::fs::create_dir_all(data_dir.join("cores"))?;
            std::fs::create_dir_all(data_dir.join("configs"))?;

            let state = AppState::new(data_dir);
            logs::install_logger();
            app.manage(state);

            // System tray (best-effort; non-fatal on headless/dev).
            if let Err(e) = build_tray(app) {
                logs::record(
                    models::LogLevel::Warn,
                    "tray",
                    format!("tray unavailable: {e}"),
                );
            }

            logs::record(models::LogLevel::Info, "app", "px2proxy started");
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
            commands::connect,
            commands::disconnect,
            commands::health_check,
            commands::probe_node_cmd,
            commands::probe_all,
            commands::set_app_rule,
            commands::bulk_app_rule,
            commands::add_custom_app,
            commands::delete_custom_app,
            commands::detect_apps,
            commands::scan_folder,
            commands::toggle_favorite,
            commands::add_rule,
            commands::delete_rule,
            commands::update_settings,
            commands::export_backup,
            commands::import_backup,
            commands::reset_defaults,
            commands::install_core_cmd,
            commands::core_status,
            commands::load_icon_cache,
            commands::cache_icons,
            commands::set_catalog,
            commands::get_engine_stats,
            commands::is_admin,
            commands::restart_as_admin,
            commands::check_updates,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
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
            "quit" => app.exit(0),
            _ => {}
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}