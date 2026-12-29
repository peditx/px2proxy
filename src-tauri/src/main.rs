// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // The isolated console core is this same executable in child mode;
    // it must never boot Tauri, the tray, or the main engine.
    if let Some(code) = px2proxy_lib::run_console_child_if_requested() {
        std::process::exit(code);
    }
    px2proxy_lib::run()
}