//! Child-process creation that never flashes a console window.
//!
//! The app is a GUI (windows subsystem) binary: every console child
//! (`ipconfig`, `hostname`, `where`, `netsh`, cores, ...) spawned
//! without CREATE_NO_WINDOW pops a CMD window open and shut, which
//! looks alarming even though it is harmless. All runtime spawns go
//! through these helpers so the flag can never be forgotten again.

use std::ffi::OsStr;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `std::process::Command` with CREATE_NO_WINDOW on Windows.
pub fn std_command<S: AsRef<OsStr>>(program: S) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// `tokio::process::Command` with CREATE_NO_WINDOW on Windows.
pub fn tokio_command<S: AsRef<OsStr>>(program: S) -> tokio::process::Command {
    #[allow(unused_mut)]
    let mut cmd = tokio::process::Command::new(program);
    // Timeout-dropped output() futures must not leave zombie children.
    cmd.kill_on_drop(true);
    #[cfg(windows)]
    {
        // tokio::process::Command::creation_flags is inherent on Windows.
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}
