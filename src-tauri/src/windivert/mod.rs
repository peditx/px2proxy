//! Per-app packet enforcement via WinDivert (Windows only).
//!
//! `capture` is the engine; the rest are its building blocks. Everything here is
//! cfg(windows)-gated at the use sites, so the crate still builds on other platforms.

#[cfg(windows)]
pub mod capture;
#[cfg(windows)]
mod packet;
#[cfg(windows)]
mod procmap;
#[cfg(windows)]
mod pump;
#[cfg(windows)]
pub(crate) mod socks;
#[cfg(windows)]
pub mod wd;
