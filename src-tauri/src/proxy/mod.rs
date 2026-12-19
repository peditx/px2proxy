//! Local mixed proxy server (SOCKS5 + HTTP on one port) with UDP support.
//!
//! Design:
//! - Apps point at `127.0.0.1:<localPort>` (SOCKS5 or HTTP).
//! - The server peeks the first byte: `0x05` → SOCKS5 path, otherwise HTTP path.
//! - TCP is dialled through the current `Upstream` (tunnel core local port,
//!   remote SOCKS5/HTTP server, or direct).
//! - UDP travels over SOCKS5 UDP ASSOCIATE: locally for apps, and optionally
//!   chained to an upstream SOCKS5 server (raw UDP forwarding).
//!
//! `ponytail:` single listener, no UDP fragment reassembly (FRAG!=0 dropped),
//! no local-listener auth by default. Add auth/frag when a real need shows.
pub mod http;
pub mod socks5;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

/// Where proxied traffic is sent. Swapped at runtime on connect/disconnect.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Upstream {
    /// Straight out of this machine.
    Direct,
    /// The active tunnel core's local SOCKS5 inbound (xray/sing-box).
    Core { host: String, port: u16 },
    /// A remote SOCKS5 server (node is SOCKS5, or core-less mode).
    Socks5 {
        host: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    /// A remote HTTP proxy (node is HTTP).
    Http {
        host: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
}

impl Default for Upstream {
    fn default() -> Self {
        Upstream::Direct
    }
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    /// Optional username/password the *local listener* requires.
    pub username: Option<String>,
    pub password: Option<String>,
    /// Allow SOCKS5 UDP ASSOCIATE (games/QUIC/DNS). Keep on for UDP forwarding.
    pub udp_enabled: bool,
    /// Idle seconds before a UDP association is torn down.
    pub udp_idle_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 2080,
            username: None,
            password: None,
            udp_enabled: true,
            udp_idle_secs: 120,
        }
    }
}

/// Shared, hot-swappable upstream. Cloned into every handler.
pub type UpstreamRef = Arc<RwLock<Upstream>>;

pub fn new_upstream_ref(up: Upstream) -> UpstreamRef {
    Arc::new(RwLock::new(up))
}

/// Handle to a running proxy server.
pub struct RunningProxy {
    pub local_addr: String,
    pub upstream: UpstreamRef,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningProxy {
    pub fn addr(&self) -> &str {
        &self.local_addr
    }

    pub async fn set_upstream(&self, up: Upstream) {
        *self.upstream.write().await = up;
    }

    pub fn stop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// Start the mixed SOCKS5+HTTP listener. Returns once bound; serving runs on tokio.
pub async fn start(cfg: ProxyConfig, upstream: UpstreamRef) -> Result<RunningProxy> {
    let listener = TcpListener::bind((cfg.host.as_str(), cfg.port))
        .await
        .with_context(|| format!("bind {}:{} for mixed proxy", cfg.host, cfg.port))?;
    let local_addr = listener.local_addr()?.to_string();
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_accept = shutdown.clone();
    let task_upstream = upstream.clone();

    let task = tokio::spawn(async move {
        loop {
            if shutdown_accept.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let up = task_upstream.clone();
                            let cfg = cfg.clone();
                            let sd = shutdown_accept.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(stream, peer, up, cfg, sd).await {
                                    // Client-side errors are normal noise; log at debug.
                                    log::trace!("proxy conn {peer}: {e:#}");
                                }
                            });
                        }
                        Err(e) => {
                            log::warn!("proxy accept error: {e}");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(RunningProxy {
        local_addr,
        upstream,
        shutdown,
        task: Some(task),
    })
}

/// Peek the first byte, then dispatch to SOCKS5 or HTTP.
async fn handle_connection(
    mut stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    upstream: UpstreamRef,
    cfg: ProxyConfig,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        socks5::serve(stream, first[0], peer, upstream, cfg, shutdown).await
    } else {
        http::serve(stream, first[0], peer, upstream, cfg, shutdown).await
    }
}