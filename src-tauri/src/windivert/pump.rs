//! TCP redirect listener for per-app proxying.
//!
//! The capture layer redirects a captured TCP connection to this local listener by
//! rewriting packets (the WinDivert "streamdump" trick): the app's packets arrive at
//! the listener looking like they come from `server_ip:client_port`. The listener
//! looks up where the connection was really going and opens it through the local
//! mixed proxy's SOCKS5 port, then copies bytes both ways. The Windows TCP stack
//! runs both connection ends, so no sequence-number bookkeeping is needed here.
//!
//! Adapted from pingless (MIT License, (c) 2026 Del-Iternenko),
//! https://github.com/Del-Iternenko/pingless — `openlag-core/src/tcp.rs`.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinHandle};

use crate::windivert::socks;

/// Unaccepted redirects (lost SYN, app gave up) are forgotten after this long.
const PENDING_TTL: Duration = Duration::from_secs(60);
/// After a connection ends its mapping is kept a little for late FIN/ACK packets.
const CLOSED_TTL: Duration = Duration::from_secs(30);

pub(crate) struct Entry {
    pub orig: SocketAddr,
    /// The per-node SOCKS5 endpoint chosen for this connection's program.
    pub socks: SocketAddr,
    created: Instant,
    accepted: bool,
    closed_at: Option<Instant>,
    /// The task relaying this connection, to cut it when the rules change.
    task: Option<AbortHandle>,
}

/// Redirect table keyed by the app's local port.
#[derive(Default)]
pub struct Table {
    map: Mutex<HashMap<u16, Entry>>,
}

impl Table {
    pub fn insert(&self, client: SocketAddr, orig: SocketAddr, socks: SocketAddr) {
        self.map.lock().insert(
            client.port(),
            Entry {
                orig,
                socks,
                created: Instant::now(),
                accepted: false,
                closed_at: None,
                task: None,
            },
        );
    }

    /// Cuts the open connections whose app-side port `drop` picks: their relay task
    /// stops and the app sees the connection close, then reconnects under the new
    /// rules. Returns how many were cut. The closure runs without the lock held —
    /// it may look the port up in this same table.
    pub fn revoke(&self, drop: impl Fn(u16) -> bool) -> usize {
        let candidates: Vec<u16> = self
            .map
            .lock()
            .iter()
            .filter(|(_, e)| e.closed_at.is_none())
            .map(|(p, _)| *p)
            .collect();
        let now = Instant::now();
        let mut n = 0;
        for port in candidates {
            if !drop(port) {
                continue;
            }
            let mut map = self.map.lock();
            if let Some(e) = map.get_mut(&port) {
                if let Some(t) = e.task.take() {
                    t.abort();
                }
                e.closed_at = Some(now);
                n += 1;
            }
        }
        n
    }

    pub fn original(&self, client_port: u16) -> Option<SocketAddr> {
        self.map.lock().get(&client_port).map(|e| e.orig)
    }

    /// SOCKS5 endpoint this connection was opened through, if still mapped.
    /// Rule updates compare it against the newly desired endpoint and cut
    /// connections whose program moved to another node.
    pub fn socks_of(&self, client_port: u16) -> Option<SocketAddr> {
        self.map.lock().get(&client_port).map(|e| e.socks)
    }

    pub fn sweep(&self) {
        let now = Instant::now();
        self.map.lock().retain(|_, e| match e.closed_at {
            Some(t) => now - t < CLOSED_TTL,
            None => e.accepted || now - e.created < PENDING_TTL,
        });
    }

    pub fn open_count(&self) -> usize {
        self.map.lock().values().filter(|e| e.closed_at.is_none()).count()
    }
}

/// Binds the local listener on all IPv4 interfaces (redirected packets arrive on the
/// interface the app used). Returns the listener and its port.
pub async fn bind() -> Result<(TcpListener, u16)> {
    let l = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let port = l.local_addr()?.port();
    Ok((l, port))
}

/// Accepts redirected connections and opens each through the SOCKS5 endpoint
/// stored in its redirect entry — the node chosen for that program, which may
/// differ per program. There is no global fallback: a connection without an
/// entry was not redirected by the capture layer and is dropped.
pub async fn accept_loop(
    listener: TcpListener,
    table: Arc<Table>,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (inbound, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        log::debug!("tcp accept: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let table2 = table.clone();
                let task: JoinHandle<()> = tokio::spawn(async move {
                    let found = {
                        let mut map = table2.map.lock();
                        map.get_mut(&peer.port()).map(|e| {
                            e.accepted = true;
                            (e.orig, e.socks)
                        })
                    };
                    let Some((orig, socks)) = found else {
                        log::debug!("tcp from {peer}: no redirect entry");
                        return;
                    };
                    let _ = inbound.set_nodelay(true);
                    match socks::connect(socks, orig).await {
                        Ok(outbound) => {
                            let _ = outbound.set_nodelay(true);
                            pump(inbound, outbound).await
                        }
                        Err(e) => log::warn!("tcp {peer} -> {orig} via socks failed: {e:#}"),
                    }
                    if let Some(e) = table2.map.lock().get_mut(&peer.port()) {
                        e.closed_at = Some(Instant::now());
                    }
                });
                if let Some(e) = table.map.lock().get_mut(&peer.port()) {
                    if e.closed_at.is_none() {
                        e.task = Some(task.abort_handle());
                    }
                }
            }
            _ = shutdown.recv() => break,
        }
    }
}

async fn pump(a: TcpStream, b: TcpStream) {
    let (mut ar, mut aw) = a.into_split();
    let (mut br, mut bw) = b.into_split();
    let upstream = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = match ar.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if bw.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = bw.shutdown().await;
    };
    let downstream = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = match br.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if aw.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = aw.shutdown().await;
    };
    tokio::join!(upstream, downstream);
}