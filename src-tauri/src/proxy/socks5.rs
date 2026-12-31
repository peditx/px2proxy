//! SOCKS5 (RFC 1929 + UDP ASSOCIATE RFC 1928 §7) server handler and client dialer.
use super::{ProxyConfig, Upstream, UpstreamRef};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const NO_AUTH: u8 = 0x00;
const USER_PASS: u8 = 0x02;
const CONNECT: u8 = 0x01;
const UDP_ASSOCIATE: u8 = 0x03;

/// Serve one SOCKS5 client connection (first byte 0x05 already consumed).
pub async fn serve(
    mut stream: TcpStream,
    _first: u8,
    peer: SocketAddr,
    upstream: UpstreamRef,
    cfg: ProxyConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    // ---- Greeting ----
    // The VER byte (0x05) was already consumed by handle_connection's peek and
    // handed in as `_first`; the stream now begins at NMETHODS. Re-reading a
    // 2-byte header here treated NMETHODS as VER and bailed "not socks5", which
    // broke every SOCKS5 client (curl exited 97 / CURLE_PROXY) while the HTTP
    // path — which pushes the peeked byte back — kept working.
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    stream.read_exact(&mut methods).await?;

    let want_auth = cfg.username.is_some();
    let selected = if want_auth {
        if methods.contains(&USER_PASS) {
            USER_PASS
        } else {
            stream.write_all(&[0x05, 0xFF]).await?;
            bail!("client offered no user/pass auth");
        }
    } else if methods.contains(&NO_AUTH) {
        NO_AUTH
    } else if methods.contains(&USER_PASS) {
        // Accept but skip credential check (listener has no auth configured).
        USER_PASS
    } else {
        stream.write_all(&[0x05, 0xFF]).await?;
        bail!("no acceptable auth method");
    };
    stream.write_all(&[0x05, selected]).await?;

    if selected == USER_PASS && want_auth {
        // RFC 1929 subnegotiation: [0x01, ULEN, UNAME, PLEN, PASSWD]
        let mut ver = [0u8; 1];
        stream.read_exact(&mut ver).await?;
        let mut ulen = [0u8; 1];
        stream.read_exact(&mut ulen).await?;
        let mut uname = vec![0u8; ulen[0] as usize];
        stream.read_exact(&mut uname).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut passwd = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut passwd).await?;
        let ok = uname == cfg.username.clone().unwrap_or_default().as_bytes()
            && passwd == cfg.password.clone().unwrap_or_default().as_bytes();
        stream
            .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
            .await?;
        if !ok {
            bail!("bad socks5 credentials");
        }
    }

    // ---- Request ----
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        bail!("bad request version");
    }
    let cmd = req[1];
    let atyp = req[3];
    let (host, port) = read_addr(&mut stream, atyp).await?;

    match cmd {
        CONNECT => handle_connect(stream, (host, port), upstream).await,
        UDP_ASSOCIATE if cfg.udp_enabled => {
            handle_udp_associate(stream, peer, upstream, cfg, shutdown).await
        }
        other => {
            // Command not recognized / UDP disabled. Reply BND is always a
            // well-formed IPv4 address here, whatever ATYP the request used.
            let _ = other;
            let reply = socks_reply(0x07, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
            stream.write_all(&reply).await?;
            Ok(())
        }
    }
}

async fn read_addr(stream: &mut TcpStream, atyp: u8) -> Result<(String, u16)> {
    let mut port_buf = [0u8; 2];
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            port_buf = [0; 2];
            stream.read_exact(&mut port_buf).await?;
            Ok((IpAddr::from(ip).to_string(), u16::from_be_bytes(port_buf)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            stream.read_exact(&mut port_buf).await?;
            Ok((
                String::from_utf8_lossy(&domain).to_string(),
                u16::from_be_bytes(port_buf),
            ))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            stream.read_exact(&mut port_buf).await?;
            Ok((IpAddr::from(ip).to_string(), u16::from_be_bytes(port_buf)))
        }
        other => bail!("unsupported address type {other:#x}"),
    }
}

fn write_addr(buf: &mut Vec<u8>, host: &str, port: u16) {
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(0x04);
                buf.extend_from_slice(&v6.octets());
            }
        }
    } else {
        buf.push(0x03);
        buf.push(host.len().min(255) as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    buf.extend_from_slice(&port.to_be_bytes());
}

/// SOCKS5 reply `[VER, REP, RSV, ATYP, BND.ADDR, BND.PORT]`; ATYP always
/// matches `bnd`'s address family.
fn socks_reply(rep: u8, bnd: SocketAddr) -> Vec<u8> {
    let mut out = vec![0x05, rep, 0x00];
    write_addr(&mut out, &bnd.ip().to_string(), bnd.port());
    out
}

/// Wrap a payload in a SOCKS5 UDP header (RFC 1928 §7):
/// `[RSV=0, RSV=0, FRAG=0, ATYP, ADDR, PORT] + data`, ATYP per address family.
fn wrap_udp_packet(addr: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 22);
    out.extend_from_slice(&[0, 0, 0]); // RSV + FRAG
    write_addr(&mut out, &addr.ip().to_string(), addr.port());
    out.extend_from_slice(data);
    out
}

/// Client-side greeting + optional RFC 1929 auth against a SOCKS5 server.
async fn socks5_greet(
    stream: &mut TcpStream,
    user: Option<&str>,
    pass: Option<&str>,
) -> Result<()> {
    let methods: Vec<u8> = match (user, pass) {
        (Some(_), Some(_)) => vec![USER_PASS, NO_AUTH],
        _ => vec![NO_AUTH],
    };
    let mut greet = vec![0x05u8, methods.len() as u8];
    greet.extend_from_slice(&methods);
    stream.write_all(&greet).await?;
    let mut chosen = [0u8; 2];
    stream.read_exact(&mut chosen).await?;
    if chosen[0] != 0x05 {
        bail!("bad socks5 greeting reply");
    }
    match chosen[1] {
        NO_AUTH => Ok(()),
        USER_PASS => {
            let (Some(u), Some(p)) = (user, pass) else {
                bail!("socks5 server demands user/pass auth, none configured");
            };
            let mut auth = vec![0x01u8, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(p.len() as u8);
            auth.extend_from_slice(p.as_bytes());
            stream.write_all(&auth).await?;
            let mut st = [0u8; 2];
            stream.read_exact(&mut st).await?;
            if st[1] != 0x00 {
                bail!("socks5 auth failed");
            }
            Ok(())
        }
        other => bail!("socks5 method {other:#x} not supported"),
    }
}

/// Read a reply's BND address (the part after `[VER, REP, RSV, ATYP]`) and
/// normalize it into a usable relay address. A domain BND or an unspecified
/// IP means "the relay is on the server you just talked to", so both map to
/// `fallback` — the upstream's own IP, i.e. 127.0.0.1 for the loopback core
/// (and ::1 when an unspecified IPv6 BND meets an IPv4 fallback, or vice
/// versa, so the family of the BND is preserved).
async fn read_bnd_addr<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    atyp: u8,
    fallback: IpAddr,
) -> Result<SocketAddr> {
    let mut port_buf = [0u8; 2];
    let ip = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            let ip = Ipv4Addr::from(b);
            if ip.is_unspecified() {
                match fallback {
                    IpAddr::V4(f) => IpAddr::V4(f),
                    IpAddr::V6(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                }
            } else {
                IpAddr::V4(ip)
            }
        }
        0x03 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            r.read_exact(&mut domain).await?;
            fallback
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            let ip = Ipv6Addr::from(b);
            if ip.is_unspecified() {
                match fallback {
                    IpAddr::V6(f) => IpAddr::V6(f),
                    IpAddr::V4(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                }
            } else {
                IpAddr::V6(ip)
            }
        }
        other => bail!("unsupported BND address type {other:#x}"),
    };
    r.read_exact(&mut port_buf).await?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port_buf)))
}

/// CONNECT: dial the target through the current upstream, relay both ways.
async fn handle_connect(
    mut stream: TcpStream,
    target: (String, u16),
    upstream: UpstreamRef,
) -> Result<()> {
    let up = upstream.read().await.clone();
    let mut out = dial_upstream(&up, &target).await?;
    let bnd = out.local_addr()?;

    stream.write_all(&socks_reply(0x00, bnd)).await?;
    stream.flush().await?;

    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
    Ok(())
}

/// Dial a TCP target through the given upstream.
pub async fn dial_upstream(up: &Upstream, target: &(String, u16)) -> Result<TcpStream> {
    match up {
        Upstream::Direct => Ok(TcpStream::connect((target.0.as_str(), target.1)).await?),
        Upstream::Core { host, port } => socks5_client_dial(host, *port, None, None, target).await,
        Upstream::Socks5 {
            host,
            port,
            username,
            password,
        } => {
            socks5_client_dial(
                host,
                *port,
                username.as_deref(),
                password.as_deref(),
                target,
            )
            .await
        }
        Upstream::Http {
            host,
            port,
            username,
            password,
        } => {
            http_connect_dial(
                host,
                *port,
                username.as_deref(),
                password.as_deref(),
                target,
            )
            .await
        }
    }
}

/// Client-side SOCKS5 CONNECT (used to reach a remote SOCKS5 node or the core).
pub async fn socks5_client_dial(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    target: &(String, u16),
) -> Result<TcpStream> {
    let mut s = TcpStream::connect((host, port)).await?;
    socks5_greet(&mut s, user, pass).await?;

    let mut req = vec![0x05u8, CONNECT, 0x00];
    write_addr(&mut req, &target.0, target.1);
    s.write_all(&req).await?;
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).await?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        bail!("socks5 connect failed, rep={}", rep[1]);
    }
    // Drain the bound address (any ATYP); leaving bytes behind would corrupt
    // the tunneled stream.
    let _bnd = read_bnd_addr(&mut s, rep[3], IpAddr::V4(Ipv4Addr::LOCALHOST)).await?;
    Ok(s)
}

/// HTTP CONNECT tunnel (used for HTTP-proxy upstreams).
pub async fn http_connect_dial(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    target: &(String, u16),
) -> Result<TcpStream> {
    use base64::Engine;
    let mut s = TcpStream::connect((host, port)).await?;
    let mut req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n",
        target.0, target.1, target.0, target.1
    );
    if let (Some(u), Some(p)) = (user, pass) {
        let cred = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 8192 {
            bail!("HTTP CONNECT response too large");
        }
        s.read_exact(&mut byte).await?;
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf);
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        bail!(
            "HTTP CONNECT failed: {}",
            head.lines().next().unwrap_or("?")
        );
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// UDP ASSOCIATE
// ---------------------------------------------------------------------------

/// Upstream UDP chain (SOCKS5 UDP ASSOCIATE to a remote/core socks server).
struct UdpChain {
    sock: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    /// TCP control connection, held for the association's lifetime: dropping
    /// it is what tears the upstream association down, so it lives exactly as
    /// long as the association task that owns this chain — no leaking.
    _control: TcpStream,
}

/// Which app client(s) one UDP association serves, for routing replies.
///
/// Replies do not always come from the exact target a request was sent to
/// (anycast DNS answering from another address, game servers replying from a
/// different port, NAT rebinding...). Keying delivery on an exact target
/// match silently dropped those. Instead: exact target match wins; otherwise
/// the reply goes to the most recent client — which, for the normal
/// single-client association, means every reply reaches that client. The
/// header written back always carries the reply's actual source.
#[derive(Default)]
struct UdpClients {
    /// target → client that last sent to it.
    by_target: HashMap<SocketAddr, SocketAddr>,
    /// Distinct client addresses, most recently active last.
    recent: Vec<SocketAddr>,
}

impl UdpClients {
    fn record(&mut self, target: SocketAddr, client: SocketAddr) {
        self.by_target.insert(target, client);
        self.recent.retain(|c| *c != client);
        self.recent.push(client);
    }

    fn is_client(&self, addr: SocketAddr) -> bool {
        self.recent.contains(&addr)
    }

    fn knows_target(&self, addr: SocketAddr) -> bool {
        self.by_target.contains_key(&addr)
    }

    /// Client a reply from `source` should be delivered to.
    fn route_reply(&self, source: SocketAddr) -> Option<SocketAddr> {
        self.by_target
            .get(&source)
            .copied()
            .or_else(|| self.recent.last().copied())
    }
}

type SharedClients = Arc<std::sync::Mutex<UdpClients>>;

/// Delay before re-opening a dead UDP association, by consecutive failure
/// count: 250ms doubling to a 5s cap. A core that accepts ASSOCIATE and
/// then immediately drops the relay (or refuses every ASSOCIATE) must not
/// turn a busy flow into an open/reset spin; a healthy association that
/// dies once still re-opens almost immediately. Shared by the mixed
/// proxy's upstream chain and the WinDivert capture flow.
pub(crate) fn udp_reopen_delay(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.min(5);
    Duration::from_millis((250u64 << shift).min(5_000))
}

/// Reader for one upstream chain: responses arrive SOCKS-UDP-wrapped on
/// `chain.sock`; re-wrap with the reply's actual source and deliver per
/// UdpClients routing (exact target, else most recent client).
///
/// The task ends on any recv error — including ConnectionReset. This
/// socket only ever sends to the chain's relay address, so a reset
/// (ICMP port-unreachable, as Windows reports it) means that relay is
/// gone: the upstream expired/dropped the association while its TCP
/// control connection stayed open. Ignoring the reset and carrying on
/// black-holes the client's association for its whole lifetime; ending
/// the reader lets the association task re-open the chain instead.
fn spawn_chain_reader(
    chain: &UdpChain,
    relay: &Arc<UdpSocket>,
    clients: &SharedClients,
) -> tokio::task::JoinHandle<()> {
    let reader_relay = relay.clone();
    let reader_clients = clients.clone();
    let reader_sock = chain.sock.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            let n = match reader_sock.recv_from(&mut buf).await {
                Ok((n, _)) => n,
                Err(e) => {
                    log::debug!("udp chain recv: {e} (upstream relay gone, reopening chain)");
                    break;
                }
            };
            let Some(parsed) = parse_udp_header(&buf[..n]) else {
                continue;
            };
            let client = reader_clients
                .lock()
                .ok()
                .and_then(|m| m.route_reply(parsed.addr));
            let Some(client) = client else { continue };
            let out = wrap_udp_packet(parsed.addr, parsed.data);
            if let Err(e) = reader_relay.send_to(&out, client).await {
                log::debug!("udp relay send: {e}");
            }
        }
    })
}

/// Re-open the upstream chain for an association whose relay died.
/// `Ok(None)` = direct mode (no chain to reopen); `Err` = the upstream
/// refused/timed out, so the client association must end honestly
/// instead of forwarding into the void.
async fn reopen_chain(up: &Upstream) -> Result<Option<UdpChain>> {
    let setup = match up {
        Upstream::Socks5 {
            host,
            port,
            username,
            password,
        } => udp_chain_setup(host, *port, username.as_deref(), password.as_deref()),
        Upstream::Core { host, port } => udp_chain_setup(host, *port, None, None),
        Upstream::Http { .. } => bail!("upstream is HTTP and cannot carry UDP"),
        Upstream::Direct => return Ok(None),
    };
    match tokio::time::timeout(Duration::from_secs(15), setup).await {
        Ok(chain) => Ok(Some(chain?)),
        Err(_) => bail!("upstream udp associate timed out"),
    }
}

async fn handle_udp_associate(
    mut control: TcpStream,
    _peer: SocketAddr,
    upstream: UpstreamRef,
    _cfg: ProxyConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    // Bind the app-facing relay on the same IP the client used for TCP.
    let bind_ip = control
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let bind_ip = if bind_ip.is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        bind_ip
    };
    let relay = Arc::new(UdpSocket::bind((bind_ip, 0)).await?);
    let relay_addr = relay.local_addr()?;

    // Set the upstream chain up *before* answering, so a core/remote that
    // refuses UDP ASSOCIATE produces an honest SOCKS error reply instead of
    // a success reply followed by silently black-holed datagrams.
    let up = upstream.read().await.clone();
    let mut chain: Option<UdpChain> = match &up {
        Upstream::Socks5 {
            host,
            port,
            username,
            password,
        } => match tokio::time::timeout(
            Duration::from_secs(15),
            udp_chain_setup(host, *port, username.as_deref(), password.as_deref()),
        )
        .await
        {
            Ok(Ok(chain)) => Some(chain),
            Ok(Err(e)) => {
                let _ = control
                    .write_all(&socks_reply(
                        0x01,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    ))
                    .await;
                return Err(e.context("upstream udp associate"));
            }
            Err(_) => {
                let _ = control
                    .write_all(&socks_reply(
                        0x01,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    ))
                    .await;
                bail!("upstream udp associate timed out");
            }
        },
        Upstream::Core { host, port } => match tokio::time::timeout(
            Duration::from_secs(15),
            udp_chain_setup(host, *port, None, None),
        )
        .await
        {
            Ok(Ok(chain)) => Some(chain),
            Ok(Err(e)) => {
                let _ = control
                    .write_all(&socks_reply(
                        0x01,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    ))
                    .await;
                return Err(e.context("core udp associate"));
            }
            Err(_) => {
                let _ = control
                    .write_all(&socks_reply(
                        0x01,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    ))
                    .await;
                bail!("core udp associate timed out");
            }
        },
        Upstream::Http { .. } => {
            // HTTP proxies cannot carry UDP; say so instead of advertising a
            // relay that drops everything.
            log::warn!("UDP requested but upstream is HTTP — refusing UDP ASSOCIATE");
            control
                .write_all(&socks_reply(
                    0x07,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                ))
                .await?;
            return Ok(());
        }
        Upstream::Direct => None,
    };

    // Advertise the relay address; ATYP matches the bind family.
    control.write_all(&socks_reply(0x00, relay_addr)).await?;
    control.flush().await?;

    let clients: SharedClients = Arc::new(std::sync::Mutex::new(UdpClients::default()));

    // Chain reader (see spawn_chain_reader): if it dies, the upstream
    // relay is gone and the chain is re-opened below — the client's
    // association (and its relay address) survives, so a core-side
    // association expiry is a brief stall, not a permanent black hole.
    let mut reader_task: Option<tokio::task::JoinHandle<()>> = chain
        .as_ref()
        .map(|c| spawn_chain_reader(c, &relay, &clients));
    let mut chain_opened = Instant::now();
    let mut chain_failures: u32 = 0;

    let mut buf = vec![0u8; 65_535];

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let mut chain_dead = false;
        tokio::select! {
            received = relay.recv_from(&mut buf) => {
                let (n, src) = match received {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => { log::debug!("udp relay recv: {e}"); break; }
                };
                let packet = &buf[..n];
                // Requests come from a known client, or (first contact) parse
                // as a SOCKS UDP header. In direct mode a packet from a known
                // target — or anything unparseable from a stranger — is a raw
                // reply, even if its source differs from the target sent to.
                let (known_client, known_target) = clients
                    .lock()
                    .map(|m| (m.is_client(src), m.knows_target(src)))
                    .unwrap_or((false, false));
                let parsed = parse_udp_header(packet);
                let is_request = known_client
                    || (parsed.is_some() && !(chain.is_none() && known_target));
                if is_request {
                    // A known client sending garbage/a fragment: drop it.
                    let Some(parsed) = parsed else { continue };
                    let target = parsed.addr;
                    if let Ok(mut m) = clients.lock() {
                        m.record(target, src);
                    }
                    if let Some(chain) = &chain {
                        let pkt = wrap_udp_packet(target, parsed.data);
                        if let Err(e) = chain.sock.send_to(&pkt, chain.relay_addr).await {
                            // Oversized datagram: this packet's fault,
                            // not the chain's. Anything else (reset /
                            // refused from the relay) means the upstream
                            // association is dead: reopen it instead of
                            // silently swallowing every later packet.
                            if e.kind() != std::io::ErrorKind::InvalidInput {
                                log::debug!("udp chain send: {e} (reopening chain)");
                                chain_dead = true;
                            }
                        }
                    } else if let Err(e) = relay.send_to(parsed.data, target).await {
                        log::debug!("udp direct send: {e}");
                    }
                } else if chain.is_none() {
                    // Raw reply (direct mode): wrap with its actual source.
                    let client = clients.lock().ok().and_then(|m| m.route_reply(src));
                    if let Some(client) = client {
                        let out = wrap_udp_packet(src, packet);
                        let _ = relay.send_to(&out, client).await;
                    }
                }
                // Chain mode + unparseable packet from a stranger: drop.
            }
            _ = read_until_close(&mut control) => break,
            _ = async {
                match &mut reader_task {
                    Some(h) => { let _ = h.await; }
                    None => std::future::pending::<()>().await,
                }
            } => {
                reader_task = None;
                chain_dead = chain.is_some();
            }
            // Wake periodically so the shutdown flag is honored even when idle.
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        if chain_dead {
            if let Some(h) = reader_task.take() {
                h.abort();
            }
            // Dropping the old chain closes its control connection, so
            // the upstream tears the dead association down fully.
            drop(chain.take());
            // A chain that lived healthily reopens immediately; the
            // backoff sleep only applies to repeated instant deaths,
            // otherwise every core-side expiry is an audible stall.
            let healthy_lifetime = chain_opened.elapsed() >= Duration::from_secs(30);
            if healthy_lifetime {
                chain_failures = 0;
            } else {
                tokio::time::sleep(udp_reopen_delay(chain_failures)).await;
                chain_failures = chain_failures.saturating_add(1);
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            match reopen_chain(&up).await {
                Ok(new_chain) => {
                    chain = new_chain;
                    chain_opened = Instant::now();
                    reader_task = chain
                        .as_ref()
                        .map(|c| spawn_chain_reader(c, &relay, &clients));
                }
                Err(e) => {
                    // Honest end: closing the control connection tells
                    // the client to re-associate, instead of leaving
                    // it sending into a black hole.
                    log::warn!("udp chain reopen failed, ending association: {e:#}");
                    break;
                }
            }
        }
    }

    if let Some(h) = reader_task {
        h.abort();
    }
    // Dropping the chain drops its control connection, ending the upstream
    // association with ours.
    drop(chain);
    Ok(())
}

async fn read_until_close(control: &mut TcpStream) -> () {
    let mut b = [0u8; 1];
    loop {
        match control.read(&mut b).await {
            Ok(0) | Err(_) => return (),
            Ok(_) => continue,
        }
    }
}

/// Local IP this machine would use to reach `upstream` (route lookup via a
/// throwaway connected UDP socket; nothing is sent).
fn local_ip_toward(upstream: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if upstream.is_ipv6() {
        "[::]:0".parse().ok()?
    } else {
        "0.0.0.0:0".parse().ok()?
    };
    let probe = std::net::UdpSocket::bind(bind).ok()?;
    probe.connect(upstream).ok()?;
    probe
        .local_addr()
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_unspecified())
}

/// Set up UDP ASSOCIATE against an upstream SOCKS5 server; returns the chain.
/// The returned chain owns the control connection — keep it alive for as long
/// as the association should live.
async fn udp_chain_setup(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
) -> Result<UdpChain> {
    // Resolve the upstream first so the chain socket binds the right family
    // and we know whether the upstream is loopback (the usual core case).
    let upstream_addr = tokio::net::lookup_host((host, port))
        .await
        .ok()
        .and_then(|mut addrs| addrs.next());
    let upstream_ip = upstream_addr.map(|a| a.ip());
    let loopback = upstream_ip
        .map(|ip| ip.is_loopback())
        .unwrap_or_else(|| host.eq_ignore_ascii_case("localhost"));
    let v6 = upstream_ip.map(|ip| ip.is_ipv6()).unwrap_or(false);

    // A dedicated socket for the chain leg: loopback-bound for a loopback
    // upstream, wildcard otherwise.
    let bind_ip = match (loopback, v6) {
        (true, true) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        (true, false) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        (false, true) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        (false, false) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let sock = UdpSocket::bind((bind_ip, 0)).await?;
    let bound_port = sock.local_addr()?.port();

    // Advertise a real client address in the ASSOCIATE request: the bound
    // loopback address for a loopback upstream; for a remote upstream, the
    // local IP routed toward it with the chain socket's port. (Falls back to
    // the wildcard bind address — "learn it from my packets" — only if the
    // route lookup fails.)
    let advertise_ip = if loopback {
        bind_ip
    } else {
        upstream_addr.and_then(local_ip_toward).unwrap_or(bind_ip)
    };
    let advertise = SocketAddr::new(advertise_ip, bound_port);

    let mut ctrl = TcpStream::connect((host, port)).await?;
    socks5_greet(&mut ctrl, user, pass).await?;
    let mut req = vec![0x05u8, UDP_ASSOCIATE, 0x00];
    write_addr(&mut req, &advertise.ip().to_string(), advertise.port());
    ctrl.write_all(&req).await?;
    let mut rep = [0u8; 4];
    ctrl.read_exact(&mut rep).await?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        bail!("upstream udp associate failed rep={}", rep[1]);
    }
    // BND by ATYP; domain/unspecified means the relay sits on the upstream
    // host itself (127.0.0.1 for the loopback core).
    let fallback_ip = upstream_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let relay_addr = read_bnd_addr(&mut ctrl, rep[3], fallback_ip).await?;

    // Connect the chain socket to the relay: replies can then only come
    // from the relay itself (no stranger injecting wrapped datagrams),
    // and a dead relay surfaces as a reset/refused error on recv/send
    // instead of silent black-holing (see spawn_chain_reader).
    sock.connect(relay_addr).await?;

    Ok(UdpChain {
        sock: Arc::new(sock),
        relay_addr,
        _control: ctrl,
    })
}

/// Parse a SOCKS5 UDP header. Returns target addr + payload, or None if the
/// packet does not look like a client request (then it's a raw response).
fn parse_udp_header(packet: &[u8]) -> Option<ParsedUdp<'_>> {
    if packet.len() < 4 {
        return None;
    }
    if packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None; // RSV/FRAG must be zero
    }
    let atyp = packet[3];
    match atyp {
        0x01 => {
            if packet.len() < 4 + 4 + 2 {
                return None;
            }
            let ip = IpAddr::from([packet[4], packet[5], packet[6], packet[7]]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Some(ParsedUdp {
                addr: SocketAddr::new(ip, port),
                data: &packet[10..],
            })
        }
        0x03 => {
            if packet.len() < 5 {
                return None;
            }
            let dlen = packet[4] as usize;
            if packet.len() < 5 + dlen + 2 {
                return None;
            }
            let domain = String::from_utf8_lossy(&packet[5..5 + dlen]).to_string();
            let port = u16::from_be_bytes([packet[5 + dlen], packet[6 + dlen]]);
            let ip = resolve_cached(&domain).ok()?;
            Some(ParsedUdp {
                addr: SocketAddr::new(ip, port),
                data: &packet[7 + dlen..],
            })
        }
        0x04 => {
            if packet.len() < 4 + 16 + 2 {
                return None;
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[4..20]);
            let ip = IpAddr::from(bytes);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Some(ParsedUdp {
                addr: SocketAddr::new(ip, port),
                data: &packet[22..],
            })
        }
        _ => None,
    }
}

struct ParsedUdp<'a> {
    addr: SocketAddr,
    data: &'a [u8],
}

/// Resolver for UDP domain targets (rare; DNS itself is 0x01), cached
/// for 60s so per-datagram lookups do not hit getaddrinfo every time.
fn resolve_cached(domain: &str) -> Result<IpAddr> {
    use std::collections::HashMap;
    use std::net::ToSocketAddrs;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    static CACHE: OnceLock<Mutex<HashMap<String, (IpAddr, Instant)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache.lock() {
        if let Some((ip, at)) = map.get(domain) {
            if at.elapsed() < Duration::from_secs(60) {
                return Ok(*ip);
            }
        }
    }
    let addrs: Vec<SocketAddr> = (domain, 0).to_socket_addrs()?.collect();
    let ip = addrs
        .into_iter()
        .next()
        .map(|a| a.ip())
        .context("cannot resolve udp domain")?;
    if let Ok(mut map) = cache.lock() {
        if map.len() > 512 {
            map.clear();
        }
        map.insert(domain.to_string(), (ip, Instant::now()));
    }
    Ok(ip)
}

// ---------------------------------------------------------------------------
// UDP probe (post-connect gate / gaming readiness)
// ---------------------------------------------------------------------------

/// Build a minimal DNS A query (RD set) for `name` with transaction id `txid`.
fn build_dns_query(txid: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(12 + name.len() + 6);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR counts
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0); // root label
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    q
}

/// Validate a DNS response to our probe query: txid matches, QR set,
/// RCODE == 0, at least one answer. Returns Err with the reason otherwise.
fn validate_dns_response(data: &[u8], txid: u16) -> Result<()> {
    if data.len() < 12 {
        bail!("dns response too short ({} bytes)", data.len());
    }
    let resp_txid = u16::from_be_bytes([data[0], data[1]]);
    if resp_txid != txid {
        bail!("dns txid mismatch ({resp_txid:#06x} != {txid:#06x})");
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 {
        bail!("dns QR bit not set (not a response)");
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        bail!("dns rcode {rcode}");
    }
    let ancount = u16::from_be_bytes([data[6], data[7]]);
    if ancount == 0 {
        bail!("dns response has no answers");
    }
    Ok(())
}

/// Prove real UDP works through the SOCKS5 server at `127.0.0.1:socks_port`
/// (a node's own core inbound or the mixed proxy): UDP ASSOCIATE, then a DNS
/// A query for example.com to 1.1.1.1:53 wrapped in a SOCKS UDP header, and
/// validate the reply (SOCKS header parses, DNS txid/QR/RCODE/ANCOUNT check
/// out). The reply's source address is deliberately not required to be
/// 1.1.1.1:53 — anycast/hijacking resolvers answer from elsewhere, and what
/// matters is that a datagram round-tripped. The query is re-sent every
/// second until `timeout` (overall, including the ASSOCIATE) expires, so one
/// lost datagram doesn't fail the gate. Returns the elapsed time.
pub async fn udp_probe(socks_port: u16, timeout: Duration) -> Result<Duration> {
    let start = Instant::now();
    tokio::time::timeout(timeout, udp_probe_inner(socks_port))
        .await
        .map_err(|_| anyhow::anyhow!("udp probe timed out after {timeout:?}"))??;
    Ok(start.elapsed())
}


#[derive(Debug, Clone, Copy)]
pub struct UdpStability {
    pub sent: u32,
    pub received: u32,
    pub loss_percent: f64,
    pub median_ms: Option<f64>,
    pub jitter_ms: f64,
}

/// Sustained UDP through ONE SOCKS association: `packets` DNS datagrams
/// spaced by `interval`, replies matched by txid. This is deliberately
/// unlike `udp_probe` (one datagram, re-sent until it lands): voice/game
/// traffic needs the association to keep answering for seconds, and a
/// core that drops it after the first reply must show loss here.
pub async fn udp_stability_probe(
    socks_port: u16,
    packets: u32,
    interval: Duration,
) -> Result<UdpStability> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let client_addr = udp.local_addr()?;
    let mut ctrl = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .with_context(|| format!("udp stability: connect 127.0.0.1:{socks_port}"))?;
    socks5_greet(&mut ctrl, None, None).await?;
    let mut req = vec![0x05u8, UDP_ASSOCIATE, 0x00];
    write_addr(&mut req, &client_addr.ip().to_string(), client_addr.port());
    ctrl.write_all(&req).await?;
    let mut rep = [0u8; 4];
    ctrl.read_exact(&mut rep).await?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        bail!("udp stability: UDP ASSOCIATE refused, rep={}", rep[1]);
    }
    let relay_addr = read_bnd_addr(&mut ctrl, rep[3], IpAddr::V4(Ipv4Addr::LOCALHOST)).await?;
    let base_txid = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64).rotate_left(17)) as u16;
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
    let mut pending: std::collections::HashMap<u16, Instant> = std::collections::HashMap::new();
    let mut rtts: Vec<f64> = Vec::new();
    let mut sent = 0u32;
    let mut attempted = 0u32;
    let start = Instant::now();
    // Send on schedule, then keep listening one extra interval + 1.5s so
    // the final datagrams get a fair chance on a slow tunnel.
    let deadline = start + interval * packets.max(1) + Duration::from_millis(1500);
    let mut buf = vec![0u8; 2048];
    while Instant::now() < deadline {
        while attempted < packets && start + interval * attempted <= Instant::now() {
            let txid = base_txid.wrapping_add(attempted as u16);
            let packet = wrap_udp_packet(target, &build_dns_query(txid, "example.com"));
            if udp.send_to(&packet, relay_addr).await.is_ok() {
                pending.insert(txid, Instant::now());
                sent += 1;
            }
            attempted += 1;
        }
        let wait = Duration::from_millis(50)
            .min(deadline.saturating_duration_since(Instant::now()));
        match tokio::time::timeout(wait, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Some(parsed) = parse_udp_header(&buf[..n]) {
                    if parsed.data.len() >= 2 {
                        let txid = u16::from_be_bytes([parsed.data[0], parsed.data[1]]);
                        if let Some(sent_at) = pending.remove(&txid) {
                            if validate_dns_response(parsed.data, txid).is_ok() {
                                rtts.push(sent_at.elapsed().as_secs_f64() * 1000.0);
                            }
                        }
                    }
                }
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                // Dead relay/association: keep the schedule; missing
                // replies become measured loss, not a busy spin.
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok(Err(_)) => break,
            Err(_) => {}
        }
    }
    let received = rtts.len() as u32;
    let median_ms = crate::health::median_ms(&rtts);
    let jitter_ms = if rtts.len() > 1 {
        rtts.iter().cloned().fold(f64::MIN, f64::max)
            - rtts.iter().cloned().fold(f64::MAX, f64::min)
    } else {
        0.0
    };
    Ok(UdpStability {
        sent,
        received,
        loss_percent: if sent == 0 {
            100.0
        } else {
            (sent - received) as f64 * 100.0 / sent as f64
        },
        median_ms,
        jitter_ms,
    })
}

async fn udp_probe_inner(socks_port: u16) -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let client_addr = udp.local_addr()?;

    let mut ctrl = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .with_context(|| format!("udp probe: connect 127.0.0.1:{socks_port}"))?;
    socks5_greet(&mut ctrl, None, None).await?;
    let mut req = vec![0x05u8, UDP_ASSOCIATE, 0x00];
    write_addr(&mut req, &client_addr.ip().to_string(), client_addr.port());
    ctrl.write_all(&req).await?;
    let mut rep = [0u8; 4];
    ctrl.read_exact(&mut rep).await?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        bail!("udp probe: UDP ASSOCIATE refused, rep={}", rep[1]);
    }
    let relay_addr = read_bnd_addr(&mut ctrl, rep[3], IpAddr::V4(Ipv4Addr::LOCALHOST)).await?;

    // Cheap txid entropy without a rand dependency.
    let txid = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64).rotate_left(17)) as u16;
    let query = build_dns_query(txid, "example.com");
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
    let packet = wrap_udp_packet(target, &query);

    let mut buf = vec![0u8; 2048];
    // One send per attempt window, however the wait ends. Stray
    // datagrams, replies with a foreign txid and ConnectionReset (ICMP
    // from a dead relay) all used to `continue` straight back to the
    // send: a reset/stray flood turned the probe into a busy spin that
    // also flooded the relay with re-sends for the whole timeout. Now
    // they are ignored until the attempt window expires, the number
    // ignored per window is capped (then we simply sleep the window
    // out), and re-sends happen at most once a second. The caller's
    // outer timeout still bounds the total.
    const ATTEMPT_WINDOW: Duration = Duration::from_secs(1);
    const MAX_IGNORED_PER_ATTEMPT: u32 = 32;
    loop {
        match udp.send_to(&packet, relay_addr).await {
            Ok(_) => {}
            // A dead relay reports the previous send's ICMP error here;
            // that is a failed attempt, not a reason to abort the probe
            // (or to spin): wait the window out and re-send.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => return Err(e.into()),
        }
        let deadline = Instant::now() + ATTEMPT_WINDOW;
        let mut ignored: u32 = 0;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break; // attempt window over; re-send
            };
            if ignored >= MAX_IGNORED_PER_ATTEMPT {
                tokio::time::sleep(remaining).await;
                break;
            }
            match tokio::time::timeout(remaining, udp.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    let Some(parsed) = parse_udp_header(&buf[..n]) else {
                        ignored += 1;
                        continue; // not SOCKS-wrapped; keep waiting
                    };
                    match validate_dns_response(parsed.data, txid) {
                        Ok(()) => return Ok(()),
                        Err(e) => {
                            // A reply carrying our txid but failing
                            // validation is a definitive answer;
                            // anything else is stray traffic.
                            if parsed.data.len() >= 2
                                && u16::from_be_bytes([parsed.data[0], parsed.data[1]]) == txid
                            {
                                return Err(e.context("udp probe: bad dns response"));
                            }
                            ignored += 1;
                        }
                    }
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    ignored += 1;
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break, // attempt window over; re-send
            }
        }
    }
    // `ctrl` drops here, ending the association.
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{new_upstream_ref, start};

    // -- pure helpers -------------------------------------------------------

    #[test]
    fn wrap_udp_packet_header_v4_and_v6() {
        let v4 = wrap_udp_packet("192.0.2.1:53".parse().unwrap(), b"hi");
        assert_eq!(v4, vec![0, 0, 0, 0x01, 192, 0, 2, 1, 0, 53, b'h', b'i']);

        let v6 = wrap_udp_packet("[2001:db8::1]:443".parse().unwrap(), b"hi");
        assert_eq!(&v6[..4], &[0, 0, 0, 0x04]);
        assert_eq!(
            &v6[4..20],
            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&v6[20..], &[0x01, 0xbb, b'h', b'i']);
    }

    #[test]
    fn udp_clients_routing_exact_then_most_recent() {
        let a: SocketAddr = "127.0.0.1:1001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:1002".parse().unwrap();
        let t1: SocketAddr = "203.0.113.7:50000".parse().unwrap();
        let t2: SocketAddr = "203.0.113.8:50000".parse().unwrap();
        let stranger: SocketAddr = "198.51.100.9:12345".parse().unwrap();

        let mut clients = UdpClients::default();
        assert_eq!(clients.route_reply(stranger), None);

        // Single client: even a reply from an unexpected source is delivered.
        clients.record(t1, a);
        assert_eq!(clients.route_reply(t1), Some(a));
        assert_eq!(clients.route_reply(stranger), Some(a));

        // Multiple clients: exact target wins, else most recent.
        clients.record(t2, b);
        assert_eq!(clients.route_reply(t1), Some(a));
        assert_eq!(clients.route_reply(t2), Some(b));
        assert_eq!(clients.route_reply(stranger), Some(b));
        clients.record(t1, a);
        assert_eq!(clients.route_reply(stranger), Some(a));
    }

    #[tokio::test]
    async fn read_bnd_addr_variants() {
        async fn bnd(bytes: &[u8], atyp: u8, fallback: IpAddr) -> SocketAddr {
            let (mut tx, mut rx) = tokio::io::duplex(64);
            tx.write_all(bytes).await.unwrap();
            read_bnd_addr(&mut rx, atyp, fallback).await.unwrap()
        }
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // Unspecified IPv4 → fallback (127.0.0.1 for the loopback core).
        assert_eq!(
            bnd(&[0, 0, 0, 0, 0x04, 0x38], 0x01, lo).await,
            "127.0.0.1:1080".parse::<SocketAddr>().unwrap()
        );
        // Domain → fallback.
        let mut domain = vec![9];
        domain.extend_from_slice(b"localhost");
        domain.extend_from_slice(&1080u16.to_be_bytes());
        assert_eq!(
            bnd(&domain, 0x03, lo).await,
            "127.0.0.1:1080".parse::<SocketAddr>().unwrap()
        );
        // Real IPv4 kept as-is.
        assert_eq!(
            bnd(&[192, 0, 2, 1, 0x04, 0x38], 0x01, lo).await,
            "192.0.2.1:1080".parse::<SocketAddr>().unwrap()
        );
        // Unspecified IPv6 → ::1 (family preserved).
        let mut v6 = vec![0u8; 16];
        v6.extend_from_slice(&1080u16.to_be_bytes());
        assert_eq!(
            bnd(&v6, 0x04, lo).await,
            "[::1]:1080".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn dns_query_build_and_response_validation() {
        let q = build_dns_query(0x1234, "example.com");
        assert_eq!(&q[0..2], &[0x12, 0x34]); // txid
        assert_eq!(&q[2..4], &[0x01, 0x00]); // RD
        assert_eq!(&q[4..6], &[0, 1]); // QDCOUNT
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");

        // A plausible response: same question, QR+RA, one answer appended.
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 1; // ANCOUNT
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert!(validate_dns_response(&resp, 0x1234).is_ok());

        assert!(validate_dns_response(&resp, 0x9999).is_err(), "wrong txid");
        let mut no_qr = resp.clone();
        no_qr[2] = 0x01;
        assert!(validate_dns_response(&no_qr, 0x1234).is_err(), "QR clear");
        let mut rcode = resp.clone();
        rcode[3] = 0x82; // SERVFAIL
        assert!(validate_dns_response(&rcode, 0x1234).is_err(), "rcode != 0");
        let mut no_answers = resp.clone();
        no_answers[7] = 0;
        assert!(
            validate_dns_response(&no_answers, 0x1234).is_err(),
            "ancount 0"
        );
        assert!(
            validate_dns_response(&resp[..8], 0x1234).is_err(),
            "truncated"
        );
    }

    // -- live association tests (cross-platform) ----------------------------

    /// Minimal raw SOCKS5 UDP ASSOCIATE client.
    struct AssocClient {
        _ctrl: TcpStream,
        udp: UdpSocket,
        relay: SocketAddr,
    }

    async fn associate(proxy_port: u16) -> AssocClient {
        let mut ctrl = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut chosen = [0u8; 2];
        ctrl.read_exact(&mut chosen).await.unwrap();
        assert_eq!(chosen, [0x05, 0x00]);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let me = udp.local_addr().unwrap();
        let mut req = vec![0x05, UDP_ASSOCIATE, 0x00];
        write_addr(&mut req, &me.ip().to_string(), me.port());
        ctrl.write_all(&req).await.unwrap();
        let mut rep = [0u8; 4];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..3], &[0x05, 0x00, 0x00], "associate refused");
        let relay = read_bnd_addr(&mut ctrl, rep[3], IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap();
        AssocClient {
            _ctrl: ctrl,
            udp,
            relay,
        }
    }

    impl AssocClient {
        async fn send_to(&self, target: SocketAddr, data: &[u8]) {
            self.udp
                .send_to(&wrap_udp_packet(target, data), self.relay)
                .await
                .unwrap();
        }
        async fn recv(&self) -> Vec<u8> {
            let mut buf = [0u8; 2048];
            let n = tokio::time::timeout(Duration::from_secs(5), self.udp.recv(&mut buf))
                .await
                .expect("no UDP reply came back")
                .unwrap();
            buf[..n].to_vec()
        }
    }

    async fn start_proxy(upstream: Upstream) -> (crate::proxy::RunningProxy, u16) {
        let cfg = ProxyConfig {
            host: "127.0.0.1".into(),
            port: 0,
            ..ProxyConfig::default()
        };
        let proxy = start(cfg, new_upstream_ref(upstream)).await.unwrap();
        let port = proxy.addr().parse::<SocketAddr>().unwrap().port();
        (proxy, port)
    }

    #[tokio::test]
    async fn direct_udp_reply_header_is_well_formed() {
        // Local UDP echo server.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], from).await.unwrap();
            }
        });

        let (mut proxy, port) = start_proxy(Upstream::Direct).await;
        let client = associate(port).await;
        client.send_to(echo_addr, b"ping!").await;
        let reply = client.recv().await;

        // RSV RSV FRAG ATYP=1 ADDR PORT + payload, source = echo server.
        let mut expected = vec![0, 0, 0, 0x01, 127, 0, 0, 1];
        expected.extend_from_slice(&echo_addr.port().to_be_bytes());
        expected.extend_from_slice(b"ping!");
        assert_eq!(reply, expected);

        proxy.stop();
        echo_task.abort();
    }

    #[tokio::test]
    async fn direct_udp_reply_from_different_source_is_delivered() {
        // Echo server that replies from a *different* socket/port than the
        // one addressed (anycast-style). Single client must still get it,
        // with the header carrying the actual source.
        let inbox = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let inbox_addr = inbox.local_addr().unwrap();
        let outbox = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outbox_addr = outbox.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = inbox.recv_from(&mut buf).await.unwrap();
                outbox.send_to(&buf[..n], from).await.unwrap();
            }
        });

        let (mut proxy, port) = start_proxy(Upstream::Direct).await;
        let client = associate(port).await;
        client.send_to(inbox_addr, b"pong").await;
        let reply = client.recv().await;

        let mut expected = vec![0, 0, 0, 0x01, 127, 0, 0, 1];
        expected.extend_from_slice(&outbox_addr.port().to_be_bytes());
        expected.extend_from_slice(b"pong");
        assert_eq!(reply, expected);

        proxy.stop();
        task.abort();
    }

    /// Fake core: accepts UDP ASSOCIATE, then echoes each datagram back with
    /// the header source rewritten to an unrelated address.
    async fn fake_core_rewriting_source() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut ctrl, _) = listener.accept().await.unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut hello = [0u8; 3];
            ctrl.read_exact(&mut hello).await.unwrap();
            ctrl.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            ctrl.read_exact(&mut req).await.unwrap();
            // The chain must advertise a real client address (127.0.0.1 here),
            // not 0.0.0.0.
            assert_eq!(&req[..8], &[5, UDP_ASSOCIATE, 0, 1, 127, 0, 0, 1]);
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
            ctrl.write_all(&reply).await.unwrap();
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                let parsed = parse_udp_header(&buf[..n]).unwrap();
                let rewritten: SocketAddr = "198.51.100.9:12345".parse().unwrap();
                let out = wrap_udp_packet(rewritten, parsed.data);
                udp.send_to(&out, from).await.unwrap();
            }
        });
        port
    }

    #[tokio::test]
    async fn chain_udp_reply_from_different_source_is_delivered() {
        let core = Upstream::Core {
            host: "127.0.0.1".into(),
            port: fake_core_rewriting_source().await,
        };
        let (mut proxy, port) = start_proxy(core).await;
        let client = associate(port).await;
        let dst: SocketAddr = "203.0.113.7:50000".parse().unwrap();
        client.send_to(dst, b"voice").await;
        let reply = client.recv().await;

        // Header source is the actual (rewritten) reply source, not dst.
        let mut expected = vec![0, 0, 0, 0x01, 198, 51, 100, 9];
        expected.extend_from_slice(&12345u16.to_be_bytes());
        expected.extend_from_slice(b"voice");
        assert_eq!(reply, expected);

        proxy.stop();
    }

    /// Fake SOCKS5 server for udp_probe: answers the wrapped DNS query with a
    /// canned response (from a different source than 1.1.1.1:53), optionally
    /// with RCODE=SERVFAIL.
    async fn fake_socks_dns(servfail: bool) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut ctrl, _) = listener.accept().await.unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut hello = [0u8; 3];
            ctrl.read_exact(&mut hello).await.unwrap();
            ctrl.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            ctrl.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[5, UDP_ASSOCIATE, 0, 1]);
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
            ctrl.write_all(&reply).await.unwrap();
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                let parsed = parse_udp_header(&buf[..n]).unwrap();
                assert_eq!(parsed.addr, "1.1.1.1:53".parse::<SocketAddr>().unwrap());
                let mut resp = parsed.data.to_vec();
                resp[2] = 0x81;
                if servfail {
                    resp[3] = 0x82;
                } else {
                    resp[3] = 0x80;
                    resp[6] = 0;
                    resp[7] = 1;
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1,
                    ]);
                }
                let out = wrap_udp_packet("1.0.0.1:53".parse().unwrap(), &resp);
                udp.send_to(&out, from).await.unwrap();
            }
        });
        port
    }

    #[tokio::test]
    async fn udp_probe_succeeds_against_fake_socks_dns() {
        let port = fake_socks_dns(false).await;
        let elapsed = udp_probe(port, Duration::from_secs(5)).await.unwrap();
        assert!(elapsed < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn udp_probe_rejects_servfail() {
        let port = fake_socks_dns(true).await;
        let err = udp_probe(port, Duration::from_secs(5)).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("rcode 2"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn udp_reopen_backoff_is_bounded() {
        // First reopen is near-immediate; repeated instant deaths back
        // off to a 5s cap instead of spinning ASSOCIATE/reset.
        assert_eq!(udp_reopen_delay(0), Duration::from_millis(250));
        assert_eq!(udp_reopen_delay(1), Duration::from_millis(500));
        assert_eq!(udp_reopen_delay(4), Duration::from_secs(4));
        assert_eq!(udp_reopen_delay(5), Duration::from_secs(5));
        assert_eq!(udp_reopen_delay(1_000), Duration::from_secs(5));
    }

    /// Fake core whose first association echoes once and then dies
    /// (relay socket and control connection dropped); the second
    /// association echoes normally. Returns the core port.
    async fn fake_core_dying_once() -> u16 {
        use std::sync::atomic::AtomicUsize;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let Ok((mut ctrl, _)) = listener.accept().await else {
                    return;
                };
                let first = accepts.fetch_add(1, Ordering::SeqCst) == 0;
                tokio::spawn(async move {
                    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let mut hello = [0u8; 3];
                    if ctrl.read_exact(&mut hello).await.is_err() {
                        return;
                    }
                    if ctrl.write_all(&[5, 0]).await.is_err() {
                        return;
                    }
                    let mut req = [0u8; 10];
                    if ctrl.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
                    reply.extend_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
                    if ctrl.write_all(&reply).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 2048];
                    loop {
                        let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                            return;
                        };
                        if udp.send_to(&buf[..n], from).await.is_err() {
                            return;
                        }
                        if first {
                            // Relay and control die together, as when
                            // the core drops/expires the association.
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn chain_reopens_after_upstream_relay_dies() {
        let core = Upstream::Core {
            host: "127.0.0.1".into(),
            port: fake_core_dying_once().await,
        };
        let (mut proxy, port) = start_proxy(core).await;
        let client = associate(port).await;
        let dst: SocketAddr = "203.0.113.7:50000".parse().unwrap();

        client.send_to(dst, b"one").await;
        assert!(client.recv().await.ends_with(b"one"));

        // The upstream relay is now dead. Sending again must trigger a
        // chain reopen (reset on the connected chain socket), not
        // black-hole the association: within a few seconds a re-sent
        // packet is echoed by the second association. The packet that
        // discovers the death is lost, as UDP allows.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut buf = [0u8; 2048];
        loop {
            assert!(Instant::now() < deadline, "chain never reopened");
            client.send_to(dst, b"two").await;
            match tokio::time::timeout(Duration::from_millis(300), client.udp.recv(&mut buf)).await
            {
                Ok(Ok(n)) if buf[..n].ends_with(b"two") => break,
                _ => continue,
            }
        }

        proxy.stop();
    }

    #[tokio::test]
    async fn udp_probe_stray_flood_does_not_spin_resends() {
        use std::sync::atomic::AtomicUsize;
        // Fake SOCKS server: every probe query is answered with a burst
        // of stray (foreign-txid) datagrams and never a valid reply.
        // The probe must re-send at most once per attempt window, not
        // once per stray datagram.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let queries = Arc::new(AtomicUsize::new(0));
        let seen = queries.clone();
        tokio::spawn(async move {
            let (mut ctrl, _) = listener.accept().await.unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut hello = [0u8; 3];
            ctrl.read_exact(&mut hello).await.unwrap();
            ctrl.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            ctrl.read_exact(&mut req).await.unwrap();
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
            ctrl.write_all(&reply).await.unwrap();
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                    return;
                };
                let _ = n;
                seen.fetch_add(1, Ordering::SeqCst);
                // 100 strays: SOCKS-wrapped DNS with a foreign txid.
                let mut stray = build_dns_query(0x4242, "example.com");
                stray[2] = 0x81;
                stray[3] = 0x80;
                stray[7] = 1;
                let out = wrap_udp_packet("1.0.0.1:53".parse().unwrap(), &stray);
                for _ in 0..100 {
                    let _ = udp.send_to(&out, from).await;
                }
            }
        });

        let err = udp_probe(port, Duration::from_millis(2_500))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("timed out"), "{err:#}");
        // Sends at ~0s, ~1s, ~2s: a handful, never one per stray.
        let sent = queries.load(Ordering::SeqCst);
        assert!((2..=5).contains(&sent), "probe sent {sent} queries in 2.5s");
    }

    // -- Windows-only: the WinDivert capture path's own SOCKS client --------

    #[cfg(windows)]
    use crate::windivert::socks;

    /// Stands in for the core: accepts UDP ASSOCIATE and echoes each datagram.
    #[cfg(windows)]
    async fn fake_core() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut ctrl, _) = listener.accept().await.unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut hello = [0u8; 3];
            ctrl.read_exact(&mut hello).await.unwrap();
            ctrl.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            ctrl.read_exact(&mut req).await.unwrap();
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
            ctrl.write_all(&reply).await.unwrap();
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&buf[..n], from).await.unwrap();
            }
        });
        port
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn udp_round_trip_through_the_mixed_proxy_to_the_core() {
        let core = Upstream::Core {
            host: "127.0.0.1".into(),
            port: fake_core().await,
        };
        let cfg = ProxyConfig {
            port: 0,
            ..ProxyConfig::default()
        };
        let proxy = crate::proxy::start(cfg, crate::proxy::new_upstream_ref(core))
            .await
            .unwrap();
        let assoc = socks::Association::open(proxy.addr().parse().unwrap())
            .await
            .unwrap();
        let dst: SocketAddr = "203.0.113.7:50000".parse().unwrap();
        let mut out = Vec::new();
        socks::encode(dst, b"voice", &mut out);
        assoc.udp.send(&out).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), assoc.udp.recv(&mut buf))
            .await
            .expect("no reply came back")
            .unwrap();
        assert_eq!(socks::decode(&buf[..n]).unwrap(), (dst, &b"voice"[..]));
    }
}
