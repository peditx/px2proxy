//! SOCKS5 (RFC 1929 + UDP ASSOCIATE RFC 1928 §7) server handler and client dialer.
use super::{ProxyConfig, Upstream, UpstreamRef};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
        stream.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await?;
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
            // Command not recognized / UDP disabled.
            let mut reply = vec![0x05, 0x07, 0x00, atyp];
            reply.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            stream.write_all(&reply).await?;
            let _ = other;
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
            Ok((
                IpAddr::from(ip).to_string(),
                u16::from_be_bytes(port_buf),
            ))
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
            Ok((
                IpAddr::from(ip).to_string(),
                u16::from_be_bytes(port_buf),
            ))
        }
        other => bail!("unsupported address type {other:#x}"),
    }
}

/// Raw bytes of an IP address (4 for v4, 16 for v6) for SOCKS address fields.
fn ip_octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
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

/// CONNECT: dial the target through the current upstream, relay both ways.
async fn handle_connect(
    mut stream: TcpStream,
    target: (String, u16),
    upstream: UpstreamRef,
) -> Result<()> {
    let up = upstream.read().await.clone();
    let mut out = dial_upstream(&up, &target).await?;
    let bnd = out.local_addr()?;

    let mut reply = vec![0x05, 0x00, 0x00];
    write_addr(&mut reply, &bnd.ip().to_string(), bnd.port());
    stream.write_all(&reply).await?;
    stream.flush().await?;

    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
    Ok(())
}

/// Dial a TCP target through the given upstream.
pub async fn dial_upstream(up: &Upstream, target: &(String, u16)) -> Result<TcpStream> {
    match up {
        Upstream::Direct => Ok(TcpStream::connect((target.0.as_str(), target.1)).await?),
        Upstream::Core { host, port } => {
            socks5_client_dial(host, *port, None, None, target).await
        }
        Upstream::Socks5 {
            host,
            port,
            username,
            password,
        } => socks5_client_dial(host, *port, username.as_deref(), password.as_deref(), target).await,
        Upstream::Http {
            host,
            port,
            username,
            password,
        } => http_connect_dial(host, *port, username.as_deref(), password.as_deref(), target)
            .await,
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

    let methods: Vec<u8> = match (user, pass) {
        (Some(_), Some(_)) => vec![USER_PASS, NO_AUTH],
        _ => vec![NO_AUTH],
    };
    let mut greet = vec![0x05u8, methods.len() as u8];
    greet.extend_from_slice(&methods);
    s.write_all(&greet).await?;
    let mut chosen = [0u8; 2];
    s.read_exact(&mut chosen).await?;
    if chosen[0] != 0x05 {
        bail!("bad socks5 greeting reply");
    }
    if chosen[1] == USER_PASS {
        if let (Some(u), Some(p)) = (user, pass) {
            let mut auth = vec![0x01u8, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(p.len() as u8);
            auth.extend_from_slice(p.as_bytes());
            s.write_all(&auth).await?;
            let mut st = [0u8; 2];
            s.read_exact(&mut st).await?;
            if st[1] != 0x00 {
                bail!("socks5 auth failed");
            }
        }
    } else if chosen[1] != NO_AUTH {
        bail!("socks5 method {:?} not supported", chosen[1]);
    }

    let mut req = vec![0x05u8, CONNECT, 0x00];
    write_addr(&mut req, &target.0, target.1);
    s.write_all(&req).await?;
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        bail!("socks5 connect failed, rep={}", rep[1]);
    }
    // Drain the bound address.
    let mut rest = vec![0u8; 2];
    match rep[3] {
        0x01 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            rest = b.to_vec();
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut b).await?;
            let _ = b;
        }
        0x04 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
        }
        _ => {}
    }
    let _ = rest;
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
        bail!("HTTP CONNECT failed: {}", head.lines().next().unwrap_or("?"));
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// UDP ASSOCIATE
// ---------------------------------------------------------------------------

/// Upstream UDP chain (SOCKS5 UDP ASSOCIATE to a remote/core socks server).
#[derive(Clone)]
struct UdpChain {
    sock: Arc<UdpSocket>,
    relay_addr: SocketAddr,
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
        .unwrap_or(IpAddr::from(std::net::Ipv4Addr::LOCALHOST));
    let bind_ip = if bind_ip.is_unspecified() {
        IpAddr::from(std::net::Ipv4Addr::LOCALHOST)
    } else {
        bind_ip
    };
    let relay = Arc::new(UdpSocket::bind((bind_ip, 0)).await?);
    let relay_addr = relay.local_addr()?;

    // Advertise the relay address to the client.
    let mut reply = vec![0x05u8, 0x00, 0x00, 0x01];
    reply.extend_from_slice(&ip_octets(relay_addr.ip()));
    reply.extend_from_slice(&relay_addr.port().to_be_bytes());
    control.write_all(&reply).await?;
    control.flush().await?;

    // Optionally chain UDP to an upstream SOCKS5 (remote node or core).
    let up = upstream.read().await.clone();
    let chain: Option<UdpChain> = match &up {
        Upstream::Socks5 {
            host,
            port,
            username,
            password,
        } => Some(
            udp_chain_setup(host, *port, username.as_deref(), password.as_deref(), &relay)
                .await
                .context("upstream udp associate")?,
        ),
        Upstream::Core { host, port } => Some(
            udp_chain_setup(host, *port, None, None, &relay)
                .await
                .context("core udp associate")?,
        ),
        Upstream::Http { .. } => {
            // HTTP proxies cannot carry UDP; advertise but drop.
            log::warn!("UDP requested but upstream is HTTP — UDP will be dropped");
            None
        }
        Upstream::Direct => None,
    };

    // target → the app's relay address, shared with the chain reader so
    // upstream responses can be wrapped back to the right client.
    let clients: Arc<std::sync::Mutex<HashMap<SocketAddr, SocketAddr>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));

    // Chain reader: upstream responses arrive SOCKS-UDP-wrapped on chain.sock;
    // strip the header, re-wrap for the app, send to the registered client.
    // ponytail: reader (and the assoc control conn) live for the process —
    // same leak profile as udp_chain_setup; add tracked teardown if it hurts.
    if let Some(chain) = chain.clone() {
        let reader_relay = relay.clone();
        let reader_clients = clients.clone();
        let reader_sock = chain.sock;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let n = match reader_sock.recv_from(&mut buf).await {
                    Ok((n, _)) => n,
                    // Windows reports an ICMP port-unreachable as a reset on
                    // the next read; the socket is still good.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => {
                        log::debug!("udp chain recv: {e}");
                        break;
                    }
                };
                let Some(parsed) = parse_udp_header(&buf[..n]) else {
                    continue;
                };
                let target = parsed.addr;
                let client = match reader_clients.lock() {
                    Ok(m) => m.get(&target).copied(),
                    Err(_) => None,
                };
                let Some(client) = client else { continue };
                let mut out = Vec::with_capacity(parsed.data.len() + 10);
                out.extend_from_slice(&[0, 0, 0]);
                match target.ip() {
                    IpAddr::V4(v4) => {
                        out.push(0x01);
                        out.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        out.push(0x04);
                        out.extend_from_slice(&v6.octets());
                    }
                }
                out.extend_from_slice(&target.port().to_be_bytes());
                out.extend_from_slice(parsed.data);
                if let Err(e) = reader_relay.send_to(&out, client).await {
                    log::debug!("udp relay send: {e}");
                    break;
                }
            }
        });
    }

    let mut buf = vec![0u8; 65_535];

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        tokio::select! {
            received = relay.recv_from(&mut buf) => {
                let (n, src) = match received {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => { log::debug!("udp relay recv: {e}"); break; }
                };
                let packet = &buf[..n];
                if let Some(parsed) = parse_udp_header(packet) {
                    // Client request: header carries the real target.
                    let target = parsed.addr;
                    if let Ok(mut m) = clients.lock() {
                        m.insert(target, src);
                    }
                    if let Some(chain) = &chain {
                        // Forward via the upstream socks relay.
                        let pkt = build_chain_packet(target, parsed.data);
                        if let Err(e) = chain.sock.send_to(&pkt, chain.relay_addr).await {
                            log::debug!("udp chain send: {e}");
                        }
                    } else {
                        // Direct: strip header, send raw to target.
                        if let Err(e) = relay.send_to(parsed.data, target).await {
                            log::debug!("udp direct send: {e}");
                        }
                    }
                } else if chain.is_none() {
                    // Raw response from a target (direct mode): wrap and send back.
                    let target = src;
                    // Copy the client addr and drop the guard before awaiting
                    // (std MutexGuard is not Send).
                    let client = match clients.lock() {
                        Ok(m) => m.get(&target).copied(),
                        Err(_) => None,
                    };
                    if let Some(client) = client {
                        let mut out = Vec::with_capacity(n + 8);
                        out.extend_from_slice(&[0, 0]);
                        out.push(0x01);
                        match target.ip() {
                            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
                            IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
                        }
                        out.extend_from_slice(&target.port().to_be_bytes());
                        out.extend_from_slice(packet);
                        let _ = relay.send_to(&out, client).await;
                    }
                }
            }
            _ = read_until_close(&mut control) => break,
        }
    }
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

/// Set up UDP ASSOCIATE against an upstream SOCKS5 server; returns the chain.
async fn udp_chain_setup(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    _local: &UdpSocket,
) -> Result<UdpChain> {
    // A dedicated socket for the chain leg.
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let sock_addr = sock.local_addr()?;

    // TCP control connection to the upstream socks server.
    let mut ctrl = TcpStream::connect((host, port)).await?;
    let methods: Vec<u8> = match (user, pass) {
        (Some(_), Some(_)) => vec![USER_PASS, NO_AUTH],
        _ => vec![NO_AUTH],
    };
    let mut greet = vec![0x05u8, methods.len() as u8];
    greet.extend_from_slice(&methods);
    ctrl.write_all(&greet).await?;
    let mut chosen = [0u8; 2];
    ctrl.read_exact(&mut chosen).await?;
    if chosen[1] == USER_PASS {
        if let (Some(u), Some(p)) = (user, pass) {
            let mut auth = vec![0x01u8, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(p.len() as u8);
            auth.extend_from_slice(p.as_bytes());
            ctrl.write_all(&auth).await?;
            let mut st = [0u8; 2];
            ctrl.read_exact(&mut st).await?;
            if st[1] != 0x00 {
                bail!("upstream socks udp auth failed");
            }
        }
    }
    // UDP ASSOCIATE request with our chain socket address as the client.
    let mut req = vec![0x05u8, UDP_ASSOCIATE, 0x00, 0x01];
    req.extend_from_slice(&ip_octets(sock_addr.ip()));
    req.extend_from_slice(&sock_addr.port().to_be_bytes());
    ctrl.write_all(&req).await?;
    let mut rep = [0u8; 4];
    ctrl.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        bail!("upstream udp associate failed rep={}", rep[1]);
    }
    let mut bnd = [0u8; 6];
    ctrl.read_exact(&mut bnd).await?;
    let relay_ip = IpAddr::from([bnd[0], bnd[1], bnd[2], bnd[3]]);
    let relay_port = u16::from_be_bytes([bnd[4], bnd[5]]);
    let relay_addr = SocketAddr::new(relay_ip, relay_port);

    // Keep `ctrl` alive for the association's lifetime by leaking it into the
    // chain (dropping it would tear down the upstream association).
    // ponytail: association lives for the process; upgrade to tracked teardown.
    std::mem::forget(ctrl);

    Ok(UdpChain { sock: Arc::new(sock), relay_addr })
}

/// Build a SOCKS5 UDP packet for the chain leg, addressed to `target`.
fn build_chain_packet(target: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 10);
    out.extend_from_slice(&[0, 0, 0]); // RSV + FRAG
    match target.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Parse a SOCKS5 UDP header. Returns target addr + payload, or None if the
/// packet does not look like a client request (then it's a raw response).
fn parse_udp_header(packet: &[u8]) -> Option<ParsedUdp> {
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

/// Tiny blocking resolver for UDP domain targets (rare; DNS itself is 0x01).
fn resolve_cached(domain: &str) -> Result<IpAddr> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<SocketAddr> = (domain, 0).to_socket_addrs()?.collect();
    addrs
        .into_iter()
        .next()
        .map(|a| a.ip())
        .context("cannot resolve udp domain")
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::windivert::socks;

    /// Stands in for the core: accepts UDP ASSOCIATE and echoes each datagram.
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

    #[tokio::test]
    async fn udp_round_trip_through_the_mixed_proxy_to_the_core() {
        let core = Upstream::Core { host: "127.0.0.1".into(), port: fake_core().await };
        let cfg = ProxyConfig { port: 0, ..ProxyConfig::default() };
        let proxy = crate::proxy::start(cfg, crate::proxy::new_upstream_ref(core)).await.unwrap();
        let assoc = socks::Association::open(proxy.addr().parse().unwrap()).await.unwrap();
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
