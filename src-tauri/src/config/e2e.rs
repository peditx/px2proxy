//! End-to-end check against a real core:
//! `SINGBOX_BIN=<sing-box-extended.exe> cargo test real_core`
use super::singbox;
use crate::import::uri::parse_uri;
use crate::models::{ProxySettings, Store};
use crate::windivert::socks;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn wait<F: std::future::Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), f).await.expect(what)
}

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

async fn run(bin: &str, name: &str, cfg: &Value, port: u16) -> tokio::process::Child {
    let path = std::env::temp_dir().join(format!("px2-e2e-{}-{name}.json", std::process::id()));
    std::fs::write(&path, cfg.to_string()).unwrap();
    let child = crate::proc::tokio_command(bin)
        .args(["run", "-c"])
        .arg(&path)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait("core port", async {
        while TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    child
}

/// Replies with the source port it saw, i.e. the node's NAT mapping.
async fn port_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 2048];
        while let Ok((_, from)) = s.recv_from(&mut b).await {
            s.send_to(&from.port().to_be_bytes(), from).await.unwrap();
        }
    });
    addr
}

/// app -> our mixed proxy -> client core -> node (server core) -> echo.
/// `tun` keeps the real TUN inbound in the config handed to the core
/// (adapter created and validated by sing-box itself); only host route
/// capture is disabled, see below.
#[tokio::test]
async fn real_core_carries_tcp_and_udp_through_the_node() {
    let Ok(bin) = std::env::var("SINGBOX_BIN") else { return };
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                while let Ok(n @ 1..) = s.read(&mut b).await {
                    s.write_all(&b[..n]).await.unwrap();
                }
            });
        }
    });
    let udp_addr = port_echo().await;
    let udp_addr2 = port_echo().await;

    let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
    for transport in ["tcp", "tcp-tls", "xhttp", "xhttp-tls"] {
        for tun in [false, true] {
            let case = format!("{transport} tun={tun}");
            let (server_port, core_port) = (free_port().await, free_port().await);
            let mut inbound = json!({"type": "vless", "listen": "127.0.0.1",
                "listen_port": server_port, "users": [{"uuid": id}]});
            if transport.starts_with("xhttp") {
                inbound["transport"] = json!({"type": "xhttp", "path": "/x", "x_padding_bytes": "100-1000"});
            }
            let mut query = "type=tcp".to_string();
            if transport.starts_with("xhttp") {
                query = "type=xhttp&path=%2Fx".into();
            }
            if transport.ends_with("-tls") {
                let (key, certificate) = tls_keypair(&bin).await;
                inbound["tls"] = json!({"enabled": true, "key": key, "certificate": certificate});
                query.push_str("&security=tls&sni=localhost&allowInsecure=1&fp=chrome");
            }
            let server_cfg = json!({"inbounds": [inbound], "outbounds": [{"type": "direct"}]});
            let server = run(&bin, "server", &server_cfg, server_port).await;

            let uri = format!("vless://{id}@127.0.0.1:{server_port}?{query}#X");
            let node = parse_uri(&uri).unwrap().unwrap();
            let mut node = node;
            if transport.ends_with("-tls") {
                node.manual_fields.as_mut().unwrap().allow_insecure = Some(true);
            }
            let mut cfg = singbox::config(&node, &ProxySettings::default(), core_port, tun, &Store::default(), &[]).unwrap();
            // Do NOT strip the TUN inbound: the tun=true cases must prove
            // the real core accepts and starts the generated Wintun
            // config (address/mtu/stack/interface_name), not a mutilated
            // one. Only auto_route/strict_route are turned off so the
            // test host's routes and firewall are not hijacked — the
            // traffic under test enters via the mixed inbound either
            // way, and the booleans themselves are unit-asserted.
            let inbounds = cfg["inbounds"].as_array_mut().unwrap();
            assert_eq!(
                inbounds.iter().any(|i| i["type"] == "tun"),
                tun,
                "{case}: TUN inbound presence"
            );
            for inbound in inbounds.iter_mut().filter(|i| i["type"] == "tun") {
                inbound["auto_route"] = json!(false);
                inbound["strict_route"] = json!(false);
            }
            // The node is on loopback here; binding to the real NIC cannot reach it.
            cfg["route"]["auto_detect_interface"] = json!(false);
            let mut client = run(&bin, "client", &cfg, core_port).await;

            let up = crate::proxy::Upstream::Core { host: "127.0.0.1".into(), port: core_port };
            let pcfg = crate::proxy::ProxyConfig { port: 0, ..Default::default() };
            let proxy = crate::proxy::start(pcfg, crate::proxy::new_upstream_ref(up)).await.unwrap();
            let proxy: SocketAddr = proxy.addr().parse().unwrap();

            let mut buf = [0u8; 2048];
            let mut tcp = wait(&case, socks::connect(proxy, tcp_addr)).await.unwrap();
            tcp.write_all(b"tcp").await.unwrap();
            wait(&case, tcp.read_exact(&mut buf[..3])).await.unwrap();

            // One association for two servers must keep one exit port: that is
            // why the engine keys its flows by local socket.
            let assoc = socks::Association::open(proxy).await.unwrap();
            let mut out = Vec::new();
            let mut ports = Vec::new();
            for dst in [udp_addr, udp_addr2] {
                socks::encode(dst, b"udp", &mut out);
                assoc.udp.send(&out).await.unwrap();
                let n = wait(&format!("udp {case}"), assoc.udp.recv(&mut buf)).await.unwrap();
                let (from, port) = socks::decode(&buf[..n]).unwrap();
                assert_eq!(from, dst, "{case}");
                ports.push(port.to_vec());
            }
            assert_eq!(ports[0], ports[1], "{case}: exit port changed between servers");

            // With the node gone nothing may get through: proves it was not direct.
            drop(tcp);
            let mut server = server;
            server.kill().await.unwrap();
            let leaked = tokio::time::timeout(Duration::from_secs(5), async {
                let mut s = socks::connect(proxy, tcp_addr).await.ok()?;
                s.write_all(b"tcp").await.ok()?;
                s.read_exact(&mut [0u8; 3]).await.ok()
            })
            .await;
            assert!(!matches!(leaked, Ok(Some(_))), "{case}: traffic bypassed the node");
            // Kill AND wait (tokio kill() waits for exit) so the TUN
            // adapter is released before the next case recreates it
            // under the same interface_name.
            client.kill().await.unwrap();
        }
    }
}

async fn tls_keypair(bin: &str) -> (Vec<String>, Vec<String>) {
    let out = crate::proc::tokio_command(bin)
        .args(["generate", "tls-keypair", "localhost"])
        .output()
        .await
        .unwrap();
    let pem = String::from_utf8(out.stdout).unwrap();
    let split = pem.find("-----BEGIN CERTIFICATE").unwrap();
    let lines = |p: &str| p.lines().map(str::to_string).collect();
    (lines(&pem[..split]), lines(&pem[split..]))
}
