//! Minimal IPv4/IPv6 + UDP parsing and building for captured and injected packets,
//! plus IPv4 TCP header parsing/rewriting and RST building.
//!
//! Adapted from pingless (MIT License, (c) 2026 Del-Iternenko),
//! https://github.com/Del-Iternenko/pingless — `openlag-capture/src/packet.rs`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

const UDP: u8 = 17;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = UDP;

/// Just enough of a packet to attribute it to a program: the upper-layer
/// protocol, the source port when the L4 header is present, the destination,
/// and whether this is an IP fragment. Used for packets the capture layer
/// cannot redirect or relay (IPv6 TCP, fragments, IPv6 extension headers):
/// those must be dropped when they belong to a proxied/blocked program
/// instead of leaking out direct, which forces the program onto a path the
/// engine can carry (usually IPv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L4Attribution {
    pub proto: u8,
    /// None for non-first fragments and anything without a readable L4 header.
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub dst: IpAddr,
    pub fragmented: bool,
}

/// Minimal header walk for attribution. IPv6 extension headers (hop-by-hop,
/// routing, fragment, destination options, AH) are skipped; ESP and anything
/// truncated yield no source port. Returns None only when the IP header
/// itself is unreadable.
pub fn attribute_l4(pkt: &[u8]) -> Option<L4Attribution> {
    match pkt.first()? >> 4 {
        4 => {
            let ihl = (pkt[0] & 0x0f) as usize * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            let offset = frag & 0x1fff;
            let fragmented = frag & 0x2000 != 0 || offset != 0;
            // Only the first fragment carries the L4 header.
            let (src_port, dst_port) = if offset == 0 && pkt.len() >= ihl + 4 {
                (
                    Some(u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]])),
                    Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]])),
                )
            } else if offset == 0 && pkt.len() >= ihl + 2 {
                (Some(u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]])), None)
            } else {
                (None, None)
            };
            Some(L4Attribution {
                proto: pkt[9],
                src_port,
                dst_port,
                dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).into(),
                fragmented,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let end = (40 + plen).min(pkt.len());
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap());
            let mut proto = pkt[6];
            let mut off = 40usize;
            let mut fragmented = false;
            // Walk extension headers (bounded; real chains are short).
            for _ in 0..8 {
                let hdr_len = match proto {
                    // Hop-by-hop, routing, destination options: (len + 1) * 8.
                    0 | 43 | 60 => {
                        if off + 2 > end {
                            break;
                        }
                        (pkt[off + 1] as usize + 1) * 8
                    }
                    // Fragment header: fixed 8 bytes. Offset/M flag decide
                    // whether the L4 header follows in this fragment.
                    44 => {
                        if off + 8 > end {
                            break;
                        }
                        let field = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                        if field >> 3 != 0 {
                            // Non-first fragment: no L4 header to read, but
                            // the fragment header names the upper protocol.
                            return Some(L4Attribution {
                                proto: pkt[off],
                                src_port: None,
                                dst_port: None,
                                dst: dst.into(),
                                fragmented: true,
                            });
                        }
                        fragmented = field & 0x1 != 0;
                        8
                    }
                    // AH: (len + 2) * 4.
                    51 => {
                        if off + 2 > end {
                            break;
                        }
                        (pkt[off + 1] as usize + 2) * 4
                    }
                    _ => {
                        let (src_port, dst_port) = if proto == PROTO_TCP || proto == PROTO_UDP {
                            (
                                (off + 2 <= end)
                                    .then(|| u16::from_be_bytes([pkt[off], pkt[off + 1]])),
                                (off + 4 <= end)
                                    .then(|| u16::from_be_bytes([pkt[off + 2], pkt[off + 3]])),
                            )
                        } else {
                            (None, None)
                        };
                        return Some(L4Attribution {
                            proto,
                            src_port,
                            dst_port,
                            dst: dst.into(),
                            fragmented,
                        });
                    }
                };
                if off + hdr_len > end {
                    break;
                }
                proto = pkt[off];
                off += hdr_len;
            }
            // Truncated or absurd chain: protocol unknown, unattributable.
            Some(L4Attribution {
                proto,
                src_port: None,
                dst_port: None,
                dst: dst.into(),
                fragmented,
            })
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacket<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

/// Parses an IP packet carrying UDP. Returns None for anything else, including IPv4
/// fragments and IPv6 packets with extension headers, which callers pass through.
pub fn parse_udp(pkt: &[u8]) -> Option<UdpPacket<'_>> {
    let (src_ip, dst_ip, l4): (IpAddr, IpAddr, &[u8]) = match pkt.first()? >> 4 {
        4 => {
            let ihl = (pkt[0] & 0x0f) as usize * 4;
            if ihl < 20 || pkt.len() < ihl || pkt[9] != UDP {
                return None;
            }
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            // More-fragments flag or non-zero offset.
            if frag & 0x3fff != 0 || total > pkt.len() || total < ihl {
                return None;
            }
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            (src.into(), dst.into(), &pkt[ihl..total])
        }
        6 => {
            if pkt.len() < 40 || pkt[6] != UDP {
                return None;
            }
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + plen > pkt.len() {
                return None;
            }
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap());
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap());
            (src.into(), dst.into(), &pkt[40..40 + plen])
        }
        _ => return None,
    };
    if l4.len() < 8 {
        return None;
    }
    let ulen = u16::from_be_bytes([l4[4], l4[5]]) as usize;
    if ulen < 8 || ulen > l4.len() {
        return None;
    }
    Some(UdpPacket {
        src: SocketAddr::new(src_ip, u16::from_be_bytes([l4[0], l4[1]])),
        dst: SocketAddr::new(dst_ip, u16::from_be_bytes([l4[2], l4[3]])),
        payload: &l4[8..ulen],
    })
}

/// Builds a complete IP+UDP packet with valid checksums. None if the address
/// families differ or the payload does not fit.
pub fn build_udp(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Option<()> {
    out.clear();
    let ulen = 8 + payload.len();
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + ulen;
            if total > u16::MAX as usize {
                return None;
            }
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0, 64, UDP, 0, 0]); // id 0, DF, TTL 64
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            let csum = fold(sum(&out[..20], 0));
            out[10..12].copy_from_slice(&csum.to_be_bytes());
            push_udp(src.port(), dst.port(), payload, out);
            let mut pseudo = sum(&s.octets(), 0);
            pseudo = sum(&d.octets(), pseudo);
            pseudo += UDP as u32 + ulen as u32;
            finish_udp_checksum(out, 20, pseudo);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            if ulen > u16::MAX as usize {
                return None;
            }
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(ulen as u16).to_be_bytes());
            out.extend_from_slice(&[UDP, 64]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            push_udp(src.port(), dst.port(), payload, out);
            let mut pseudo = sum(&s.octets(), 0);
            pseudo = sum(&d.octets(), pseudo);
            pseudo += UDP as u32 + ulen as u32;
            finish_udp_checksum(out, 40, pseudo);
        }
        _ => return None,
    }
    Some(())
}

fn push_udp(sport: u16, dport: u16, payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
}

fn finish_udp_checksum(out: &mut [u8], l4: usize, pseudo: u32) {
    let mut c = fold(sum(&out[l4..], pseudo));
    if c == 0 {
        c = 0xffff; // zero means "no checksum" in UDP
    }
    out[l4 + 6..l4 + 8].copy_from_slice(&c.to_be_bytes());
}

fn sum(data: &[u8], mut acc: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for pair in chunks.by_ref() {
        acc += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        acc = (acc & 0xffff) + (acc >> 16);
    }
    if let [last] = chunks.remainder() {
        acc += (*last as u32) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

const TCP: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
    pub syn: bool,
    pub ack: bool,
    pub rst: bool,
}

/// Validated IPv4/TCP geometry: (ihl, ip_total_len, tcp_data_offset).
/// Every TCP entry point goes through here so a malformed captured packet
/// (total length below the headers, a fragment, a data offset outside the
/// segment) is rejected instead of panicking on a slice/underflow.
fn tcp_geometry(pkt: &[u8]) -> Option<(usize, usize, usize)> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 || pkt[9] != TCP {
        return None;
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    // No fragments at all: MF set means the segment is incomplete, a
    // non-zero offset means this piece has no TCP header.
    if ihl < 20 || frag & 0x3fff != 0 {
        return None;
    }
    if total < ihl + 20 || total > pkt.len() {
        return None;
    }
    let data_off = (pkt[ihl + 12] >> 4) as usize * 4;
    if data_off < 20 || data_off > total - ihl {
        return None;
    }
    Some((ihl, total, data_off))
}

/// Parses an IPv4 TCP packet header. IPv6 TCP is not redirected.
pub fn parse_tcp_v4(pkt: &[u8]) -> Option<TcpInfo> {
    let (ihl, _, _) = tcp_geometry(pkt)?;
    let t = &pkt[ihl..];
    Some(TcpInfo {
        src: SocketAddrV4::new(
            Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            u16::from_be_bytes([t[0], t[1]]),
        ),
        dst: SocketAddrV4::new(
            Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            u16::from_be_bytes([t[2], t[3]]),
        ),
        syn: t[13] & 0x02 != 0,
        ack: t[13] & 0x10 != 0,
        rst: t[13] & 0x04 != 0,
    })
}

/// Payload length of an IPv4 TCP packet (bytes after the TCP header).
/// 0 for anything malformed.
pub fn tcp_payload_len(pkt: &[u8]) -> usize {
    match tcp_geometry(pkt) {
        Some((ihl, total, data_off)) => total - ihl - data_off,
        None => 0,
    }
}

/// Builds the RST|ACK a server would send back for this outbound IPv4 TCP packet,
/// to end a connection on the program's side at once.
pub fn build_tcp_rst_v4(pkt: &[u8]) -> Option<Vec<u8>> {
    let info = parse_tcp_v4(pkt)?;
    let (ihl, total, data_off) = tcp_geometry(pkt)?;
    let t = &pkt[ihl..total];
    let mut payload = (t.len() - data_off) as u32;
    if t[13] & 0x01 != 0 {
        payload += 1; // FIN takes a sequence number
    }
    let seq = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
    let ack = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
    let mut out = vec![0u8; 40];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&40u16.to_be_bytes());
    out[6] = 0x40; // don't fragment
    out[8] = 64;
    out[9] = TCP;
    let tcp = &mut out[20..];
    tcp[4..8].copy_from_slice(&seq.to_be_bytes()); // our seq = what the program acked
    tcp[8..12].copy_from_slice(&ack.wrapping_add(payload).to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x14; // RST | ACK
                    // Addresses, ports and checksums: as sent by the server to the program.
    rewrite_tcp_v4(&mut out, info.dst, info.src)?;
    Some(out)
}

/// Rewrites addresses and ports of an IPv4 TCP packet in place and recomputes the
/// IP and TCP checksums. Malformed packets are left untouched (None).
pub fn rewrite_tcp_v4(pkt: &mut [u8], src: SocketAddrV4, dst: SocketAddrV4) -> Option<()> {
    let (ihl, total, _) = tcp_geometry(pkt)?;
    pkt[12..16].copy_from_slice(&src.ip().octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());
    pkt[ihl..ihl + 2].copy_from_slice(&src.port().to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&dst.port().to_be_bytes());
    pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = fold(sum(&pkt[..ihl], 0));
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt[ihl + 16..ihl + 18].copy_from_slice(&[0, 0]);
    let seg_len = total - ihl;
    let pseudo = sum(&dst.ip().octets(), sum(&src.ip().octets(), 0)) + TCP as u32 + seg_len as u32;
    let tcp_sum = fold(sum(&pkt[ihl..total], pseudo));
    pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_sum.to_be_bytes());
    Some(())
}

/// True for addresses that should never be tunnelled: LAN, loopback, multicast, etc.
pub fn is_local_scope(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

// ---------------------------------------------------------------------------
// DNS wire format (for the capture layer's DNS hijack)
// ---------------------------------------------------------------------------

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;

/// The single question of a DNS query, lower-cased without a trailing dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
}

/// One A/AAAA record from a DNS response's answer section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// Owner name (the CNAME target for records behind a CNAME chain).
    pub name: String,
    pub ip: IpAddr,
    pub ttl: u32,
}

/// A parsed DNS response: its question plus every A/AAAA answer with TTL.
/// Authority/additional records are not collected (glue must not pollute
/// the caller's domain->IP map).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub qname: String,
    pub qtype: u16,
    pub answers: Vec<DnsAnswer>,
}

/// Reads a possibly-compressed DNS name at `off`. Returns the lower-cased
/// name (no trailing dot; empty for the root) and the offset just past the
/// name *at its original location* (past the first pointer, if any).
/// Pointer loops, oversized labels and non-hostname bytes yield None.
fn read_dns_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut next: Option<usize> = None;
    let mut jumps = 0u8;
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            return Some((name, next.unwrap_or(off + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let target = ((len & 0x3f) << 8) | *msg.get(off + 1)? as usize;
            if next.is_none() {
                next = Some(off + 2);
            }
            jumps += 1;
            if jumps > 16 || target >= msg.len() {
                return None;
            }
            off = target;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = msg.get(off + 1..off + 1 + len)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*'))
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        // Labels are validated ASCII above.
        name.push_str(&std::str::from_utf8(label).ok()?.to_ascii_lowercase());
        if name.len() > 253 {
            return None;
        }
        off += 1 + len;
    }
}

fn encode_dns_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn dns_counts(msg: &[u8]) -> Option<[u16; 4]> {
    if msg.len() < 12 {
        return None;
    }
    Some([
        u16::from_be_bytes([msg[4], msg[5]]),
        u16::from_be_bytes([msg[6], msg[7]]),
        u16::from_be_bytes([msg[8], msg[9]]),
        u16::from_be_bytes([msg[10], msg[11]]),
    ])
}

/// Parses the question of a DNS *query* (QR bit clear). None for responses,
/// truncated packets and anything without a readable first question.
pub fn parse_dns_question(msg: &[u8]) -> Option<DnsQuestion> {
    let counts = dns_counts(msg)?;
    if msg[2] & 0x80 != 0 || counts[0] == 0 {
        return None;
    }
    let (qname, off) = read_dns_name(msg, 12)?;
    let qtype = u16::from_be_bytes([*msg.get(off)?, *msg.get(off + 1)?]);
    // qclass must be present too.
    msg.get(off + 3)?;
    Some(DnsQuestion { qname, qtype })
}

struct DnsRr<'a> {
    name: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata: &'a [u8],
    /// Offset of the rdata within the message (for expanding names in it).
    rdata_off: usize,
    next: usize,
}

fn read_dns_rr<'a>(msg: &'a [u8], off: usize) -> Option<DnsRr<'a>> {
    let (name, off) = read_dns_name(msg, off)?;
    let fixed = msg.get(off..off + 10)?;
    let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
    let rdata_off = off + 10;
    let rdata = msg.get(rdata_off..rdata_off + rdlen)?;
    Some(DnsRr {
        name,
        rtype: u16::from_be_bytes([fixed[0], fixed[1]]),
        class: u16::from_be_bytes([fixed[2], fixed[3]]),
        ttl: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
        rdata,
        rdata_off,
        next: rdata_off + rdlen,
    })
}

/// Skips the question section, returning (first qname, first qtype, offset).
fn skip_dns_questions(msg: &[u8], qd: u16) -> Option<(String, u16, usize)> {
    let mut off = 12usize;
    let mut first = (String::new(), 0u16);
    for i in 0..qd {
        let (qname, after) = read_dns_name(msg, off)?;
        let qtype = u16::from_be_bytes([*msg.get(after)?, *msg.get(after + 1)?]);
        msg.get(after + 3)?;
        if i == 0 {
            first = (qname, qtype);
        }
        off = after + 4;
    }
    Some((first.0, first.1, off))
}

/// Parses a DNS *response* (QR bit set): question plus A/AAAA answers.
/// A malformed record anywhere in the answer section fails the whole
/// parse; authority/additional sections are not inspected.
pub fn parse_dns_response(msg: &[u8]) -> Option<DnsResponse> {
    let counts = dns_counts(msg)?;
    if msg[2] & 0x80 == 0 {
        return None;
    }
    let (qname, qtype, mut off) = skip_dns_questions(msg, counts[0])?;
    let mut answers = Vec::new();
    for _ in 0..counts[1] {
        let rr = read_dns_rr(msg, off)?;
        off = rr.next;
        let ip = match (rr.rtype, rr.rdata.len()) {
            (DNS_TYPE_A, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(rr.rdata).unwrap())),
            (DNS_TYPE_AAAA, 16) => {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(rr.rdata).unwrap()))
            }
            _ => continue,
        };
        answers.push(DnsAnswer {
            name: rr.name,
            ip,
            ttl: rr.ttl,
        });
    }
    Some(DnsResponse {
        qname,
        qtype,
        answers,
    })
}

/// Synthesizes an empty NOERROR answer to a query (NODATA): header +
/// question, no records. Used to answer AAAA queries of programs whose
/// IPv6 path is blocked/proxied, so they fall back to IPv4 at once
/// instead of trying an IPv6 flow the engine must drop.
pub fn empty_dns_response(query: &[u8]) -> Option<Vec<u8>> {
    let q = parse_dns_question(query)?;
    let counts = dns_counts(query)?;
    if counts[0] != 1 {
        return None;
    }
    let mut out = Vec::with_capacity(query.len());
    out.extend_from_slice(&query[0..2]); // id
                                         // QR=1, opcode + RD copied, RA=1, rcode=NOERROR.
    out.push(0x80 | (query[2] & 0x79));
    out.push(0x80);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    encode_dns_name(&mut out, &q.qname);
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    Some(out)
}

/// Removes every AAAA record from a DNS response (all sections), or — for
/// an AAAA question — returns an empty NOERROR answer. Names are
/// re-encoded uncompressed, so dropping records cannot dangle a
/// compression pointer; record types whose rdata may contain compressed
/// names we do not expand make the whole rewrite fail (None) instead of
/// emitting a corrupt packet.
pub fn strip_dns_aaaa(msg: &[u8]) -> Option<Vec<u8>> {
    let counts = dns_counts(msg)?;
    if msg[2] & 0x80 == 0 {
        return None;
    }
    let (qname, qtype, mut off) = skip_dns_questions(msg, counts[0])?;
    if qtype == DNS_TYPE_AAAA {
        // Rebuild as NODATA from the response header + question.
        let mut out = Vec::with_capacity(12 + qname.len() + 6);
        out.extend_from_slice(&msg[0..4]);
        out.extend_from_slice(&counts[0].to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        encode_dns_name(&mut out, &qname);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        return Some(out);
    }
    // Re-encode the question section verbatim (names expanded).
    let mut body = Vec::with_capacity(msg.len());
    {
        let mut qoff = 12usize;
        for _ in 0..counts[0] {
            let (name, after) = read_dns_name(msg, qoff)?;
            encode_dns_name(&mut body, &name);
            body.extend_from_slice(msg.get(after..after + 4)?);
            qoff = after + 4;
        }
    }
    let mut kept = [0u16; 3];
    for (section, count) in counts[1..].iter().enumerate() {
        for _ in 0..*count {
            let rr = read_dns_rr(msg, off)?;
            off = rr.next;
            if rr.rtype == DNS_TYPE_AAAA {
                continue;
            }
            // Rdata name expansion for the types that carry one compressed
            // name (CNAME/NS/PTR), or a fixed prefix + name (MX/SRV), or
            // two names + counters (SOA). Other types are copied raw only
            // when their rdata cannot contain compression pointers.
            let mut rdata = Vec::with_capacity(rr.rdata.len());
            match rr.rtype {
                2 | 5 | 12 => {
                    let (name, _) = read_dns_name(msg, rr.rdata_off)?;
                    encode_dns_name(&mut rdata, &name);
                }
                15 => {
                    rdata.extend_from_slice(rr.rdata.get(..2)?);
                    let (name, _) = read_dns_name(msg, rr.rdata_off + 2)?;
                    encode_dns_name(&mut rdata, &name);
                }
                33 => {
                    rdata.extend_from_slice(rr.rdata.get(..6)?);
                    let (name, _) = read_dns_name(msg, rr.rdata_off + 6)?;
                    encode_dns_name(&mut rdata, &name);
                }
                6 => {
                    let (mname, after) = read_dns_name(msg, rr.rdata_off)?;
                    let (rname, after) = read_dns_name(msg, after)?;
                    encode_dns_name(&mut rdata, &mname);
                    encode_dns_name(&mut rdata, &rname);
                    rdata.extend_from_slice(msg.get(after..rr.next)?);
                }
                // A, TXT, OPT (EDNS), HTTPS/SVCB, DS, DNSKEY, RRSIG, NSEC:
                // rdata names, where present, are uncompressed by RFC.
                1 | 16 | 41 | 43 | 46 | 47 | 48 | 64 | 65 => {
                    rdata.extend_from_slice(rr.rdata);
                }
                _ => return None,
            }
            encode_dns_name(&mut body, &rr.name);
            body.extend_from_slice(&rr.rtype.to_be_bytes());
            body.extend_from_slice(&rr.class.to_be_bytes());
            body.extend_from_slice(&rr.ttl.to_be_bytes());
            body.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            body.extend_from_slice(&rdata);
            kept[section] += 1;
        }
    }
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(&msg[0..4]);
    out.extend_from_slice(&counts[0].to_be_bytes());
    for k in kept {
        out.extend_from_slice(&k.to_be_bytes());
    }
    out.extend_from_slice(&body);
    Some(out)
}

/// Removes the EDNS Client Subnet option (code 8) from a DNS query's
/// OPT record, returning the rewritten query — or None when there is
/// no ECS option (or the query does not parse), so the caller forwards
/// the original. A hijacked query relayed through the tunnel must not
/// carry the real client subnet: the clean resolver would geolocate
/// the answer by the direct origin instead of the tunnel exit (the
/// region-split shape). Other EDNS options are kept verbatim; the
/// splice only shrinks the OPT rdata, so earlier compression pointers
/// stay valid.
pub fn strip_dns_client_subnet(msg: &[u8]) -> Option<Vec<u8>> {
    let counts = dns_counts(msg)?;
    if msg[2] & 0x80 != 0 {
        return None; // response, not a query
    }
    let (_, _, mut off) = skip_dns_questions(msg, counts[0])?;
    for _ in 0..counts[1] + counts[2] + counts[3] {
        let rr = read_dns_rr(msg, off)?;
        if rr.rtype == 41 {
            // OPT: rdata is a sequence of (code, length, data) options.
            let mut kept: Vec<u8> = Vec::with_capacity(rr.rdata.len());
            let mut rest = rr.rdata;
            let mut stripped = false;
            while rest.len() >= 4 {
                let code = u16::from_be_bytes([rest[0], rest[1]]);
                let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
                let opt = rest.get(..4 + len)?;
                if code == 8 {
                    stripped = true;
                } else {
                    kept.extend_from_slice(opt);
                }
                rest = &rest[4 + len..];
            }
            if !rest.is_empty() || !stripped {
                return None;
            }
            // rdlen sits 2 bytes before rdata.
            let mut out = Vec::with_capacity(msg.len() - (rr.rdata.len() - kept.len()));
            out.extend_from_slice(&msg[..rr.rdata_off - 2]);
            out.extend_from_slice(&(kept.len() as u16).to_be_bytes());
            out.extend_from_slice(&kept);
            out.extend_from_slice(&msg[rr.next..]);
            return Some(out);
        }
        off = rr.next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies a packet the way a receiving stack would: checksums over the whole
    /// header or segment must fold to zero.
    fn checksums_ok(pkt: &[u8]) -> bool {
        let v4 = pkt[0] >> 4 == 4;
        let l4 = if v4 { 20 } else { 40 };
        let (s, d) = if v4 {
            (&pkt[12..16], &pkt[16..20])
        } else {
            (&pkt[8..24], &pkt[24..40])
        };
        let ulen = pkt.len() - l4;
        let pseudo = sum(d, sum(s, 0)) + UDP as u32 + ulen as u32;
        let udp_ok = fold(sum(&pkt[l4..], pseudo)) == 0;
        let ip_ok = !v4 || fold(sum(&pkt[..20], 0)) == 0;
        udp_ok && ip_ok
    }

    #[test]
    fn build_then_parse_v4_and_v6() {
        for (src, dst) in [
            ("203.0.113.5:27015", "192.168.1.10:50000"),
            ("[2001:db8::5]:27015", "[2001:db8::10]:50000"),
        ] {
            let (src, dst): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
            let mut out = Vec::new();
            // Odd length exercises the checksum padding.
            build_udp(src, dst, b"hello!!", &mut out).unwrap();
            assert!(checksums_ok(&out));
            let p = parse_udp(&out).unwrap();
            assert_eq!((p.src, p.dst, p.payload), (src, dst, &b"hello!!"[..]));
        }
    }

    #[test]
    fn rejects_fragments_mixed_families_and_garbage() {
        let mut out = Vec::new();
        build_udp(
            "1.2.3.4:1".parse().unwrap(),
            "5.6.7.8:2".parse().unwrap(),
            b"x",
            &mut out,
        )
        .unwrap();
        out[6] |= 0x20; // more fragments
        assert!(parse_udp(&out).is_none());
        assert!(build_udp(
            "1.2.3.4:1".parse().unwrap(),
            "[::1]:2".parse().unwrap(),
            b"x",
            &mut out,
        )
        .is_none());
        assert!(parse_udp(&[0x45, 0, 0]).is_none());
        assert!(parse_udp(&[]).is_none());
    }

    #[test]
    fn tcp_rewrite_keeps_checksums_valid() {
        // SYN with options (24-byte TCP header) and a 3-byte payload.
        let mut pkt = vec![
            0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, TCP, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34,
        ];
        let tcp = [
            0xc3, 0x50, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x02, 0xff, 0xff, 0, 0, 0, 0, 2,
            4, 5, 0xb4,
        ];
        pkt.extend_from_slice(&tcp);
        pkt.extend_from_slice(b"abc");
        let len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&len.to_be_bytes());

        let info = parse_tcp_v4(&pkt).unwrap();
        assert_eq!(info.src, "10.0.0.2:50000".parse().unwrap());
        assert_eq!(info.dst, "93.184.216.34:443".parse().unwrap());
        assert!(info.syn && !info.ack);

        let (s, d) = (
            "93.184.216.34:50000".parse().unwrap(),
            "10.0.0.2:41000".parse().unwrap(),
        );
        rewrite_tcp_v4(&mut pkt, s, d).unwrap();
        let info = parse_tcp_v4(&pkt).unwrap();
        assert_eq!((info.src, info.dst), (s, d));
        assert_eq!(fold(sum(&pkt[..20], 0)), 0, "IP checksum");
        let pseudo = sum(&pkt[16..20], sum(&pkt[12..16], 0)) + TCP as u32 + (pkt.len() - 20) as u32;
        assert_eq!(fold(sum(&pkt[20..], pseudo)), 0, "TCP checksum");
        assert_eq!(&pkt[pkt.len() - 3..], b"abc");
    }

    #[test]
    fn rst_answers_the_outbound_packet() {
        // ACK+PSH from 10.0.0.2:50000 to 93.184.216.34:443, seq 1000, ack 5000, 3 bytes.
        let mut pkt = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, TCP, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34,
        ];
        pkt.extend_from_slice(&[
            0xc3, 0x50, 0x01, 0xbb, 0, 0, 0x03, 0xe8, 0, 0, 0x13, 0x88, 0x50, 0x18, 0xff, 0xff, 0,
            0, 0, 0,
        ]);
        pkt.extend_from_slice(b"abc");
        let len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&len.to_be_bytes());

        let rst = build_tcp_rst_v4(&pkt).unwrap();
        let info = parse_tcp_v4(&rst).unwrap();
        assert_eq!(info.src, "93.184.216.34:443".parse().unwrap());
        assert_eq!(info.dst, "10.0.0.2:50000".parse().unwrap());
        assert!(info.rst && info.ack && !info.syn);
        assert_eq!(
            &rst[24..28],
            &5000u32.to_be_bytes(),
            "seq = what the program acked"
        );
        assert_eq!(
            &rst[28..32],
            &1003u32.to_be_bytes(),
            "ack = its seq + payload"
        );
        assert_eq!(fold(sum(&rst[..20], 0)), 0, "IP checksum");
        let pseudo = sum(&rst[16..20], sum(&rst[12..16], 0)) + TCP as u32 + 20;
        assert_eq!(fold(sum(&rst[20..], pseudo)), 0, "TCP checksum");
    }

    #[test]
    fn malformed_tcp_never_panics() {
        // Valid baseline: 20-byte IP + 20-byte TCP + 3 payload.
        let mut base = vec![
            0x45, 0, 0, 43, 0, 0, 0x40, 0, 64, TCP, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34,
        ];
        base.extend_from_slice(&[
            0xc3, 0x50, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        base.extend_from_slice(b"abc");
        assert!(parse_tcp_v4(&base).is_some());
        assert_eq!(tcp_payload_len(&base), 3);

        let s: SocketAddrV4 = "1.2.3.4:5".parse().unwrap();
        let d: SocketAddrV4 = "6.7.8.9:10".parse().unwrap();
        // Every truncation and single-byte header mutation: no panic, and
        // the geometry-corrupting ones are rejected outright.
        for len in 0..base.len() {
            let pkt = &base[..len];
            let _ = parse_tcp_v4(pkt);
            let _ = tcp_payload_len(pkt);
            let _ = build_tcp_rst_v4(pkt);
            let mut owned = pkt.to_vec();
            let _ = rewrite_tcp_v4(&mut owned, s, d);
        }
        for (idx, val) in [
            (0usize, 0x44u8), // ihl < 20
            (0, 0x4f),        // ihl beyond packet
            (2, 0xff),        // total > captured
            (3, 10),          // total < headers (old slice panic)
            (3, 39),          // total cuts TCP header
            (6, 0x20),        // MF fragment
            (7, 0x01),        // fragment offset
            (32, 0x00),       // data offset 0
            (32, 0x40),       // data offset < 20
            (32, 0xf0),       // data offset beyond segment
        ] {
            let mut pkt = base.clone();
            pkt[idx] = val;
            assert!(parse_tcp_v4(&pkt).is_none(), "idx {idx} val {val:#x}");
            assert_eq!(tcp_payload_len(&pkt), 0);
            assert!(build_tcp_rst_v4(&pkt).is_none());
            let before = pkt.clone();
            assert!(rewrite_tcp_v4(&mut pkt, s, d).is_none());
            assert_eq!(pkt, before, "malformed packet must be untouched");
        }
    }

    #[test]
    fn attribute_v6_tcp_ext_headers_and_fragments() {
        // Plain IPv6 TCP: source port readable.
        let mut pkt = vec![0x60, 0, 0, 0, 0, 20, TCP, 64];
        pkt.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt.extend_from_slice(&50000u16.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 18]);
        let a = attribute_l4(&pkt).unwrap();
        assert_eq!(a.proto, PROTO_TCP);
        assert_eq!(a.src_port, Some(50000));
        assert_eq!(a.dst, "2001:db8::2".parse::<IpAddr>().unwrap());
        assert!(!a.fragmented);

        // Hop-by-hop header in front of UDP.
        let mut pkt = vec![0x60, 0, 0, 0, 0, 16, 0, 64];
        pkt.extend_from_slice(&[0u8; 32]);
        pkt.extend_from_slice(&[UDP, 0, 0, 0, 0, 0, 0, 0]); // next=UDP, len 0 => 8 bytes
        pkt.extend_from_slice(&50001u16.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 6]);
        let a = attribute_l4(&pkt).unwrap();
        assert_eq!((a.proto, a.src_port), (PROTO_UDP, Some(50001)));

        // Non-first IPv6 fragment: protocol known, no source port.
        let mut pkt = vec![0x60, 0, 0, 0, 0, 16, 44, 64];
        pkt.extend_from_slice(&[0u8; 32]);
        pkt.extend_from_slice(&[TCP, 0]);
        pkt.extend_from_slice(&(1u16 << 3 | 1).to_be_bytes()); // offset 1, M=1
        pkt.extend_from_slice(&[0, 0, 0, 7]); // identification
        pkt.extend_from_slice(&[0u8; 8]);
        let a = attribute_l4(&pkt).unwrap();
        assert_eq!(a.proto, PROTO_TCP);
        assert_eq!(a.src_port, None);
        assert!(a.fragmented);
    }

    #[test]
    fn attribute_v4_fragments() {
        let mut out = Vec::new();
        build_udp(
            "10.0.0.2:50000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
            b"x",
            &mut out,
        )
        .unwrap();
        // First fragment (MF set, offset 0) still carries the source port.
        out[6] = 0x20;
        out[7] = 0;
        let a = attribute_l4(&out).unwrap();
        assert_eq!(
            (a.proto, a.src_port, a.fragmented),
            (PROTO_UDP, Some(50000), true)
        );
        // Non-first fragment: unattributable by port.
        out[6] = 0x20;
        out[7] = 1;
        let a = attribute_l4(&out).unwrap();
        assert_eq!(a.src_port, None);
        assert!(a.fragmented);
        assert!(attribute_l4(&[]).is_none());
        assert!(attribute_l4(&[0x45, 0, 0]).is_none());
    }

    #[test]
    fn local_scope() {
        for ip in [
            "192.168.0.1",
            "10.1.2.3",
            "127.0.0.1",
            "224.0.0.251",
            "100.64.0.1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(is_local_scope(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2001:4860::8888"] {
            assert!(!is_local_scope(ip.parse().unwrap()), "{ip}");
        }
    }

    fn dns_query(qname: &str, qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00];
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        encode_dns_name(&mut out, qname);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    /// Response: www.example.com --CNAME(ttl 300)--> cdn.example.net,
    /// A ttl 60 + AAAA ttl 120 on the target, plus an EDNS OPT additional.
    fn dns_response(qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x81, 0x80];
        out.extend_from_slice(&1u16.to_be_bytes()); // qd
        out.extend_from_slice(&3u16.to_be_bytes()); // an
        out.extend_from_slice(&0u16.to_be_bytes()); // ns
        out.extend_from_slice(&1u16.to_be_bytes()); // ar
        encode_dns_name(&mut out, "www.example.com");
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        // CNAME: owner = pointer to question, target as labels.
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&5u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        let mut target = Vec::new();
        encode_dns_name(&mut target, "cdn.example.net");
        out.extend_from_slice(&(target.len() as u16).to_be_bytes());
        out.extend_from_slice(&target);
        // A + AAAA on the target name (labels again, no pointer).
        for (rtype, ttl, rdata) in [
            (DNS_TYPE_A, 60u32, vec![93, 184, 216, 34]),
            (
                DNS_TYPE_AAAA,
                120u32,
                "2606:2800:220:1:248:1893:25c8:1946"
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
            ),
        ] {
            encode_dns_name(&mut out, "cdn.example.net");
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        // EDNS OPT: root name, type 41, udp size 1232, no options.
        out.push(0);
        out.extend_from_slice(&41u16.to_be_bytes());
        out.extend_from_slice(&1232u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }

    #[test]
    fn dns_question_and_response_parse() {
        let q = parse_dns_question(&dns_query("WWW.Example.COM", DNS_TYPE_AAAA)).unwrap();
        assert_eq!(q.qname, "www.example.com");
        assert_eq!(q.qtype, DNS_TYPE_AAAA);
        // A response is not a query and vice versa.
        assert!(parse_dns_question(&dns_response(DNS_TYPE_A)).is_none());
        assert!(parse_dns_response(&dns_query("example.com", DNS_TYPE_A)).is_none());

        let r = parse_dns_response(&dns_response(DNS_TYPE_A)).unwrap();
        assert_eq!(r.qname, "www.example.com");
        assert_eq!(r.qtype, DNS_TYPE_A);
        assert_eq!(
            r.answers,
            vec![
                DnsAnswer {
                    name: "cdn.example.net".into(),
                    ip: "93.184.216.34".parse().unwrap(),
                    ttl: 60,
                },
                DnsAnswer {
                    name: "cdn.example.net".into(),
                    ip: "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
                    ttl: 120,
                },
            ]
        );
    }

    #[test]
    fn dns_strip_aaaa_and_empty_answer() {
        // A question: AAAA record dropped, A + CNAME + OPT kept, counts fixed.
        let stripped = strip_dns_aaaa(&dns_response(DNS_TYPE_A)).unwrap();
        assert_eq!(dns_counts(&stripped), Some([1, 2, 0, 1]));
        let r = parse_dns_response(&stripped).unwrap();
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].ip, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!(r.answers[0].ttl, 60);

        // AAAA question: empty NOERROR (NODATA), question preserved.
        let stripped = strip_dns_aaaa(&dns_response(DNS_TYPE_AAAA)).unwrap();
        assert_eq!(dns_counts(&stripped), Some([1, 0, 0, 0]));
        assert!(parse_dns_response(&stripped).unwrap().answers.is_empty());

        // Synthesized empty answer to a raw query.
        let empty = empty_dns_response(&dns_query("example.com", DNS_TYPE_AAAA)).unwrap();
        assert_eq!(empty[0..2], [0x12, 0x34]);
        assert_eq!(dns_counts(&empty), Some([1, 0, 0, 0]));
        let r = parse_dns_response(&empty).unwrap();
        assert_eq!((r.qname.as_str(), r.qtype), ("example.com", DNS_TYPE_AAAA));
    }

    #[test]
    fn dns_strip_client_subnet_keeps_other_options() {
        // Query + OPT carrying ECS (8) and a cookie option (10).
        let mut q = dns_query("eu.battle.net", DNS_TYPE_A);
        q[11] = 1; // arcount
        q.push(0); // root name
        q.extend_from_slice(&41u16.to_be_bytes());
        q.extend_from_slice(&1232u16.to_be_bytes());
        q.extend_from_slice(&0u32.to_be_bytes());
        let mut opts = Vec::new();
        opts.extend_from_slice(&8u16.to_be_bytes());
        opts.extend_from_slice(&7u16.to_be_bytes());
        opts.extend_from_slice(&[0, 1, 24, 0, 203, 0, 113]); // ECS 203.0.113.0/24
        opts.extend_from_slice(&10u16.to_be_bytes());
        opts.extend_from_slice(&4u16.to_be_bytes());
        opts.extend_from_slice(&[1, 2, 3, 4]);
        q.extend_from_slice(&(opts.len() as u16).to_be_bytes());
        q.extend_from_slice(&opts);

        let stripped = strip_dns_client_subnet(&q).unwrap();
        assert_eq!(dns_counts(&stripped), Some([1, 0, 0, 1]));
        assert_eq!(
            parse_dns_question(&stripped).unwrap().qname,
            "eu.battle.net"
        );
        // ECS gone, cookie kept, no second strip.
        assert!(!stripped.windows(3).any(|w| w == [203, 0, 113]));
        assert!(stripped.windows(4).any(|w| w == [1, 2, 3, 4]));
        assert!(strip_dns_client_subnet(&stripped).is_none());
        assert!(strip_dns_client_subnet(&dns_query("example.com", DNS_TYPE_A)).is_none());
    }

    #[test]
    fn dns_parser_rejects_garbage() {
        assert!(parse_dns_question(&[]).is_none());
        assert!(parse_dns_question(&[0x12, 0x34, 0x01]).is_none());
        assert!(parse_dns_response(&dns_response(DNS_TYPE_A)[..20]).is_none());
        // Compression pointer loop: question name points at itself.
        let mut pkt = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert!(parse_dns_response(&pkt).is_none());
        // Pointer past the end of the packet.
        pkt[13] = 0xff;
        assert!(parse_dns_response(&pkt).is_none());
        // Oversized label.
        let mut q = dns_query("example.com", DNS_TYPE_A);
        q[12] = 64;
        assert!(parse_dns_question(&q).is_none());
        assert!(strip_dns_aaaa(&dns_query("example.com", DNS_TYPE_A)).is_none());
    }
}
