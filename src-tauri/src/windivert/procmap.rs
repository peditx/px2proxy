//! Which process owns a local TCP or UDP port.
//!
//! Fed live by WinDivert SOCKET-layer events, with the system TCP/UDP tables as a
//! fallback: a program's first packet can reach the network layer before we have
//! processed the bind/connect event of its socket.
//!
//! Attribution keys carry the address family and local IP whenever the source
//! knows them. The system tables do; SOCKET-layer events, as exposed by
//! `wd::Address`, only carry (protocol, local port, pid), so a live event is
//! stored as a wildcard entry for its port and invalidates the exact entries
//! for that port (they may belong to the previous owner of a reused port).
//! Lookup prefers an exact (family, local IP, port) entry, then the
//! unspecified-address entry of the same family (a `0.0.0.0`/`::` socket
//! sending from a concrete interface address), then the wildcard. A snapshot
//! reconciles the wildcard: a port owned by several pids (e.g. one process
//! on IPv4, another on IPv6) has no wildcard, so an address-less lookup
//! misses and rescans instead of guessing the wrong owner.
//!
//! Snapshots purge stale owners: exact entries are replaced wholesale, and a
//! wildcard entry whose port vanished from the table is dropped unless it
//! was bound after the snapshot started (a bind that raced the table read).
//! Names are validated against the process creation time, so a reused PID
//! cannot inherit the previous process's name or parent.
//!
//! Adapted from pingless (MIT License, (c) 2026 Del-Iternenko),
//! https://github.com/Del-Iternenko/pingless — `openlag-capture/src/procmap.rs`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// Don't rescan the system tables more often than this on lookup misses.
const SNAPSHOT_MIN_INTERVAL: Duration = Duration::from_millis(100);
/// PIDs are reused by Windows; re-resolve names (and re-validate the process
/// creation time) after this long. Kept short: a stale name routes the new
/// owner's traffic by the old owner's rule.
const NAME_TTL: Duration = Duration::from_secs(8);
/// A failed name lookup is retried this soon: treating a selected program as unknown
/// sends its traffic past the tunnel.
const NAME_FAIL_TTL: Duration = Duration::from_secs(1);
/// A parent lookup that found nothing is retried after this long; a found
/// parent is kept until the child's creation time changes (PID reuse).
const PARENT_FAIL_TTL: Duration = Duration::from_secs(10);
/// Rate limit for [`ProcessMap::recheck`].
const RECHECK_MIN_INTERVAL: Duration = Duration::from_millis(20);

/// One row of a system TCP/UDP owner table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortOwner {
    /// Address family of the local socket: 4 or 6.
    pub family: u8,
    /// Local address the socket is bound to (may be unspecified).
    pub ip: IpAddr,
    pub port: u16,
    pub pid: u32,
}

/// Owner-map key. `family == 0, ip == None` is the wildcard a live
/// SOCKET-layer event produces; exact entries come from the system tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OwnerKey {
    proto: u8,
    family: u8,
    ip: Option<IpAddr>,
    port: u16,
}

impl OwnerKey {
    fn wildcard(proto: u8, port: u16) -> OwnerKey {
        OwnerKey {
            proto,
            family: 0,
            ip: None,
            port,
        }
    }
    fn exact(proto: u8, owner: &PortOwner) -> OwnerKey {
        OwnerKey {
            proto,
            family: owner.family,
            ip: Some(owner.ip),
            port: owner.port,
        }
    }
    fn is_wildcard(&self) -> bool {
        self.family == 0
    }
}

#[derive(Debug, Clone, Copy)]
struct OwnerEntry {
    pid: u32,
    /// When this entry was learned; snapshots only purge wildcard entries
    /// learned before the snapshot started.
    at: Instant,
}

#[derive(Debug, Clone)]
struct NameEntry {
    name: Option<String>,
    /// Process creation time (FILETIME ticks) when it could be read.
    /// A different value for the same pid means the pid was reused.
    creation: Option<u64>,
    at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct ParentEntry {
    parent: Option<u32>,
    /// Creation time of the child this parent was resolved for.
    child_creation: Option<u64>,
    at: Instant,
}

#[derive(Default)]
pub struct ProcessMap {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    owners: HashMap<OwnerKey, OwnerEntry>,
    names: HashMap<u32, NameEntry>,
    parents: HashMap<u32, ParentEntry>,
    last_snapshot: HashMap<u8, Instant>,
    last_recheck: HashMap<u8, Instant>,
}

impl State {
    fn lookup(&self, proto: u8, ip: Option<IpAddr>, port: u16) -> Option<u32> {
        if let Some(ip) = ip {
            let family = if ip.is_ipv4() { 4 } else { 6 };
            let exact = OwnerKey {
                proto,
                family,
                ip: Some(ip),
                port,
            };
            if let Some(e) = self.owners.get(&exact) {
                return Some(e.pid);
            }
            // A socket bound to 0.0.0.0 / :: sends from a concrete
            // interface address; its table row carries the unspecified one.
            let unspecified: IpAddr = if ip.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            };
            if ip != unspecified {
                let any_addr = OwnerKey {
                    proto,
                    family,
                    ip: Some(unspecified),
                    port,
                };
                if let Some(e) = self.owners.get(&any_addr) {
                    return Some(e.pid);
                }
            }
        }
        self.owners
            .get(&OwnerKey::wildcard(proto, port))
            .map(|e| e.pid)
    }

    /// A live bind/connect event. It knows no family/address, so it becomes
    /// the port's wildcard and drops the exact entries for the port: those
    /// may be the previous owner of a reused port, and the next snapshot
    /// (first-packet recheck) repopulates them from the system table.
    fn bind(&mut self, proto: u8, port: u16, pid: u32, at: Instant) {
        self.owners
            .retain(|k, _| !(k.proto == proto && k.port == port && !k.is_wildcard()));
        self.owners
            .insert(OwnerKey::wildcard(proto, port), OwnerEntry { pid, at });
    }

    fn close(&mut self, proto: u8, port: u16, pid: u32) {
        let wildcard = OwnerKey::wildcard(proto, port);
        if self.owners.get(&wildcard).is_some_and(|e| e.pid == pid) {
            self.owners.remove(&wildcard);
        }
        self.owners
            .retain(|k, e| !(k.proto == proto && k.port == port && e.pid == pid));
        // The pid owns nothing we track any more: forget its name and
        // parent so a reused pid starts clean instead of inheriting them.
        if !self.owners.values().any(|e| e.pid == pid) {
            self.names.remove(&pid);
            self.parents.remove(&pid);
        }
    }

    /// Reconcile the map with a system-table snapshot read starting at
    /// `started`. Exact entries for the protocol are replaced; wildcard
    /// entries are set from the table when the port has a single owner,
    /// removed when it has several (ambiguous) or none (stale) — except a
    /// wildcard bound after `started`, which raced the table read and is
    /// newer than anything in it.
    fn apply_snapshot(&mut self, proto: u8, table: &[PortOwner], started: Instant) {
        self.owners
            .retain(|k, _| !(k.proto == proto && !k.is_wildcard()));
        let mut pids_by_port: HashMap<u16, HashSet<u32>> = HashMap::new();
        for owner in table {
            self.owners.insert(
                OwnerKey::exact(proto, owner),
                OwnerEntry {
                    pid: owner.pid,
                    at: started,
                },
            );
            pids_by_port
                .entry(owner.port)
                .or_default()
                .insert(owner.pid);
        }
        let stale_wildcards: Vec<OwnerKey> = self
            .owners
            .iter()
            .filter(|(k, e)| {
                k.proto == proto
                    && k.is_wildcard()
                    && !pids_by_port.contains_key(&k.port)
                    && e.at <= started
            })
            .map(|(k, _)| *k)
            .collect();
        for k in stale_wildcards {
            self.owners.remove(&k);
        }
        for (port, pids) in pids_by_port {
            let wildcard = OwnerKey::wildcard(proto, port);
            // A bind that raced the snapshot read wins over the table.
            if self.owners.get(&wildcard).is_some_and(|e| e.at > started) {
                continue;
            }
            if pids.len() == 1 {
                let pid = *pids.iter().next().unwrap();
                self.owners
                    .insert(wildcard, OwnerEntry { pid, at: started });
            } else {
                self.owners.remove(&wildcard);
            }
        }
        self.last_snapshot.insert(proto, started);
        self.purge_names(started);
    }

    /// Drop cached names/parents for pids that own nothing and are not the
    /// parent of a live owner, once their entry is past its TTL. Bounds the
    /// caches and shrinks the PID-reuse window; fresh entries stay so
    /// inheritance lookups do not re-enumerate the process list constantly.
    fn purge_names(&mut self, now: Instant) {
        // Only a memory bound: entries revalidate by TTL/creation time on
        // use, so skip the scan while the caches are small (snapshots can
        // run at flow-start rate).
        if self.names.len() < 512 && self.parents.len() < 512 {
            return;
        }
        let live: HashSet<u32> = self.owners.values().map(|e| e.pid).collect();
        let live_parents: HashSet<u32> = self
            .parents
            .iter()
            .filter(|(child, _)| live.contains(child))
            .filter_map(|(_, e)| e.parent)
            .collect();
        self.names.retain(|pid, e| {
            live.contains(pid)
                || live_parents.contains(pid)
                || now.saturating_duration_since(e.at) < NAME_TTL
        });
        self.parents.retain(|child, e| {
            live.contains(child) || now.saturating_duration_since(e.at) < PARENT_FAIL_TTL
        });
    }
}

impl ProcessMap {
    pub fn on_bind(&self, proto: u8, port: u16, pid: u32) {
        // PID-reuse guard: if we have a cached identity for this pid and
        // the process now behind it was created at a different time, the
        // cached name/parent belong to a dead process. Checked only when
        // a name is cached, so the common bind stays a map insert.
        let cached_creation = {
            let st = self.state.lock();
            st.names.get(&pid).and_then(|e| e.creation)
        };
        if let Some(cached) = cached_creation {
            if let Some(now_creation) = process_creation(pid) {
                if now_creation != cached {
                    let mut st = self.state.lock();
                    st.names.remove(&pid);
                    st.parents.remove(&pid);
                }
            }
        }
        self.state.lock().bind(proto, port, pid, Instant::now());
    }

    pub fn on_close(&self, proto: u8, port: u16, pid: u32) {
        self.state.lock().close(proto, port, pid);
    }

    /// Seed/reconcile from a system-table snapshot (engine start).
    pub fn seed(&self, proto: u8, table: Vec<PortOwner>) {
        self.state
            .lock()
            .apply_snapshot(proto, &table, Instant::now());
    }

    /// Owner of a local socket, by protocol, local IP (when the packet
    /// shows it) and port. On a miss the system table is rescanned at most
    /// every [`SNAPSHOT_MIN_INTERVAL`]; the table is read without the lock
    /// held so the socket-event thread keeps processing binds meanwhile.
    pub fn pid_for(&self, proto: u8, ip: Option<IpAddr>, port: u16) -> Option<u32> {
        let started = Instant::now();
        {
            let mut st = self.state.lock();
            if let Some(pid) = st.lookup(proto, ip, port) {
                return Some(pid);
            }
            if st
                .last_snapshot
                .get(&proto)
                .is_some_and(|t| started.saturating_duration_since(*t) < SNAPSHOT_MIN_INTERVAL)
            {
                return None;
            }
            // Reserve the scan slot before dropping the lock so concurrent
            // misses do not all rescan.
            st.last_snapshot.insert(proto, started);
        }
        let table = port_table(proto);
        let mut st = self.state.lock();
        st.apply_snapshot(proto, &table, started);
        st.lookup(proto, ip, port)
    }

    /// Address-less owner lookup (fragments and other packets whose local
    /// address is not readable). Prefer [`ProcessMap::pid_for`] with the
    /// packet's source IP whenever it is known.
    pub fn pid_for_port(&self, proto: u8, port: u16) -> Option<u32> {
        self.pid_for(proto, None, port)
    }

    /// Owner according to the system table, read now. The live map can be
    /// wrong: a socket event missed or processed after the packet leaves
    /// the previous owner of a reused port in place, and the program's
    /// connection then went direct. Callers recheck at flow start (TCP
    /// SYN, first UDP datagram of a socket), not per packet. Returns None
    /// when rate-limited or the socket is not in the table; a rate-limited
    /// None must not be read as "no owner" — keep the cached owner then.
    pub fn recheck(&self, proto: u8, ip: Option<IpAddr>, port: u16) -> Option<u32> {
        let started = Instant::now();
        {
            let mut st = self.state.lock();
            if st
                .last_recheck
                .get(&proto)
                .is_some_and(|t| started.saturating_duration_since(*t) < RECHECK_MIN_INTERVAL)
            {
                return None;
            }
            st.last_recheck.insert(proto, started);
        }
        let table = port_table(proto);
        let mut st = self.state.lock();
        st.apply_snapshot(proto, &table, started);
        st.lookup(proto, ip, port)
    }

    /// Lower-case executable file name, e.g. `cs2.exe`.
    pub fn name(&self, pid: u32) -> Option<String> {
        let now = Instant::now();
        {
            let st = self.state.lock();
            if let Some(e) = st.names.get(&pid) {
                let ttl = if e.name.is_some() {
                    NAME_TTL
                } else {
                    NAME_FAIL_TTL
                };
                if now.saturating_duration_since(e.at) < ttl {
                    return e.name.clone();
                }
            }
        }
        // Resolve outside the lock: OpenProcess and (rarely) a process-list
        // snapshot must not stall the socket-event thread.
        let (mut name, creation) = match process_identity(pid) {
            Some((name, creation)) => (name, Some(creation)),
            None => (None, process_creation(pid)),
        };
        let mut st = self.state.lock();
        // PID reuse: the cached identity belongs to a previous process.
        if let (Some(old), Some(new)) = (st.names.get(&pid).and_then(|e| e.creation), creation) {
            if old != new {
                st.parents.remove(&pid);
            }
        }
        // Parent resolution needs a process-list snapshot; do it only when
        // we have no parent for this exact process incarnation, or a
        // previous failure is old enough to retry.
        let parent_known = st.parents.get(&pid).is_some_and(|e| {
            e.child_creation == creation
                && (e.parent.is_some() || now.saturating_duration_since(e.at) < PARENT_FAIL_TTL)
        });
        if name.is_none() || !parent_known {
            drop(st);
            let (snap_name, snap_parent) = snapshot_name_and_parent(pid);
            name = name.or(snap_name);
            st = self.state.lock();
            if !parent_known {
                st.parents.insert(
                    pid,
                    ParentEntry {
                        parent: snap_parent,
                        child_creation: creation,
                        at: now,
                    },
                );
            }
        }
        st.names.insert(
            pid,
            NameEntry {
                name: name.clone(),
                creation,
                at: now,
            },
        );
        name
    }

    /// Parent process ID, for process-tree tracking. Populated by
    /// [`ProcessMap::name`]; call that first for the child.
    pub fn parent(&self, pid: u32) -> Option<u32> {
        let st = self.state.lock();
        st.parents.get(&pid).and_then(|e| e.parent)
    }
}

/// All owner rows for TCP or UDP sockets, IPv4 and IPv6, with the local
/// address each socket is bound to.
pub fn port_table(proto: u8) -> Vec<PortOwner> {
    // Row layouts (bytes):
    // MIB_TCPROW_OWNER_PID    state,laddr,lport,raddr,rport,pid = 24
    // MIB_TCP6ROW_OWNER_PID   laddr[16],scope,lport,raddr[16],scope,rport,state,pid = 56
    // MIB_UDPROW_OWNER_PID    addr,port,pid = 12
    // MIB_UDP6ROW_OWNER_PID   addr[16],scope,port,pid = 28
    struct Layout {
        family: u16,
        row: usize,
        addr_off: usize,
        port_off: usize,
        pid_off: usize,
    }
    let layouts = if proto == TCP {
        [
            Layout {
                family: AF_INET,
                row: 24,
                addr_off: 4,
                port_off: 8,
                pid_off: 20,
            },
            Layout {
                family: AF_INET6,
                row: 56,
                addr_off: 0,
                port_off: 20,
                pid_off: 52,
            },
        ]
    } else {
        [
            Layout {
                family: AF_INET,
                row: 12,
                addr_off: 0,
                port_off: 4,
                pid_off: 8,
            },
            Layout {
                family: AF_INET6,
                row: 28,
                addr_off: 0,
                port_off: 20,
                pid_off: 24,
            },
        ]
    };
    let mut out = Vec::new();
    for layout in layouts {
        let Some(buf) = raw_table(proto, layout.family as u32) else {
            continue;
        };
        if buf.len() < 4 {
            continue;
        }
        let n = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        for i in 0..n {
            let base = 4 + i * layout.row;
            if base + layout.row > buf.len() {
                break;
            }
            let port_raw = u32::from_ne_bytes(
                buf[base + layout.port_off..base + layout.port_off + 4]
                    .try_into()
                    .unwrap(),
            );
            let pid = u32::from_ne_bytes(
                buf[base + layout.pid_off..base + layout.pid_off + 4]
                    .try_into()
                    .unwrap(),
            );
            // TIME_WAIT rows have no owner (pid 0); as owners they would hide the
            // program that reuses the port.
            if pid == 0 {
                continue;
            }
            let ip: IpAddr = if layout.family == AF_INET {
                Ipv4Addr::new(
                    buf[base + layout.addr_off],
                    buf[base + layout.addr_off + 1],
                    buf[base + layout.addr_off + 2],
                    buf[base + layout.addr_off + 3],
                )
                .into()
            } else {
                Ipv6Addr::from(
                    <[u8; 16]>::try_from(&buf[base + layout.addr_off..base + layout.addr_off + 16])
                        .unwrap(),
                )
                .into()
            };
            out.push(PortOwner {
                family: if layout.family == AF_INET { 4 } else { 6 },
                ip,
                // The port is stored in network byte order in the low 16 bits.
                port: (port_raw as u16).swap_bytes(),
                pid,
            });
        }
    }
    out
}

fn raw_table(proto: u8, family: u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast()
        };
        // SAFETY: size describes buf's capacity; null is allowed to query the size.
        let rc = unsafe {
            if proto == TCP {
                GetExtendedTcpTable(ptr, &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(ptr, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if rc == NO_ERROR {
            buf.truncate(size as usize);
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        // The table can grow between calls; leave some slack.
        buf = vec![0u8; size as usize + 4096];
        size = buf.len() as u32;
    }
    None
}

/// (lower-case exe name, creation time) from one process handle, so the
/// name is always paired with the incarnation it was read from.
fn process_identity(pid: u32) -> Option<(Option<String>, u64)> {
    if pid == 0 || pid == 4 {
        return None; // idle and System
    }
    // SAFETY: plain Win32 calls; the handle is closed below.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let creation = creation_time(h);
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        let name = if ok == 0 {
            None
        } else {
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            Some(
                path.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&path)
                    .to_lowercase(),
            )
        };
        creation.map(|c| (name, c))
    }
}

fn process_creation(pid: u32) -> Option<u64> {
    if pid == 0 || pid == 4 {
        return None;
    }
    // SAFETY: plain Win32 calls; the handle is closed below.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let creation = creation_time(h);
        CloseHandle(h);
        creation
    }
}

/// SAFETY: `h` must be a live process handle with query access.
unsafe fn creation_time(h: windows_sys::Win32::Foundation::HANDLE) -> Option<u64> {
    let mut creation: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };
    // SAFETY: all four out-params point at live FILETIMEs.
    let ok = unsafe { GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
}

/// Name and parent PID from the process list, for processes OpenProcess
/// refuses and for parent resolution.
fn snapshot_name_and_parent(pid: u32) -> (Option<String>, Option<u32>) {
    if pid == 0 || pid == 4 {
        return (None, None);
    }
    // SAFETY: standard ToolHelp iteration; the snapshot handle is closed below.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap as isize == -1 {
            return (None, None);
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found_name = None;
        let mut found_parent = None;
        let mut ok = Process32FirstW(snap, &mut e) != 0;
        while ok {
            if e.th32ProcessID == pid {
                let len = e
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(e.szExeFile.len());
                found_name = Some(String::from_utf16_lossy(&e.szExeFile[..len]).to_lowercase());
                let parent = e.th32ParentProcessID;
                if parent > 0 {
                    found_parent = Some(parent);
                }
                break;
            }
            ok = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
        (found_name, found_parent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(family: u8, ip: &str, port: u16, pid: u32) -> PortOwner {
        PortOwner {
            family,
            ip: ip.parse().unwrap(),
            port,
            pid,
        }
    }

    #[test]
    fn exact_family_and_ip_beat_wildcard() {
        let mut st = State::default();
        let t0 = Instant::now();
        // Same port, different processes on IPv4 and IPv6.
        st.apply_snapshot(
            UDP,
            &[
                owner(4, "10.0.0.2", 5000, 111),
                owner(6, "2001:db8::2", 5000, 222),
            ],
            t0,
        );
        assert_eq!(
            st.lookup(UDP, Some("10.0.0.2".parse().unwrap()), 5000),
            Some(111)
        );
        assert_eq!(
            st.lookup(UDP, Some("2001:db8::2".parse().unwrap()), 5000),
            Some(222)
        );
        // Ambiguous port: no wildcard guess for an address-less lookup.
        assert_eq!(st.lookup(UDP, None, 5000), None);
        // A concrete address that is not the bound one does not match exact.
        assert_eq!(
            st.lookup(UDP, Some("10.0.0.9".parse().unwrap()), 5000),
            None
        );
    }

    #[test]
    fn unspecified_bind_matches_concrete_source() {
        let mut st = State::default();
        st.apply_snapshot(UDP, &[owner(4, "0.0.0.0", 5000, 111)], Instant::now());
        assert_eq!(
            st.lookup(UDP, Some("10.0.0.2".parse().unwrap()), 5000),
            Some(111)
        );
        assert_eq!(st.lookup(UDP, None, 5000), Some(111));
    }

    #[test]
    fn snapshot_purges_stale_but_keeps_raced_bind() {
        let mut st = State::default();
        let t0 = Instant::now();
        st.apply_snapshot(TCP, &[owner(4, "10.0.0.2", 5000, 111)], t0);
        assert_eq!(st.lookup(TCP, None, 5000), Some(111));
        // Port gone from the next table: wildcard and exact are purged.
        let t1 = t0 + Duration::from_secs(1);
        st.apply_snapshot(TCP, &[], t1);
        assert_eq!(st.lookup(TCP, None, 5000), None);
        assert_eq!(
            st.lookup(TCP, Some("10.0.0.2".parse().unwrap()), 5000),
            None
        );
        // A bind that lands while a snapshot is being read is newer than
        // the table and must survive its (empty) reconciliation.
        let started = t1 + Duration::from_secs(1);
        st.bind(TCP, 6000, 333, started + Duration::from_millis(5));
        st.apply_snapshot(TCP, &[], started);
        assert_eq!(st.lookup(TCP, None, 6000), Some(333));
    }

    #[test]
    fn live_bind_invalidates_exact_and_close_is_pid_scoped() {
        let mut st = State::default();
        let t0 = Instant::now();
        st.apply_snapshot(UDP, &[owner(4, "10.0.0.2", 5000, 111)], t0);
        // Port reused by another process; the live event knows no address.
        st.bind(UDP, 5000, 222, t0 + Duration::from_millis(1));
        assert_eq!(
            st.lookup(UDP, Some("10.0.0.2".parse().unwrap()), 5000),
            Some(222)
        );
        // The old owner's late close must not evict the new owner.
        st.close(UDP, 5000, 111);
        assert_eq!(st.lookup(UDP, None, 5000), Some(222));
        // The new owner's close forgets its cached identity too.
        st.names.insert(
            222,
            NameEntry {
                name: Some("game.exe".into()),
                creation: Some(42),
                at: t0,
            },
        );
        st.close(UDP, 5000, 222);
        assert_eq!(st.lookup(UDP, None, 5000), None);
        assert!(!st.names.contains_key(&222));
    }
}
