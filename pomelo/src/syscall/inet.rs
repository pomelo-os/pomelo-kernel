// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Socket system calls for AF_INET sockets (the parts that differ from AF_UNIX).

use super::*;
use crate::net::inet::{Endpoint, InetSocket, SOCK_DGRAM, SOCK_STREAM};

pub const AF_INET: u64 = 2;
pub const AF_INET6: u64 = 10;
const AF_UNSPEC: u16 = 0;
const SOL_SOCKET: u64 = 1;
const IPPROTO_TCP: u64 = 6;
const IPPROTO_UDP: u64 = 17;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const MSG_PEEK: u64 = 0x2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_WAITALL: u64 = 0x100;
const MSG_NOSIGNAL: u64 = 0x4000;
const SOCKADDR_IN: usize = 16;
const IPPROTO_IPV6: u64 = 41;
const IPPROTO_ICMPV6: u64 = 58;

fn nonblocking(f: &File, flags: u64) -> bool {
    f.flags() & O_NONBLOCK != 0 || flags & MSG_DONTWAIT != 0
}

use smoltcp::wire::{IpAddress, Ipv4Address, Ipv6Address};

const SOCKADDR_IN6: usize = 28;
const IP_LEVEL: u64 = 0;
const IP_TTL: u64 = 2;
const IPV6_V6ONLY: u64 = 26;
const IPV6_UNICAST_HOPS: u64 = 16;

fn v4_mapped(a: &[u8; 16]) -> Option<[u8; 4]> {
    if a[..10] == [0; 10] && a[10] == 0xff && a[11] == 0xff { Some([a[12], a[13], a[14], a[15]]) } else { None }
}

/// Read a `sockaddr_in` (AF_INET socket) or `sockaddr_in6` (AF_INET6 socket; v4-mapped addresses become IPv4 endpoints).
/// `None` for AF_UNSPEC (used to dissolve a UDP association).
pub fn read_in(p: &Process, s: &InetSocket, addr: u64, len: u64) -> Result<Option<Endpoint>, Errno> {
    if len < 2 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; SOCKADDR_IN6];
    let n = (len as usize).min(SOCKADDR_IN6);
    uread(p, addr, &mut raw[..n])?;
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family == AF_UNSPEC {
        return Ok(None);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    if s.domain == 6 {
        if (len as usize) < 24 {
            return Err(EINVAL); // SIN6_LEN_RFC2133
        }
        if family as u64 != AF_INET6 {
            return Err(EAFNOSUPPORT);
        }
        let a: [u8; 16] = raw[8..24].try_into().unwrap();
        return match v4_mapped(&a) {
            Some(_) if s.v6only() => Err(ENETUNREACH),
            Some(v4) => Ok(Some((IpAddress::Ipv4(Ipv4Address(v4)), port))),
            None => Ok(Some((IpAddress::Ipv6(Ipv6Address(a)), port))),
        };
    }
    if family as u64 != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    if (len as usize) < SOCKADDR_IN {
        return Err(EINVAL);
    }
    Ok(Some((IpAddress::Ipv4(Ipv4Address([raw[4], raw[5], raw[6], raw[7]])), port)))
}

/// The sockaddr bytes for `e` as an AF_INET or AF_INET6 socket reports it (IPv4 as ::ffff:a.b.c.d on AF_INET6).
fn sockaddr_bytes(s: &InetSocket, e: Endpoint) -> ([u8; SOCKADDR_IN6], usize) {
    let mut out = [0u8; SOCKADDR_IN6];
    if s.domain == 6 {
        out[..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
        out[2..4].copy_from_slice(&e.1.to_be_bytes());
        match e.0 {
            IpAddress::Ipv6(a) => {
                out[8..24].copy_from_slice(&a.0);
                // sin6_scope_id of a link-local address: the one interface the stack drives
                if crate::net::v6::is_link_local(&a.0) {
                    let idx = crate::net::config().map_or(1, |c| crate::net::ifaces::index_of(&c.name));
                    out[24..28].copy_from_slice(&idx.to_le_bytes());
                }
            }
            IpAddress::Ipv4(a) => {
                out[18] = 0xff;
                out[19] = 0xff;
                out[20..24].copy_from_slice(&a.0);
            }
        }
        (out, SOCKADDR_IN6)
    } else {
        out[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        out[2..4].copy_from_slice(&e.1.to_be_bytes());
        if let IpAddress::Ipv4(a) = e.0 {
            out[4..8].copy_from_slice(&a.0);
        }
        (out, SOCKADDR_IN)
    }
}

/// Write a sockaddr to (`addr`, `*len_ptr`), truncating to the caller's buffer.
pub fn write_in(p: &Process, s: &InetSocket, addr: u64, len_ptr: u64, e: Endpoint) -> Result<(), Errno> {
    if addr == 0 || len_ptr == 0 {
        return Ok(());
    }
    let mut raw = [0u8; 4];
    uread(p, len_ptr, &mut raw)?;
    let space = u32::from_le_bytes(raw) as usize;
    let (out, size) = sockaddr_bytes(s, e);
    uwrite(p, addr, &out[..size.min(space)])?;
    uwrite(p, len_ptr, &(size as u32).to_le_bytes())
}

pub fn sys_socket(p: &Process, family: u64, type_flags: u64, protocol: u64) -> SysResult {
    let domain: u8 = if family == AF_INET6 { 6 } else { 4 };
    const IPPROTO_ICMP: u64 = 1;
    const SOCK_RAW: u32 = 3;
    let base = (type_flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) as u32;
    if protocol == (if domain == 6 { IPPROTO_ICMPV6 } else { IPPROTO_ICMP }) && (base == SOCK_RAW || base == SOCK_DGRAM) {
        let sock = InetSocket::new_icmp(domain, base == SOCK_RAW)?;
        let flags = if type_flags & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 };
        return p.files.lock().install(File::object(sock, flags), type_flags & SOCK_CLOEXEC != 0, 0);
    }
    let kind = match base {
        SOCK_STREAM if protocol == 0 || protocol == IPPROTO_TCP => SOCK_STREAM,
        SOCK_DGRAM if protocol == 0 || protocol == IPPROTO_UDP => SOCK_DGRAM,
        SOCK_STREAM | SOCK_DGRAM => return Err(EPROTONOSUPPORT),
        _ => return Err(ESOCKTNOSUPPORT),
    };
    let sock = InetSocket::new(domain, kind)?;
    let flags = if type_flags & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 };
    p.files.lock().install(File::object(sock, flags), type_flags & SOCK_CLOEXEC != 0, 0)
}

pub fn sys_bind(p: &Process, s: &InetSocket, addr: u64, len: u64) -> SysResult {
    let e = read_in(p, s, addr, len)?.ok_or(EAFNOSUPPORT)?;
    // Ports below 1024 are for root (CAP_NET_BIND_SERVICE; net.ipv4.ip_unprivileged_port_start = 1024).  ICMP "ports" are ids.
    if e.1 != 0 && e.1 < 1024 && p.cred.lock().euid != 0 {
        return Err(EACCES);
    }
    s.bind(e).map(|_| 0)
}

pub fn sys_connect(p: &Process, f: &File, s: &InetSocket, addr: u64, len: u64) -> SysResult {
    match read_in(p, s, addr, len)? {
        Some(e) => s.connect(e, f.flags() & O_NONBLOCK != 0).map(|_| 0),
        None => Err(EAFNOSUPPORT),
    }
}

pub fn sys_accept(p: &Process, f: &File, s: &InetSocket, addr: u64, len_ptr: u64, flags: u64) -> SysResult {
    let conn = s.accept(f.flags() & O_NONBLOCK != 0)?;
    let peer = conn.peer_endpoint().unwrap_or((conn.any_addr_pub(), 0));
    let nonblock = if flags & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 };
    let fd = p.files.lock().install(File::object(conn.clone(), nonblock), flags & SOCK_CLOEXEC != 0, 0)?;
    if let Err(e) = write_in(p, &conn, addr, len_ptr, peer) {
        let closed = p.files.lock().close(fd);
        drop(closed);
        return Err(e);
    }
    Ok(fd)
}

pub fn sys_getsockname(p: &Process, s: &InetSocket, addr: u64, len_ptr: u64, peer: bool) -> SysResult {
    let e = if peer { s.peer_endpoint()? } else { s.local_endpoint() };
    write_in(p, s, addr, len_ptr, e).map(|_| 0)
}

pub fn sys_setsockopt(p: &Process, s: &InetSocket, level: u64, name: u64, value: u64, len: u64) -> SysResult {
    const SO_REUSEADDR: u64 = 2;
    const SO_KEEPALIVE: u64 = 9;
    const SO_SNDBUF: u64 = 7;
    const SO_RCVBUF: u64 = 8;
    const SO_RCVTIMEO: u64 = 20;
    const SO_SNDTIMEO: u64 = 21;
    const TCP_NODELAY: u64 = 1;
    let mut raw = [0u8; 16];
    let n = (len as usize).min(16);
    if n > 0 {
        uread(p, value, &mut raw[..n])?;
    }
    let flag = u32::from_le_bytes(raw[..4].try_into().unwrap()) != 0;
    match (level, name) {
        (SOL_SOCKET, SO_REUSEADDR) => s.set_reuse(flag),
        (SOL_SOCKET, SO_KEEPALIVE) => s.set_keepalive(flag),
        (SOL_SOCKET, SO_SNDBUF) => s.set_buffer_sizes(None, Some(u32::from_le_bytes(raw[..4].try_into().unwrap()))),
        (SOL_SOCKET, SO_RCVBUF) => s.set_buffer_sizes(Some(u32::from_le_bytes(raw[..4].try_into().unwrap())), None),
        (SOL_SOCKET, SO_RCVTIMEO | SO_SNDTIMEO) => {
            // struct timeval { tv_sec, tv_usec }
            if n < 16 {
                return Err(EINVAL);
            }
            let sec = u64::from_le_bytes(raw[..8].try_into().unwrap());
            let usec = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let ms = sec.saturating_mul(1000).saturating_add(usec / 1000);
            if name == SO_RCVTIMEO { s.set_timeouts(Some(ms), None) } else { s.set_timeouts(None, Some(ms)) }
        }
        (IPPROTO_TCP, TCP_NODELAY) => s.set_nodelay(flag),
        (IPPROTO_IPV6, IPV6_V6ONLY) if s.domain == 6 => s.set_v6only(flag)?,
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS) if s.domain == 6 => {
            let v = i32::from_le_bytes(raw[..4].try_into().unwrap());
            if n < 4 || !(-1..=255).contains(&v) {
                return Err(EINVAL);
            }
            s.set_hops(if v < 0 { 0 } else { v as u8 });
        }
        (IP_LEVEL, IP_TTL) => {
            let v = i32::from_le_bytes(raw[..4].try_into().unwrap());
            if n >= 4 && (1..=255).contains(&v) && s.domain == 4 {
                s.set_hops(v as u8);
            }
        }
        // IPv6 options accepted without effect: IPV6_CHECKSUM, IPV6_RECVPKTINFO (no ancillary data is delivered), IPV6_RECVHOPLIMIT, IPV6_RECVTCLASS, IPV6_TCLASS,
        // IPV6_RECVERR, IPV6_MTU_DISCOVER, IPV6_DONTFRAG, IPV6_MULTICAST_{IF,HOPS,LOOP}, IPV6_JOIN/LEAVE_GROUP, ICMP6_FILTER.
        (IPPROTO_IPV6, 7 | 17 | 18 | 19 | 20 | 21 | 23 | 25 | 49 | 51 | 62 | 66 | 67) if s.domain == 6 => {}
        (IPPROTO_ICMPV6, 1) if s.domain == 6 => {}
        // Accepted without effect: SO_LINGER, SO_REUSEPORT, SO_BROADCAST, SO_PRIORITY, IP_TOS, IP_TTL, IP_PKTINFO, IP_RECVERR (no error queue is kept), IP_RECVTOS, TCP_KEEP*, TCP_QUICKACK, TCP_CORK, IP_MULTICAST_*.
        (SOL_SOCKET, 13 | 15 | 6 | 12 | 31 | 33 | 32) | (0, 1 | 3 | 4 | 8 | 10 | 11 | 12 | 33 | 34 | 35) | (IPPROTO_TCP, 3 | 4 | 5 | 6 | 9 | 12 | 13 | 18 | 23 | 24) => {}
        _ => return Err(ENOPROTOOPT),
    }
    Ok(0)
}

pub fn sys_getsockopt(p: &Process, s: &InetSocket, level: u64, name: u64, value: u64, len_ptr: u64) -> SysResult {
    const SO_REUSEADDR: u64 = 2;
    const SO_TYPE: u64 = 3;
    const SO_ERROR: u64 = 4;
    const SO_SNDBUF: u64 = 7;
    const SO_RCVBUF: u64 = 8;
    const SO_KEEPALIVE: u64 = 9;
    const SO_ACCEPTCONN: u64 = 30;
    const SO_PROTOCOL: u64 = 38;
    const SO_DOMAIN: u64 = 39;
    const SO_RCVTIMEO: u64 = 20;
    const SO_SNDTIMEO: u64 = 21;
    const TCP_NODELAY: u64 = 1;
    let mut out = [0u8; 16];
    let used = match (level, name) {
        (SOL_SOCKET, SO_RCVTIMEO | SO_SNDTIMEO) => {
            let (r, w) = s.timeouts_ms();
            let ms = if name == SO_RCVTIMEO { r } else { w };
            out[..8].copy_from_slice(&(ms / 1000).to_le_bytes());
            out[8..].copy_from_slice(&((ms % 1000) * 1000).to_le_bytes());
            16
        }
        (IPPROTO_IPV6, IPV6_V6ONLY | IPV6_UNICAST_HOPS) if s.domain == 6 => {
            let v: u32 = if name == IPV6_V6ONLY { s.v6only() as u32 } else if s.hops() == 0 { 64 } else { s.hops() as u32 };
            out[..4].copy_from_slice(&v.to_le_bytes());
            4
        }
        (IPPROTO_IPV6, 7 | 49 | 51 | 66 | 67 | 62 | 23 | 25) if s.domain == 6 => 4, // all zero
        (SOL_SOCKET, _) | (IPPROTO_TCP, TCP_NODELAY) => {
            let v: u32 = match (level, name) {
                (SOL_SOCKET, SO_TYPE) => s.kind,
                (SOL_SOCKET, SO_ERROR) => s.take_error().map_or(0, |e| e.0 as u32),
                (SOL_SOCKET, SO_SNDBUF) => s.buffer_sizes().1,
                (SOL_SOCKET, SO_RCVBUF) => s.buffer_sizes().0,
                (SOL_SOCKET, SO_REUSEADDR) => s.reuse() as u32,
                (SOL_SOCKET, SO_KEEPALIVE) => s.keepalive() as u32,
                (SOL_SOCKET, SO_ACCEPTCONN) => s.is_listening() as u32,
                (SOL_SOCKET, SO_PROTOCOL) => if s.is_icmp() { if s.domain == 6 { IPPROTO_ICMPV6 as u32 } else { 1 } } else if s.kind == SOCK_STREAM { IPPROTO_TCP as u32 } else { IPPROTO_UDP as u32 },
                (SOL_SOCKET, SO_DOMAIN) => if s.domain == 6 { AF_INET6 as u32 } else { AF_INET as u32 },
                (IPPROTO_TCP, TCP_NODELAY) => s.nodelay() as u32,
                _ => return Err(ENOPROTOOPT),
            };
            out[..4].copy_from_slice(&v.to_le_bytes());
            4
        }
        _ => return Err(ENOPROTOOPT),
    };
    let mut raw = [0u8; 4];
    uread(p, len_ptr, &mut raw)?;
    let n = (u32::from_le_bytes(raw) as usize).min(used);
    uwrite(p, value, &out[..n])?;
    uwrite(p, len_ptr, &(n as u32).to_le_bytes()).map(|_| 0)
}

pub fn sys_sendto(p: &Arc<Process>, f: &File, s: &InetSocket, buf: u64, len: u64, flags: u64, addr: u64, addr_len: u64) -> SysResult {
    let to = if addr != 0 { read_in(p, s, addr, addr_len)? } else { None };
    let mut data = kernel_buffer((len as usize).min(MAX_IO))?;
    uread(p, buf, &mut data)?;
    send(p, f, s, &data, to, flags)
}

fn send(p: &Arc<Process>, f: &File, s: &InetSocket, data: &[u8], to: Option<Endpoint>, flags: u64) -> SysResult {
    let r = s.send(data, to, nonblocking(f, flags), flags & MSG_NOSIGNAL != 0);
    if r == Err(EPIPE) && flags & MSG_NOSIGNAL == 0 {
        signal::send(p, signal::SIGPIPE);
    }
    r.map(|n| n as u64)
}

pub fn sys_recvfrom(p: &Process, f: &File, s: &InetSocket, buf: u64, len: u64, flags: u64, addr: u64, len_ptr: u64) -> SysResult {
    let mut data = kernel_buffer((len as usize).min(MAX_IO))?;
    let mut total = 0usize;
    let mut from = None;
    let mut full = 0usize;
    loop {
        let (n, f_, fl) = s.recv(&mut data[total..], flags & MSG_PEEK != 0, nonblocking(f, flags) && total == 0)?;
        total += n;
        from = f_.or(from);
        full = fl;
        let more = flags & MSG_WAITALL != 0 && flags & MSG_PEEK == 0 && s.kind == SOCK_STREAM;
        if !more || n == 0 || total == data.len() {
            break;
        }
    }
    uwrite(p, buf, &data[..total])?;
    if let Some(e) = from {
        write_in(p, s, addr, len_ptr, e)?;
    }
    Ok(if flags & MSG_TRUNC != 0 && s.kind == SOCK_DGRAM { full } else { total } as u64)
}

const MSGHDR_SIZE: usize = 56;

fn read_hdr(p: &Process, msg: u64) -> Result<(u64, u32, Vec<(u64, usize)>), Errno> {
    let mut raw = [0u8; MSGHDR_SIZE];
    uread(p, msg, &mut raw)?;
    let name = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let name_len = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let iov = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let iov_len = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    if iov_len > 1024 {
        return Err(EMSGSIZE);
    }
    let mut iovecs = Vec::new();
    for i in 0..iov_len {
        let mut r = [0u8; 16];
        uread(p, iov.checked_add(i * 16).ok_or(EFAULT)?, &mut r)?;
        iovecs.push((u64::from_le_bytes(r[..8].try_into().unwrap()), usize::try_from(u64::from_le_bytes(r[8..].try_into().unwrap())).map_err(|_| EINVAL)?));
    }
    Ok((name, name_len, iovecs))
}

pub fn sys_sendmsg(p: &Arc<Process>, f: &File, s: &InetSocket, msg: u64, flags: u64) -> SysResult {
    let (name, name_len, iovecs) = read_hdr(p, msg)?;
    let to = if name != 0 { read_in(p, s, name, name_len as u64)? } else { None };
    let total: usize = iovecs.iter().try_fold(0usize, |acc, (_, len)| acc.checked_add(*len)).ok_or(EINVAL)?;
    let mut data = kernel_buffer(total.min(MAX_IO))?;
    let mut filled = 0;
    for (base, len) in iovecs {
        let n = len.min(data.len() - filled);
        uread(p, base, &mut data[filled..filled + n])?;
        filled += n;
    }
    send(p, f, s, &data, to, flags)
}

pub fn sys_recvmsg(p: &Process, f: &File, s: &InetSocket, msg: u64, flags: u64) -> SysResult {
    let (name, name_len, iovecs) = read_hdr(p, msg)?;
    let capacity: usize = iovecs.iter().try_fold(0usize, |acc, (_, len)| acc.checked_add(*len)).ok_or(EINVAL)?;
    let mut data = kernel_buffer(capacity.min(MAX_IO))?;
    let (got, from, full) = s.recv(&mut data, flags & MSG_PEEK != 0, nonblocking(f, flags))?;
    let mut copied = 0;
    for (base, len) in iovecs {
        let n = len.min(got - copied);
        if n == 0 {
            break;
        }
        uwrite(p, base, &data[copied..copied + n])?;
        copied += n;
    }
    if name != 0 {
        if let Some(e) = from {
            let (out, size) = sockaddr_bytes(s, e);
            uwrite(p, name, &out[..size.min(name_len as usize)])?;
            uwrite(p, msg + 8, &(size as u32).to_le_bytes())?;
        } else {
            uwrite(p, msg + 8, &0u32.to_le_bytes())?;
        }
    }
    let trunc = s.kind == SOCK_DGRAM && full > got;
    uwrite(p, msg + 40, &0u64.to_le_bytes())?; // no ancillary data
    uwrite(p, msg + 48, &(if trunc { MSG_TRUNC as u32 } else { 0 }).to_le_bytes())?;
    Ok(if flags & MSG_TRUNC != 0 && s.kind == SOCK_DGRAM { full } else { copied } as u64)
}

// ---------------------------------------------------------------------------
// Interface ioctls (SIOCGIF*, SIOCSIF*, SIOCADDRT): what ifconfig and route use.
// ---------------------------------------------------------------------------

const IFREQ: usize = 40;

fn sockaddr_in_bytes(a: [u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    out[4..8].copy_from_slice(&a);
    out
}

/// (name, index, MAC, address, prefix, flags, MTU, link) of an interface.
struct IfInfo {
    name: String,
    index: i32,
    mac: [u8; 6],
    addr: Option<[u8; 4]>,
    prefix: u8,
    flags: u16,
    mtu: i32,
    loopback: bool,
}

fn interfaces() -> Vec<IfInfo> {
    crate::net::ifaces::list()
        .into_iter()
        .map(|i| IfInfo {
            name: i.name,
            index: i.index as i32,
            mac: i.mac,
            addr: i.addr.map(|a| a.0),
            prefix: i.addr.map(|a| a.1).unwrap_or(0),
            flags: (i.flags & 0xffff) as u16,
            mtu: if i.loopback { 1500 } else { i.mtu as i32 },
            loopback: i.loopback,
        })
        .collect()
}

fn mask_of(prefix: u8) -> [u8; 4] {
    (if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix as u32) }).to_be_bytes()
}

pub fn ifioctl(p: &Process, request: u64, arg: u64) -> SysResult {
    const SIOCADDRT: u64 = 0x890b;
    const SIOCDELRT: u64 = 0x890c;
    const SIOCGIFCONF: u64 = 0x8912;
    const SIOCSIFFLAGS: u64 = 0x8914;
    const SIOCSIFADDR: u64 = 0x8916;
    const SIOCSIFNETMASK: u64 = 0x891c;
    let root = task::fs_cred().is_none_or(|c| c.euid == 0);
    match request {
        SIOCGIFCONF => {
            let mut raw = [0u8; 16];
            uread(p, arg, &mut raw)?;
            let len = i32::from_le_bytes(raw[..4].try_into().unwrap()).max(0) as usize;
            let buf = u64::from_le_bytes(raw[8..].try_into().unwrap());
            let list: Vec<IfInfo> = interfaces().into_iter().filter(|i| i.addr.is_some()).collect();
            if buf == 0 {
                return uwrite(p, arg, &((list.len() * IFREQ) as i32).to_le_bytes()).map(|_| 0);
            }
            let mut written = 0;
            for i in list.iter().take(len / IFREQ) {
                let mut e = [0u8; IFREQ];
                e[..i.name.len().min(15)].copy_from_slice(&i.name.as_bytes()[..i.name.len().min(15)]);
                e[16..32].copy_from_slice(&sockaddr_in_bytes(i.addr.unwrap_or([0; 4])));
                uwrite(p, buf + written as u64, &e)?;
                written += IFREQ;
            }
            return uwrite(p, arg, &(written as i32).to_le_bytes()).map(|_| 0);
        }
        SIOCADDRT | SIOCDELRT => {
            if !root {
                return Err(EPERM);
            }
            // struct rtentry: rt_dst @8, rt_gateway @24, rt_genmask @40 (all sockaddr_in).
            let mut raw = [0u8; 64];
            uread(p, arg, &mut raw)?;
            let dst: [u8; 4] = raw[12..16].try_into().unwrap();
            let gw: [u8; 4] = raw[28..32].try_into().unwrap();
            if dst != [0; 4] {
                return Err(EOPNOTSUPP); // only the default route can be set
            }
            return if request == SIOCADDRT {
                if gw == [0; 4] { Err(EINVAL) } else { crate::net::set_gateway(Some(gw)).map(|_| 0) }
            } else {
                crate::net::set_gateway(None).map(|_| 0)
            };
        }
        _ => {}
    }
    let mut ifr = [0u8; IFREQ];
    uread(p, arg, &mut ifr)?;
    let end = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
    let name = core::str::from_utf8(&ifr[..end]).map_err(|_| ENODEV)?;
    let list = interfaces();
    let info = list.iter().find(|i| i.name == name).ok_or(ENODEV)?;
    match request {
        0x8913 => ifr[16..18].copy_from_slice(&info.flags.to_le_bytes()), // SIOCGIFFLAGS
        0x8915 | 0x8917 => {
            // SIOCGIFADDR / SIOCGIFDSTADDR
            ifr[16..32].copy_from_slice(&sockaddr_in_bytes(info.addr.ok_or(EADDRNOTAVAIL)?));
        }
        0x8919 => {
            // SIOCGIFBRDADDR
            let a = info.addr.ok_or(EADDRNOTAVAIL)?;
            let m = mask_of(info.prefix);
            let b = [a[0] | !m[0], a[1] | !m[1], a[2] | !m[2], a[3] | !m[3]];
            ifr[16..32].copy_from_slice(&sockaddr_in_bytes(if info.loopback { [0; 4] } else { b }));
        }
        0x891b => ifr[16..32].copy_from_slice(&sockaddr_in_bytes(mask_of(info.prefix))), // SIOCGIFNETMASK
        0x8921 => ifr[16..20].copy_from_slice(&info.mtu.to_le_bytes()),                  // SIOCGIFMTU
        0x8927 => {
            // SIOCGIFHWADDR: ARPHRD_ETHER (1) or ARPHRD_LOOPBACK (772) + address
            ifr[16..18].copy_from_slice(&(if info.loopback { 772u16 } else { 1u16 }).to_le_bytes());
            ifr[18..24].copy_from_slice(&info.mac);
        }
        0x8933 => ifr[16..20].copy_from_slice(&info.index.to_le_bytes()), // SIOCGIFINDEX
        0x8938 => ifr[16..20].copy_from_slice(&0i32.to_le_bytes()),        // SIOCGIFTXQLEN (unused)
        SIOCSIFFLAGS => {
            if !root {
                return Err(EPERM);
            }
            let want = u16::from_le_bytes([ifr[16], ifr[17]]);
            return crate::net::ifaces::set_admin(info.index as u32, want & 1 != 0).map(|_| 0);
        }
        SIOCSIFADDR | SIOCSIFNETMASK => {
            if !root {
                return Err(EPERM);
            }
            if info.loopback {
                return Err(EOPNOTSUPP);
            }
            let a: [u8; 4] = ifr[20..24].try_into().unwrap();
            return if request == SIOCSIFADDR {
                crate::net::set_static(Some(a), None).map(|_| 0)
            } else {
                let prefix = u32::from_be_bytes(a).leading_ones() as u8;
                if u32::from_be_bytes(a).count_ones() != prefix as u32 {
                    return Err(EINVAL); // not a contiguous mask
                }
                crate::net::set_static(None, Some(prefix)).map(|_| 0)
            };
        }
        _ => return Err(EOPNOTSUPP),
    }
    uwrite(p, arg, &ifr).map(|_| 0)
}
