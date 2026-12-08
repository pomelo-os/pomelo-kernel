// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Internet sockets (AF_INET): TCP streams and UDP datagrams on the smoltcp stack.
//!
//! Locking: a socket's own lock is always taken before the stack lock, never
//! the other way round; the stack is polled from interrupt context (timer tick)
//! but only ever with the stack lock, so nothing here can deadlock with it.
//!
//! Blocking calls loop: look at the socket, and if it cannot proceed, sleep on
//! the network wait queue (woken whenever polling changed something, and at
//! the latest after one timer tick) and look again.

use super::{Stack, with};
use crate::arch::pic;
use crate::errno::*;
use crate::fs::{FileObject, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP};
use crate::sync::Spinlock;
use crate::task::signal;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::storage::PacketMetadata;
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address};

pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;

const TCP_BUFFER: usize = 64 * 1024;
const UDP_PACKETS: usize = 64;
const UDP_BUFFER: usize = 128 * 1024;
/// Listening TCP sockets kept ready for connections (smoltcp accepts one connection per socket).
const MAX_LISTENERS: usize = 16;
/// Give up connecting after this long.
const CONNECT_TIMEOUT_TICKS: u64 = 75 * pic::HZ;

/// An IP endpoint: IPv4 or IPv6 address (IPv4 stays IPv4 on an AF_INET6 socket; the v4-mapped form only exists in
/// `sockaddr_in6` and is converted in `syscall/inet.rs`).
pub type Endpoint = (IpAddress, u16);

pub const V4_ANY: IpAddress = IpAddress::Ipv4(Ipv4Address([0; 4]));
pub const V6_ANY: IpAddress = IpAddress::Ipv6(Ipv6Address([0; 16]));

struct Inner {
    handle: Option<SocketHandle>,
    listeners: Vec<SocketHandle>,
    listening: bool,
    local: Option<Endpoint>,
    /// Remote end of a connected socket (for UDP: the default destination).
    peer: Option<Endpoint>,
    connecting: bool,
    ever_connected: bool,
    error: Option<Errno>,
    reuse_addr: bool,
    nodelay: bool,
    keepalive: bool,
    shut_rd: bool,
    shut_wr: bool,
    /// IPV6_V6ONLY (AF_INET6 sockets): only IPv6 peers.
    v6only: bool,
    /// IPV6_UNICAST_HOPS / IP_TTL as set (0 = default).
    hops: u8,
    rcvtimeo_ticks: u64,
    sndtimeo_ticks: u64,
    rcvbuf: u32,
    sndbuf: u32,
}

pub struct InetSocket {
    pub kind: u32,
    /// 4 = AF_INET, 6 = AF_INET6.
    pub domain: u8,
    /// 0: TCP/UDP.  1: ICMP "ping socket" (SOCK_DGRAM).  2: raw ICMP (SOCK_RAW, IP header included on receive for IPv4).
    icmp: u8,
    inner: Spinlock<Inner>,
}

fn ep(e: Endpoint) -> IpEndpoint {
    IpEndpoint::new(e.0, e.1)
}

fn unspecified(a: &IpAddress) -> bool {
    a.is_unspecified()
}

/// The listen/bind address smoltcp wants: none for the wildcard.
fn listen_addr(a: IpAddress) -> Option<IpAddress> {
    if a.is_unspecified() { None } else { Some(a) }
}

fn to_ticks(ms: u64) -> u64 {
    (ms * pic::HZ).div_ceil(1000)
}

/// Every TCP/UDP socket (weakly), for /proc/net/{tcp,udp,tcp6,udp6}.
static REGISTRY: Spinlock<Vec<alloc::sync::Weak<InetSocket>>> = Spinlock::new(Vec::new());

/// Shutdown: drop the registry (its weak references keep the socket allocations alive).
pub fn shutdown() {
    *REGISTRY.lock() = Vec::new();
}

fn register(s: Arc<InetSocket>) -> Arc<InetSocket> {
    let mut r = REGISTRY.lock();
    if r.len() >= 64 && r.len().is_power_of_two() {
        r.retain(|w| w.strong_count() > 0);
    }
    r.push(Arc::downgrade(&s));
    s
}

/// /proc/net/tcp, udp, tcp6, udp6 (the columns programs such as `ss`/`netstat` read; queue and timer columns are zero).
pub fn proc_table(tcp_table: bool, domain: u8) -> alloc::string::String {
    use core::fmt::Write;
    let hex = |a: &IpAddress, v6: bool| -> alloc::string::String {
        let b: [u8; 16] = match a {
            IpAddress::Ipv6(x) => x.0,
            IpAddress::Ipv4(x) => {
                let mut m = [0u8; 16];
                m[10] = 0xff;
                m[11] = 0xff;
                m[12..].copy_from_slice(&x.0);
                m
            }
        };
        if v6 {
            b.chunks(4).map(|c| alloc::format!("{:08X}", u32::from_le_bytes([c[0], c[1], c[2], c[3]]))).collect()
        } else {
            alloc::format!("{:08X}", u32::from_le_bytes([b[12], b[13], b[14], b[15]]))
        }
    };
    let v6 = domain == 6;
    let mut t = alloc::string::String::new();
    let _ = if v6 {
        writeln!(t, "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode")
    } else {
        writeln!(t, "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode")
    };
    let socks: Vec<Arc<InetSocket>> = REGISTRY.lock().iter().filter_map(|w| w.upgrade()).collect();
    let mut n = 0;
    for s in socks.iter().filter(|s| s.domain == domain && s.icmp == 0 && s.is_tcp() == tcp_table) {
        let local = s.local_endpoint();
        let peer = s.peer_endpoint().ok();
        let (listening, handle) = {
            let i = s.inner.lock();
            (i.listening, i.handle)
        };
        let st = if tcp_table {
            if listening {
                0x0a
            } else {
                match handle.and_then(|h| with(|st| st.sockets.get::<tcp::Socket>(h).state())) {
                    Some(tcp::State::Established) => 1,
                    Some(tcp::State::SynSent) => 2,
                    Some(tcp::State::SynReceived) => 3,
                    Some(tcp::State::FinWait1) => 4,
                    Some(tcp::State::FinWait2) => 5,
                    Some(tcp::State::TimeWait) => 6,
                    Some(tcp::State::CloseWait) => 8,
                    Some(tcp::State::LastAck) => 9,
                    Some(tcp::State::Closing) => 0x0b,
                    _ => 7,
                }
            }
        } else if peer.is_some() {
            1
        } else {
            7
        };
        let zero = if v6 { V6_ANY } else { V4_ANY };
        let remote = peer.unwrap_or((zero, 0));
        let _ = writeln!(
            t,
            "{:>4}: {}:{:04X} {}:{:04X} {:02X} 00000000:00000000 00:00000000 00000000 {:>5}        0 {} 1 0000000000000000 100 0 0 10 0",
            n,
            hex(&local.0, v6),
            local.1,
            hex(&remote.0, v6),
            remote.1,
            st,
            0,
            Arc::as_ptr(s) as usize & 0xffff_ffff
        );
        n += 1;
    }
    t
}

impl Inner {
    fn new(handle: Option<SocketHandle>, local: Option<Endpoint>, peer: Option<Endpoint>, ever_connected: bool, buf: u32) -> Inner {
        Inner {
            handle,
            listeners: Vec::new(),
            listening: false,
            local,
            peer,
            connecting: false,
            ever_connected,
            error: None,
            reuse_addr: false,
            nodelay: false,
            keepalive: false,
            shut_rd: false,
            shut_wr: false,
            v6only: false,
            hops: 0,
            rcvtimeo_ticks: 0,
            sndtimeo_ticks: 0,
            rcvbuf: buf,
            sndbuf: buf,
        }
    }
}

impl InetSocket {
    pub fn new(domain: u8, kind: u32) -> Result<Arc<InetSocket>, Errno> {
        if kind != SOCK_STREAM && kind != SOCK_DGRAM {
            return Err(ESOCKTNOSUPPORT);
        }
        let handle = with(|st| {
            if kind == SOCK_STREAM {
                st.sockets.add(new_tcp())
            } else {
                st.sockets.add(new_udp())
            }
        })
        .ok_or(ENETDOWN)?;
        Ok(register(Arc::new(InetSocket { kind, domain, icmp: 0, inner: Spinlock::new(Inner::new(Some(handle), None, None, false, TCP_BUFFER as u32)) })))
    }

    /// An ICMP socket: `raw` = SOCK_RAW (IP header on receive, IPv4 only), else a SOCK_DGRAM "ping socket".
    pub fn new_icmp(domain: u8, raw: bool) -> Result<Arc<InetSocket>, Errno> {
        let handle = with(|st| st.sockets.add(new_icmp_socket())).ok_or(ENETDOWN)?;
        Ok(Arc::new(InetSocket { kind: SOCK_DGRAM, domain, icmp: if raw { 2 } else { 1 }, inner: Spinlock::new(Inner::new(Some(handle), None, None, false, 8192)) }))
    }

    fn from_handle(domain: u8, v6only: bool, handle: SocketHandle, local: Option<Endpoint>, peer: Option<Endpoint>) -> Arc<InetSocket> {
        let mut inner = Inner::new(Some(handle), local, peer, true, TCP_BUFFER as u32);
        inner.v6only = v6only;
        register(Arc::new(InetSocket { kind: SOCK_STREAM, domain, icmp: 0, inner: Spinlock::new(inner) }))
    }

    /// May this socket talk to `a`?  (A wildcard-bound smoltcp socket sees both families; AF_INET sockets and V6ONLY sockets must not.)
    fn allows(&self, v6only: bool, a: &IpAddress) -> bool {
        match a {
            IpAddress::Ipv4(_) => self.domain == 4 || !v6only,
            IpAddress::Ipv6(_) => self.domain == 6,
        }
    }

    fn any_addr(&self) -> IpAddress {
        if self.domain == 6 { V6_ANY } else { V4_ANY }
    }

    pub fn any_addr_pub(&self) -> IpAddress {
        self.any_addr()
    }

    pub fn is_icmp(&self) -> bool {
        self.icmp != 0
    }

    fn is_tcp(&self) -> bool {
        self.kind == SOCK_STREAM
    }

    // --- addressing -------------------------------------------------------

    pub fn bind(&self, addr: Endpoint) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        if i.local.is_some() {
            return Err(EINVAL);
        }
        if self.icmp != 0 {
            if !unspecified(&addr.0) && !with(|st| st.is_local(addr.0)).unwrap_or(false) {
                return Err(EADDRNOTAVAIL);
            }
            i.local = Some((addr.0, 0));
            return Ok(());
        }
        let tcp = self.is_tcp();
        let reuse = i.reuse_addr;
        let bound = with(|st| {
            if !unspecified(&addr.0) && !st.is_local(addr.0) {
                return Err(EADDRNOTAVAIL);
            }
            let port = if addr.1 == 0 {
                st.ephemeral_port(tcp).ok_or(EADDRINUSE)?
            } else {
                if st.port_in_use(tcp, addr.1) && !(reuse && tcp) {
                    return Err(EADDRINUSE);
                }
                addr.1
            };
            st.claim_port(tcp, port);
            if !tcp {
                if let Some(h) = i.handle {
                    let s = st.sockets.get_mut::<udp::Socket>(h);
                    let listen = IpListenEndpoint { addr: listen_addr(addr.0), port };
                    s.bind(listen).map_err(|_| EADDRINUSE)?;
                }
            }
            Ok((addr.0, port))
        })
        .ok_or(ENETDOWN)??;
        i.local = Some(bound);
        Ok(())
    }

    /// Give an unbound socket an ephemeral port (UDP send, TCP connect).
    fn autobind(&self, i: &mut Inner, local_ip: IpAddress) -> Result<Endpoint, Errno> {
        if let Some(l) = i.local {
            return Ok(l);
        }
        let tcp = self.is_tcp();
        let e = with(|st| {
            let port = st.ephemeral_port(tcp).ok_or(EADDRINUSE)?;
            st.claim_port(tcp, port);
            if !tcp {
                if let Some(h) = i.handle {
                    st.sockets.get_mut::<udp::Socket>(h).bind(IpListenEndpoint { addr: None, port }).map_err(|_| EADDRINUSE)?;
                }
            }
            Ok::<Endpoint, Errno>((local_ip, port))
        })
        .ok_or(ENETDOWN)??;
        i.local = Some(e);
        Ok(e)
    }

    pub fn local_endpoint(&self) -> Endpoint {
        let i = self.inner.lock();
        let l = i.local.unwrap_or((self.any_addr(), 0));
        // A socket bound to "any" reports the address it is actually using once connected.
        if unspecified(&l.0) {
            if let Some(h) = i.handle {
                if let Some(Some(e)) = with(|st| if self.is_tcp() { st.sockets.get::<tcp::Socket>(h).local_endpoint() } else { None }) {
                    return (e.addr, e.port);
                }
            }
        }
        l
    }

    pub fn peer_endpoint(&self) -> Result<Endpoint, Errno> {
        let i = self.inner.lock();
        if self.is_tcp() {
            let h = i.handle.ok_or(ENOTCONN)?;
            let remote = with(|st| st.sockets.get::<tcp::Socket>(h).remote_endpoint()).flatten();
            match remote {
                Some(IpEndpoint { addr, port }) => Ok((addr, port)),
                None => i.peer.ok_or(ENOTCONN),
            }
        } else {
            i.peer.ok_or(ENOTCONN)
        }
    }

    // --- connection setup -------------------------------------------------

    pub fn listen(&self, backlog: usize) -> Result<(), Errno> {
        if !self.is_tcp() {
            return Err(EOPNOTSUPP);
        }
        let mut i = self.inner.lock();
        if i.listening {
            return Ok(());
        }
        let local = i.local.ok_or(EINVAL)?;
        if i.peer.is_some() || i.connecting {
            return Err(EINVAL);
        }
        let count = backlog.clamp(1, MAX_LISTENERS);
        let listen_ep = IpListenEndpoint { addr: listen_addr(local.0), port: local.1 };
        let handles = with(|st| {
            let mut v = Vec::new();
            for _ in 0..count {
                let mut s = new_tcp();
                s.listen(listen_ep).map_err(|_| EADDRINUSE)?;
                v.push(st.sockets.add(s));
            }
            // The socket made at creation is not needed any more.
            if let Some(h) = i.handle {
                st.sockets.remove(h);
            }
            Ok::<_, Errno>(v)
        })
        .ok_or(ENETDOWN)??;
        i.handle = None;
        i.listeners = handles;
        i.listening = true;
        Ok(())
    }

    pub fn connect(&self, to: Endpoint, nonblock: bool) -> Result<(), Errno> {
        if self.icmp != 0 {
            self.inner.lock().peer = Some(to);
            return Ok(());
        }
        if !self.is_tcp() {
            // UDP: remember the destination.
            let mut i = self.inner.lock();
            if unspecified(&to.0) || to.1 == 0 {
                return Err(EINVAL);
            }
            let src = with(|st| source_for(st, to.0)).ok_or(ENETDOWN)?;
            if unspecified(&src) && !matches!(to.0, IpAddress::Ipv4(_)) {
                return Err(ENETUNREACH); // no IPv6 address to send from
            }
            self.autobind(&mut i, src)?;
            i.peer = Some(to);
            return Ok(());
        }
        let mut i = self.inner.lock();
        if i.listening {
            return Err(EISCONN);
        }
        if i.connecting {
            // A second connect() on a socket whose connection is being made: report how it ended.
            drop(i);
            return self.finish_connect(nonblock);
        }
        if i.peer.is_some() {
            return Err(EISCONN);
        }
        if unspecified(&to.0) {
            return Err(ECONNREFUSED);
        }
        let h = i.handle.ok_or(EBADF)?;
        let src = with(|st| source_for(st, to.0)).ok_or(ENETDOWN)?;
        if unspecified(&src) && !matches!(to.0, IpAddress::Ipv4(_)) {
            return Err(ENETUNREACH);
        }
        let local = match i.local {
            Some(l) => l,
            None => self.autobind(&mut i, src)?,
        };
        let result = with(|st| {
            let cx = st.iface.context();
            let s = st.sockets.get_mut::<tcp::Socket>(h);
            let listen = IpListenEndpoint { addr: if unspecified(&local.0) { Some(src) } else { Some(local.0) }, port: local.1 };
            s.connect(cx, ep(to), listen).map_err(|e| match e {
                tcp::ConnectError::Unaddressable => ENETUNREACH,
                tcp::ConnectError::InvalidState => EISCONN,
            })?;
            local_ack(st, h, to.0);
            Ok(())
        })
        .ok_or(ENETDOWN)?;
        result?;
        i.connecting = true;
        i.peer = Some(to);
        drop(i);
        if nonblock {
            return Err(EINPROGRESS);
        }
        self.finish_connect(false)
    }

    /// Wait for a started connect to end (blocking) or report its current outcome.
    fn finish_connect(&self, nonblock: bool) -> Result<(), Errno> {
        let deadline = pic::ticks() + CONNECT_TIMEOUT_TICKS;
        loop {
            let (h, peer) = {
                let i = self.inner.lock();
                (i.handle.ok_or(EBADF)?, i.peer)
            };
            let state = with(|st| st.sockets.get::<tcp::Socket>(h).state()).ok_or(ENETDOWN)?;
            match state {
                tcp::State::Established | tcp::State::CloseWait => {
                    let mut i = self.inner.lock();
                    i.connecting = false;
                    i.ever_connected = true;
                    return Ok(());
                }
                tcp::State::Closed | tcp::State::TimeWait => {
                    let mut i = self.inner.lock();
                    i.connecting = false;
                    i.peer = None;
                    return Err(ECONNREFUSED);
                }
                _ => {}
            }
            let _ = peer;
            if nonblock {
                return Err(EINPROGRESS);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            if pic::ticks() >= deadline {
                if let Some(h) = self.inner.lock().handle {
                    with(|st| st.sockets.get_mut::<tcp::Socket>(h).abort());
                }
                let mut i = self.inner.lock();
                i.connecting = false;
                i.peer = None;
                return Err(ETIMEDOUT);
            }
            super::wait(Some(deadline));
        }
    }

    pub fn accept(&self, nonblock: bool) -> Result<Arc<InetSocket>, Errno> {
        let deadline = {
            let i = self.inner.lock();
            if !i.listening {
                return Err(EINVAL);
            }
            if i.rcvtimeo_ticks > 0 { Some(pic::ticks() + i.rcvtimeo_ticks) } else { None }
        };
        loop {
            {
                let mut i = self.inner.lock();
                if i.shut_rd {
                    return Err(EINVAL); // shutdown() of the listening socket
                }
                let local = i.local;
                let v6only = i.v6only;
                // A listener that got a connection has left the Listen state.
                let found = with(|st| {
                    i.listeners.iter().position(|h| {
                        let s = st.sockets.get::<tcp::Socket>(*h);
                        !matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived)
                    })
                })
                .ok_or(ENETDOWN)?;
                if let Some(n) = found {
                    let old = i.listeners[n];
                    let local = local.unwrap_or((self.any_addr(), 0));
                    let listen_ep = IpListenEndpoint { addr: listen_addr(local.0), port: local.1 };
                    let (peer, replacement) = with(|st| {
                        let remote = st.sockets.get::<tcp::Socket>(old).remote_endpoint();
                        if let Some(r) = remote {
                            local_ack(st, old, r.addr);
                        }
                        let mut fresh = new_tcp();
                        let _ = fresh.listen(listen_ep);
                        (remote, st.sockets.add(fresh))
                    })
                    .ok_or(ENETDOWN)?;
                    i.listeners[n] = replacement;
                    let peer = peer.map(|e| (e.addr, e.port));
                    if let Some(pe) = peer {
                        if !self.allows(v6only, &pe.0) {
                            // A wildcard listener of the wrong family (AF_INET listener reached over IPv6, V6ONLY listener over IPv4): reset it.
                            with(|st| {
                                st.sockets.get_mut::<tcp::Socket>(old).abort();
                                st.sockets.remove(old);
                            });
                            continue;
                        }
                    }
                    // The accepted connection shares the listening port.
                    with(|st| st.claim_port(true, local.1));
                    return Ok(InetSocket::from_handle(self.domain, v6only, old, Some(local), peer));
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            if deadline.is_some_and(|d| pic::ticks() >= d) {
                return Err(EAGAIN);
            }
            super::wait(deadline);
        }
    }

    // --- data -------------------------------------------------------------

    pub fn send(&self, data: &[u8], to: Option<Endpoint>, nonblock: bool, nosignal_unused: bool) -> Result<usize, Errno> {
        let _ = nosignal_unused;
        if self.icmp != 0 {
            return self.send_icmp(data, to);
        }
        if !self.is_tcp() {
            return self.send_datagram(data, to, nonblock);
        }
        let deadline = {
            let i = self.inner.lock();
            if i.rcvtimeo_ticks > 0 || i.sndtimeo_ticks > 0 { Some(pic::ticks() + i.sndtimeo_ticks.max(1)) } else { None }
        };
        let deadline = deadline.filter(|_| self.inner.lock().sndtimeo_ticks > 0);
        let mut sent = 0usize;
        loop {
            let (h, wr_closed, err) = {
                let mut i = self.inner.lock();
                (i.handle.ok_or(ENOTCONN)?, i.shut_wr, i.error.take())
            };
            if let Some(e) = err {
                return if sent > 0 { Ok(sent) } else { Err(e) };
            }
            if wr_closed {
                return if sent > 0 { Ok(sent) } else { Err(EPIPE) };
            }
            let r = with(|st| {
                let s = st.sockets.get_mut::<tcp::Socket>(h);
                match s.state() {
                    tcp::State::Closed | tcp::State::Listen | tcp::State::TimeWait => Err(if self.inner.lock().ever_connected { EPIPE } else { ENOTCONN }),
                    tcp::State::SynSent | tcp::State::SynReceived => Ok(None),
                    _ if !s.may_send() => Err(EPIPE),
                    _ => match s.send_slice(&data[sent..]) {
                        Ok(n) => Ok(Some(n)),
                        Err(_) => Err(EPIPE),
                    },
                }
            })
            .ok_or(ENETDOWN)?;
            match r? {
                Some(n) if n > 0 => {
                    sent += n;
                    if sent == data.len() {
                        return Ok(sent);
                    }
                    if nonblock {
                        return Ok(sent);
                    }
                    continue;
                }
                _ => {}
            }
            if data.is_empty() {
                return Ok(0);
            }
            if nonblock {
                return if sent > 0 { Ok(sent) } else { Err(EAGAIN) };
            }
            if signal::pending() {
                return if sent > 0 { Ok(sent) } else { Err(EINTR) };
            }
            if deadline.is_some_and(|d| pic::ticks() >= d) {
                return if sent > 0 { Ok(sent) } else { Err(EAGAIN) };
            }
            super::wait(deadline);
        }
    }

    fn send_datagram(&self, data: &[u8], to: Option<Endpoint>, nonblock: bool) -> Result<usize, Errno> {
        if data.len() > 65507 {
            return Err(EMSGSIZE);
        }
        let mut i = self.inner.lock();
        let dest = to.or(i.peer).ok_or(EDESTADDRREQ)?;
        if unspecified(&dest.0) || dest.1 == 0 {
            return Err(EINVAL);
        }
        if !self.allows(i.v6only, &dest.0) {
            return Err(ENETUNREACH);
        }
        let src = with(|st| source_for(st, dest.0)).ok_or(ENETDOWN)?;
        if unspecified(&src) && !matches!(dest.0, IpAddress::Ipv4(_)) {
            return Err(ENETUNREACH);
        }
        self.autobind(&mut i, src)?;
        let h = i.handle.ok_or(EBADF)?;
        drop(i);
        loop {
            let r = with(|st| {
                let s = st.sockets.get_mut::<udp::Socket>(h);
                match s.send_slice(data, ep(dest)) {
                    Ok(()) => Ok(true),
                    Err(udp::SendError::BufferFull) => Ok(false),
                    Err(udp::SendError::Unaddressable) => Err(ENETUNREACH),
                }
            })
            .ok_or(ENETDOWN)??;
            if r {
                return Ok(data.len());
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            super::wait(None);
        }
    }

    /// Receive into `out`; returns (bytes, sender, full length of the datagram).
    pub fn recv(&self, out: &mut [u8], peek: bool, nonblock: bool) -> Result<(usize, Option<Endpoint>, usize), Errno> {
        if self.icmp != 0 {
            return self.recv_icmp(out, nonblock);
        }
        let deadline = {
            let i = self.inner.lock();
            if i.rcvtimeo_ticks > 0 { Some(pic::ticks() + i.rcvtimeo_ticks) } else { None }
        };
        loop {
            let (h, shut_rd, peer, err, v6only) = {
                let mut i = self.inner.lock();
                (i.handle.ok_or(ENOTCONN)?, i.shut_rd, i.peer, i.error.take(), i.v6only)
            };
            if let Some(e) = err {
                return Err(e);
            }
            if self.is_tcp() {
                let r = with(|st| {
                    let s = st.sockets.get_mut::<tcp::Socket>(h);
                    let st_ = s.state();
                    if matches!(st_, tcp::State::Listen) {
                        return Err(ENOTCONN);
                    }
                    if !s.may_recv() && !s.can_recv() {
                        // Orderly end of the stream, or a connection that never existed.
                        return match st_ {
                            tcp::State::SynSent | tcp::State::SynReceived => Ok(None),
                            tcp::State::Closed if !self.inner.lock().ever_connected => Err(ENOTCONN),
                            _ => Ok(Some(0)),
                        };
                    }
                    let n = if peek { s.peek_slice(out) } else { s.recv_slice(out) };
                    match n {
                        Ok(n) => Ok(if n > 0 { Some(n) } else { None }),
                        Err(tcp::RecvError::Finished) => Ok(Some(0)),
                        Err(tcp::RecvError::InvalidState) => Err(ECONNRESET),
                    }
                })
                .ok_or(ENETDOWN)?;
                if shut_rd {
                    return Ok((0, None, 0));
                }
                if let Some(n) = r? {
                    return Ok((n, peer, n));
                }
            } else {
                let r = with(|st| {
                    let s = st.sockets.get_mut::<udp::Socket>(h);
                    loop {
                        let got = if peek { s.peek().map(|(d, m)| { let n = d.len().min(out.len()); out[..n].copy_from_slice(&d[..n]); (n, *m, d.len()) }) } else { s.recv().map(|(d, m)| { let n = d.len().min(out.len()); out[..n].copy_from_slice(&d[..n]); (n, m, d.len()) }) };
                        match got {
                            Ok((n, meta, full)) => {
                                // A connected UDP socket only accepts datagrams from its peer.
                                let from = (meta.endpoint.addr, meta.endpoint.port);
                                if !self.allows(v6only, &from.0) {
                                    if peek {
                                        let _ = s.recv();
                                    }
                                    continue;
                                }
                                if let Some(p) = peer {
                                    if p != from {
                                        if peek {
                                            let _ = s.recv();
                                        }
                                        continue;
                                    }
                                }
                                return Some((n, Some(from), full));
                            }
                            Err(_) => return None,
                        }
                    }
                })
                .ok_or(ENETDOWN)?;
                if let Some(x) = r {
                    return Ok(x);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            if deadline.is_some_and(|d| pic::ticks() >= d) {
                return Err(EAGAIN);
            }
            super::wait(deadline);
        }
    }

    pub fn shutdown(&self, read: bool, write: bool) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        if self.is_tcp() && i.listening {
            // Linux: shutdown of a listening socket makes accept() fail with EINVAL (also in other threads); cpp-httplib relies on it to stop.
            if read {
                i.shut_rd = true;
            }
            drop(i);
            super::NET_WQ.wake_all();
            crate::fs::notify();
            return Ok(());
        }
        if self.is_tcp() && i.handle.is_none() {
            return Err(ENOTCONN);
        }
        if read {
            i.shut_rd = true;
        }
        if write && !i.shut_wr {
            i.shut_wr = true;
            if let (true, Some(h)) = (self.is_tcp(), i.handle) {
                with(|st| st.sockets.get_mut::<tcp::Socket>(h).close());
            }
        }
        drop(i);
        super::poll();
        Ok(())
    }

    // --- ICMP (ping) ------------------------------------------------------

    /// Send one ICMP echo request.  `data` is the ICMP message (type, code, checksum, id, seq, payload);
    /// checksums are filled in by the stack.  A "ping socket" gets its identifier from the kernel.
    fn send_icmp(&self, data: &[u8], to: Option<Endpoint>) -> Result<usize, Errno> {
        if data.len() < 8 || data.len() > 4096 {
            return Err(EINVAL);
        }
        if data[0] != if self.domain == 6 { 128 } else { 8 } {
            return Err(EOPNOTSUPP); // only echo requests are sent
        }
        let mut i = self.inner.lock();
        let dest = to.or(i.peer).ok_or(EDESTADDRREQ)?;
        if !self.allows(i.v6only, &dest.0) {
            return Err(ENETUNREACH);
        }
        if matches!(dest.0, IpAddress::Ipv6(_)) && unspecified(&with(|st| source_for(st, dest.0)).ok_or(ENETDOWN)?) {
            return Err(ENETUNREACH); // no IPv6 source address (smoltcp would panic)
        }
        let h = i.handle.ok_or(EBADF)?;
        let mut msg = data.to_vec();
        let ident = if self.icmp == 1 {
            // The kernel owns the identifier of a ping socket (the port number stands in for it).
            let local = match i.local {
                Some((a, p)) if p != 0 => (a, p),
                _ => {
                    let any = self.any_addr();
                    let e = with(|st| {
                        let port = st.ephemeral_port(false).ok_or(EADDRINUSE)?;
                        st.claim_port(false, port);
                        Ok::<_, Errno>((any, port))
                    })
                    .ok_or(ENETDOWN)??;
                    i.local = Some(e);
                    e
                }
            };
            msg[4..6].copy_from_slice(&local.1.to_be_bytes());
            local.1
        } else {
            u16::from_be_bytes([msg[4], msg[5]])
        };
        drop(i);
        let r = with(|st| {
            let s = st.sockets.get_mut::<icmp::Socket>(h);
            if !s.is_open() {
                s.bind(icmp::Endpoint::Ident(ident)).map_err(|_| EADDRINUSE)?;
            }
            s.send_slice(&msg, dest.0).map_err(|e| match e {
                icmp::SendError::Unaddressable => ENETUNREACH,
                icmp::SendError::BufferFull => EAGAIN,
            })
        })
        .ok_or(ENETDOWN)?;
        r.map(|_| data.len())
    }

    fn recv_icmp(&self, out: &mut [u8], nonblock: bool) -> Result<(usize, Option<Endpoint>, usize), Errno> {
        let (h, deadline) = {
            let i = self.inner.lock();
            (i.handle.ok_or(ENOTCONN)?, if i.rcvtimeo_ticks > 0 { Some(pic::ticks() + i.rcvtimeo_ticks) } else { None })
        };
        loop {
            let got = with(|st| {
                let s = st.sockets.get_mut::<icmp::Socket>(h);
                let mut tmp = [0u8; 4096];
                s.recv_slice(&mut tmp).ok().map(|(n, from)| {
                    let me = st.config.addr.unwrap_or([127, 0, 0, 1]);
                    (tmp[..n].to_vec(), from, me)
                })
            })
            .ok_or(ENETDOWN)?;
            if let Some((msg, _, _)) = &got {
                // A ping socket sees only replies (the stack's own looped-back request is not for it).
                if self.icmp == 1 && self.domain == 6 && msg.first() == Some(&128) {
                    continue;
                }
            }
            if let Some((msg, src, me)) = got {
                let packet = if self.icmp == 2 && self.domain == 4 {
                    // A raw socket delivers the whole IP packet.
                    let mut p = Vec::with_capacity(20 + msg.len());
                    p.extend_from_slice(&[0x45, 0]);
                    p.extend_from_slice(&((20 + msg.len()) as u16).to_be_bytes());
                    p.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
                    p.extend_from_slice(&match src {
                        IpAddress::Ipv4(a) => a.0,
                        IpAddress::Ipv6(_) => [0; 4],
                    });
                    p.extend_from_slice(&me);
                    let mut sum = 0u32;
                    for c in p.chunks(2) {
                        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
                    }
                    while sum >> 16 != 0 {
                        sum = (sum & 0xffff) + (sum >> 16);
                    }
                    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                    p.extend_from_slice(&msg);
                    p
                } else {
                    msg
                };
                let n = packet.len().min(out.len());
                out[..n].copy_from_slice(&packet[..n]);
                return Ok((n, Some((src, 0)), packet.len()));
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            if deadline.is_some_and(|d| pic::ticks() >= d) {
                return Err(EAGAIN);
            }
            super::wait(deadline);
        }
    }

    // --- options ----------------------------------------------------------

    pub fn set_v6only(&self, on: bool) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        if self.domain != 6 {
            return Err(ENOPROTOOPT);
        }
        if i.local.is_some() || i.listening || i.peer.is_some() {
            return Err(EINVAL); // only before bind/connect, as on Linux
        }
        i.v6only = on;
        Ok(())
    }
    pub fn v6only(&self) -> bool {
        self.inner.lock().v6only
    }
    /// IPV6_UNICAST_HOPS / IP_TTL (0 restores the default).
    pub fn set_hops(&self, hops: u8) {
        let mut i = self.inner.lock();
        i.hops = hops;
        if let Some(h) = i.handle {
            let v = if hops == 0 { None } else { Some(hops) };
            with(|st| {
                if self.icmp != 0 {
                    st.sockets.get_mut::<icmp::Socket>(h).set_hop_limit(v);
                } else if self.is_tcp() {
                    st.sockets.get_mut::<tcp::Socket>(h).set_hop_limit(v);
                } else {
                    st.sockets.get_mut::<udp::Socket>(h).set_hop_limit(v);
                }
            });
        }
    }
    pub fn hops(&self) -> u8 {
        self.inner.lock().hops
    }
    pub fn set_reuse(&self, on: bool) {
        self.inner.lock().reuse_addr = on;
    }
    pub fn reuse(&self) -> bool {
        self.inner.lock().reuse_addr
    }
    pub fn set_nodelay(&self, on: bool) {
        let mut i = self.inner.lock();
        i.nodelay = on;
        if let (true, Some(h)) = (self.is_tcp(), i.handle) {
            with(|st| st.sockets.get_mut::<tcp::Socket>(h).set_nagle_enabled(!on));
        }
    }
    pub fn nodelay(&self) -> bool {
        self.inner.lock().nodelay
    }
    pub fn set_keepalive(&self, on: bool) {
        let mut i = self.inner.lock();
        i.keepalive = on;
        if let (true, Some(h)) = (self.is_tcp(), i.handle) {
            with(|st| st.sockets.get_mut::<tcp::Socket>(h).set_keep_alive(if on { Some(smoltcp::time::Duration::from_secs(75)) } else { None }));
        }
    }
    pub fn keepalive(&self) -> bool {
        self.inner.lock().keepalive
    }
    pub fn set_timeouts(&self, rcv_ms: Option<u64>, snd_ms: Option<u64>) {
        let mut i = self.inner.lock();
        if let Some(ms) = rcv_ms {
            i.rcvtimeo_ticks = to_ticks(ms);
        }
        if let Some(ms) = snd_ms {
            i.sndtimeo_ticks = to_ticks(ms);
        }
    }
    pub fn timeouts_ms(&self) -> (u64, u64) {
        let i = self.inner.lock();
        (i.rcvtimeo_ticks * 1000 / pic::HZ, i.sndtimeo_ticks * 1000 / pic::HZ)
    }
    pub fn take_error(&self) -> Option<Errno> {
        let mut i = self.inner.lock();
        if let Some(e) = i.error.take() {
            return Some(e);
        }
        // The outcome of a non-blocking connect.
        if i.connecting {
            let h = i.handle?;
            match with(|st| st.sockets.get::<tcp::Socket>(h).state())? {
                tcp::State::Established | tcp::State::CloseWait => {
                    i.connecting = false;
                    i.ever_connected = true;
                }
                tcp::State::Closed | tcp::State::TimeWait => {
                    i.connecting = false;
                    i.peer = None;
                    return Some(ECONNREFUSED);
                }
                _ => {}
            }
        }
        None
    }
    pub fn buffer_sizes(&self) -> (u32, u32) {
        let i = self.inner.lock();
        (i.rcvbuf, i.sndbuf)
    }
    pub fn set_buffer_sizes(&self, rcv: Option<u32>, snd: Option<u32>) {
        let mut i = self.inner.lock();
        if let Some(r) = rcv {
            i.rcvbuf = r;
        }
        if let Some(s) = snd {
            i.sndbuf = s;
        }
    }
    pub fn is_listening(&self) -> bool {
        self.inner.lock().listening
    }

    // --- close ------------------------------------------------------------

    fn close(&self) {
        let mut i = self.inner.lock();
        let tcp_kind = self.is_tcp();
        let local = i.local.take();
        let handle = i.handle.take();
        let listeners = core::mem::take(&mut i.listeners);
        drop(i);
        with(|st| {
            for h in listeners {
                st.sockets.get_mut::<tcp::Socket>(h).abort();
                st.sockets.remove(h);
            }
            if let Some(h) = handle {
                if tcp_kind {
                    let s = st.sockets.get_mut::<tcp::Socket>(h);
                    match s.state() {
                        tcp::State::Closed | tcp::State::Listen | tcp::State::SynSent => {
                            s.abort();
                            st.sockets.remove(h);
                        }
                        _ => {
                            // Finish the shutdown handshake in the background.
                            s.close();
                            st.zombies.push(h);
                        }
                    }
                } else if self.icmp != 0 {
                    st.sockets.remove(h);
                } else {
                    st.sockets.get_mut::<udp::Socket>(h).close();
                    st.sockets.remove(h);
                }
            }
            if let Some((_, port)) = local {
                if port != 0 {
                    st.release_port(tcp_kind, port);
                }
            }
        });
    }
}

fn new_tcp() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(tcp::SocketBuffer::new(alloc::vec![0u8; TCP_BUFFER]), tcp::SocketBuffer::new(alloc::vec![0u8; TCP_BUFFER]));
    s.set_nagle_enabled(true);
    s.set_ack_delay(Some(smoltcp::time::Duration::from_millis(10)));
    s
}

/// A connection that never leaves the machine gets no delayed ACK: the window update after the reader drained a full buffer would
/// otherwise wait out the delay (10 ms, 64 KiB per delay = 6 MB/s on loopback, whatever the write size; see `t_tcpbench`).
fn local_ack(st: &mut super::Stack, h: SocketHandle, peer: IpAddress) {
    let local = match peer {
        IpAddress::Ipv4(a) => st.dev.is_local(&a.0),
        IpAddress::Ipv6(a) => st.dev.is_local6(&a.0),
    };
    if local {
        st.sockets.get_mut::<tcp::Socket>(h).set_ack_delay(None);
    }
}

fn new_icmp_socket() -> icmp::Socket<'static> {
    icmp::Socket::new(
        icmp::PacketBuffer::new(alloc::vec![icmp::PacketMetadata::EMPTY; 16], alloc::vec![0u8; 8192]),
        icmp::PacketBuffer::new(alloc::vec![icmp::PacketMetadata::EMPTY; 16], alloc::vec![0u8; 8192]),
    )
}

fn new_udp() -> udp::Socket<'static> {
    udp::Socket::new(
        udp::PacketBuffer::new(alloc::vec![PacketMetadata::EMPTY; UDP_PACKETS], alloc::vec![0u8; UDP_BUFFER]),
        udp::PacketBuffer::new(alloc::vec![PacketMetadata::EMPTY; UDP_PACKETS], alloc::vec![0u8; UDP_BUFFER]),
    )
}

/// The address of ours a packet to `dst` would be sent from (unspecified if there is none).
fn source_for(st: &Stack, dst: IpAddress) -> IpAddress {
    match dst {
        IpAddress::Ipv4(d) => {
            let d = d.0;
            if d[0] == 127 {
                return IpAddress::v4(127, 0, 0, 1);
            }
            if st.dev.local.contains(&d) {
                return IpAddress::Ipv4(Ipv4Address(d));
            }
            IpAddress::Ipv4(Ipv4Address(st.config.addr.unwrap_or([0; 4])))
        }
        IpAddress::Ipv6(d) => {
            if d.0 == super::v6::LOOPBACK {
                return dst;
            }
            if st.dev.local6.contains(&d.0) {
                return dst;
            }
            // smoltcp's source selection unwraps: make sure there is a candidate (a non-loopback address, link-local for a link-local destination).
            let link = super::v6::is_link_local(&d.0);
            if !st.config.addrs6.iter().any(|a| !link || super::v6::is_link_local(&a.addr)) {
                return V6_ANY;
            }
            IpAddress::Ipv6(st.iface.get_source_address_ipv6(&d).unwrap_or(Ipv6Address([0; 16])))
        }
    }
}

impl FileObject for InetSocket {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        self.recv(out, false, nonblock).map(|r| r.0)
    }

    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let r = self.send(buf, None, nonblock, false);
        if r == Err(EPIPE) {
            signal::send(&crate::task::current(), signal::SIGPIPE);
        }
        r
    }

    fn poll(&self) -> u32 {
        // Readiness is read fresh from the stack.
        super::poll();
        let i = self.inner.lock();
        let tcp_kind = self.is_tcp();
        if i.listening {
            let ready = with(|st| i.listeners.iter().any(|h| !matches!(st.sockets.get::<tcp::Socket>(*h).state(), tcp::State::Listen | tcp::State::SynReceived))).unwrap_or(false);
            return if ready { POLLIN } else { 0 };
        }
        let Some(h) = i.handle else { return POLLHUP | POLLOUT };
        let mut ev = 0;
        if self.icmp != 0 {
            let (rx, tx) = with(|st| {
                let s = st.sockets.get::<icmp::Socket>(h);
                (s.can_recv(), s.can_send())
            })
            .unwrap_or((false, false));
            return (if rx { POLLIN } else { 0 }) | (if tx { POLLOUT } else { 0 });
        }
        if tcp_kind {
            let (state, can_recv, may_recv, can_send, may_send) = with(|st| {
                let s = st.sockets.get::<tcp::Socket>(h);
                (s.state(), s.can_recv(), s.may_recv(), s.can_send(), s.may_send())
            })
            .unwrap_or((tcp::State::Closed, false, false, false, false));
            let connected = matches!(state, tcp::State::Established | tcp::State::CloseWait | tcp::State::FinWait1 | tcp::State::FinWait2 | tcp::State::Closing | tcp::State::LastAck);
            if can_recv || (!may_recv && i.ever_connected) || i.shut_rd {
                ev |= POLLIN;
            }
            if !may_recv && i.ever_connected {
                ev |= POLLRDHUP;
            }
            if can_send && may_send && !i.shut_wr {
                ev |= POLLOUT;
            }
            if matches!(state, tcp::State::Closed | tcp::State::TimeWait) && (i.ever_connected || i.connecting) {
                ev |= POLLHUP;
                if i.connecting {
                    ev |= POLLERR | POLLOUT; // refused: the error is in SO_ERROR
                }
            }
            if !connected && !i.connecting && !matches!(state, tcp::State::Closed) {
                // connecting
            }
            if matches!(state, tcp::State::Closed) && !i.ever_connected && !i.connecting {
                ev |= POLLOUT | POLLHUP; // never connected: writes fail at once
            }
        } else {
            let (rx, tx) = with(|st| {
                let s = st.sockets.get::<udp::Socket>(h);
                (s.can_recv(), s.can_send())
            })
            .unwrap_or((false, false));
            if rx {
                ev |= POLLIN;
            }
            if tx {
                ev |= POLLOUT;
            }
        }
        ev
    }

    fn mode(&self) -> u32 {
        crate::fs::ramfs::S_IFSOCK | 0o777
    }

    fn label(&self) -> &'static str {
        "socket:[inet]"
    }

    fn readable_bytes(&self) -> Option<usize> {
        let i = self.inner.lock();
        let h = i.handle?;
        with(|st| {
            if self.is_tcp() {
                st.sockets.get::<tcp::Socket>(h).recv_queue()
            } else {
                st.sockets.get_mut::<udp::Socket>(h).peek().map(|(d, _)| d.len()).unwrap_or(0)
            }
        })
    }

    fn on_close(&self) {
        self.close();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
