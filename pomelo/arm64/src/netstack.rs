// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Loopback network stack behind `net::NetOps`: AF_UNIX (stream, dgram, socketpair) and AF_INET (TCP, UDP) where
//! every address is local.  There is no wire: a TCP connection is a pair of in-kernel byte queues, a UDP
//! datagram is copied into the receiver's queue.  That is exactly what 127.0.0.1 is, and it is all the AI
//! service needs (aisvc guard <-> llama-server, clients inside the guest).  No virtio-net, no routing: a
//! connect to any non-127/8 address fails with ENETUNREACH.
//!
//! Model: a socket is a `Sock` (state under one spinlock + a wait queue).  A connected stream socket holds a
//! `Weak` to its peer and *its own* receive queue; `send` appends to the peer's queue, `recv` drains its own.
//! Anything that changes readiness wakes both sockets' wait queues and `fs::notify()` (poll/epoll).  Locks are
//! never nested except "wait-queue lock -> one socket's state lock" (inside `wait_until` conditions); wake-ups
//! happen after the state lock is dropped.
//!
//! Not implemented (honest list): SCM_RIGHTS / ancillary data, out-of-band data, MSG_OOB, MSG_ERRQUEUE, IPv6,
//! raw/packet/netlink sockets, a file-system node for AF_UNIX path sockets (the name lives in a table, not in the
//! VFS), TCP state machine details (TIME_WAIT, RST on unread data), SO_RCVBUF/SO_SNDBUF resizing (a fixed 256 KiB
//! per direction), broadcast/multicast, SO_LINGER semantics.

use crate::errno::*;
use crate::fs::{self, File, FileOps, Stat, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, S_IFSOCK};
use crate::net::NetOps;
use crate::sched;
use crate::signal;
use crate::sync::Spinlock;
use crate::uaccess::{copy_from_user, copy_to_user, get_u32, get_u64, put_u32};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

const AF_UNIX: u32 = 1;
const AF_INET: u32 = 2;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
pub(crate) const MSG_PEEK: u64 = 2;
pub(crate) const MSG_DONTWAIT: u64 = 0x40;
pub(crate) const MSG_WAITALL: u64 = 0x100;
const MSG_NOSIGNAL: u64 = 0x4000;

const SOL_SOCKET: u32 = 1;
const SO_TYPE: u32 = 3;
const SO_PEERCRED: u32 = 17;
const SOCK_SEQPACKET: u32 = 5;
const SO_ERROR: u32 = 4;
const SO_SNDBUF: u32 = 7;
const SO_RCVBUF: u32 = 8;
pub(crate) const SO_RCVTIMEO: u32 = 20;
pub(crate) const SO_SNDTIMEO: u32 = 21;
const SO_ACCEPTCONN: u32 = 30;
const SO_PROTOCOL: u32 = 38;
const SO_DOMAIN: u32 = 39;

/// Bytes a receiver queues per direction before the sender blocks (stream) / drops (UDP).
const CAP: usize = 262_144;
const MAX_DGRAMS: usize = 256;

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Addr {
    /// IPv4 address (host order) and port.
    Inet(u32, u16),
    /// Path (filesystem) or abstract (leading NUL) name, without the trailing NUL.
    Unix(Vec<u8>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum St {
    Unbound,
    Bound,
    Listening,
    Connected,
}

pub(crate) struct Inner {
    pub(crate) st: St,
    pub(crate) local: Option<Addr>,
    pub(crate) peer_addr: Option<Addr>,
    pub(crate) peer: Option<Weak<Sock>>,
    pub(crate) rx: VecDeque<u8>,
    pub(crate) dgrams: VecDeque<(Vec<u8>, Option<Addr>)>,
    pub(crate) dgram_bytes: usize,
    pub(crate) backlog: VecDeque<Arc<Sock>>,
    pub(crate) backlog_max: usize,
    /// Half-open (SynRcvd) connections of a wire listener, see tcp.rs / netdef.rs.
    pub(crate) syn_q: usize,
    /// The peer has finished sending (closed or shutdown(SHUT_WR)).
    pub(crate) fin: bool,
    pub(crate) rd_shut: bool,
    pub(crate) wr_shut: bool,
    pub(crate) closed: bool,
    pub(crate) opts: BTreeMap<(u32, u32), Vec<u8>>,
    /// TCP connection state of a wire socket.
    pub(crate) tcb: Option<Box<crate::tcp::Tcb>>,
    /// SCM_RIGHTS: files that travel with the byte at stream offset `.0` (offsets count bytes ever queued here).
    pub(crate) fdq: VecDeque<(u64, usize, Vec<Arc<File>>)>,
    pub(crate) tx_total: u64,
    pub(crate) rx_consumed: u64,
    /// SOCK_SEQPACKET (AF_UNIX): lengths of the queued messages (the bytes are in `rx`).
    pub(crate) msgs: VecDeque<usize>,
    /// Credentials of the process that created the socket (or of the listener, for an accepted one): pid, uid, gid (SO_PEERCRED of the peer).
    pub(crate) cred: [u32; 3],
    /// Key of a socket bound to a file system name (canonical path + inode number): what `lookup` finds it by.
    pub(crate) fskey: Option<Vec<u8>>,
}

pub struct Sock {
    domain: u32,
    ty: u32,
    proto: u32,
    pub(crate) wq: sched::WaitQueue,
    pub(crate) inner: Spinlock<Inner>,
    /// The socket is a TCP connection on the wire (`Inner.tcb` is set): data path in tcp.rs.
    wire: core::sync::atomic::AtomicBool,
    /// SOCK_SEQPACKET: a connection-oriented socket (`ty` is SOCK_STREAM) that keeps message boundaries.
    seq: core::sync::atomic::AtomicBool,
}

struct SockFile {
    s: Arc<Sock>,
}

// ---- the table of bound names -----------------------------------------------------------------------------------

type Key = (u8, Vec<u8>);
static TABLE: Spinlock<BTreeMap<Key, Weak<Sock>>> = Spinlock::new(BTreeMap::new());
static EPHEMERAL: AtomicU32 = AtomicU32::new(0);

fn kind(domain: u32, ty: u32, proto: u32) -> u8 {
    if domain == AF_INET && ty == SOCK_DGRAM && proto == 1 {
        return 4; // ICMP echo ("ping") socket: keyed by its identifier
    }
    if ty == 3 {
        return 5;
    }
    (if domain == AF_INET { 0 } else { 2 }) + if ty == SOCK_DGRAM { 1 } else { 0 }
}

fn fskey(canon: &str, ino: u64) -> Vec<u8> {
    let mut v = canon.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(&ino.to_le_bytes());
    v
}

/// The table name of the socket a connect / sendto to `a` means: file system names are resolved (ENOENT, EACCES, ECONNREFUSED if not a socket).
fn target_addr(a: &Addr) -> Result<Addr, Errno> {
    if let Addr::Unix(n) = a {
        if n.first().is_some_and(|&c| c != 0) {
            let path = core::str::from_utf8(n).map_err(|_| EINVAL)?;
            let (canon, ino) = fs::sock_node_lookup(path)?;
            return Ok(Addr::Unix(fskey(&canon, ino)));
        }
    }
    Ok(a.clone())
}

fn key(k: u8, a: &Addr) -> Key {
    match a {
        Addr::Inet(_, p) => (k, p.to_be_bytes().to_vec()),
        Addr::Unix(n) => (k, n.clone()),
    }
}

fn lookup(k: u8, a: &Addr) -> Option<Arc<Sock>> {
    let t = TABLE.lock();
    let s = t.get(&key(k, a))?.upgrade()?;
    drop(t);
    if s.inner.lock().closed {
        None
    } else {
        Some(s)
    }
}

pub(crate) fn next_port() -> u16 {
    49152 + (EPHEMERAL.fetch_add(1, Ordering::Relaxed) % 16000) as u16
}

// ---- helpers ----------------------------------------------------------------------------------------------------

pub(crate) fn wake(s: &Sock) {
    s.wq.wake_all();
    fs::notify();
}

fn loopback(ip: u32) -> bool {
    ip == 0 || (ip >> 24) == 127
}

/// Decode a `struct sockaddr` of `len` bytes at `p` for a socket of `domain`.
fn read_addr(domain: u32, p: u64, len: u64) -> Result<Addr, Errno> {
    if len < 2 || len > 256 {
        return Err(EINVAL);
    }
    let mut b = alloc::vec![0u8; len as usize];
    copy_from_user(p, &mut b)?;
    let fam = u16::from_le_bytes([b[0], b[1]]) as u32;
    if fam != domain {
        return Err(EAFNOSUPPORT);
    }
    if domain == AF_INET {
        if len < 8 {
            return Err(EINVAL);
        }
        let mut ip = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        if ip != 0 && ip == crate::inet::local_ip() {
            ip = 0x7f00_0001; // our own address is the loopback
        }
        Ok(Addr::Inet(ip, u16::from_be_bytes([b[2], b[3]])))
    } else {
        let mut n = b[2..].to_vec();
        if n.first() != Some(&0) {
            if let Some(i) = n.iter().position(|&c| c == 0) {
                n.truncate(i);
            }
        }
        Ok(Addr::Unix(n))
    }
}

fn addr_bytes(domain: u32, a: &Option<Addr>) -> Vec<u8> {
    let mut v = Vec::new();
    if domain == crate::netlink::AF_NETLINK {
        // struct sockaddr_nl: family, pad, nl_pid (the opener's pid), nl_groups
        v.extend_from_slice(&(domain as u16).to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        // getsockname (no address stored): the socket's port id (the process id); the source of a received message: the kernel, pid 0
        v.extend_from_slice(&(if a.is_some() { 0 } else { sched::cur().proc.pid }).to_le_bytes());
        v.extend_from_slice(&[0u8; 4]);
        return v;
    }
    match a {
        Some(Addr::Inet(ip, p)) => {
            v.extend_from_slice(&(AF_INET as u16).to_le_bytes());
            v.extend_from_slice(&p.to_be_bytes());
            v.extend_from_slice(&ip.to_be_bytes());
            v.extend_from_slice(&[0u8; 8]);
        }
        Some(Addr::Unix(n)) => {
            v.extend_from_slice(&(AF_UNIX as u16).to_le_bytes());
            v.extend_from_slice(n);
            if n.first() != Some(&0) {
                v.push(0);
            }
        }
        None => {
            v.extend_from_slice(&(domain as u16).to_le_bytes());
            if domain == AF_INET {
                v.extend_from_slice(&[0u8; 14]);
            }
        }
    }
    v
}

/// Copy a socket address out to (`addr`, `*lenp`), truncating like Linux and storing the full length.
fn put_addr(domain: u32, a: &Option<Addr>, addr: u64, lenp: u64) -> Result<(), Errno> {
    if addr == 0 || lenp == 0 {
        return Ok(());
    }
    let b = addr_bytes(domain, a);
    let cap = get_u32(lenp)? as usize;
    copy_to_user(addr, &b[..b.len().min(cap)])?;
    put_u32(lenp, b.len() as u32)
}

pub(crate) fn timeout_deadline(s: &Sock, name: u32) -> Option<u64> {
    let i = s.inner.lock();
    let v = i.opts.get(&(SOL_SOCKET, name))?;
    if v.len() < 16 {
        return None;
    }
    let sec = u64::from_le_bytes(v[0..8].try_into().unwrap());
    let usec = u64::from_le_bytes(v[8..16].try_into().unwrap());
    if sec == 0 && usec == 0 {
        return None;
    }
    Some(crate::timer::now() + sched::ns_to_cnt(sec.saturating_mul(1_000_000_000).saturating_add(usec * 1000)))
}

pub(crate) fn wait_err(e: Errno) -> Errno {
    if e == ETIMEDOUT {
        EAGAIN
    } else {
        signal::ERESTARTSYS
    }
}

pub(crate) fn sigpipe(flags: u64) {
    if flags & MSG_NOSIGNAL == 0 {
        let me = sched::current();
        signal::send_task(&me, signal::SIGPIPE, signal::SigInfo::tkill(me.proc.pid, 0));
    }
}

impl Sock {
    fn new(domain: u32, ty: u32, proto: u32) -> Arc<Sock> {
        Arc::new(Sock {
            domain,
            ty,
            proto,
            wq: sched::WaitQueue::new(),
            inner: Spinlock::new(Inner {
                st: St::Unbound,
                local: None,
                peer_addr: None,
                peer: None,
                rx: VecDeque::new(),
                dgrams: VecDeque::new(),
                dgram_bytes: 0,
                backlog: VecDeque::new(),
                backlog_max: 0,
                syn_q: 0,
                fin: false,
                rd_shut: false,
                wr_shut: false,
                closed: false,
                opts: BTreeMap::new(),
                tcb: None,
                fdq: VecDeque::new(),
                tx_total: 0,
                rx_consumed: 0,
                msgs: VecDeque::new(),
                cred: [0; 3],
                fskey: None,
            }),
            wire: core::sync::atomic::AtomicBool::new(false),
            seq: core::sync::atomic::AtomicBool::new(false),
        })
    }

    fn is_seq(&self) -> bool {
        self.seq.load(Ordering::Relaxed)
    }

    /// Record the calling process as the creator (SO_PEERCRED).
    fn set_cred_cur(&self) {
        let p = &sched::cur().proc;
        self.inner.lock().cred = [p.pid as u32, p.euid.load(Ordering::Relaxed), p.egid.load(Ordering::Relaxed)];
    }

    fn peer(&self) -> Option<Arc<Sock>> {
        self.inner.lock().peer.as_ref()?.upgrade()
    }

    /// Release everything: tell the peer we are gone, unregister the name, reset queued connections.
    fn close(self: &Arc<Self>) {
        let (peer, local, backlog) = {
            let mut i = self.inner.lock();
            i.closed = true;
            let b: Vec<_> = i.backlog.drain(..).collect();
            let l = match i.fskey.take() {
                Some(k) => Some(Addr::Unix(k)),
                None => i.local.clone(),
            };
            (i.peer.take(), l, b)
        };
        if self.is_wire() {
            crate::tcp::close(self);
        }
        if let Some(a) = local {
            let k = key(kind(self.domain, self.ty, self.proto), &a);
            let mut t = TABLE.lock();
            if t.get(&k).is_some_and(|w| w.as_ptr() == Arc::as_ptr(self)) {
                t.remove(&k);
            }
        }
        if let Some(p) = peer.and_then(|w| w.upgrade()) {
            if self.ty == SOCK_STREAM {
                p.inner.lock().fin = true;
            }
            wake(&p);
        }
        for q in backlog {
            q.close();
        }
        wake(self);
    }

    fn bind(self: &Arc<Self>, mut a: Addr) -> Result<(), Errno> {
        {
            let i = self.inner.lock();
            if i.st != St::Unbound || i.local.is_some() {
                return Err(EINVAL);
            }
        }
        if let Addr::Inet(ip, ref mut port) = a {
            if !loopback(ip) {
                return Err(EADDRNOTAVAIL);
            }
            if *port != 0 && *port < 1024 && !crate::cred::capable(crate::cred::Cap::NetBindService) {
                crate::audit::deny("bind-low-port", *port as u64);
                return Err(EACCES);
            }
            let k = kind(self.domain, self.ty, self.proto);
            if *port == 0 {
                let mut t = TABLE.lock();
                for _ in 0..16000 {
                    let p = next_port();
                    if !t.contains_key(&(k, p.to_be_bytes().to_vec())) {
                        *port = p;
                        break;
                    }
                }
                if *port == 0 {
                    return Err(EADDRINUSE);
                }
                t.insert(key(k, &a), Arc::downgrade(self));
                drop(t);
                return self.set_local(a);
            }
        }
        let k = kind(self.domain, self.ty, self.proto);
        if let Addr::Unix(n) = &a {
            if n.first().is_some_and(|&c| c != 0) {
                // a name in the file system: create the S_IFSOCK node (permissions, chown, `-S`, unlink work on it)
                let path = core::str::from_utf8(n).map_err(|_| EINVAL)?;
                let (canon, ino) = fs::sock_node_create(path)?;
                let fk = fskey(&canon, ino);
                TABLE.lock().insert((k, fk.clone()), Arc::downgrade(self));
                self.inner.lock().fskey = Some(fk);
                return self.set_local(a);
            }
        }
        let mut t = TABLE.lock();
        if let Some(w) = t.get(&key(k, &a)) {
            if w.upgrade().is_some_and(|s| !s.inner.lock().closed) {
                return Err(EADDRINUSE);
            }
        }
        t.insert(key(k, &a), Arc::downgrade(self));
        drop(t);
        self.set_local(a)
    }

    fn set_local(&self, a: Addr) -> Result<(), Errno> {
        let mut i = self.inner.lock();
        i.local = Some(a);
        if i.st == St::Unbound {
            i.st = St::Bound;
        }
        Ok(())
    }

    /// UDP sockets that send without bind get an ephemeral port so that replies find them.
    fn autobind(self: &Arc<Self>) -> Result<(), Errno> {
        if self.domain == AF_INET && self.inner.lock().local.is_none() {
            self.bind(Addr::Inet(0x7f00_0001, 0))?;
        }
        Ok(())
    }

    fn poll(&self) -> u32 {
        if self.is_wire() {
            return crate::tcp::poll(self);
        }
        let (st, rxn, dg, bl, fin, rds, wrs, closed, peer) = {
            let i = self.inner.lock();
            (i.st, i.rx.len(), i.dgrams.len(), i.backlog.len(), i.fin, i.rd_shut, i.wr_shut, i.closed, i.peer.clone())
        };
        if closed {
            return POLLHUP;
        }
        if self.ty != SOCK_STREAM {
            return (if dg > 0 { POLLIN } else { 0 }) | POLLOUT;
        }
        match st {
            St::Listening => if bl > 0 { POLLIN } else { 0 },
            St::Connected => {
                let p = peer.and_then(|w| w.upgrade());
                let mut ev = 0;
                let gone = p.is_none() || fin;
                if rxn > 0 || rds || gone {
                    ev |= POLLIN;
                }
                if gone {
                    ev |= POLLRDHUP;
                }
                if gone && (wrs || p.is_none()) {
                    ev |= POLLHUP;
                }
                match &p {
                    Some(p) if !wrs => {
                        let (n, shut) = {
                            let pi = p.inner.lock();
                            (pi.rx.len().min(CAP), pi.rd_shut)
                        };
                        if shut {
                            ev |= POLLOUT | POLLERR;
                        } else if CAP - n >= 4096 {
                            ev |= POLLOUT;
                        }
                    }
                    _ => ev |= POLLOUT | POLLERR,
                }
                ev
            }
            _ => POLLOUT | POLLHUP,
        }
    }
}

// ---- stream data path -------------------------------------------------------------------------------------------

/// Send `data` on a connected stream socket.  Blocks until all is queued (or returns what fit when `nb`).
fn stream_send(s: &Arc<Sock>, nb: bool, data: &[u8], flags: u64) -> Result<usize, Errno> {
    stream_send_x(s, nb, data, flags, &mut None)
}

/// `fds`: files to pass (SCM_RIGHTS); they are attached to the first byte of `data` that is queued.
fn stream_send_x(s: &Arc<Sock>, nb: bool, data: &[u8], flags: u64, fds: &mut Option<Vec<Arc<File>>>) -> Result<usize, Errno> {
    if s.is_wire() {
        return crate::tcp::send(s, nb, data, flags);
    }
    let deadline = timeout_deadline(s, SO_SNDTIMEO);
    let nb = nb || flags & MSG_DONTWAIT != 0;
    let mut done = 0;
    while done < data.len() {
        let r = s.wq.wait_until(deadline, || {
            let i = s.inner.lock();
            if i.st != St::Connected {
                return Some(Err(if i.wr_shut { EPIPE } else { ENOTCONN }));
            }
            if i.wr_shut || i.closed {
                return Some(Err(EPIPE));
            }
            let Some(p) = i.peer.as_ref().and_then(|w| w.upgrade()) else { return Some(Err(EPIPE)) };
            drop(i);
            let mut pi = p.inner.lock();
            if pi.closed || pi.rd_shut {
                return Some(Err(EPIPE));
            }
            let space = CAP.saturating_sub(pi.rx.len());
            if s.is_seq() && data.len() > CAP {
                return Some(Err(EMSGSIZE));
            }
            if space > 0 && (!s.is_seq() || space >= data.len()) {
                let n = space.min(data.len() - done);
                if s.is_seq() {
                    pi.msgs.push_back(n);
                }
                if let Some(v) = fds.take() {
                    let at = pi.tx_total;
                    pi.fdq.push_back((at, n, v));
                }
                pi.rx.extend(&data[done..done + n]);
                pi.tx_total += n as u64;
                return Some(Ok(n));
            }
            if nb { Some(Err(EAGAIN)) } else { None }
        });
        match r {
            Ok(Ok(n)) => {
                done += n;
                if let Some(p) = s.peer() {
                    wake(&p);
                }
            }
            Ok(Err(e)) => {
                if e == EPIPE {
                    sigpipe(flags);
                }
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            Err(e) => return if done > 0 { Ok(done) } else { Err(wait_err(e)) },
        }
    }
    Ok(done)
}

fn stream_recv(s: &Arc<Sock>, nb: bool, out: &mut [u8], flags: u64) -> Result<usize, Errno> {
    stream_recv_x(s, nb, out, flags, &mut Vec::new())
}

/// `got_fds` receives the files that were attached (SCM_RIGHTS) to the data returned.  A read never spans the
/// boundary of two sends that carried files.
fn stream_recv_x(s: &Arc<Sock>, nb: bool, out: &mut [u8], flags: u64, got_fds: &mut Vec<Arc<File>>) -> Result<usize, Errno> {
    if s.is_wire() {
        return crate::tcp::recv(s, nb, out, flags);
    }
    let deadline = timeout_deadline(s, SO_RCVTIMEO);
    let nb = nb || flags & MSG_DONTWAIT != 0;
    let peek = flags & MSG_PEEK != 0;
    let mut got = 0;
    while got < out.len() {
        let r = s.wq.wait_until(deadline, || {
            let mut i = s.inner.lock();
            if i.st == St::Listening || i.st == St::Unbound || i.st == St::Bound {
                return Some(Err(ENOTCONN));
            }
            if !i.rx.is_empty() {
                let mut n = (out.len() - got).min(i.rx.len());
                let mlen = if s.is_seq() { i.msgs.front().copied().unwrap_or(i.rx.len()) } else { 0 };
                if s.is_seq() {
                    n = n.min(mlen);
                }
                if !peek && got_fds.is_empty() {
                    if i.fdq.front().is_some_and(|e| e.0 == i.rx_consumed) {
                        let e = i.fdq.pop_front().unwrap();
                        n = n.min(e.1);
                        *got_fds = e.2;
                    }
                }
                if let Some(e) = i.fdq.front() {
                    let ahead = (e.0 - i.rx_consumed.min(e.0)) as usize;
                    if ahead > 0 {
                        n = n.min(ahead);
                    }
                }
                if !peek {
                    i.rx_consumed += n as u64;
                }
                if s.is_seq() && !peek {
                    // one read = one message; what does not fit is dropped (MSG_TRUNC)
                    i.msgs.pop_front();
                    if mlen > n {
                        let rest = mlen - n;
                        i.rx.drain(n..n + rest);
                        i.rx_consumed += rest as u64;
                    }
                }
                if peek {
                    for (k, c) in i.rx.iter().take(n).enumerate() {
                        out[got + k] = *c;
                    }
                } else {
                    for (k, c) in i.rx.drain(..n).enumerate() {
                        out[got + k] = c;
                    }
                }
                return Some(Ok(n));
            }
            if i.fin || i.rd_shut || i.closed || i.peer.as_ref().and_then(|w| w.upgrade()).is_none() {
                return Some(Ok(0));
            }
            if nb { Some(Err(EAGAIN)) } else { None }
        });
        match r {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                got += n;
                if !peek {
                    if let Some(p) = s.peer() {
                        wake(&p);
                    }
                }
                if peek || s.is_seq() || flags & MSG_WAITALL == 0 {
                    break;
                }
            }
            Ok(Err(e)) => return if got > 0 { Ok(got) } else { Err(e) },
            Err(e) => return if got > 0 { Ok(got) } else { Err(wait_err(e)) },
        }
    }
    Ok(got)
}

// ---- datagram data path -----------------------------------------------------------------------------------------

fn dgram_send(s: &Arc<Sock>, nb: bool, data: &[u8], dest: Option<Addr>, flags: u64) -> Result<usize, Errno> {
    if data.len() > 65507 {
        return Err(EMSGSIZE);
    }
    if s.ty == 3 {
        // raw ICMP socket: the destination comes with the call (or connect), the ICMP message is sent as the caller built it
        let d = dest.or_else(|| s.inner.lock().peer_addr.clone());
        return match d {
            Some(Addr::Inet(ip, _)) if !loopback(ip) => crate::inet::icmp_raw_send(ip, data).map(|_| data.len()),
            Some(_) => Err(ENETUNREACH),
            None => Err(EDESTADDRREQ),
        };
    }
    s.autobind()?;
    // A destination outside 127/8 (given, or set by connect): onto the wire.
    let wire_dest = match &dest {
        Some(Addr::Inet(ip, p)) if !loopback(*ip) => Some((*ip, *p)),
        None => {
            let i = s.inner.lock();
            match (i.peer_addr.clone(), i.peer.is_some()) {
                (Some(Addr::Inet(ip, p)), false) if !loopback(ip) => Some((ip, p)),
                _ => None,
            }
        }
        _ => None,
    };
    if let (Some((ip, p)), true) = (wire_dest, s.domain == AF_INET) {
        let port = match s.inner.lock().local {
            Some(Addr::Inet(_, lp)) => lp,
            _ => 0,
        };
        return if s.proto == 1 { crate::inet::icmp_send(port, ip, data) } else { crate::inet::udp_send(port, ip, p, data) }.map(|_| data.len());
    }
    let (from, connected) = {
        let i = s.inner.lock();
        (i.local.clone(), i.peer.as_ref().map(|p| p.upgrade()))
    };
    let target = match (&dest, connected) {
        (Some(a), _) => lookup(kind(s.domain, s.ty, s.proto), &target_addr(a)?),
        (None, Some(p)) => p,
        (None, None) => return Err(EDESTADDRREQ),
    };
    let Some(t) = target else {
        // UDP to a port nobody listens on is silently dropped (ICMP would arrive later); unix reports it.
        return if s.domain == AF_INET { Ok(data.len()) } else { Err(ECONNREFUSED) };
    };
    let nb = nb || flags & MSG_DONTWAIT != 0;
    let r = t.wq.wait_until(None, || {
        let mut ti = t.inner.lock();
        if ti.closed {
            return Some(Err(ECONNREFUSED));
        }
        if ti.dgrams.len() < MAX_DGRAMS && ti.dgram_bytes + data.len() <= 4 * CAP {
            ti.dgram_bytes += data.len();
            ti.dgrams.push_back((data.to_vec(), from.clone()));
            return Some(Ok(()));
        }
        if s.domain == AF_INET {
            return Some(Ok(())); // UDP: receiver queue full, drop
        }
        if nb { Some(Err(EAGAIN)) } else { None }
    });
    match r {
        Ok(Ok(())) => {
            wake(&t);
            Ok(data.len())
        }
        Ok(Err(e)) => Err(e),
        Err(e) => Err(wait_err(e)),
    }
}

const MSG_TRUNC: u64 = 0x20;

fn dgram_recv(s: &Arc<Sock>, nb: bool, out: &mut [u8], flags: u64) -> Result<(usize, Option<Addr>), Errno> {
    let (n, from, full) = dgram_recv_full(s, nb, out, flags)?;
    let _ = full;
    Ok((n, from))
}

/// Like `dgram_recv`, plus the full length of the datagram (what recv returns with MSG_TRUNC).
fn dgram_recv_full(s: &Arc<Sock>, nb: bool, out: &mut [u8], flags: u64) -> Result<(usize, Option<Addr>, usize), Errno> {
    let deadline = timeout_deadline(s, SO_RCVTIMEO);
    let nb = nb || flags & MSG_DONTWAIT != 0;
    let peek = flags & MSG_PEEK != 0;
    let r = s.wq.wait_until(deadline, || {
        let mut i = s.inner.lock();
        if i.rd_shut {
            return Some(Ok((0, None, 0)));
        }
        if let Some((d, from)) = if peek { i.dgrams.front().cloned() } else { i.dgrams.pop_front() } {
            let n = d.len().min(out.len());
            out[..n].copy_from_slice(&d[..n]);
            if !peek {
                i.dgram_bytes -= d.len();
            }
            return Some(Ok((n, from, d.len())));
        }
        if nb { Some(Err(EAGAIN)) } else { None }
    });
    match r {
        Ok(Ok(v)) => {
            if !peek {
                wake(s);
            }
            Ok(v)
        }
        Ok(Err(e)) => Err(e),
        Err(e) => Err(wait_err(e)),
    }
}

// ---- connect / accept -------------------------------------------------------------------------------------------

fn connect(s: &Arc<Sock>, nb: bool, a: Addr) -> Result<(), Errno> {
    if let Addr::Inet(ip, port) = a {
        if !loopback(ip) {
            if !crate::inet::usable() {
                return Err(ENETUNREACH);
            }
            if s.ty != SOCK_STREAM {
                if s.ty == SOCK_DGRAM {
                    s.autobind()?;
                }
                let mut i = s.inner.lock();
                i.peer = None;
                i.peer_addr = Some(a);
                return Ok(());
            }
            return crate::tcp::connect(s, nb, ip, port);
        }
        if s.is_wire() {
            return Err(EISCONN);
        }
    }
    let k = kind(s.domain, s.ty, s.proto);
    if s.ty == SOCK_DGRAM {
        s.autobind()?;
        let ta = target_addr(&a)?;
        let Some(t) = lookup(k, &ta) else { return Err(ECONNREFUSED) };
        let mut i = s.inner.lock();
        i.peer = Some(Arc::downgrade(&t));
        i.peer_addr = Some(a);
        return Ok(());
    }
    {
        let i = s.inner.lock();
        match i.st {
            St::Connected => return Err(EISCONN),
            St::Listening => return Err(EINVAL),
            _ => {}
        }
    }
    let ta = target_addr(&a)?;
    let Some(l) = lookup(k, &ta) else { return Err(ECONNREFUSED) };
    // The client's own name: an ephemeral port (not registered: nothing can connect *to* a client socket).
    let mine = {
        let i = s.inner.lock();
        i.local.clone()
    }
    .unwrap_or(if s.domain == AF_INET { Addr::Inet(0x7f00_0001, next_port()) } else { Addr::Unix(Vec::new()) });
    let srv = Sock::new(s.domain, s.ty, s.proto);
    srv.seq.store(s.is_seq(), Ordering::Relaxed);
    {
        let mut si = srv.inner.lock();
        si.cred = l.inner.lock().cred;
        si.st = St::Connected;
        si.local = Some(a.clone());
        si.peer_addr = Some(mine.clone());
        si.peer = Some(Arc::downgrade(s));
    }
    let r = l.wq.wait_until(None, || {
        let mut li = l.inner.lock();
        if li.st != St::Listening || li.closed {
            return Some(Err(ECONNREFUSED));
        }
        if li.backlog.len() < li.backlog_max.max(1) {
            li.backlog.push_back(srv.clone());
            return Some(Ok(()));
        }
        if nb { Some(Err(EAGAIN)) } else { None }
    });
    match r {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(e) => return Err(wait_err(e)),
    }
    {
        let mut i = s.inner.lock();
        i.st = St::Connected;
        if i.local.is_none() {
            i.local = Some(mine);
        }
        i.peer_addr = Some(a);
        i.peer = Some(Arc::downgrade(&srv));
    }
    wake(&l);
    Ok(())
}

fn accept(s: &Arc<Sock>, nb: bool) -> Result<Arc<Sock>, Errno> {
    let r = s.wq.wait_until(None, || {
        let mut i = s.inner.lock();
        if i.st != St::Listening {
            return Some(Err(EINVAL));
        }
        if let Some(c) = i.backlog.pop_front() {
            return Some(Ok(c));
        }
        if nb { Some(Err(EAGAIN)) } else { None }
    });
    match r {
        Ok(Ok(c)) => {
            wake(s); // a connector may be waiting for room
            Ok(c)
        }
        Ok(Err(e)) => Err(e),
        Err(e) => Err(wait_err(e)),
    }
}

fn pair(domain: u32, ty: u32) -> (Arc<Sock>, Arc<Sock>) {
    let a = Sock::new(domain, ty, 0);
    let b = Sock::new(domain, ty, 0);
    for (x, y) in [(&a, &b), (&b, &a)] {
        let mut i = x.inner.lock();
        i.st = St::Connected;
        i.peer = Some(Arc::downgrade(y));
        if ty == SOCK_DGRAM {
            i.st = St::Bound;
        }
    }
    (a, b)
}

/// Open AF_INET socket files (system-wide cap `netdef::MAX_INET_SOCKS`, checked in `socket()`).
static INET_SOCKS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn file_of(s: Arc<Sock>) -> Arc<File> {
    if s.domain == AF_INET {
        INET_SOCKS.fetch_add(1, Ordering::Relaxed);
    }
    File::new(Box::new(SockFile { s }), fs::O_RDWR, "socket:[net]")
}

// ---- FileOps ----------------------------------------------------------------------------------------------------

impl Drop for SockFile {
    fn drop(&mut self) {
        if self.s.domain == AF_INET {
            INET_SOCKS.fetch_sub(1, Ordering::Relaxed);
        }
        self.s.close();
    }
}

impl FileOps for SockFile {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        if self.s.ty == SOCK_STREAM {
            stream_recv(&self.s, f.nonblock(), buf, 0)
        } else {
            dgram_recv(&self.s, f.nonblock(), buf, 0).map(|v| v.0)
        }
    }

    fn write(&self, f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        if self.s.ty == SOCK_STREAM {
            stream_send(&self.s, f.nonblock(), buf, 0)
        } else if self.s.domain == crate::netlink::AF_NETLINK {
            sendit(&self.s, f.nonblock(), buf, 0, None).map(|n| n as usize)
        } else {
            dgram_send(&self.s, f.nonblock(), buf, None, 0)
        }
    }

    fn poll(&self, _f: &File) -> u32 {
        self.s.poll()
    }

    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        match req {
            0x541b => {
                if self.s.is_wire() {
                    put_u32(arg, crate::tcp::rx_len(&self.s) as u32)?;
                    return Ok(0);
                }
                let i = self.s.inner.lock();
                let n = if self.s.ty == SOCK_STREAM { i.rx.len() } else { i.dgrams.front().map_or(0, |d| d.0.len()) };
                drop(i);
                put_u32(arg, n as u32)?;
                Ok(0)
            }
            0x5411 => {
                put_u32(arg, 0)?;
                Ok(0)
            }
            _ => crate::inet::ifioctl(req, arg).unwrap_or(Err(ENOTTY)),
        }
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: S_IFSOCK | 0o777, nlink: 1, blksize: 4096, ..Stat::default() }
    }

    fn label(&self) -> &'static str {
        "socket"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

// ---- NetOps -----------------------------------------------------------------------------------------------------

pub struct Stack;

fn sock_of(f: &Arc<File>) -> Result<Arc<Sock>, Errno> {
    f.ops.as_any().downcast_ref::<SockFile>().map(|s| s.s.clone()).ok_or(ENOTSOCK)
}

const MAX_IO: usize = 256 * 1024;

/// Gather the iovec array of a msghdr into one buffer (at most `MAX_IO` bytes).
fn gather(iov: u64, cnt: u64) -> Result<Vec<u8>, Errno> {
    if cnt > 1024 {
        return Err(EINVAL);
    }
    let mut v = Vec::new();
    for k in 0..cnt {
        let base = get_u64(iov.wrapping_add(k * 16))?;
        let len = get_u64(iov.wrapping_add(k * 16).wrapping_add(8))? as usize;
        let take = len.min(MAX_IO - v.len());
        if take > 0 {
            let at = v.len();
            v.resize(at + take, 0);
            copy_from_user(base, &mut v[at..])?;
        }
    }
    Ok(v)
}

fn scatter(iov: u64, cnt: u64, data: &[u8]) -> Result<(), Errno> {
    let mut off = 0;
    for k in 0..cnt.min(1024) {
        if off >= data.len() {
            break;
        }
        let base = get_u64(iov.wrapping_add(k * 16))?;
        let len = get_u64(iov.wrapping_add(k * 16).wrapping_add(8))? as usize;
        let n = len.min(data.len() - off);
        copy_to_user(base, &data[off..off + n])?;
        off += n;
    }
    Ok(())
}

fn sendit(s: &Arc<Sock>, nb: bool, data: &[u8], flags: u64, dest: Option<Addr>) -> Result<u64, Errno> {
    if s.domain == crate::netlink::AF_NETLINK {
        if let Some(reply) = crate::netlink::handle(data, sched::cur().proc.pid) {
            push_dgram(s, &reply, Addr::Unix(Vec::new()));
        }
        return Ok(data.len() as u64);
    }
    if s.ty == SOCK_STREAM {
        stream_send(s, nb, data, flags).map(|n| n as u64)
    } else {
        dgram_send(s, nb, data, dest, flags).map(|n| n as u64)
    }
}

impl NetOps for Stack {
    fn socket(&self, domain: u64, ty: u64, protocol: u64) -> Result<Arc<File>, Errno> {
        let (d, t, p) = (domain as u32, ty as u32 & 0xf, protocol as u32);
        match d {
            AF_UNIX => {
                if (t != SOCK_STREAM && t != SOCK_DGRAM && t != SOCK_SEQPACKET) || p != 0 {
                    return Err(if p != 0 { EPROTONOSUPPORT } else { ESOCKTNOSUPPORT });
                }
            }
            AF_INET => match (t, p) {
                (SOCK_STREAM, 0 | 6) | (SOCK_DGRAM, 0 | 17 | 1) => {}
                // Raw ICMP only (busybox ping): receives echo replies with their IP header, sends the ICMP message as given.
                (3, 1) => {
                    if let Err(e) = crate::cred::require_for(crate::cred::Cap::NetRaw, "raw-socket") {
                        crate::netdef::inc(crate::netdef::C::RawDenied);
                        return Err(e);
                    }
                }
                (3, _) => return Err(EPROTONOSUPPORT),
                (SOCK_STREAM | SOCK_DGRAM, _) => return Err(EPROTONOSUPPORT),
                _ => return Err(ESOCKTNOSUPPORT),
            },
            crate::netlink::AF_NETLINK => {
                // NETLINK_ROUTE only (protocol 0), datagram or raw
                if t != SOCK_DGRAM && t != 3 {
                    return Err(ESOCKTNOSUPPORT);
                }
                if p != 0 {
                    return Err(EPROTONOSUPPORT);
                }
                return Ok(file_of(Sock::new(d, SOCK_DGRAM, 0)));
            }
            _ => return Err(EAFNOSUPPORT),
        }
        if d == AF_INET && INET_SOCKS.load(Ordering::Relaxed) >= crate::netdef::MAX_INET_SOCKS {
            crate::netdef::inc(crate::netdef::C::SockLimit);
            return Err(ENOBUFS);
        }
        let seq = d == AF_UNIX && t == SOCK_SEQPACKET;
        let s = Sock::new(d, if seq { SOCK_STREAM } else { t }, if p == 0 { if t == SOCK_STREAM { 6 } else { 17 } } else { p });
        s.seq.store(seq, Ordering::Relaxed);
        s.set_cred_cur();
        if t == 3 {
            RAW_ICMP.lock().push(Arc::downgrade(&s));
        }
        Ok(file_of(s))
    }

    fn socketpair(&self, domain: u64, ty: u64, _protocol: u64) -> Result<(Arc<File>, Arc<File>), Errno> {
        let t = ty as u32 & 0xf;
        if domain as u32 != AF_UNIX {
            return Err(EOPNOTSUPP);
        }
        if t != SOCK_STREAM && t != SOCK_DGRAM && t != SOCK_SEQPACKET {
            return Err(ESOCKTNOSUPPORT);
        }
        let seq = t == SOCK_SEQPACKET;
        let (a, b) = pair(AF_UNIX, if seq { SOCK_STREAM } else { t });
        for x in [&a, &b] {
            x.seq.store(seq, Ordering::Relaxed);
            x.set_cred_cur();
        }
        Ok((file_of(a), file_of(b)))
    }

    fn accept(&self, f: &Arc<File>, addr: u64, addrlen: u64, _flags: u64) -> Result<Arc<File>, Errno> {
        let s = sock_of(f)?;
        if s.ty != SOCK_STREAM {
            return Err(EOPNOTSUPP);
        }
        let c = accept(&s, f.nonblock())?;
        let pa = c.inner.lock().peer_addr.clone();
        put_addr(c.domain, &pa, addr, addrlen)?;
        Ok(file_of(c))
    }

    fn call(&self, nr: u64, f: &Arc<File>, a: &[u64; 6]) -> Result<u64, Errno> {
        let s = sock_of(f)?;
        let nb = f.nonblock();
        match nr {
            200 => {
                if s.domain == crate::netlink::AF_NETLINK {
                    return Ok(0); // the port id is the process id; no groups
                }
                s.bind(read_addr(s.domain, a[1], a[2])?)?;
                Ok(0)
            }
            201 => {
                if s.ty != SOCK_STREAM {
                    return Err(EOPNOTSUPP);
                }
                if s.inner.lock().local.is_none() {
                    s.autobind_stream()?;
                }
                let mut i = s.inner.lock();
                if i.st == St::Connected {
                    return Err(EINVAL);
                }
                i.st = St::Listening;
                i.backlog_max = (a[1] as i64).clamp(1, crate::netdef::BACKLOG_MAX as i64) as usize;
                Ok(0)
            }
            203 => {
                connect(&s, nb, read_addr(s.domain, a[1], a[2])?)?;
                Ok(0)
            }
            204 => {
                let l = s.inner.lock().local.clone();
                put_addr(s.domain, &l, a[1], a[2])?;
                Ok(0)
            }
            205 => {
                let (pa, st) = {
                    let i = s.inner.lock();
                    (i.peer_addr.clone(), i.st)
                };
                if pa.is_none() && st != St::Connected {
                    return Err(ENOTCONN);
                }
                put_addr(s.domain, &pa, a[1], a[2])?;
                Ok(0)
            }
            206 => {
                let dest = if a[4] != 0 { Some(read_addr(s.domain, a[4], a[5])?) } else { None };
                let flags = a[3];
                let total = a[2] as usize;
                let mut done = 0usize;
                loop {
                    let n = (total - done).min(if s.is_seq() { 65536 } else if s.ty == SOCK_STREAM { 65536 } else { 65507 + 1 });
                    let mut buf = alloc::vec![0u8; n];
                    copy_from_user(a[1].wrapping_add(done as u64), &mut buf)?;
                    match sendit(&s, nb, &buf, flags, dest.clone()) {
                        Ok(k) => {
                            done += k as usize;
                            if k as usize != n || done >= total || s.ty != SOCK_STREAM {
                                return Ok(done as u64);
                            }
                        }
                        Err(e) => return if done > 0 { Ok(done as u64) } else { Err(e) },
                    }
                }
            }
            207 => {
                let n = (a[2] as usize).min(MAX_IO);
                let mut buf = alloc::vec![0u8; n];
                let (got, from, full) = if s.ty == SOCK_STREAM {
                    let g = stream_recv(&s, nb, &mut buf, a[3])?;
                    (g, s.inner.lock().peer_addr.clone(), g)
                } else {
                    dgram_recv_full(&s, nb, &mut buf, a[3])?
                };
                copy_to_user(a[1], &buf[..got])?;
                put_addr(s.domain, &from, a[4], a[5])?;
                Ok(if a[3] & MSG_TRUNC != 0 && s.ty != SOCK_STREAM { full as u64 } else { got as u64 })
            }
            208 => {
                let len = (a[4] as usize).min(256);
                let mut v = alloc::vec![0u8; len];
                copy_from_user(a[3], &mut v)?;
                s.inner.lock().opts.insert((a[1] as u32, a[2] as u32), v);
                Ok(0)
            }
            209 => {
                let (lvl, name) = (a[1] as u32, a[2] as u32);
                let cap = get_u32(a[4])? as usize;
                let sock_err = if s.is_wire() { crate::tcp::take_error(&s) } else { 0 };
                let i = s.inner.lock();
                let int = |v: u32| v.to_le_bytes().to_vec();
                let out = if lvl == SOL_SOCKET {
                    match name {
                        SO_TYPE => int(if s.is_seq() { SOCK_SEQPACKET } else { s.ty }),
                        SO_PEERCRED => {
                            let peer = i.peer.as_ref().and_then(|w| w.upgrade());
                            let c = match (peer, i.st) {
                                (Some(p), _) => p.inner.lock().cred,
                                (None, St::Connected) => [0, 65534, 65534],
                                _ => [0, 4294967295, 4294967295],
                            };
                            let mut v = Vec::new();
                            for x in c {
                                v.extend_from_slice(&x.to_le_bytes());
                            }
                            v
                        }
                        SO_ERROR => int(sock_err),
                        SO_ACCEPTCONN => int((i.st == St::Listening) as u32),
                        SO_DOMAIN => int(s.domain),
                        SO_PROTOCOL => int(s.proto),
                        SO_SNDBUF | SO_RCVBUF => int(2 * CAP as u32),
                        _ => i.opts.get(&(lvl, name)).cloned().unwrap_or(int(0)),
                    }
                } else {
                    i.opts.get(&(lvl, name)).cloned().unwrap_or(int(0))
                };
                drop(i);
                let n = out.len().min(cap);
                copy_to_user(a[3], &out[..n])?;
                put_u32(a[4], n as u32)?;
                Ok(0)
            }
            210 => {
                let how = a[1];
                if how > 2 {
                    return Err(EINVAL);
                }
                let peer = {
                    let mut i = s.inner.lock();
                    if s.ty == SOCK_STREAM && i.st != St::Connected {
                        return Err(ENOTCONN);
                    }
                    if how == 0 || how == 2 {
                        i.rd_shut = true;
                    }
                    if how == 1 || how == 2 {
                        i.wr_shut = true;
                    }
                    i.peer.as_ref().and_then(|w| w.upgrade())
                };
                if s.is_wire() && (how == 1 || how == 2) {
                    crate::tcp::shutdown_write(&s);
                }
                if let Some(p) = peer {
                    if (how == 1 || how == 2) && s.ty == SOCK_STREAM {
                        p.inner.lock().fin = true;
                    }
                    wake(&p);
                }
                wake(&s);
                Ok(0)
            }
            211 => {
                let m = a[1];
                let (name, namelen, iov, iovlen) = (get_u64(m)?, get_u32(m.wrapping_add(8))? as u64, get_u64(m.wrapping_add(16))?, get_u64(m.wrapping_add(24))?);
                let data = gather(iov, iovlen)?;
                let dest = if name != 0 && namelen != 0 { Some(read_addr(s.domain, name, namelen)?) } else { None };
                let (ctl, ctllen) = (get_u64(m.wrapping_add(32))?, get_u64(m.wrapping_add(40))?);
                if ctl != 0 && ctllen >= 16 && s.ty == SOCK_STREAM && s.domain == AF_UNIX {
                    let mut fds: Vec<Arc<File>> = Vec::new();
                    let mut off = 0u64;
                    while off.saturating_add(16) <= ctllen {
                        let (len, level, ty) = (get_u64(ctl.wrapping_add(off))?, get_u32(ctl.wrapping_add(off).wrapping_add(8))?, get_u32(ctl.wrapping_add(off).wrapping_add(12))?);
                        if len < 16 || len > ctllen - off {
                            break;
                        }
                        if level == 1 && ty == 1 {
                            let tbl = sched::cur().proc.files();
                            for k in 0..((len - 16) / 4).min(254) {
                                fds.push(tbl.get(get_u32(ctl.wrapping_add(off).wrapping_add(16 + k * 4))? as i32 as i64)?);
                            }
                        }
                        off = off.saturating_add(len.saturating_add(7) & !7);
                    }
                    if fds.len() > 253 {
                        return Err(EINVAL);
                    }
                    let mut o = if fds.is_empty() { None } else { Some(fds) };
                    return stream_send_x(&s, nb, &data, a[2], &mut o).map(|n| n as u64);
                }
                sendit(&s, nb, &data, a[2], dest)
            }
            212 => {
                let m = a[1];
                let (name, iov, iovlen) = (get_u64(m)?, get_u64(m.wrapping_add(16))?, get_u64(m.wrapping_add(24))?);
                let mut total = 0usize;
                for k in 0..iovlen.min(1024) {
                    total = total.saturating_add(get_u64(iov.wrapping_add(k * 16 + 8))? as usize);
                }
                let mut buf = alloc::vec![0u8; total.min(MAX_IO)];
                let mut rfds: Vec<Arc<File>> = Vec::new();
                let (got, from, full) = if s.ty == SOCK_STREAM {
                    let g = stream_recv_x(&s, nb, &mut buf, a[2], &mut rfds)?;
                    (g, s.inner.lock().peer_addr.clone(), g)
                } else {
                    dgram_recv_full(&s, nb, &mut buf, a[2])?
                };
                scatter(iov, iovlen, &buf[..got])?;
                let (ctl, ctllen) = (get_u64(m.wrapping_add(32))?, get_u64(m.wrapping_add(40))?);
                let mut ctl_used = 0u64;
                let mut mflags = 0u32;
                if !rfds.is_empty() {
                    let room = if ctl != 0 && ctllen >= 16 { ((ctllen - 16) / 4) as usize } else { 0 };
                    let n = rfds.len().min(room);
                    if n < rfds.len() {
                        mflags |= 8; // MSG_CTRUNC
                    }
                    if n > 0 {
                        let tbl = sched::cur().proc.files();
                        let lim = sched::cur().proc.rlimits.lock()[7].0.min(1 << 16) as usize;
                        let cx = a[2] & 0x4000_0000 != 0; // MSG_CMSG_CLOEXEC
                        let mut hdr = alloc::vec![0u8; 16 + n * 4];
                        hdr[0..8].copy_from_slice(&((16 + n * 4) as u64).to_le_bytes());
                        hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
                        hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
                        for (k, f) in rfds.drain(..n).enumerate() {
                            let fd = tbl.alloc(f, 0, cx, lim)?;
                            hdr[16 + k * 4..20 + k * 4].copy_from_slice(&(fd as u32).to_le_bytes());
                        }
                        copy_to_user(ctl, &hdr)?;
                        ctl_used = ((16 + n * 4 + 7) & !7) as u64;
                    }
                }
                put_u64_at(m.wrapping_add(40), ctl_used)?;
                if name != 0 {
                    let b = addr_bytes(s.domain, &from);
                    let cap = get_u32(m.wrapping_add(8))? as usize;
                    copy_to_user(name, &b[..b.len().min(cap)])?;
                    put_u32(m.wrapping_add(8), b.len() as u32)?;
                }
                if full > got && s.ty != SOCK_STREAM {
                    mflags |= 0x20; // MSG_TRUNC
                }
                put_u32(m.wrapping_add(48), mflags)?;
                Ok(if a[2] & MSG_TRUNC != 0 && s.ty != SOCK_STREAM { full as u64 } else { got as u64 })
            }
            _ => Err(ENOSYS),
        }
    }
}

fn put_u64_at(p: u64, v: u64) -> Result<(), Errno> {
    copy_to_user(p, &v.to_le_bytes())
}

impl Sock {
    fn autobind_stream(self: &Arc<Self>) -> Result<(), Errno> {
        if self.domain == AF_INET {
            self.bind(Addr::Inet(0x7f00_0001, 0))
        } else {
            Err(EINVAL)
        }
    }
}

impl Sock {
    pub(crate) fn is_wire(&self) -> bool {
        self.wire.load(Ordering::Acquire)
    }
    pub(crate) fn set_wire(&self) {
        self.wire.store(true, Ordering::Release);
    }
}

/// The listening TCP socket bound to `port` (any address), if any.
pub(crate) fn lookup_listener(port: u16) -> Option<Arc<Sock>> {
    lookup(0, &Addr::Inet(0, port))
}

/// A TCP socket for a connection that arrived on the wire (state set by tcp.rs).
pub(crate) fn new_wire_sock(local: Addr, peer: Addr) -> Arc<Sock> {
    let s = Sock::new(AF_INET, SOCK_STREAM, 6);
    {
        let mut i = s.inner.lock();
        i.st = St::Connected;
        i.local = Some(local);
        i.peer_addr = Some(peer);
    }
    s.set_wire();
    s
}

fn push_dgram(s: &Arc<Sock>, data: &[u8], from: Addr) {
    {
        let mut i = s.inner.lock();
        if i.closed || i.dgrams.len() >= MAX_DGRAMS || i.dgram_bytes + data.len() > crate::netdef::WIRE_DGRAM_BYTES {
            crate::netdef::inc(crate::netdef::C::UdpRcvbufDrop);
            return;
        }
        i.dgram_bytes += data.len();
        i.dgrams.push_back((data.to_vec(), Some(from)));
    }
    wake(s);
}

/// A UDP datagram that arrived on the wire.
pub fn deliver_udp(dport: u16, src: u32, sport: u16, data: &[u8]) {
    let Some(s) = lookup(1, &Addr::Inet(0, dport)) else { return };
    if let Some(Addr::Inet(rip, rport)) = s.inner.lock().peer_addr.clone() {
        if !loopback(rip) && (rip, rport) != (src, sport) {
            return; // connected socket: only its peer
        }
    }
    push_dgram(&s, data, Addr::Inet(src, sport));
}

/// An ICMP echo reply for the ping socket whose identifier is `id`.
pub fn deliver_icmp(id: u16, src: u32, msg: &[u8], ip_packet: &[u8]) {
    if let Some(s) = lookup(4, &Addr::Inet(0, id)) {
        push_dgram(&s, msg, Addr::Inet(src, 0));
    }
    let raws: Vec<Arc<Sock>> = {
        let mut r = RAW_ICMP.lock();
        r.retain(|w| w.strong_count() > 0);
        r.iter().filter_map(|w| w.upgrade()).collect()
    };
    for s in raws {
        push_dgram(&s, ip_packet, Addr::Inet(src, 0));
    }
}

static RAW_ICMP: Spinlock<Vec<Weak<Sock>>> = Spinlock::new(Vec::new());

static STACK: Stack = Stack;

pub fn init() {
    crate::net::register(&STACK);
}
