// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! L2CAP sockets (`AF_BLUETOOTH`, `BTPROTO_L2CAP`, `SOCK_SEQPACKET` / `SOCK_STREAM`), the BlueZ ABI
//! (`struct sockaddr_l2`, `SOL_L2CAP`/`L2CAP_OPTIONS`, `SOL_BLUETOOTH`/`BT_SECURITY`).
//!
//! Dynamic channels in basic mode over BR/EDR ACL links (connect to a PSM, listen/accept on a PSM)
//! and the LE fixed channel for ATT (connect/accept with `l2_cid = 4`).  The protocol state
//! machine is the pure engine of `l2cap_proto` (host-tested); this file ties it to sockets, ACL
//! links and HCI connection events.
//!
//! NOT implemented: enhanced retransmission / streaming / flow control modes, LE credit-based
//! channels, connectionless data, encryption and authentication (`BT_SECURITY` above LOW is
//! refused with EOPNOTSUPP rather than pretended), `BT_DEFER_SETUP`, SMP, RFCOMM on top.
//!
//! NOT TESTED WITH ANY REAL CONTROLLER OR PEER.

use super::bt::{self, HciDev};
use super::hci_proto::*;
use super::l2cap_proto::*;
use crate::errno::*;
use crate::fs::{File, FileObject, POLLERR, POLLHUP, POLLIN, POLLOUT};
use crate::sync::Spinlock;
use crate::task::{Process, WaitQueue};
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;

const SOCK_STREAM: u32 = 1;
const SOCK_SEQPACKET: u32 = 5;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const SOL_SOCKET: u64 = 1;
const SOL_L2CAP: u64 = 6;
const SOL_BLUETOOTH: u64 = 274;
const L2CAP_OPTIONS: u64 = 1;
const L2CAP_CONNINFO: u64 = 2;
const BT_SECURITY: u64 = 4;
const BT_SNDMTU: u64 = 12;
const BT_RCVMTU: u64 = 13;
const SO_ERROR: u64 = 4;
const SO_TYPE: u64 = 3;
const CONNECT_TICKS: u64 = 1000; // 10 s
const LE_CONNECT_TICKS: u64 = 2000;
const CREDIT_WAIT_MS: u64 = 2000;

const BDADDR_BREDR: u8 = 0;
const BDADDR_LE_PUBLIC: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St {
    New,
    Bound,
    Connecting,
    Connected,
    Listening,
    Closed,
}

struct S {
    state: St,
    psm: u16,
    cid: u16, // fixed channel (ATT) or 0
    local: [u8; 6],
    peer: [u8; 6],
    peer_type: u8,
    dev: Option<u16>,
    handle: u16,
    scid: u16,
    imtu: u16,
    omtu: u16,
    rx: VecDeque<Vec<u8>>,
    backlog: VecDeque<Arc<L2capSocket>>,
    max_backlog: usize,
    parent: Option<Weak<L2capSocket>>,
    err: Option<Errno>,
    /// The peer / link closed it: reads return 0 once the queue is drained.
    hup: bool,
}

pub struct L2capSocket {
    kind: u32,
    inner: Spinlock<S>,
    wq: WaitQueue,
    me: Weak<L2capSocket>,
}

struct KLink {
    dev: u16,
    handle: u16, // 0 while the connection is being created
    peer: [u8; 6],
    ty: u8,
    le: bool,
    up: bool,
    failed: Option<Errno>,
    engine: Link,
    asm: Assembler,
    socks: Vec<Weak<L2capSocket>>,
    /// Incoming channels still being configured (strong references: nothing else owns them yet).
    pending: Vec<Arc<L2capSocket>>,
}

static LINKS: Spinlock<Vec<KLink>> = Spinlock::new(Vec::new());

/// Sockets whose last reference was dropped while a lock was held: dropping a socket takes LINKS
/// (`detach`), so under LINKS it is deferred here and done by `empty_grave` once the locks are gone.
static GRAVE: Spinlock<Vec<Arc<L2capSocket>>> = Spinlock::new(Vec::new());

/// A socket reference that, when dropped, goes to the GRAVE instead of dropping the socket.
struct Held(Option<Arc<L2capSocket>>);

impl core::ops::Deref for Held {
    type Target = Arc<L2capSocket>;
    fn deref(&self) -> &Arc<L2capSocket> {
        self.0.as_ref().unwrap()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(a) = self.0.take() {
            GRAVE.lock().push(a);
        }
    }
}

fn up(w: &Weak<L2capSocket>) -> Option<Held> {
    w.upgrade().map(|a| Held(Some(a)))
}

fn empty_grave() {
    let v = core::mem::take(&mut *GRAVE.lock());
    drop(v);
}

/// Take a link's not-yet-open child sockets out before the link record goes away.
fn retire(l: &mut KLink) {
    GRAVE.lock().append(&mut l.pending);
}
static LISTENERS: Spinlock<Vec<Weak<L2capSocket>>> = Spinlock::new(Vec::new());

pub fn reset() {
    let links = core::mem::take(&mut *LINKS.lock());
    drop(links);
    *LISTENERS.lock() = Vec::new();
    empty_grave();
}

fn new_socket(kind: u32) -> Arc<L2capSocket> {
    Arc::new_cyclic(|me| L2capSocket {
        kind,
        me: me.clone(),
        inner: Spinlock::new(S { state: St::New, psm: 0, cid: 0, local: [0; 6], peer: [0; 6], peer_type: 0, dev: None, handle: 0, scid: 0, imtu: DEFAULT_MTU, omtu: DEFAULT_MTU, rx: VecDeque::new(), backlog: VecDeque::new(), max_backlog: 0, parent: None, err: None, hup: false }),
        wq: WaitQueue::new(),
    })
}

pub fn sys_socket(p: &Process, type_flags: u64) -> Result<u64, Errno> {
    let kind = (type_flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) as u32;
    if kind != SOCK_SEQPACKET && kind != SOCK_STREAM {
        return Err(ESOCKTNOSUPPORT);
    }
    let sock = new_socket(kind);
    let flags = if type_flags & SOCK_NONBLOCK != 0 { crate::fs::O_NONBLOCK } else { 0 };
    p.files.lock().install(File::object(sock, flags), type_flags & SOCK_CLOEXEC != 0, 0).map(|fd| fd as u64)
}

// ---------------------------------------------------------------------------
// sockaddr_l2
// ---------------------------------------------------------------------------

struct Addr {
    psm: u16,
    bdaddr: [u8; 6],
    cid: u16,
    ty: u8,
}

fn read_addr(p: &Process, addr: u64, len: u64) -> Result<Addr, Errno> {
    use crate::syscall::uread;
    let mut raw = [0u8; 14];
    let n = (len as usize).min(14);
    if n < 12 {
        return Err(EINVAL);
    }
    uread(p, addr, &mut raw[..n])?;
    if u16::from_le_bytes([raw[0], raw[1]]) as u64 != bt::AF_BLUETOOTH {
        return Err(EINVAL);
    }
    Ok(Addr { psm: u16::from_le_bytes([raw[2], raw[3]]), bdaddr: raw[4..10].try_into().unwrap(), cid: u16::from_le_bytes([raw[10], raw[11]]), ty: raw[12] })
}

fn addr_bytes(psm: u16, bdaddr: &[u8; 6], cid: u16, ty: u8) -> [u8; 14] {
    let mut b = [0u8; 14];
    b[0..2].copy_from_slice(&(bt::AF_BLUETOOTH as u16).to_le_bytes());
    b[2..4].copy_from_slice(&psm.to_le_bytes());
    b[4..10].copy_from_slice(bdaddr);
    b[10..12].copy_from_slice(&cid.to_le_bytes());
    b[12] = ty;
    b
}

/// A PSM must have the least significant bit of its low octet set and of its high octet clear (spec).
fn valid_psm(psm: u16) -> bool {
    psm & 1 == 1 && psm & 0x0100 == 0
}

pub fn sys_bind(p: &Process, s: &L2capSocket, addr: u64, len: u64) -> Result<u64, Errno> {
    let a = read_addr(p, addr, len)?;
    let mut i = s.inner.lock();
    if i.state != St::New {
        return Err(EINVAL);
    }
    if a.cid == 0 && a.psm != 0 && !valid_psm(a.psm) {
        return Err(EINVAL);
    }
    if a.cid != 0 && a.cid != CID_ATT {
        return Err(EINVAL);
    }
    if a.bdaddr != [0; 6] {
        let found = bt::devices().into_iter().find(|d| d.info().bdaddr == a.bdaddr);
        match found {
            Some(d) => i.dev = Some(d.id),
            None => return Err(EADDRNOTAVAIL),
        }
    }
    i.local = a.bdaddr;
    i.psm = a.psm;
    i.cid = a.cid;
    i.state = St::Bound;
    Ok(0)
}

pub fn sys_listen(s: &L2capSocket, backlog: u64) -> Result<u64, Errno> {
    let mut i = s.inner.lock();
    if i.state != St::Bound || (i.psm == 0 && i.cid == 0) {
        return Err(EINVAL);
    }
    i.state = St::Listening;
    i.max_backlog = (backlog as usize).clamp(1, 16);
    drop(i);
    let mut l = LISTENERS.lock();
    l.retain(|w| w.strong_count() > 0);
    if !l.iter().any(|w| w.as_ptr() == s.me.as_ptr()) {
        l.push(s.me.clone());
    }
    Ok(0)
}

fn listener_for(psm: u16, dev: u16) -> Option<Held> {
    LISTENERS.lock().iter().filter_map(up).find(|s| {
        let i = s.inner.lock();
        i.state == St::Listening && i.psm == psm && i.cid == 0 && i.dev.is_none_or(|d| d == dev) && i.backlog.len() < i.max_backlog
    })
}

fn fixed_listener(cid: u16, dev: u16) -> Option<Held> {
    LISTENERS.lock().iter().filter_map(up).find(|s| {
        let i = s.inner.lock();
        i.state == St::Listening && i.cid == cid && i.dev.is_none_or(|d| d == dev) && i.backlog.len() < i.max_backlog
    })
}

fn any_listener(dev: u16) -> bool {
    LISTENERS.lock().iter().filter_map(up).any(|s| {
        let i = s.inner.lock();
        i.state == St::Listening && i.dev.is_none_or(|d| d == dev)
    })
}

// ---------------------------------------------------------------------------
// Sending frames
// ---------------------------------------------------------------------------

fn send_frame_blocking(d: &HciDev, handle: u16, cid: u16, payload: &[u8]) -> Result<(), Errno> {
    let mtu = d.info().acl_mtu as usize;
    for pkt in acl_packets(handle, &frame(cid, payload), mtu) {
        d.send_acl_credit(&pkt, CREDIT_WAIT_MS)?;
    }
    Ok(())
}

fn queue_frame(d: &HciDev, handle: u16, cid: u16, payload: &[u8]) {
    let mtu = d.info().acl_mtu as usize;
    for pkt in acl_packets(handle, &frame(cid, payload), mtu) {
        d.queue(PKT_ACL, pkt);
    }
}

// ---------------------------------------------------------------------------
// Connecting
// ---------------------------------------------------------------------------

fn deadline(ticks: u64) -> u64 {
    crate::arch::pic::ticks() + ticks
}

/// Sleep until `done` says so.  `done` takes its own locks (never hold a socket lock while taking LINKS).
fn wait_until(s: &L2capSocket, until: u64, nonblock: bool, mut done: impl FnMut() -> Option<Result<(), Errno>>) -> Result<(), Errno> {
    loop {
        if let Some(r) = done() {
            return r;
        }
        if nonblock {
            return Err(EINPROGRESS);
        }
        if crate::task::signal::pending() {
            return Err(EINTR);
        }
        if crate::arch::pic::ticks() >= until {
            return Err(ETIMEDOUT);
        }
        s.wq.sleep_until(Some(until));
    }
}

fn find_link<'a>(links: &'a mut [KLink], dev: u16, peer: &[u8; 6], ty: u8) -> Option<&'a mut KLink> {
    links.iter_mut().find(|l| l.dev == dev && &l.peer == peer && l.ty == ty)
}

pub fn sys_connect(f: &File, s: &Arc<L2capSocket>, p: &Process, addr: u64, len: u64) -> Result<u64, Errno> {
    let a = read_addr(p, addr, len)?;
    let nonblock = f.flags() & crate::fs::O_NONBLOCK != 0;
    {
        let i = s.inner.lock();
        match i.state {
            St::Connected => return Err(EISCONN),
            St::Connecting => {
                drop(i);
                return finish_connect(s, nonblock).map(|_| 0);
            }
            St::Listening | St::Closed => return Err(EINVAL),
            _ => {}
        }
    }
    let le = a.ty != BDADDR_BREDR || a.cid == CID_ATT;
    if !le && !valid_psm(a.psm) {
        return Err(if a.psm == 0 { EINVAL } else { EINVAL });
    }
    if le && a.cid != CID_ATT {
        return Err(EINVAL);
    }
    let ty = if le { if a.ty == 0 { BDADDR_LE_PUBLIC } else { a.ty } } else { BDADDR_BREDR };
    // the controller: the bound one, else the first that is powered
    let want = s.inner.lock().dev;
    let dev = match want {
        Some(id) => bt::device(id as u64)?,
        None => bt::devices().into_iter().find(|d| d.is_up()).ok_or(EHOSTUNREACH)?,
    };
    if !dev.is_up() {
        return Err(ENETDOWN);
    }
    {
        let mut i = s.inner.lock();
        i.dev = Some(dev.id);
        i.peer = a.bdaddr;
        i.peer_type = ty;
        i.psm = if le { 0 } else { a.psm };
        i.cid = if le { CID_ATT } else { 0 };
        i.state = St::Connecting;
        i.err = None;
    }
    // the link: reuse or create
    let create = {
        let mut links = LINKS.lock();
        match find_link(&mut links, dev.id, &a.bdaddr, ty) {
            Some(_) => false,
            None => {
                links.push(KLink { dev: dev.id, handle: 0, peer: a.bdaddr, ty, le, up: false, failed: None, engine: Link::new(), asm: Assembler::default(), socks: Vec::new(), pending: Vec::new() });
                true
            }
        }
    };
    if create {
        let r = if le {
            let mut par = Vec::new();
            par.extend_from_slice(&0x0060u16.to_le_bytes()); // scan interval
            par.extend_from_slice(&0x0030u16.to_le_bytes()); // scan window
            par.push(0); // filter policy: use the peer address
            par.push(if ty == 2 { 1 } else { 0 });
            par.extend_from_slice(&a.bdaddr);
            par.push(0); // own address type: public
            par.extend_from_slice(&0x0018u16.to_le_bytes());
            par.extend_from_slice(&0x0028u16.to_le_bytes());
            par.extend_from_slice(&0u16.to_le_bytes()); // latency
            par.extend_from_slice(&0x002au16.to_le_bytes()); // supervision timeout
            par.extend_from_slice(&0u16.to_le_bytes());
            par.extend_from_slice(&0u16.to_le_bytes());
            dev.command_status(opcode(8, 0x0d), &par)
        } else {
            let mut par = a.bdaddr.to_vec();
            par.extend_from_slice(&[0x18, 0xcc, 0x02, 0x00, 0x00, 0x00, 0x01]);
            dev.command_status(opcode(1, 5), &par)
        };
        if !matches!(r, Ok(0)) {
            LINKS.lock().retain(|l| !(l.dev == dev.id && l.peer == a.bdaddr && l.ty == ty && l.handle == 0));
            s.inner.lock().state = St::New;
            return Err(EHOSTUNREACH);
        }
    }
    // The waiting socket belongs to the link: connection events find it there.
    {
        let mut links = LINKS.lock();
        if let Some(l) = find_link(&mut links, dev.id, &a.bdaddr, ty) {
            l.socks.push(Arc::downgrade(s));
        }
    }
    finish_connect(s, nonblock).map(|_| 0)
}

/// Second half of connect(): wait for the link, then open the channel.
fn finish_connect(s: &Arc<L2capSocket>, nonblock: bool) -> Result<(), Errno> {
    let (dev_id, peer, ty, psm, cid) = {
        let i = s.inner.lock();
        (i.dev.unwrap_or(0), i.peer, i.peer_type, i.psm, i.cid)
    };
    let le = ty != BDADDR_BREDR;
    let until = deadline(if le { LE_CONNECT_TICKS } else { CONNECT_TICKS });
    // 1. the link
    let r = wait_until(s, until, nonblock, || {
        let st = find_link(&mut LINKS.lock(), dev_id, &peer, ty).map(|l| (l.up, l.handle, l.failed));
        let mut i = s.inner.lock();
        if let Some(e) = i.err.take() {
            return Some(Err(e));
        }
        match st {
            Some((true, h, _)) => {
                i.handle = h;
                Some(Ok(()))
            }
            Some((false, _, Some(e))) => Some(Err(e)),
            Some(_) => None,
            None => Some(Err(ECONNREFUSED)),
        }
    });
    if let Err(e) = r {
        if e != EINPROGRESS {
            abort_connect(s);
        }
        return Err(e);
    }
    // 2. the channel
    if le {
        // fixed channel: open as soon as the link is
        let mut i = s.inner.lock();
        if i.state == St::Connecting {
            i.state = St::Connected;
            i.omtu = 23;
            i.imtu = 517.min(MAX_PDU as u16);
        }
        return Ok(());
    }
    let Ok(d) = bt::device(dev_id as u64) else { return Err(ENODEV) };
    let started = s.inner.lock().scid != 0;
    if !started {
        let out = {
            let mut links = LINKS.lock();
            let Some(l) = find_link(&mut links, dev_id, &peer, ty) else { return Err(ECONNREFUSED) };
            let handle = l.handle;
            let imtu = s.inner.lock().imtu;
            match l.engine.connect(psm, imtu) {
                Some((scid, out)) => {
                    s.inner.lock().scid = scid;
                    Some((handle, out))
                }
                None => None,
            }
        };
        let Some((handle, out)) = out else { return Err(ENOMEM) };
        for o in out {
            if let Out::Frame(cid, payload) = o {
                send_frame_blocking(&d, handle, cid, &payload)?;
            }
        }
    }
    let r = wait_until(s, until, nonblock, || {
        let mut i = s.inner.lock();
        if let Some(e) = i.err.take() {
            return Some(Err(e));
        }
        match i.state {
            St::Connected => Some(Ok(())),
            St::Closed => Some(Err(ECONNREFUSED)),
            _ => None,
        }
    });
    if let Err(e) = &r {
        if *e != EINPROGRESS {
            abort_connect(s);
        }
    }
    r
}

fn abort_connect(s: &L2capSocket) {
    s.release();
}

pub fn sys_accept(p: &Process, f: &File, s: &L2capSocket, addr: u64, len_ptr: u64, flags: u64) -> Result<u64, Errno> {
    let nonblock = f.flags() & crate::fs::O_NONBLOCK != 0;
    let child = loop {
        {
            let mut i = s.inner.lock();
            if i.state != St::Listening {
                return Err(EINVAL);
            }
            if let Some(c) = i.backlog.pop_front() {
                break c;
            }
        }
        if nonblock {
            return Err(EAGAIN);
        }
        if crate::task::signal::pending() {
            return Err(EINTR);
        }
        s.wq.sleep();
    };
    let (psm, peer, ty, cid) = {
        let i = child.inner.lock();
        (i.psm, i.peer, i.peer_type, i.cid)
    };
    let nb = if flags & SOCK_NONBLOCK != 0 { crate::fs::O_NONBLOCK } else { 0 };
    let fd = p.files.lock().install(File::object(child, nb), flags & SOCK_CLOEXEC != 0, 0)?;
    if addr != 0 && len_ptr != 0 {
        if let Err(e) = write_sockaddr(p, addr, len_ptr, &addr_bytes(psm, &peer, cid, ty)) {
            let closed = p.files.lock().close(fd);
            drop(closed);
            return Err(e);
        }
    }
    Ok(fd)
}

fn write_sockaddr(p: &Process, addr: u64, len_ptr: u64, b: &[u8; 14]) -> Result<(), Errno> {
    use crate::syscall::{uread, uwrite};
    let mut raw = [0u8; 4];
    uread(p, len_ptr, &mut raw)?;
    let n = (u32::from_le_bytes(raw) as usize).min(14);
    uwrite(p, addr, &b[..n])?;
    uwrite(p, len_ptr, &14u32.to_le_bytes())
}

pub fn sys_getsockname(p: &Process, s: &L2capSocket, addr: u64, len_ptr: u64, peer: bool) -> Result<u64, Errno> {
    let i = s.inner.lock();
    let b = if peer {
        if i.state != St::Connected {
            return Err(ENOTCONN);
        }
        addr_bytes(i.psm, &i.peer, i.cid, i.peer_type)
    } else {
        let local = i.dev.and_then(|d| bt::device(d as u64).ok()).map(|d| d.info().bdaddr).unwrap_or(i.local);
        addr_bytes(i.psm, &local, i.cid, if i.peer_type == 0 { 0 } else { 1 })
    };
    drop(i);
    write_sockaddr(p, addr, len_ptr, &b).map(|_| 0)
}

pub fn sys_setsockopt(p: &Process, s: &L2capSocket, level: u64, name: u64, value: u64, len: u64) -> Result<u64, Errno> {
    use crate::syscall::uread;
    match (level, name) {
        (SOL_L2CAP, L2CAP_OPTIONS) => {
            let mut raw = [0u8; 12];
            let n = (len as usize).min(12);
            uread(p, value, &mut raw[..n])?;
            if n < 4 {
                return Err(EINVAL);
            }
            let (omtu, imtu) = (u16::from_le_bytes([raw[0], raw[1]]), u16::from_le_bytes([raw[2], raw[3]]));
            let mut i = s.inner.lock();
            if matches!(i.state, St::Connected | St::Connecting) {
                return Err(EINVAL);
            }
            if imtu >= MIN_MTU && (imtu as usize) <= MAX_PDU {
                i.imtu = imtu;
            }
            let _ = omtu; // the outgoing MTU is the peer's to announce
            if n >= 9 && raw[6] != 0 {
                return Err(EOPNOTSUPP); // only basic mode
            }
            Ok(0)
        }
        (SOL_BLUETOOTH, BT_SECURITY) => {
            let mut raw = [0u8; 2];
            uread(p, value, &mut raw[..(len as usize).min(2)])?;
            if raw[0] > 1 {
                // no authentication / encryption of links: refuse rather than pretend
                return Err(EOPNOTSUPP);
            }
            Ok(0)
        }
        (SOL_SOCKET, 2 | 7 | 8 | 13 | 20 | 21 | 32 | 33) => Ok(0),
        _ => Err(ENOPROTOOPT),
    }
}

pub fn sys_getsockopt(p: &Process, s: &L2capSocket, level: u64, name: u64, value: u64, len_ptr: u64) -> Result<u64, Errno> {
    use crate::syscall::{uread, uwrite};
    let i = s.inner.lock();
    let mut out = [0u8; 12];
    let n = match (level, name) {
        (SOL_L2CAP, L2CAP_OPTIONS) => {
            out[0..2].copy_from_slice(&i.omtu.to_le_bytes());
            out[2..4].copy_from_slice(&i.imtu.to_le_bytes());
            out[10..12].copy_from_slice(&63u16.to_le_bytes());
            12
        }
        (SOL_L2CAP, L2CAP_CONNINFO) => {
            if i.state != St::Connected {
                return Err(ENOTCONN);
            }
            out[0..2].copy_from_slice(&i.handle.to_le_bytes());
            6
        }
        (SOL_BLUETOOTH, BT_SECURITY) => {
            out[0] = 1; // BT_SECURITY_LOW
            2
        }
        (SOL_BLUETOOTH, BT_SNDMTU) => {
            out[..2].copy_from_slice(&i.omtu.to_le_bytes());
            2
        }
        (SOL_BLUETOOTH, BT_RCVMTU) => {
            out[..2].copy_from_slice(&i.imtu.to_le_bytes());
            2
        }
        (SOL_SOCKET, SO_ERROR) => {
            let e = i.err.map_or(0u32, |e| e.0 as u32);
            out[..4].copy_from_slice(&e.to_le_bytes());
            4
        }
        (SOL_SOCKET, SO_TYPE) => {
            out[..4].copy_from_slice(&s.kind.to_le_bytes());
            4
        }
        _ => return Err(ENOPROTOOPT),
    };
    drop(i);
    if level == SOL_SOCKET && name == SO_ERROR {
        s.inner.lock().err = None;
    }
    let mut l = [0u8; 4];
    uread(p, len_ptr, &mut l)?;
    let k = (u32::from_le_bytes(l) as usize).min(n);
    uwrite(p, value, &out[..k])?;
    uwrite(p, len_ptr, &(k as u32).to_le_bytes()).map(|_| 0)
}

pub fn sys_shutdown(s: &L2capSocket) -> Result<u64, Errno> {
    if s.inner.lock().state != St::Connected {
        return Err(ENOTCONN);
    }
    s.release();
    Ok(0)
}

// ---------------------------------------------------------------------------
// Closing
// ---------------------------------------------------------------------------

/// Drop the socket's channel: tell the peer, forget the socket, and let the link go when idle.
fn detach(me: *const L2capSocket, dev_id: Option<u16>, peer: [u8; 6], ty: u8, scid: u16, handle: u16, was: St) {
    let Some(dev_id) = dev_id else { return };
    if !matches!(was, St::Connected | St::Connecting) {
        return;
    }
    let mut frames = Vec::new();
    let mut hang_up = false;
    {
        let mut links = LINKS.lock();
        if let Some(l) = find_link(&mut links, dev_id, &peer, ty) {
            l.socks.retain(|w| w.strong_count() > 0 && w.as_ptr() != me);
            if scid != 0 {
                frames = l.engine.disconnect(scid);
            }
            let chans_left = l.engine.chans.iter().any(|c| c.scid != scid);
            hang_up = l.socks.is_empty() && !chans_left && l.up && l.handle != 0;
        }
    }
    let Ok(d) = bt::device(dev_id as u64) else { return };
    for o in frames {
        if let Out::Frame(cid, payload) = o {
            queue_frame(&d, handle, cid, &payload);
        }
    }
    if hang_up {
        let mut par = handle.to_le_bytes().to_vec();
        par.push(0x13); // remote user terminated connection
        d.queue(PKT_COMMAND, command_packet(opcode(1, 6), &par));
    }
}

impl L2capSocket {
    pub fn me_arc(&self) -> Option<Arc<L2capSocket>> {
        self.me.upgrade()
    }

    fn release(&self) {
        let (dev_id, peer, ty, scid, handle, was) = {
            let mut i = self.inner.lock();
            let was = i.state;
            i.state = St::Closed;
            i.hup = true;
            (i.dev, i.peer, i.peer_type, i.scid, i.handle, was)
        };
        self.wq.wake_all();
        detach(self as *const _, dev_id, peer, ty, scid, handle, was);
    }
}

impl Drop for L2capSocket {
    fn drop(&mut self) {
        let (dev_id, peer, ty, scid, handle, was) = {
            let i = self.inner.lock();
            (i.dev, i.peer, i.peer_type, i.scid, i.handle, i.state)
        };
        detach(self as *const _, dev_id, peer, ty, scid, handle, was);
    }
}

// ---------------------------------------------------------------------------
// The file object
// ---------------------------------------------------------------------------

impl FileObject for L2capSocket {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        loop {
            {
                let mut i = self.inner.lock();
                if let Some(m) = i.rx.front_mut() {
                    let n = m.len().min(out.len());
                    out[..n].copy_from_slice(&m[..n]);
                    if self.kind == SOCK_STREAM && n < m.len() {
                        m.drain(..n);
                    } else {
                        i.rx.pop_front(); // SEQPACKET: the rest of an oversized message is dropped
                    }
                    return Ok(n);
                }
                if let Some(e) = i.err.take() {
                    return Err(e);
                }
                if i.hup || i.state == St::Closed {
                    return Ok(0);
                }
                if i.state != St::Connected {
                    return Err(ENOTCONN);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }

    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let _ = nonblock;
        let (dev_id, peer, ty, scid, cid, omtu, handle, state, hup) = {
            let i = self.inner.lock();
            (i.dev, i.peer, i.peer_type, i.scid, i.cid, i.omtu, i.handle, i.state, i.hup)
        };
        if state != St::Connected || hup {
            return Err(if hup { EPIPE } else { ENOTCONN });
        }
        let Some(dev_id) = dev_id else { return Err(ENOTCONN) };
        let d = bt::device(dev_id as u64)?;
        if !d.is_up() {
            return Err(ENETDOWN);
        }
        let (target_cid, handle) = if cid != 0 {
            if buf.len() > omtu as usize {
                return Err(EMSGSIZE);
            }
            (cid, handle)
        } else {
            let out = {
                let mut links = LINKS.lock();
                let Some(l) = find_link(&mut links, dev_id, &peer, ty) else { return Err(ENOTCONN) };
                l.engine.send(scid, buf).map(|o| (l.handle, o))
            };
            match out {
                Some((h, Out::Frame(c, _))) => (c, h),
                _ => return Err(EMSGSIZE),
            }
        };
        send_frame_blocking(&d, handle, target_cid, buf)?;
        Ok(buf.len())
    }

    fn poll(&self) -> u32 {
        let i = self.inner.lock();
        let mut r = 0;
        match i.state {
            St::Listening => {
                if !i.backlog.is_empty() {
                    r |= POLLIN;
                }
            }
            St::Connected => {
                r |= POLLOUT;
                if !i.rx.is_empty() {
                    r |= POLLIN;
                }
                if i.hup {
                    r |= POLLIN | POLLHUP;
                }
            }
            St::Closed => r |= POLLIN | POLLHUP | POLLOUT | if i.err.is_some() { POLLERR } else { 0 },
            _ => {
                if i.err.is_some() {
                    r |= POLLERR | POLLOUT;
                }
            }
        }
        r
    }

    fn mode(&self) -> u32 {
        0o140777
    }

    fn label(&self) -> &'static str {
        "socket:[l2cap]"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// HCI events and ACL data of the controllers
// ---------------------------------------------------------------------------

fn wake_link_socks(l: &KLink) {
    for w in l.socks.iter().filter_map(up) {
        w.wq.wake_all();
    }
    crate::fs::notify();
}

fn close_link_socks(l: &KLink, err: Errno) {
    for s in l.socks.iter().filter_map(up).chain(l.pending.iter().map(|a| Held(Some(a.clone())))) {
        let mut i = s.inner.lock();
        if i.state != St::Closed {
            if i.state != St::Connected {
                i.err = Some(err);
            }
            i.state = St::Closed;
            i.hup = true;
        }
        drop(i);
        s.wq.wake_all();
    }
    crate::fs::notify();
}

/// A link came up (outgoing: complete the waiting sockets; incoming: new record).
fn link_up(d: &HciDev, handle: u16, peer: [u8; 6], ty: u8, le: bool) {
    let mut links = LINKS.lock();
    match find_link(&mut links, d.id, &peer, ty) {
        Some(l) => {
            l.handle = handle;
            l.up = true;
            wake_link_socks(l);
        }
        None => {
            if links.len() < 16 {
                links.push(KLink { dev: d.id, handle, peer, ty, le, up: true, failed: None, engine: Link::new(), asm: Assembler::default(), socks: Vec::new(), pending: Vec::new() });
            }
        }
    }
    drop(links);
    // an LE link brought up by the peer while a socket listens on the ATT channel
    if le {
        if let Some(ls) = fixed_listener(CID_ATT, d.id) {
            let child = new_socket(ls.kind);
            {
                let mut i = child.inner.lock();
                i.state = St::Connected;
                i.dev = Some(d.id);
                i.peer = peer;
                i.peer_type = ty;
                i.cid = CID_ATT;
                i.handle = handle;
                i.omtu = 23;
                i.imtu = 517;
            }
            if let Some(l) = find_link(&mut LINKS.lock(), d.id, &peer, ty) {
                l.socks.push(Arc::downgrade(&child));
            }
            ls.inner.lock().backlog.push_back(child);
            ls.wq.wake_all();
            crate::fs::notify();
        }
    }
}

/// Remove link `i`: its sockets learn why, its not-yet-open children are retired.
fn drop_link(links: &mut Vec<KLink>, i: usize, e: Errno) {
    close_link_socks(&links[i], e);
    let mut l = links.remove(i);
    retire(&mut l);
}

pub fn on_event(d: &HciDev, ev: &[u8]) {
    on_event_inner(d, ev);
    empty_grave();
}

fn on_event_inner(d: &HciDev, ev: &[u8]) {
    if let Some(c) = parse_conn_complete(ev) {
        if c.link_type != 1 {
            return;
        }
        if c.status == 0 {
            link_up(d, c.handle, c.bdaddr, BDADDR_BREDR, false);
        } else {
            let mut links = LINKS.lock();
            if let Some(i) = links.iter().position(|l| l.dev == d.id && l.peer == c.bdaddr && l.ty == BDADDR_BREDR && !l.up) {
                let e = if c.status == 0x04 || c.status == 0x08 { ETIMEDOUT } else { ECONNREFUSED };
                links[i].failed = Some(e);
                drop_link(&mut links, i, e);
            }
        }
        return;
    }
    if let Some((status, handle, _role, ty, a)) = parse_le_conn_complete(ev) {
        let lt = if ty == 0 { BDADDR_LE_PUBLIC } else { 2 };
        if status == 0 {
            link_up(d, handle, a, lt, true);
        } else {
            let mut links = LINKS.lock();
            if let Some(i) = links.iter().position(|l| l.dev == d.id && l.le && !l.up && l.peer == a) {
                let e = if status == 0x08 || status == 0x04 { ETIMEDOUT } else { ECONNREFUSED };
                drop_link(&mut links, i, e);
            }
        }
        return;
    }
    if let Some((st, h, _)) = parse_disconn_complete(ev) {
        if st != 0 {
            return;
        }
        let mut links = LINKS.lock();
        if let Some(i) = links.iter().position(|l| l.dev == d.id && l.handle == h && l.up) {
            drop_link(&mut links, i, ECONNRESET);
        }
        return;
    }
    if let Some((addr, _class, link_type)) = parse_conn_request(ev) {
        // Accept a BR/EDR connection when somebody listens, else refuse ("unacceptable BD_ADDR").
        if link_type == 1 && any_listener(d.id) {
            let mut par = addr.to_vec();
            par.push(0x01); // remain slave
            d.queue(PKT_COMMAND, command_packet(opcode(1, 9), &par));
        } else {
            let mut par = addr.to_vec();
            par.push(0x0f);
            d.queue(PKT_COMMAND, command_packet(opcode(1, 0x0a), &par));
        }
    }
}

fn deliver(l: &mut KLink, dev: &Arc<HciDev>, outs: Vec<Out>) {
    for o in outs {
        match o {
            Out::Frame(cid, payload) => queue_frame(dev, l.handle, cid, &payload),
            Out::Opened(scid) => {
                if let Some(s) = sock_of(l, scid) {
                    let parent = {
                        let mut i = s.inner.lock();
                        if let Some(c) = l.engine.chan(scid) {
                            i.omtu = c.omtu;
                            i.imtu = c.imtu;
                        }
                        i.state = St::Connected;
                        i.parent.take()
                    };
                    // an incoming channel is complete: it leaves the pending list for the listener's backlog
                    let strong = l.pending.iter().position(|c| Arc::ptr_eq(c, &s)).map(|k| l.pending.remove(k));
                    match (parent.and_then(|p| up(&p)), strong) {
                        (Some(p), Some(child)) => {
                            let mut pi = p.inner.lock();
                            if pi.backlog.len() < pi.max_backlog {
                                pi.backlog.push_back(child);
                            } else {
                                GRAVE.lock().push(child);
                            }
                            drop(pi);
                            p.wq.wake_all();
                        }
                        (_, Some(child)) => GRAVE.lock().push(child),
                        _ => s.wq.wake_all(),
                    }
                }
            }
            Out::Refused(scid, _result) => {
                if let Some(s) = sock_of(l, scid) {
                    let mut i = s.inner.lock();
                    i.err = Some(ECONNREFUSED);
                    i.state = St::Closed;
                    i.hup = true;
                    drop(i);
                    s.wq.wake_all();
                }
            }
            Out::Incoming(scid, psm) => {
                if let Some(ls) = listener_for(psm, l.dev) {
                    let child = new_socket(ls.kind);
                    {
                        let mut i = child.inner.lock();
                        i.state = St::Connecting;
                        i.dev = Some(l.dev);
                        i.peer = l.peer;
                        i.peer_type = l.ty;
                        i.psm = psm;
                        i.scid = scid;
                        i.handle = l.handle;
                        i.parent = Some(Arc::downgrade(&ls));
                    }
                    l.socks.push(Arc::downgrade(&child));
                    l.pending.push(child); // the strong reference lives here until the channel is open
                }
            }
            Out::Closed(scid) => {
                if let Some(s) = sock_of(l, scid) {
                    let mut i = s.inner.lock();
                    i.state = St::Closed;
                    i.hup = true;
                    drop(i);
                    s.wq.wake_all();
                    if let Some(k) = l.pending.iter().position(|c| Arc::ptr_eq(c, &s)) {
                        let dead = l.pending.remove(k);
                        GRAVE.lock().push(dead);
                    }
                }
            }
            Out::Data(scid, data) => {
                if let Some(s) = sock_of(l, scid) {
                    let mut i = s.inner.lock();
                    if i.rx.len() < 256 {
                        i.rx.push_back(data);
                    }
                    drop(i);
                    s.wq.wake_all();
                }
            }
        }
    }
    crate::fs::notify();
}

fn sock_of(l: &KLink, scid: u16) -> Option<Held> {
    l.socks.iter().filter_map(up).find(|s| s.inner.lock().scid == scid)
}

pub fn on_acl(d: &HciDev, pkt: &[u8]) {
    on_acl_inner(d, pkt);
    empty_grave();
}

fn on_acl_inner(d: &HciDev, pkt: &[u8]) {
    if pkt.len() < 4 {
        return;
    }
    let handle = u16::from_le_bytes([pkt[0], pkt[1]]) & 0x0fff;
    let Ok(dev) = bt::device(d.id as u64) else { return };
    let mut links = LINKS.lock();
    let Some(l) = links.iter_mut().find(|l| l.dev == d.id && l.handle == handle && l.up) else { return };
    for (cid, payload) in l.asm.feed(pkt) {
        if l.le {
            match cid {
                CID_ATT => {
                    for s in l.socks.iter().filter_map(up) {
                        let mut i = s.inner.lock();
                        if i.cid == CID_ATT && i.state == St::Connected {
                            if i.rx.len() < 256 {
                                i.rx.push_back(payload.clone());
                            }
                            drop(i);
                            s.wq.wake_all();
                        }
                    }
                    crate::fs::notify();
                }
                CID_LE_SIGNALLING => {
                    // Connection Parameter Update Request: refuse politely; everything else is ignored
                    for (code, ident, _) in parse_signals(&payload) {
                        if code == 0x12 {
                            queue_frame(&dev, l.handle, CID_LE_SIGNALLING, &signal(0x13, ident, &1u16.to_le_bytes()));
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let dev_id = l.dev;
        let outs = l.engine.on_frame(cid, &payload, &|psm| listener_for(psm, dev_id).is_some());
        deliver(l, &dev, outs);
    }
}

pub fn dev_down(d: &HciDev) {
    dev_gone(d.id, ENETDOWN);
}

pub fn dev_removed(d: &HciDev) {
    dev_gone(d.id, ENODEV);
}

fn dev_gone(id: u16, e: Errno) {
    {
        let mut links = LINKS.lock();
        while let Some(i) = links.iter().position(|l| l.dev == id) {
            drop_link(&mut links, i, e);
        }
    }
    empty_grave();
}
