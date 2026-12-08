// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Unix domain sockets (AF_UNIX): stream, sequenced-packet and datagram.
//!
//! The local IPC transport of a desktop system: Wayland, D-Bus and friends.
//! Besides bytes, a message can carry open files (`SCM_RIGHTS`), which is how
//! a Wayland client hands its frame buffers to the compositor.
//!
//! Structure: each socket owns its *receive* queue; sending means appending to
//! the peer's queue.  Peers reference each other weakly, so closing one end
//! never keeps the other alive.  Two socket locks are never held at once.
//!
//! Known limitation: a socket sent over itself (or any cycle of queued
//! descriptors) is not garbage-collected until the queue is read or closed.

use super::ramfs::{self, Kind};
use super::{File, FileObject, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, notify};
use crate::errno::*;
use crate::sync::Spinlock;
use crate::task::{self, WaitQueue, signal};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;

pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_SEQPACKET: u32 = 5;

/// Bytes a receive queue may hold before senders block.
pub const BUFFER_SIZE: usize = 212_992;
/// Largest single datagram / packet.
const MAX_PACKET: usize = 131_072;
const MAX_BACKLOG: usize = 128;
const SIGPIPE: i32 = 13;

/// A socket name: the bytes of `sun_path` (empty = unnamed; leading NUL = abstract).
pub type Addr = Vec<u8>;

struct Msg {
    data: Vec<u8>,
    /// Bytes of `data` already consumed (stream sockets read partially).
    off: usize,
    fds: Vec<Arc<File>>,
    sender_pid: u32,
    from: Addr,
}

enum State {
    Idle,
    Listening { backlog: VecDeque<Arc<Socket>>, max: usize },
    Connected,
}

struct Inner {
    state: State,
    peer: Weak<Socket>,
    rx: VecDeque<Msg>,
    rx_bytes: usize,
    /// No more data will arrive (peer closed or stopped sending, or we stopped reading).
    eof: bool,
    /// We no longer accept data: senders get EPIPE.
    rd_closed: bool,
    /// We shut down our sending side.
    wr_closed: bool,
    /// The peer socket has been closed.
    peer_closed: bool,
    local: Addr,
    remote: Addr,
    /// Process that created the socket (or called `connect`): reported to the peer by SO_PEERCRED.
    owner_pid: u32,
    peer_pid: u32,
    passcred: bool,
}

pub struct Socket {
    pub kind: u32,
    me: Weak<Socket>,
    inner: Spinlock<Inner>,
    /// Woken on every change to this socket's queue, backlog or state.
    wq: WaitQueue,
}

/// What one receive call produced.
pub struct Received {
    pub len: usize,
    /// Full length of the packet (datagram/seqpacket), which may exceed `len`.
    pub full_len: usize,
    pub fds: Vec<Arc<File>>,
    pub sender_pid: u32,
    pub from: Addr,
}

/// Sockets bound in the abstract namespace.
static ABSTRACT: Spinlock<BTreeMap<Addr, Weak<Socket>>> = Spinlock::new(BTreeMap::new());

pub fn reset() {
    *ABSTRACT.lock() = BTreeMap::new();
}

fn is_abstract(addr: &[u8]) -> bool {
    addr.first() == Some(&0)
}

fn path_of(addr: &[u8]) -> Result<&str, Errno> {
    core::str::from_utf8(addr).map_err(|_| EINVAL)
}

/// Find the socket bound to `addr` (paths are resolved relative to `cwd`).
fn resolve(addr: &[u8], cwd: &str) -> Result<Arc<Socket>, Errno> {
    if addr.is_empty() {
        return Err(EINVAL);
    }
    if is_abstract(addr) {
        return ABSTRACT.lock().get(addr).and_then(Weak::upgrade).ok_or(ECONNREFUSED);
    }
    let found = ramfs::lookup(cwd, path_of(addr)?, true)?;
    ramfs::permission(&found.inode, ramfs::MAY_WRITE)?;
    match &found.inode.kind {
        // The file can outlive its socket; then nobody is listening.
        Kind::Socket(sock) => sock.upgrade().ok_or(ECONNREFUSED),
        _ => Err(ECONNREFUSED),
    }
}

impl Socket {
    pub fn new(kind: u32, owner_pid: u32) -> Arc<Socket> {
        Arc::new_cyclic(|me| Socket {
            kind,
            me: me.clone(),
            inner: Spinlock::new(Inner {
                state: State::Idle,
                peer: Weak::new(),
                rx: VecDeque::new(),
                rx_bytes: 0,
                eof: false,
                rd_closed: false,
                wr_closed: false,
                peer_closed: false,
                local: Vec::new(),
                remote: Vec::new(),
                owner_pid,
                peer_pid: 0,
                passcred: false,
            }),
            wq: WaitQueue::new(),
        })
    }

    /// `socketpair`.
    pub fn pair(kind: u32, pid: u32) -> (Arc<Socket>, Arc<Socket>) {
        let (a, b) = (Socket::new(kind, pid), Socket::new(kind, pid));
        for (x, y) in [(&a, &b), (&b, &a)] {
            let mut i = x.inner.lock();
            i.state = State::Connected;
            i.peer = Arc::downgrade(y);
            i.peer_pid = pid;
        }
        (a, b)
    }

    fn changed(&self) {
        self.wq.wake_all();
        notify();
    }

    pub fn bind(&self, addr: &[u8], cwd: &str, perm: u32) -> Result<(), Errno> {
        if addr.is_empty() {
            return Err(EINVAL); // autobind is not supported
        }
        if !self.inner.lock().local.is_empty() {
            return Err(EINVAL);
        }
        if is_abstract(addr) {
            let mut names = ABSTRACT.lock();
            if names.get(addr).is_some_and(|w| w.upgrade().is_some()) {
                return Err(EADDRINUSE);
            }
            names.insert(addr.to_vec(), self.me.clone());
        } else {
            let (dir, name) =
                ramfs::lookup_parent(cwd, path_of(addr)?).map_err(|e| if e == EEXIST { EADDRINUSE } else { e })?;
            ramfs::create(&dir.inode, &name, Kind::Socket(self.me.clone()), perm)
                .map_err(|e| if e == EEXIST { EADDRINUSE } else { e })?;
        }
        self.inner.lock().local = addr.to_vec();
        Ok(())
    }

    pub fn listen(&self, backlog: usize) -> Result<(), Errno> {
        if self.kind == SOCK_DGRAM {
            return Err(EOPNOTSUPP);
        }
        let max = backlog.clamp(1, MAX_BACKLOG);
        let mut i = self.inner.lock();
        if i.local.is_empty() {
            return Err(EINVAL);
        }
        match &mut i.state {
            State::Idle => i.state = State::Listening { backlog: VecDeque::new(), max },
            State::Listening { max: m, .. } => *m = max,
            State::Connected => return Err(EINVAL),
        }
        Ok(())
    }

    pub fn connect(&self, addr: &[u8], cwd: &str, pid: u32, nonblock: bool) -> Result<(), Errno> {
        let target = resolve(addr, cwd)?;
        if target.kind != self.kind {
            return Err(EPROTOTYPE);
        }
        if self.kind == SOCK_DGRAM {
            let mut i = self.inner.lock();
            i.peer = Arc::downgrade(&target);
            i.remote = addr.to_vec();
            i.state = State::Connected;
            return Ok(());
        }
        match self.inner.lock().state {
            State::Idle => {}
            State::Connected => return Err(EISCONN),
            State::Listening { .. } => return Err(EINVAL),
        }
        let (my_local, listener_pid) = (self.inner.lock().local.clone(), target.inner.lock().owner_pid);
        // The connection exists as soon as it is queued: data may be sent before accept().
        let server = loop {
            {
                let mut l = target.inner.lock();
                let local = l.local.clone();
                let State::Listening { backlog, max } = &mut l.state else { return Err(ECONNREFUSED) };
                if backlog.len() < *max {
                    let server = Socket::new(self.kind, listener_pid);
                    {
                        let mut s = server.inner.lock();
                        s.state = State::Connected;
                        s.peer = self.me.clone();
                        s.local = local;
                        s.remote = my_local.clone();
                        s.peer_pid = pid;
                    }
                    backlog.push_back(server.clone());
                    break server;
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            target.wq.sleep();
        };
        {
            let mut i = self.inner.lock();
            i.state = State::Connected;
            i.peer = Arc::downgrade(&server);
            i.remote = addr.to_vec();
            i.peer_pid = listener_pid;
            i.owner_pid = pid;
        }
        target.changed();
        Ok(())
    }

    pub fn accept(&self, nonblock: bool) -> Result<Arc<Socket>, Errno> {
        loop {
            {
                let mut i = self.inner.lock();
                let State::Listening { backlog, .. } = &mut i.state else { return Err(EINVAL) };
                if let Some(conn) = backlog.pop_front() {
                    drop(i);
                    self.changed(); // room for blocked connectors
                    return Ok(conn);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }

    /// Send `data` (and `fds`).  `to` addresses an unconnected datagram.
    /// Returns `EPIPE` without raising SIGPIPE; callers decide about the signal.
    pub fn send(
        &self,
        data: &[u8],
        mut fds: Vec<Arc<File>>,
        to: Option<(&[u8], &str)>,
        pid: u32,
        nonblock: bool,
    ) -> Result<usize, Errno> {
        let stream = self.kind == SOCK_STREAM;
        let target = {
            let i = self.inner.lock();
            if i.wr_closed {
                return Err(EPIPE);
            }
            match (to, self.kind) {
                (Some((addr, cwd)), SOCK_DGRAM) => {
                    drop(i);
                    let t = resolve(addr, cwd)?;
                    if t.kind != SOCK_DGRAM {
                        return Err(EPROTOTYPE);
                    }
                    t
                }
                _ => match (i.peer.upgrade(), &i.state) {
                    (Some(peer), State::Connected) => peer,
                    (None, State::Connected) if self.kind == SOCK_DGRAM => return Err(ECONNREFUSED),
                    (None, State::Connected) => return Err(EPIPE),
                    _ => return Err(ENOTCONN),
                },
            }
        };
        if !stream && data.len() > MAX_PACKET {
            return Err(EMSGSIZE);
        }
        let from = self.inner.lock().local.clone();
        let mut done = 0usize;
        loop {
            {
                let mut t = target.inner.lock();
                if t.rd_closed {
                    return if done > 0 { Ok(done) } else { Err(if stream { EPIPE } else { ECONNREFUSED }) };
                }
                let room = BUFFER_SIZE.saturating_sub(t.rx_bytes);
                // A packet goes in whole; an empty queue always takes one packet.
                let fits = if stream { room > 0 } else { data.len() <= room || t.rx.is_empty() };
                if fits {
                    let n = if stream { room.min(data.len() - done) } else { data.len() };
                    let mut chunk = Vec::new();
                    if chunk.try_reserve_exact(n).is_err() {
                        return if done > 0 { Ok(done) } else { Err(ENOBUFS) };
                    }
                    chunk.extend_from_slice(&data[done..done + n]);
                    t.rx.push_back(Msg {
                        data: chunk,
                        off: 0,
                        fds: core::mem::take(&mut fds), // travel with the first bytes
                        sender_pid: pid,
                        from: from.clone(),
                    });
                    t.rx_bytes += n;
                    done += n;
                    drop(t);
                    target.changed();
                    if done >= data.len() {
                        return Ok(done);
                    }
                    continue;
                }
            }
            if nonblock {
                return if done > 0 { Ok(done) } else { Err(EAGAIN) };
            }
            if signal::pending() {
                return if done > 0 { Ok(done) } else { Err(EINTR) };
            }
            target.wq.sleep();
        }
    }

    /// Receive into `out`.  With `peek` nothing is consumed (and no files are transferred).
    pub fn recv(&self, out: &mut [u8], peek: bool, nonblock: bool) -> Result<Received, Errno> {
        let stream = self.kind == SOCK_STREAM;
        loop {
            {
                let mut i = self.inner.lock();
                if matches!(i.state, State::Listening { .. }) {
                    return Err(EINVAL);
                }
                if !i.rx.is_empty() {
                    let mut got = Received { len: 0, full_len: 0, fds: Vec::new(), sender_pid: 0, from: Vec::new() };
                    if stream {
                        let mut index = 0;
                        // Coalesce queued writes, but never read across a message carrying files.
                        while got.len < out.len() && index < i.rx.len() {
                            let msg = &mut i.rx[index];
                            if got.len > 0 && !msg.fds.is_empty() {
                                break;
                            }
                            let n = (msg.data.len() - msg.off).min(out.len() - got.len);
                            out[got.len..got.len + n].copy_from_slice(&msg.data[msg.off..msg.off + n]);
                            if got.len == 0 {
                                got.sender_pid = msg.sender_pid;
                            }
                            got.len += n;
                            let had_fds = !msg.fds.is_empty();
                            if peek {
                                index += 1;
                            } else {
                                msg.off += n;
                                got.fds.append(&mut msg.fds);
                                let finished = msg.off == msg.data.len();
                                i.rx_bytes -= n;
                                if finished {
                                    i.rx.pop_front();
                                } else {
                                    break; // caller's buffer is full
                                }
                            }
                            if had_fds {
                                break;
                            }
                        }
                        got.full_len = got.len;
                    } else {
                        let msg = i.rx.front_mut().expect("checked non-empty");
                        got.full_len = msg.data.len();
                        got.len = msg.data.len().min(out.len());
                        out[..got.len].copy_from_slice(&msg.data[..got.len]);
                        got.sender_pid = msg.sender_pid;
                        got.from = msg.from.clone();
                        if !peek {
                            let msg = i.rx.pop_front().expect("checked non-empty");
                            i.rx_bytes -= msg.data.len();
                            got.fds = msg.fds;
                        }
                    }
                    drop(i);
                    if !peek {
                        self.changed(); // senders waiting for room
                    }
                    return Ok(got);
                }
                if i.eof || out.is_empty() {
                    return Ok(Received { len: 0, full_len: 0, fds: Vec::new(), sender_pid: 0, from: Vec::new() });
                }
                if stream && !matches!(i.state, State::Connected) {
                    return Err(ENOTCONN);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }

    pub fn shutdown(&self, read: bool, write: bool) -> Result<(), Errno> {
        let peer = {
            let mut i = self.inner.lock();
            if !matches!(i.state, State::Connected) {
                return Err(ENOTCONN);
            }
            if read {
                i.eof = true;
                i.rd_closed = true;
            }
            if write {
                i.wr_closed = true;
            }
            i.peer.upgrade()
        };
        if write && self.kind != SOCK_DGRAM && let Some(peer) = &peer {
            peer.inner.lock().eof = true;
            peer.changed();
        }
        self.changed();
        if let Some(peer) = &peer {
            peer.changed(); // its senders may now see EPIPE
        }
        Ok(())
    }

    /// The last descriptor was closed.
    fn close(&self) {
        let (peer, pending, queued, local) = {
            let mut i = self.inner.lock();
            i.eof = true;
            i.rd_closed = true;
            i.wr_closed = true;
            let pending = match core::mem::replace(&mut i.state, State::Idle) {
                State::Listening { backlog, .. } => backlog,
                _ => VecDeque::new(),
            };
            i.rx_bytes = 0;
            (i.peer.upgrade(), pending, core::mem::take(&mut i.rx), core::mem::take(&mut i.local))
        };
        // Connections nobody accepted are closed from the server side.
        for conn in &pending {
            conn.close();
        }
        drop(pending);
        drop(queued); // closes files that were in transit
        if is_abstract(&local) {
            let mut names = ABSTRACT.lock();
            if names.get(&local).is_some_and(|w| w.ptr_eq(&self.me)) {
                names.remove(&local);
            }
        }
        if self.kind != SOCK_DGRAM && let Some(peer) = &peer {
            let mut p = peer.inner.lock();
            // Only tell the peer if it is still connected to *us*.
            if p.peer.ptr_eq(&self.me) {
                p.eof = true;
                p.peer_closed = true;
            }
            drop(p);
            peer.changed();
        }
        self.changed();
    }

    pub fn set_passcred(&self, on: bool) {
        self.inner.lock().passcred = on;
    }

    pub fn passcred(&self) -> bool {
        self.inner.lock().passcred
    }

    pub fn is_listening(&self) -> bool {
        matches!(self.inner.lock().state, State::Listening { .. })
    }

    pub fn peer_pid(&self) -> Result<u32, Errno> {
        let i = self.inner.lock();
        if matches!(i.state, State::Connected) { Ok(i.peer_pid) } else { Err(ENOTCONN) }
    }

    pub fn local_addr(&self) -> Addr {
        self.inner.lock().local.clone()
    }

    pub fn remote_addr(&self) -> Result<Addr, Errno> {
        let i = self.inner.lock();
        if matches!(i.state, State::Connected) { Ok(i.remote.clone()) } else { Err(ENOTCONN) }
    }
}

impl FileObject for Socket {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        // Files attached to data read with plain read() are dropped, as on Linux.
        self.recv(out, false, nonblock).map(|r| r.len)
    }

    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let me = task::current();
        let result = self.send(buf, Vec::new(), None, me.pid, nonblock);
        if result == Err(EPIPE) {
            signal::send(&me, SIGPIPE);
        }
        result
    }

    fn poll(&self) -> u32 {
        let (mut events, peer, connected) = {
            let i = self.inner.lock();
            if let State::Listening { backlog, .. } = &i.state {
                return if backlog.is_empty() { 0 } else { POLLIN };
            }
            let mut events = 0;
            if !i.rx.is_empty() || i.eof {
                events |= POLLIN;
            }
            if i.eof {
                events |= POLLRDHUP;
            }
            if i.peer_closed || (i.eof && i.wr_closed) {
                events |= POLLHUP;
            }
            (events, i.peer.upgrade(), matches!(i.state, State::Connected))
        };
        if self.kind == SOCK_DGRAM {
            return events | POLLOUT;
        }
        match peer {
            Some(peer) => {
                let p = peer.inner.lock();
                if p.rx_bytes < BUFFER_SIZE && !p.rd_closed {
                    events |= POLLOUT;
                }
            }
            // Never connected: writable in the sense that write fails immediately.
            None if !connected => events |= POLLOUT | POLLHUP,
            None => events |= POLLOUT,
        }
        events
    }

    fn mode(&self) -> u32 {
        ramfs::S_IFSOCK | 0o777
    }

    fn label(&self) -> &'static str {
        "socket:[unix]"
    }

    fn readable_bytes(&self) -> Option<usize> {
        let i = self.inner.lock();
        Some(if self.kind == SOCK_STREAM {
            i.rx_bytes
        } else {
            i.rx.front().map_or(0, |m| m.data.len())
        })
    }

    fn on_close(&self) {
        self.close();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
