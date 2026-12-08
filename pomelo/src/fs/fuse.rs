// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! FUSE: file systems served by a user-space process through `/dev/fuse` (sshfs, ntfs-3g, ...).
//!
//! Written from the public FUSE protocol description (the userspace-visible ABI, protocol 7.x; the kernel advertises 7.31 and the
//! server may answer lower) and from how libfuse3 / sshfs / ntfs-3g use it.  No Linux kernel code is used.
//!
//! The server is an UNTRUSTED process.  Every reply is checked: unique ids, error range, reply length against what the request allows,
//! node ids (0 and the root's id are refused, a directory node never shows up under a second name), file types (only regular files,
//! directories and symbolic links exist; anything else is `EIO`), sizes, names (no `/` or NUL, at most 255 bytes) and symlink targets
//! (at most 4096 bytes, UTF-8).  Memory is bounded: one request per blocked caller, at most 8192 queued fire-and-forget requests, at most
//! 65536 queued FORGETs, requests and replies of at most 1 MiB of data.
//!
//! Integration (see `docs/FUSE.md`): the in-memory tree of `ramfs` is the dentry/inode cache.  `walk_in` asks [`FuseFs::lookup`] on a miss and
//! when an entry's timeout has run out (LOOKUP); `ramfs::{create,remove,rename,link}` call the `*_op` functions here **before** taking any
//! directory lock, because a request sleeps until the server answers and a spin lock must not be held across that.  Regular files are
//! read and written directly through READ / WRITE (no page cache; the page cache is used only for `mmap`), directories are listed by
//! READDIR on every `getdents`.  One server file handle per inode (opened on first use, released when the inode is dropped).
//! Not implemented (answered with `ENOSYS`/`EOPNOTSUPP` by the VFS or ignored): xattrs, locks, ioctl, poll, BMAP, fallocate, READDIRPLUS,
//! notifications from the server, writeback cache, splice, MKNOD of special files, `fuseblk` block-device semantics.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use super::{inotify, notify, FileObject, POLLERR, POLLIN, POLLOUT};
use crate::arch::pic;
use crate::errno::*;
use crate::sync::Spinlock;
use crate::task::{self, signal, WaitQueue};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

pub const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
const ROOT_ID: u64 = 1;
const KERNEL_MINOR: u32 = 31;
const IN_HDR: usize = 40;
const OUT_HDR: usize = 16;
const ENTRY_OUT: usize = 128;
const ATTR_OUT: usize = 104;
const OPEN_OUT: usize = 16;
/// Largest data part of one READ / WRITE.
const MAX_IO: usize = 1 << 20;
/// Largest request or reply the kernel handles at all.
const MAX_MSG: usize = MAX_IO + 4096;
const MAX_ASYNC: usize = 8192;
const MAX_FORGETS: usize = 65536;
const MAX_TTL_SECS: u64 = 3600;
const MAX_LINK: usize = 4096;

const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const SETATTR: u32 = 4;
const READLINK: u32 = 5;
const SYMLINK: u32 = 6;
const MKNOD: u32 = 8;
const MKDIR: u32 = 9;
const UNLINK: u32 = 10;
const RMDIR: u32 = 11;
const RENAME: u32 = 12;
const LINK: u32 = 13;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const FSYNC: u32 = 20;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const CREATE: u32 = 35;
const INTERRUPT: u32 = 36;
const DESTROY: u32 = 38;
const BATCH_FORGET: u32 = 42;

const FATTR_MODE: u32 = 1;
const FATTR_UID: u32 = 2;
const FATTR_GID: u32 = 4;
const FATTR_SIZE: u32 = 8;
const FATTR_MTIME: u32 = 32;
const FATTR_FH: u32 = 64;

const INIT_BIG_WRITES: u32 = 1 << 5;
const INIT_MAX_PAGES: u32 = 1 << 22;

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Who is asking: (uid, gid, pid) of the calling thread, zeros in kernel context.
fn ctx() -> (u32, u32, u32) {
    match task::fs_cred() {
        Some(c) => (c.euid, c.egid, task::current().pid),
        None => (0, 0, 0),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The connection: queue of requests towards the server, replies back.
// ---------------------------------------------------------------------------------------------------------------------

struct Req {
    unique: u64,
    op: u32,
    bytes: Vec<u8>,
    /// Most reply payload bytes the request accepts.
    max_out: usize,
    /// Nobody waits for the answer (INIT, RELEASE, FLUSH, DESTROY is waited for separately).
    noreply: bool,
    st: Spinlock<ReqState>,
}

#[derive(Default)]
struct ReqState {
    sent: bool,
    intr_sent: bool,
    reply: Option<Result<Vec<u8>, Errno>>,
}

#[derive(Default)]
struct ConnInner {
    pending: VecDeque<Arc<Req>>,
    processing: BTreeMap<u64, Arc<Req>>,
    intr: VecDeque<u64>,
    forgets: Vec<(u64, u64)>,
    next: u64,
    dead: bool,
    bound: bool,
    unmounted: bool,
    /// 0 = INIT not sent, 1 = sent, 2 = answered.
    init: u8,
    minor: u32,
    max_write: usize,
}

pub struct Conn {
    ci: Spinlock<ConnInner>,
    srv: WaitQueue,
    cli: WaitQueue,
}

impl Conn {
    fn new() -> Arc<Conn> {
        Arc::new(Conn { ci: Spinlock::new(ConnInner { next: 1, ..Default::default() }), srv: WaitQueue::new(), cli: WaitQueue::new() })
    }

    /// Queue a request.  `wait_init`: normal requests wait until the INIT handshake is through.
    fn submit(&self, op: u32, nodeid: u64, args: &[&[u8]], max_out: usize, noreply: bool, wait_init: bool) -> Result<Arc<Req>, Errno> {
        let total = IN_HDR + args.iter().map(|a| a.len()).sum::<usize>();
        if total > MAX_MSG {
            return Err(EINVAL);
        }
        let (uid, gid, pid) = ctx();
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(total).map_err(|_| ENOMEM)?;
        put32(&mut bytes, total as u32);
        put32(&mut bytes, op);
        put64(&mut bytes, 0); // unique, filled in below
        put64(&mut bytes, nodeid);
        put32(&mut bytes, uid);
        put32(&mut bytes, gid);
        put32(&mut bytes, pid);
        put32(&mut bytes, 0);
        for a in args {
            bytes.extend_from_slice(a);
        }
        loop {
            {
                let mut ci = self.ci.lock();
                if ci.dead {
                    return Err(ENOTCONN);
                }
                if !wait_init || ci.init == 2 {
                    if noreply && ci.pending.len() >= MAX_ASYNC {
                        return Err(EAGAIN); // fire-and-forget traffic is dropped, never queued without bound
                    }
                    ci.next += 1;
                    let unique = ci.next;
                    bytes[8..16].copy_from_slice(&unique.to_le_bytes());
                    let req = Arc::new(Req { unique, op, bytes, max_out, noreply, st: Spinlock::new(ReqState::default()) });
                    ci.pending.push_back(req.clone());
                    drop(ci);
                    self.srv.wake_all();
                    notify();
                    return Ok(req);
                }
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.cli.sleep();
        }
    }

    /// Send a request and wait for the answer (the payload after the reply header).
    fn call(&self, op: u32, nodeid: u64, args: &[&[u8]], max_out: usize) -> Result<Vec<u8>, Errno> {
        let req = self.submit(op, nodeid, args, max_out, false, true)?;
        self.wait(&req)
    }

    fn wait(&self, req: &Arc<Req>) -> Result<Vec<u8>, Errno> {
        loop {
            if let Some(r) = req.st.lock().reply.take() {
                return r;
            }
            if signal::pending() {
                let me = task::current_thread();
                let fatal = me.must_exit() || signal::kill_pending(&me);
                let mut ci = self.ci.lock();
                if !req.st.lock().sent {
                    // The server has not seen it yet: take it back.
                    if let Some(i) = ci.pending.iter().position(|r| Arc::ptr_eq(r, req)) {
                        ci.pending.remove(i);
                    }
                    return Err(EINTR);
                }
                let first = !core::mem::replace(&mut req.st.lock().intr_sent, true);
                if first {
                    ci.intr.push_back(req.unique);
                    drop(ci);
                    self.srv.wake_all();
                    notify();
                } else {
                    drop(ci);
                }
                if fatal {
                    return Err(EINTR); // the answer will find nobody waiting and is dropped
                }
                // A signal the process handles: wait for the server's answer to the INTERRUPT, without spinning.
                self.cli.sleep_until(Some(pic::ticks() + 5));
                continue;
            }
            self.cli.sleep();
        }
    }

    /// Queue a request nobody waits for (RELEASE, FLUSH).  Failure to queue it is not an error.
    fn post(&self, op: u32, nodeid: u64, args: &[&[u8]]) {
        let _ = self.submit(op, nodeid, args, 0, true, false);
    }

    fn forget(&self, nodeid: u64, n: u64) {
        let mut ci = self.ci.lock();
        if ci.dead || ci.unmounted || ci.forgets.len() >= MAX_FORGETS {
            return;
        }
        ci.forgets.push((nodeid, n));
        drop(ci);
        self.srv.wake_all();
        notify();
    }

    /// The server is gone or misbehaved: every request fails with `ENOTCONN`, from now on too.
    fn abort(&self) {
        let (a, b) = {
            let mut ci = self.ci.lock();
            ci.dead = true;
            ci.forgets = Vec::new();
            ci.intr = VecDeque::new();
            (core::mem::take(&mut ci.pending), core::mem::take(&mut ci.processing))
        };
        for r in a.iter().chain(b.values()) {
            r.st.lock().reply.get_or_insert(Err(ENOTCONN));
        }
        self.cli.wake_all();
        self.srv.wake_all();
        notify();
    }

    fn complete(&self, req: &Arc<Req>, result: Result<Vec<u8>, Errno>) {
        if req.op == INIT {
            self.init_done(result);
            return;
        }
        if !req.noreply {
            req.st.lock().reply = Some(result);
            self.cli.wake_all();
        }
    }

    fn init_done(&self, result: Result<Vec<u8>, Errno>) {
        let ok = match result {
            Ok(b) if b.len() >= 8 && rd32(&b, 0) == 7 && rd32(&b, 4) >= 12 => {
                let minor = rd32(&b, 4).min(KERNEL_MINOR);
                // max_write is at offset 20 from protocol 7.23 on; older servers get one page.
                let mw = if b.len() >= 24 && rd32(&b, 4) >= 23 { rd32(&b, 20) as usize } else { 4096 };
                let mut ci = self.ci.lock();
                ci.minor = minor;
                ci.max_write = mw.clamp(4096, MAX_IO);
                ci.init = 2;
                true
            }
            _ => false,
        };
        if ok {
            self.cli.wake_all();
        } else {
            self.abort();
        }
    }

    fn send_init(&self) -> Result<(), Errno> {
        let mut a = Vec::new();
        put32(&mut a, 7);
        put32(&mut a, KERNEL_MINOR);
        put32(&mut a, MAX_IO as u32);
        put32(&mut a, INIT_BIG_WRITES | INIT_MAX_PAGES);
        self.ci.lock().init = 1;
        self.submit(INIT, 0, &[&a], 64, true, false).map(|_| ())
    }

    /// Server side: one request per read.
    fn dev_read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        loop {
            {
                let mut ci = self.ci.lock();
                if let Some(u) = ci.intr.pop_front() {
                    if !ci.processing.contains_key(&u) {
                        continue; // answered meanwhile
                    }
                    if out.len() < IN_HDR + 8 {
                        ci.intr.push_front(u);
                        return Err(EINVAL);
                    }
                    ci.next += 1;
                    let unique = ci.next;
                    let mut m = Vec::with_capacity(IN_HDR + 8);
                    put32(&mut m, (IN_HDR + 8) as u32);
                    put32(&mut m, INTERRUPT);
                    put64(&mut m, unique);
                    m.resize(IN_HDR, 0);
                    put64(&mut m, u);
                    out[..m.len()].copy_from_slice(&m);
                    return Ok(m.len());
                }
                if let Some(req) = ci.pending.pop_front() {
                    if out.len() < req.bytes.len() {
                        // The server's buffer is too small for this request (its max_write is smaller than it said): the request fails.
                        drop(ci);
                        self.complete(&req, Err(EIO));
                        return Err(EINVAL);
                    }
                    out[..req.bytes.len()].copy_from_slice(&req.bytes);
                    let n = req.bytes.len();
                    req.st.lock().sent = true;
                    if !req.noreply || req.op == INIT {
                        ci.processing.insert(req.unique, req);
                    }
                    return Ok(n);
                }
                if !ci.forgets.is_empty() {
                    let batch = ci.minor >= 16;
                    let room = if batch { out.len().saturating_sub(IN_HDR + 8) / 16 } else { usize::from(out.len() >= IN_HDR + 8) };
                    if room == 0 {
                        return Err(EINVAL);
                    }
                    let n = room.min(ci.forgets.len()).min(4096);
                    ci.next += 1;
                    let unique = ci.next;
                    let mut m = Vec::new();
                    let first = ci.forgets.len() - n;
                    let items: Vec<(u64, u64)> = ci.forgets.drain(first..).collect();
                    if batch {
                        put32(&mut m, (IN_HDR + 8 + 16 * n) as u32);
                        put32(&mut m, BATCH_FORGET);
                        put64(&mut m, unique);
                        m.resize(IN_HDR, 0);
                        put32(&mut m, n as u32);
                        put32(&mut m, 0);
                        for (id, k) in &items {
                            put64(&mut m, *id);
                            put64(&mut m, *k);
                        }
                    } else {
                        // One FORGET per read; the rest stays queued.
                        let (id, k) = items[n - 1];
                        ci.forgets.extend_from_slice(&items[..n - 1]);
                        put32(&mut m, (IN_HDR + 8) as u32);
                        put32(&mut m, FORGET);
                        put64(&mut m, unique);
                        put64(&mut m, id);
                        m.resize(IN_HDR, 0);
                        put64(&mut m, k);
                    }
                    out[..m.len()].copy_from_slice(&m);
                    return Ok(m.len());
                }
                if ci.dead || ci.unmounted {
                    return Err(ENODEV);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.srv.sleep();
        }
    }

    /// Server side: one reply per write.
    fn dev_write(&self, buf: &[u8]) -> Result<usize, Errno> {
        if buf.len() < OUT_HDR || buf.len() > MAX_MSG + OUT_HDR || rd32(buf, 0) as usize != buf.len() {
            return Err(EINVAL);
        }
        let error = rd32(buf, 4) as i32;
        let unique = rd64(buf, 8);
        if unique == 0 {
            return Err(ENOSYS); // notifications (inval_entry, ...) are not implemented
        }
        if error > 0 || error < -511 || (error != 0 && buf.len() != OUT_HDR) {
            return Err(EINVAL);
        }
        let req = self.ci.lock().processing.remove(&unique).ok_or(ENOENT)?;
        let payload = &buf[OUT_HDR..];
        if payload.len() > req.max_out {
            self.complete(&req, Err(EIO));
            return Err(EINVAL);
        }
        let result = if error != 0 {
            Err(Errno(-error))
        } else {
            let mut v = Vec::new();
            if v.try_reserve_exact(payload.len()).is_err() {
                self.complete(&req, Err(ENOMEM));
                return Err(ENOMEM);
            }
            v.extend_from_slice(payload);
            Ok(v)
        };
        self.complete(&req, result);
        Ok(buf.len())
    }

    fn poll_bits(&self) -> u32 {
        let ci = self.ci.lock();
        let mut r = POLLOUT;
        if !ci.pending.is_empty() || !ci.intr.is_empty() || !ci.forgets.is_empty() {
            r |= POLLIN;
        }
        if ci.dead || ci.unmounted {
            r |= POLLERR;
        }
        r
    }

    fn max_write(&self) -> usize {
        self.ci.lock().max_write
    }
}

/// An open `/dev/fuse`.
pub struct FuseDev {
    conn: Arc<Conn>,
}

pub fn open_dev() -> Arc<dyn FileObject> {
    Arc::new(FuseDev { conn: Conn::new() })
}

impl FileObject for FuseDev {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        self.conn.dev_read(out, nonblock)
    }
    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        self.conn.dev_write(buf)
    }
    fn poll(&self) -> u32 {
        self.conn.poll_bits()
    }
    fn mode(&self) -> u32 {
        0o20666
    }
    fn rdev(&self) -> u64 {
        (10 << 8) | 229
    }
    fn label(&self) -> &'static str {
        "/dev/fuse"
    }
    /// The server closed its end (or died): everything pending fails, the mount stays until it is unmounted.
    fn on_close(&self) {
        self.conn.abort();
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The file system.
// ---------------------------------------------------------------------------------------------------------------------

struct Slot {
    weak: Weak<Inode>,
    /// Where this node was found (directory node, name): a directory is only ever reachable under that one name.
    home: (u64, String),
    /// How many times the server has been told about this node (LOOKUP, CREATE, ...): what a FORGET must give back.
    nlookup: u64,
    /// Ticks until the entry / the attributes are trusted.
    entry_until: u64,
    attr_until: u64,
    /// Server file handle (opened on first read/write) and whether it can write.
    fh: Option<(u64, bool)>,
    no_open: bool,
    written: bool,
}

struct SAttr {
    size: u64,
    atime: (u64, u32),
    mtime: (u64, u32),
    ctime: (u64, u32),
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
}

struct Entry {
    nodeid: u64,
    entry_until: u64,
    attr_until: u64,
    attr: SAttr,
}

fn ttl(sec: u64, nsec: u32) -> u64 {
    pic::ticks() + sec.min(MAX_TTL_SECS) * pic::HZ + (nsec.min(999_999_999) as u64) * pic::HZ / 1_000_000_000
}

fn parse_attr(b: &[u8]) -> Result<SAttr, Errno> {
    if b.len() < 88 {
        return Err(EIO);
    }
    let mode = rd32(b, 60);
    // Only regular files, directories and symbolic links can be represented.
    if !matches!(mode & ramfs::S_IFMT, ramfs::S_IFREG | ramfs::S_IFDIR | ramfs::S_IFLNK) {
        return Err(EIO);
    }
    let size = rd64(b, 8);
    if size > ramfs::MAX_FILE_SIZE as u64 {
        return Err(EIO);
    }
    let ns = |o: usize| rd32(b, o).min(999_999_999);
    Ok(SAttr {
        size,
        atime: (rd64(b, 24), ns(48)),
        mtime: (rd64(b, 32), ns(52)),
        ctime: (rd64(b, 40), ns(56)),
        mode,
        nlink: rd32(b, 64).max(1),
        uid: rd32(b, 68),
        gid: rd32(b, 72),
    })
}

fn parse_entry(b: &[u8]) -> Result<Entry, Errno> {
    if b.len() < ENTRY_OUT {
        return Err(EIO);
    }
    Ok(Entry {
        nodeid: rd64(b, 0),
        entry_until: ttl(rd64(b, 16), rd32(b, 32)),
        attr_until: ttl(rd64(b, 24), rd32(b, 36)),
        attr: parse_attr(&b[40..ENTRY_OUT])?,
    })
}

/// Link counts come from the server and may be 0 or 1 for directories: never wrap below 0.
fn dec(a: &core::sync::atomic::AtomicU32) {
    let _ = a.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1));
}

fn valid_name(n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= 255 && !n.contains(&b'/') && !n.contains(&0)
}

pub struct FuseFs {
    conn: Arc<Conn>,
    dev: u32,
    me: Weak<FuseFs>,
    ro: bool,
    user_id: u32,
    allow_other: bool,
    max_read: usize,
    table: Spinlock<BTreeMap<u64, Slot>>,
    no_create: AtomicBool,
    /// Directory handles kept between getdents calls (directory node -> server handle, 0 if the server has no OPENDIR): libfuse servers
    /// (sshfs) expect a continued listing on the handle that started it.
    dirs: Spinlock<BTreeMap<u64, u64>>,
    /// Read-ahead: per node the data after the last sequential small `read(2)`, trusted until the attribute timeout runs out.
    ra: Spinlock<BTreeMap<u64, Ra>>,
    /// Write-back: small sequential `write(2)`s are collected per node and sent as one WRITE (see `write`).
    wb: Spinlock<BTreeMap<u64, Wb>>,
    /// Errors of write-backs nobody could be told about at the time (reported by the next write / fsync / flush of that node).
    wberr: Spinlock<BTreeMap<u64, Errno>>,
}

/// Dirty data of one node: `data` belongs at file offset `off`.
struct Wb {
    off: u64,
    data: Vec<u8>,
}
const MAX_WB: usize = 16;

/// One read-ahead buffer (at most `MAX_IO` bytes; at most `MAX_RA` nodes have one).
struct Ra {
    /// Where the next sequential read is expected.
    next: u64,
    off: u64,
    data: Vec<u8>,
    until: u64,
}
const MAX_RA: usize = 8;

impl FuseFs {
    fn arc(&self) -> Arc<FuseFs> {
        self.me.upgrade().expect("fuse fs alive")
    }

    /// Without `allow_other` only the user who mounted may use the file system (root included, as on Linux).
    fn access(&self) -> Result<(), Errno> {
        if self.allow_other {
            return Ok(());
        }
        match task::fs_cred() {
            Some(c) if c.euid != self.user_id => Err(EACCES),
            _ => Ok(()),
        }
    }

    fn call(&self, op: u32, nodeid: u64, args: &[&[u8]], max_out: usize) -> Result<Vec<u8>, Errno> {
        self.access()?;
        self.conn.call(op, nodeid, args, max_out)
    }

    fn fresh_entry(&self, nodeid: u64) -> bool {
        self.table.lock().get(&nodeid).is_some_and(|s| s.entry_until > pic::ticks())
    }

    /// Copy server attributes into an inode.
    fn apply(&self, inode: &Inode, a: &SAttr) {
        inode.perm.store(a.mode & 0o7777, Ordering::Relaxed);
        inode.uid.store(a.uid, Ordering::Relaxed);
        inode.gid.store(a.gid, Ordering::Relaxed);
        inode.nlink.store(a.nlink, Ordering::Relaxed);
        inode.set_times(a.atime, a.ctime, a.mtime);
        if matches!(inode.kind, Kind::File(_)) {
            ramfs::remote_resize(inode, a.size);
        }
    }

    /// The in-memory inode for a server node, made if there is none.  `reuse_dir`: an existing directory inode may be returned (the caller
    /// is revalidating that very entry); otherwise a directory is never reachable under a second name.
    fn inode_for(&self, e: &Entry, home: (u64, &str), reuse_dir: bool, target: Option<&str>) -> Result<Arc<Inode>, Errno> {
        if e.nodeid == 0 || e.nodeid == ROOT_ID {
            return Err(EIO);
        }
        let ty = e.attr.mode & ramfs::S_IFMT;
        // The server counts this reply as one more lookup of the node, whatever happens to the inode below.
        let (counted, found) = {
            let mut t = self.table.lock();
            match t.get_mut(&e.nodeid) {
                None => (false, None),
                Some(s) => {
                    s.nlookup += 1;
                    s.entry_until = e.entry_until;
                    s.attr_until = e.attr_until;
                    match s.weak.upgrade() {
                        Some(i) if i.mode() & ramfs::S_IFMT != ty || (i.is_dir() && !reuse_dir && (s.home.0 != home.0 || s.home.1 != home.1)) => return Err(EIO),
                        other => (true, other),
                    }
                }
            }
        };
        if let Some(i) = found {
            self.apply(&i, &e.attr);
            return Ok(i);
        }
        let me = self.arc();
        let kind = match ty {
            ramfs::S_IFDIR => ramfs::new_dir(),
            ramfs::S_IFLNK => {
                let t = match target {
                    Some(t) => String::from(t),
                    None => {
                        let b = self.call(READLINK, e.nodeid, &[], MAX_LINK)?;
                        String::from_utf8(b).map_err(|_| EIO)?
                    }
                };
                if t.is_empty() || t.len() > MAX_LINK || t.contains('\0') {
                    return Err(EIO);
                }
                Kind::Symlink(t)
            }
            _ => Kind::File(Spinlock::new(FileData::from_source(e.attr.size, Arc::new(FuseFile { fs: me.clone(), nodeid: e.nodeid })))),
        };
        let backend: Arc<dyn FsBackend> = me;
        let a = &e.attr;
        let inode = Inode::new_backed(kind, a.mode & 0o7777, a.uid, a.gid, a.mtime.0, self.dev, DiskLink { fs: backend, ino: e.nodeid })?;
        inode.set_times(a.atime, a.ctime, a.mtime);
        inode.nlink.store(a.nlink, Ordering::Relaxed);
        let mut t = self.table.lock();
        match t.get_mut(&e.nodeid) {
            Some(s) => {
                if !counted {
                    s.nlookup += 1;
                }
                // Somebody may have made the same inode meanwhile: theirs wins, ours is dropped (release() sees a live owner and does nothing).
                if let Some(i) = s.weak.upgrade() {
                    return Ok(i);
                }
                s.weak = Arc::downgrade(&inode);
                s.home = (home.0, String::from(home.1));
                s.entry_until = e.entry_until;
                s.attr_until = e.attr_until;
            }
            None => {
                // `counted` here: the node was forgotten while the symlink was read; the server dropped our lookup with it.
                let nlookup = if counted { 0 } else { 1 };
                t.insert(e.nodeid, Slot { weak: Arc::downgrade(&inode), home: (home.0, String::from(home.1)), nlookup, entry_until: e.entry_until, attr_until: e.attr_until, fh: None, no_open: false, written: false });
            }
        }
        drop(t);
        Ok(inode)
    }

    // ----- name space -----

    /// Look `name` up in `dir`: from the cache while its timeout has not run out, else ask the server.
    pub fn lookup(&self, dir: &Arc<Inode>, name: &str, cached: Option<Arc<Inode>>) -> Result<Arc<Inode>, Errno> {
        self.access()?;
        if let Some(c) = &cached {
            if self.fresh_entry(c.ino) {
                return Ok(c.clone());
            }
        }
        let gone = |cached: &Option<Arc<Inode>>| {
            if cached.is_some() {
                ramfs::detach(dir, name);
            }
            ENOENT
        };
        let b = match self.conn.call(LOOKUP, dir.ino, &[name.as_bytes(), &[0]], ENTRY_OUT) {
            Err(e) if e == ENOENT => return Err(gone(&cached)),
            r => r?,
        };
        if b.len() >= 8 && rd64(&b, 0) == 0 {
            return Err(gone(&cached)); // a negative entry
        }
        let e = parse_entry(&b)?;
        let same = cached.as_ref().is_some_and(|c| c.ino == e.nodeid);
        let inode = self.inode_for(&e, (dir.ino, name), same, None)?;
        if cached.as_ref().is_some_and(|c| Arc::ptr_eq(c, &inode)) {
            return Ok(inode);
        }
        let Kind::Dir(entries) = &dir.kind else { return Err(ENOTDIR) };
        let mut ents = entries.lock();
        match ents.get(name) {
            // Somebody was faster: use what is there if it is the same node, else replace.
            Some(x) if x.ino == inode.ino => return Ok(x.clone()),
            _ => {}
        }
        ents.insert(String::from(name), inode.clone());
        Ok(inode)
    }

    /// Refresh the attributes of `inode` if their timeout ran out (for `stat`).
    pub fn revalidate_attr(&self, inode: &Inode) {
        if inode.ino == 0 || self.access().is_err() {
            return;
        }
        let fresh = self.table.lock().get(&inode.ino).is_none_or(|s| s.attr_until > pic::ticks());
        if fresh {
            return;
        }
        let _ = self.wb_flush(inode.ino); // the server's size must include what is waiting
        let fh = self.table.lock().get(&inode.ino).and_then(|s| s.fh).map_or(0, |h| h.0);
        let mut a = Vec::new();
        put32(&mut a, if fh != 0 { 1 } else { 0 });
        put32(&mut a, 0);
        put64(&mut a, fh);
        if let Ok(b) = self.conn.call(GETATTR, inode.ino, &[&a], ATTR_OUT) {
            self.take_attr_out(inode, &b);
        }
    }

    fn take_attr_out(&self, inode: &Inode, b: &[u8]) {
        if b.len() < ATTR_OUT {
            return;
        }
        let Ok(a) = parse_attr(&b[16..ATTR_OUT]) else { return };
        // The type of a node never changes.
        if a.mode & ramfs::S_IFMT != inode.mode() & ramfs::S_IFMT {
            return;
        }
        self.apply(inode, &a);
        if let Some(s) = self.table.lock().get_mut(&inode.ino) {
            s.attr_until = ttl(rd64(b, 0), rd32(b, 8));
        }
    }

    fn attach(&self, dir: &Inode, name: &str, inode: &Arc<Inode>) -> Result<(), Errno> {
        let Kind::Dir(entries) = &dir.kind else { return Err(ENOTDIR) };
        entries.lock().insert(String::from(name), inode.clone());
        Ok(())
    }

    /// `ramfs::create` for a file system served by FUSE: regular file (CREATE, or MKNOD if the server has no CREATE), directory, symlink.
    pub fn create_op(&self, dir: &Inode, name: &str, kind: Kind, perm: u32) -> Result<Arc<Inode>, Errno> {
        ramfs::may_modify_dir(dir)?;
        if !matches!(dir.kind, Kind::Dir(_)) {
            return Err(ENOTDIR);
        }
        let nm = [name.as_bytes(), &[0][..]];
        let perm = perm & 0o7777;
        let (b, fh, link): (Vec<u8>, Option<u64>, Option<String>) = match &kind {
            Kind::Dir(_) => {
                let mut a = Vec::new();
                put32(&mut a, ramfs::S_IFDIR | perm);
                put32(&mut a, 0);
                (self.call(MKDIR, dir.ino, &[&a, nm[0], nm[1]], ENTRY_OUT)?, None, None)
            }
            Kind::Symlink(t) => {
                if t.len() > MAX_LINK || t.contains('\0') {
                    return Err(ENAMETOOLONG);
                }
                (self.call(SYMLINK, dir.ino, &[nm[0], nm[1], t.as_bytes(), &[0]], ENTRY_OUT)?, None, Some(t.clone()))
            }
            Kind::File(_) => {
                let mut r = if self.no_create.load(Ordering::Relaxed) {
                    Err(ENOSYS)
                } else {
                    let mut a = Vec::new();
                    put32(&mut a, 2 | 0o100); // O_RDWR | O_CREAT
                    put32(&mut a, ramfs::S_IFREG | perm);
                    put32(&mut a, 0);
                    put32(&mut a, 0);
                    self.call(CREATE, dir.ino, &[&a, nm[0], nm[1]], ENTRY_OUT + OPEN_OUT)
                };
                let mut fh = None;
                if let Ok(b) = &r {
                    if b.len() >= ENTRY_OUT + OPEN_OUT {
                        fh = Some(rd64(b, ENTRY_OUT));
                    }
                }
                if r == Err(ENOSYS) {
                    self.no_create.store(true, Ordering::Relaxed);
                    let mut a = Vec::new();
                    put32(&mut a, ramfs::S_IFREG | perm);
                    put32(&mut a, 0);
                    put32(&mut a, 0);
                    put32(&mut a, 0);
                    r = self.call(MKNOD, dir.ino, &[&a, nm[0], nm[1]], ENTRY_OUT);
                }
                (r?, fh, None)
            }
            _ => return Err(EPERM),
        };
        let e = match parse_entry(&b) {
            Ok(e) => e,
            Err(err) => return Err(err),
        };
        let want = match &kind {
            Kind::Dir(_) => ramfs::S_IFDIR,
            Kind::Symlink(_) => ramfs::S_IFLNK,
            _ => ramfs::S_IFREG,
        };
        if e.attr.mode & ramfs::S_IFMT != want {
            return Err(EIO);
        }
        let inode = self.inode_for(&e, (dir.ino, name), false, link.as_deref())?;
        if let Some(fh) = fh {
            if let Some(s) = self.table.lock().get_mut(&e.nodeid) {
                if s.fh.is_none() {
                    s.fh = Some((fh, true));
                } else {
                    self.release_fh(e.nodeid, fh, true);
                }
            }
        }
        self.attach(dir, name, &inode)?;
        let is_dir = inode.is_dir();
        if is_dir {
            dir.nlink.fetch_add(1, Ordering::Relaxed);
        }
        inotify::emit(dir, inotify::IN_CREATE | if is_dir { inotify::IN_ISDIR } else { 0 }, Some(name), 0);
        Ok(inode)
    }

    pub fn remove_op(&self, dir: &Inode, name: &str, want_dir: bool) -> Result<(), Errno> {
        ramfs::may_modify_dir(dir)?;
        let Kind::Dir(entries) = &dir.kind else { return Err(ENOTDIR) };
        let target = entries.lock().get(name).cloned();
        if let Some(t) = &target {
            ramfs::sticky_ok(dir, t)?;
            match (t.is_dir(), want_dir) {
                (true, false) => return Err(EISDIR),
                (false, true) => return Err(ENOTDIR),
                _ => {}
            }
            if t.mounted.lock().is_some() {
                return Err(EBUSY);
            }
        }
        self.call(if want_dir { RMDIR } else { UNLINK }, dir.ino, &[name.as_bytes(), &[0]], 0)?;
        let removed = entries.lock().remove(name);
        if let Some(inode) = removed {
            if inode.is_dir() {
                dec(&dir.nlink);
                inode.nlink.store(0, Ordering::Relaxed);
            } else {
                dec(&inode.nlink);
            }
            inotify::emit(dir, inotify::IN_DELETE | if inode.is_dir() { inotify::IN_ISDIR } else { 0 }, Some(name), 0);
            if inode.nlink.load(Ordering::Relaxed) == 0 {
                inotify::inode_deleted(&inode);
            }
        }
        Ok(())
    }

    pub fn rename_op(&self, old_dir: &Arc<Inode>, old_name: &str, new_dir: &Arc<Inode>, new_name: &str) -> Result<(), Errno> {
        if old_dir.dev != new_dir.dev {
            return Err(EXDEV);
        }
        ramfs::may_modify_dir(old_dir)?;
        ramfs::may_modify_dir(new_dir)?;
        let (Kind::Dir(oe), Kind::Dir(ne)) = (&old_dir.kind, &new_dir.kind) else { return Err(ENOTDIR) };
        let cached = oe.lock().get(old_name).cloned();
        let source = self.lookup(old_dir, old_name, cached)?;
        ramfs::sticky_ok(old_dir, &source)?;
        if source.mounted.lock().is_some() {
            return Err(EBUSY);
        }
        if let Some(t) = ne.lock().get(new_name).cloned() {
            if Arc::ptr_eq(&t, &source) {
                return Ok(());
            }
            ramfs::sticky_ok(new_dir, &t)?;
            match (source.is_dir(), t.is_dir()) {
                (true, false) => return Err(ENOTDIR),
                (false, true) => return Err(EISDIR),
                _ => {}
            }
            if t.mounted.lock().is_some() {
                return Err(EBUSY);
            }
        }
        let mut a = Vec::new();
        put64(&mut a, new_dir.ino);
        self.call(RENAME, old_dir.ino, &[&a, old_name.as_bytes(), &[0], new_name.as_bytes(), &[0]], 0)?;
        if let Some(sl) = self.table.lock().get_mut(&source.ino) {
            sl.home = (new_dir.ino, String::from(new_name)); // the node now lives under its new name
        }
        oe.lock().remove(old_name);
        let replaced = ne.lock().insert(String::from(new_name), source.clone());
        let same = Arc::ptr_eq(old_dir, new_dir);
        if source.is_dir() && !same {
            dec(&old_dir.nlink);
            new_dir.nlink.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(gone) = replaced {
            if gone.is_dir() {
                dec(&new_dir.nlink);
                gone.nlink.store(0, Ordering::Relaxed);
            } else {
                dec(&gone.nlink);
            }
            if gone.nlink.load(Ordering::Relaxed) == 0 {
                inotify::inode_deleted(&gone);
            }
        }
        let flag = if source.is_dir() { inotify::IN_ISDIR } else { 0 };
        let cookie = inotify::cookie();
        inotify::emit(old_dir, inotify::IN_MOVED_FROM | flag, Some(old_name), cookie);
        inotify::emit(new_dir, inotify::IN_MOVED_TO | flag, Some(new_name), cookie);
        Ok(())
    }

    pub fn link_op(&self, dir: &Inode, name: &str, inode: Arc<Inode>) -> Result<(), Errno> {
        ramfs::may_modify_dir(dir)?;
        if inode.is_dir() {
            return Err(EPERM);
        }
        if inode.dev != dir.dev {
            return Err(EXDEV);
        }
        if !ramfs::is_owner(&inode) {
            ramfs::permission(&inode, ramfs::MAY_READ | ramfs::MAY_WRITE).map_err(|_| EPERM)?;
        }
        let mut a = Vec::new();
        put64(&mut a, inode.ino);
        let b = self.call(LINK, dir.ino, &[&a, name.as_bytes(), &[0]], ENTRY_OUT)?;
        let e = parse_entry(&b)?;
        if e.nodeid != inode.ino {
            return Err(EIO);
        }
        let got = self.inode_for(&e, (dir.ino, name), false, None)?;
        inode.touch_ctime();
        self.attach(dir, name, &got)?;
        inotify::emit(dir, inotify::IN_CREATE, Some(name), 0);
        Ok(())
    }

    // ----- file handles and data -----

    fn release_dir(&self, nodeid: u64, fh: u64) {
        if fh == 0 {
            return;
        }
        let mut a = Vec::new();
        put64(&mut a, fh);
        put32(&mut a, 0);
        put32(&mut a, 0);
        put64(&mut a, 0);
        self.conn.post(RELEASEDIR, nodeid, &[&a]);
    }

    fn release_fh(&self, nodeid: u64, fh: u64, written: bool) {
        let mut a = Vec::new();
        put64(&mut a, fh);
        put32(&mut a, 0);
        put32(&mut a, 0);
        put64(&mut a, 0);
        if written {
            self.conn.post(FLUSH, nodeid, &[&a]);
        }
        self.conn.post(RELEASE, nodeid, &[&a]);
    }

    /// The server handle of a node, opened now if needed.
    fn handle(&self, nodeid: u64, write: bool) -> Result<u64, Errno> {
        let old = {
            let t = self.table.lock();
            let s = t.get(&nodeid).ok_or(EIO)?;
            if s.no_open {
                return Ok(0);
            }
            if let Some((fh, w)) = s.fh {
                if w || !write {
                    return Ok(fh);
                }
            }
            s.fh
        };
        let mut flags = if self.ro { 0 } else { 2 };
        let b = loop {
            let mut a = Vec::new();
            put32(&mut a, flags);
            put32(&mut a, 0);
            match self.call(OPEN, nodeid, &[&a], OPEN_OUT) {
                Err(e) if e == ENOSYS => {
                    if let Some(s) = self.table.lock().get_mut(&nodeid) {
                        s.no_open = true;
                    }
                    return Ok(0);
                }
                Err(e) if flags == 2 && !write && matches!(e, EACCES | EPERM | EISDIR) => flags = 0,
                r => break r?,
            }
        };
        if b.len() < OPEN_OUT {
            return Err(EIO);
        }
        let (fh, w) = (rd64(&b, 0), flags == 2);
        let mut t = self.table.lock();
        match t.get_mut(&nodeid) {
            Some(s) if s.fh.map(|h| h.1).unwrap_or(false) && !w => {
                drop(t);
                self.release_fh(nodeid, fh, false); // somebody opened a better one meanwhile
                return self.handle(nodeid, write);
            }
            Some(s) => s.fh = Some((fh, w)),
            None => {
                drop(t);
                self.release_fh(nodeid, fh, false);
                return Err(EIO);
            }
        }
        drop(t);
        if let Some((o, _)) = old {
            self.release_fh(nodeid, o, false); // the read-only one is replaced by a read/write one
        }
        if write && !w {
            return Err(EACCES);
        }
        Ok(fh)
    }

    fn read_raw(&self, nodeid: u64, out: &mut [u8], pos: u64) -> Result<usize, Errno> {
        if pos > i64::MAX as u64 {
            return Err(EINVAL);
        }
        let fh = self.handle(nodeid, false)?;
        let chunk = self.max_read.min(MAX_IO);
        let mut done = 0;
        while done < out.len() {
            let want = (out.len() - done).min(chunk);
            let off = pos.checked_add(done as u64).filter(|&o| o <= i64::MAX as u64).ok_or(EFBIG)?;
            let mut a = Vec::new();
            put64(&mut a, fh);
            put64(&mut a, off);
            put32(&mut a, want as u32);
            put32(&mut a, 0);
            put64(&mut a, 0);
            put32(&mut a, 0);
            put32(&mut a, 0);
            let b = self.call(READ, nodeid, &[&a], want)?;
            out[done..done + b.len()].copy_from_slice(&b);
            done += b.len();
            if b.len() < want {
                break;
            }
        }
        Ok(done)
    }

    fn write_raw(&self, nodeid: u64, data: &[u8], pos: u64) -> Result<usize, Errno> {
        if pos > i64::MAX as u64 {
            return Err(EFBIG);
        }
        self.ra_drop(nodeid);
        let fh = self.handle(nodeid, true)?;
        let chunk = self.conn.max_write().min(MAX_IO);
        let mut done = 0;
        while done < data.len() {
            let n = (data.len() - done).min(chunk);
            let off = pos.checked_add(done as u64).filter(|&o| o <= i64::MAX as u64).ok_or(EFBIG)?;
            let mut a = Vec::new();
            put64(&mut a, fh);
            put64(&mut a, off);
            put32(&mut a, n as u32);
            put32(&mut a, 0);
            put64(&mut a, 0);
            put32(&mut a, 2);
            put32(&mut a, 0);
            let r = self.call(WRITE, nodeid, &[&a, &data[done..done + n]], 8);
            let b = match r {
                Ok(b) => b,
                Err(e) if done > 0 => {
                    let _ = e;
                    break;
                }
                Err(e) => return Err(e),
            };
            if b.len() < 4 || rd32(&b, 0) as usize > n {
                return Err(EIO);
            }
            let w = rd32(&b, 0) as usize;
            done += w;
            if w < n {
                break;
            }
        }
        if let Some(s) = self.table.lock().get_mut(&nodeid) {
            s.written = true;
            s.attr_until = 0; // the server's size and times are the truth now
        }
        Ok(done)
    }

    /// `read(2)` / `pread(2)` of a regular file.
    pub fn read(&self, inode: &Inode, out: &mut [u8], pos: u64) -> Result<usize, Errno> {
        self.wb_flush(inode.ino)?;
        let chunk = self.max_read.min(MAX_IO);
        let end = pos.checked_add(out.len() as u64).ok_or(EFBIG)?;
        let now = pic::ticks();
        let mut done = 0;
        let mut sequential = false;
        {
            let mut ra = self.ra.lock();
            if let Some(r) = ra.get_mut(&inode.ino) {
                sequential = r.next == pos;
                if r.until > now && pos >= r.off && pos < r.off + r.data.len() as u64 {
                    let from = (pos - r.off) as usize;
                    done = (r.data.len() - from).min(out.len());
                    out[..done].copy_from_slice(&r.data[from..from + done]);
                    r.next = pos + done as u64;
                    // A short buffer is the end of the file: nothing more to fetch.
                    if done == out.len() || r.data.len() < chunk {
                        return Ok(done);
                    }
                }
            }
        }
        let pos2 = pos + done as u64;
        let rest = &mut out[done..];
        if (sequential || done > 0) && rest.len() < chunk && self.table.lock().get(&inode.ino).is_some_and(|s| s.attr_until > now) {
            // Sequential small reads: one big READ instead of many small ones.
            let mut buf = alloc::vec![0u8; 0];
            buf.try_reserve_exact(chunk).map_err(|_| ENOMEM)?;
            buf.resize(chunk, 0);
            let n = self.read_raw(inode.ino, &mut buf, pos2)?;
            buf.truncate(n);
            let take = n.min(rest.len());
            rest[..take].copy_from_slice(&buf[..take]);
            let until = self.table.lock().get(&inode.ino).map_or(0, |s| s.attr_until);
            let mut ra = self.ra.lock();
            if ra.len() >= MAX_RA && !ra.contains_key(&inode.ino) {
                ra.pop_first();
            }
            ra.insert(inode.ino, Ra { next: pos2 + take as u64, off: pos2, data: buf, until });
            return Ok(done + take);
        }
        let n = self.read_raw(inode.ino, rest, pos2)?;
        let mut ra = self.ra.lock();
        if ra.len() >= MAX_RA && !ra.contains_key(&inode.ino) {
            ra.pop_first();
        }
        ra.insert(inode.ino, Ra { next: end.min(pos2 + n as u64), off: 0, data: Vec::new(), until: 0 });
        Ok(done + n)
    }

    fn ra_drop(&self, nodeid: u64) {
        self.ra.lock().remove(&nodeid);
    }

    /// `write(2)` / `pwrite(2)`: straight to the server; the size the VFS shows grows with it.
    pub fn write(&self, inode: &Inode, data: &[u8], pos: u64) -> Result<usize, Errno> {
        if self.ro {
            return Err(EROFS);
        }
        let max = self.conn.max_write().min(MAX_IO);
        let end = pos.checked_add(data.len() as u64).filter(|&e| e <= i64::MAX as u64).ok_or(EFBIG)?;
        let n = if data.len() >= max || data.is_empty() {
            self.wb_flush(inode.ino)?;
            self.write_raw(inode.ino, data, pos)?
        } else {
            self.wb_append(inode.ino, data, pos, max)?;
            if let Some(s) = self.table.lock().get_mut(&inode.ino) {
                s.written = true;
                s.attr_until = 0;
            }
            data.len()
        };
        ramfs::remote_grow(inode, end.min(pos + n as u64));
        Ok(n)
    }

    /// Collect `data` behind what is already waiting for this node, or start a new run (the old one is sent first).
    fn wb_append(&self, id: u64, data: &[u8], pos: u64, max: usize) -> Result<(), Errno> {
        if let Some(e) = self.wberr.lock().remove(&id) {
            return Err(e);
        }
        let full = {
            let mut m = self.wb.lock();
            match m.get_mut(&id) {
                Some(w) if w.off + w.data.len() as u64 == pos && w.data.len() + data.len() <= max => {
                    w.data.try_reserve(data.len()).map_err(|_| ENOMEM)?;
                    w.data.extend_from_slice(data);
                    Some(w.data.len() >= max)
                }
                _ => None,
            }
        };
        match full {
            Some(true) => return self.wb_flush(id),
            Some(false) => return Ok(()),
            None => {}
        }
        self.wb_flush(id)?;
        self.handle(id, true)?; // open errors show at the first write, as without write-back
        let mut v = Vec::new();
        v.try_reserve_exact(max).map_err(|_| ENOMEM)?;
        v.extend_from_slice(data);
        let victim = {
            let mut m = self.wb.lock();
            let v2 = if m.len() >= MAX_WB { m.keys().next().copied().and_then(|k| m.remove(&k).map(|w| (k, w))) } else { None };
            m.insert(id, Wb { off: pos, data: v });
            v2
        };
        if let Some((k, w)) = victim {
            self.wb_send(k, w);
        }
        Ok(())
    }

    fn wb_send(&self, id: u64, w: Wb) {
        let r = match self.write_raw(id, &w.data, w.off) {
            Ok(n) if n == w.data.len() => Ok(()),
            Ok(_) => Err(EIO),
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            self.wberr.lock().insert(id, e);
        }
    }

    /// Send what waits for `id`; the first error since the last call (also one of an earlier write-back) is returned.
    fn wb_flush(&self, id: u64) -> Result<(), Errno> {
        let w = self.wb.lock().remove(&id);
        if let Some(w) = w {
            self.wb_send(id, w);
        }
        match self.wberr.lock().remove(&id) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn wb_flush_all(&self) -> Result<(), Errno> {
        let ids: Vec<u64> = self.wb.lock().keys().copied().chain(self.wberr.lock().keys().copied()).collect();
        let mut first = Ok(());
        for id in ids {
            if let Err(e) = self.wb_flush(id) {
                if first.is_ok() {
                    first = Err(e);
                }
            }
        }
        first
    }

    /// `close(2)` of a file with write access: the data goes out now (errors stay for fsync / the next write).
    pub fn close_flush(&self, inode: &Inode) {
        if task::try_current_thread().is_some() && self.wb.lock().contains_key(&inode.ino) {
            let w = self.wb.lock().remove(&inode.ino);
            if let Some(w) = w {
                self.wb_send(inode.ino, w);
            }
        }
    }

    /// `getdents64` of a directory: one OPENDIR / READDIR / RELEASEDIR round, `pos` is the server's own offset cookie.
    pub fn getdents(&self, dir: &Inode, pos: &mut u64, max: usize) -> Result<Vec<u8>, Errno> {
        // A listing continues on the handle that started it; a restart (offset 0) takes a new one.
        let kept = self.dirs.lock().get(&dir.ino).copied();
        let fh = match kept {
            Some(h) if *pos != 0 => h,
            _ => {
                if let Some(h) = kept {
                    self.dirs.lock().remove(&dir.ino);
                    self.release_dir(dir.ino, h);
                }
                let mut a = Vec::new();
                put32(&mut a, 0);
                put32(&mut a, 0);
                let h = match self.call(OPENDIR, dir.ino, &[&a], OPEN_OUT) {
                    Ok(b) if b.len() >= OPEN_OUT => rd64(&b, 0),
                    Ok(_) => return Err(EIO),
                    Err(e) if e == ENOSYS => 0,
                    Err(e) => return Err(e),
                };
                let old = {
                    let mut d = self.dirs.lock();
                    let old = if d.len() >= 256 { d.keys().next().copied().and_then(|k| d.remove(&k).map(|h| (k, h))) } else { None };
                    d.insert(dir.ino, h);
                    old
                };
                if let Some((k, oh)) = old {
                    self.release_dir(k, oh);
                }
                h
            }
        };
        let size = max.clamp(512, 65536);
        let mut r = Vec::new();
        put64(&mut r, fh);
        put64(&mut r, *pos);
        put32(&mut r, size as u32);
        put32(&mut r, 0);
        put64(&mut r, 0);
        put32(&mut r, 0);
        put32(&mut r, 0);
        let res = self.call(READDIR, dir.ino, &[&r], size);
        if res.is_err() {
            if let Some(h) = self.dirs.lock().remove(&dir.ino) {
                self.release_dir(dir.ino, h);
            }
        }
        let b = res?;
        let mut out = Vec::new();
        out.try_reserve(max.min(65536)).map_err(|_| ENOMEM)?;
        let mut o = 0;
        while o + 24 <= b.len() {
            let (ino, off, nl) = (rd64(&b, o), rd64(&b, o + 8), rd32(&b, o + 16) as usize);
            let ty = rd32(&b, o + 20);
            let end = o + 24 + nl;
            if nl == 0 || nl > 255 || end > b.len() || !valid_name(&b[o + 24..end]) && !matches!(&b[o + 24..end], b"." | b"..") {
                return Err(EIO);
            }
            let reclen = (19 + nl + 1 + 7) & !7;
            if out.len() + reclen > max {
                if out.is_empty() {
                    return Err(EINVAL);
                }
                break;
            }
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&ino.max(1).to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&off.to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18] = if ty < 16 { ty as u8 } else { 0 };
            out[start + 19..start + 19 + nl].copy_from_slice(&b[o + 24..end]);
            *pos = off;
            o = (end + 7) & !7;
        }
        Ok(out)
    }

    fn setattr(&self, ino: DiskIno, valid: u32, size: u64, mode: u32, uid: u32, gid: u32, mtime: u64) -> Result<(), Errno> {
        self.ra_drop(ino);
        self.wb_flush(ino)?;
        let fh = self.table.lock().get(&ino).and_then(|s| s.fh).map_or(0, |h| h.0);
        let valid = if fh != 0 && valid & FATTR_SIZE != 0 { valid | FATTR_FH } else { valid };
        let mut a = Vec::new();
        put32(&mut a, valid);
        put32(&mut a, 0);
        put64(&mut a, fh);
        put64(&mut a, size);
        put64(&mut a, 0); // lock_owner
        put64(&mut a, 0); // atime
        put64(&mut a, mtime);
        put64(&mut a, 0); // ctime
        put32(&mut a, 0);
        put32(&mut a, 0);
        put32(&mut a, 0);
        put32(&mut a, mode);
        put32(&mut a, 0);
        put32(&mut a, uid);
        put32(&mut a, gid);
        put32(&mut a, 0);
        let b = self.call(SETATTR, ino, &[&a], ATTR_OUT)?;
        let inode = self.table.lock().get(&ino).and_then(|s| s.weak.upgrade());
        if let Some(i) = inode {
            // Take the server's view of everything but the size (the VFS sets that itself).
            if b.len() >= ATTR_OUT {
                if let Ok(at) = parse_attr(&b[16..ATTR_OUT]) {
                    if at.mode & ramfs::S_IFMT == i.mode() & ramfs::S_IFMT {
                        i.perm.store(at.mode & 0o7777, Ordering::Relaxed);
                        i.uid.store(at.uid, Ordering::Relaxed);
                        i.gid.store(at.gid, Ordering::Relaxed);
                        i.nlink.store(at.nlink, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(())
    }
}

/// The page source of a regular file (page cache is only used for mmap).
struct FuseFile {
    fs: Arc<FuseFs>,
    nodeid: u64,
}

impl PageSource for FuseFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.fs.wb_flush(self.nodeid)?;
        let n = self.fs.read_raw(self.nodeid, buf, index.checked_mul(4096).ok_or(EFBIG)?)?;
        buf[n..].fill(0);
        Ok(())
    }
}

impl FsBackend for FuseFs {
    fn fs_type(&self) -> &'static str {
        "fuse"
    }
    fn read_only(&self) -> bool {
        self.ro
    }
    fn as_fuse(&self) -> Option<&FuseFs> {
        Some(self)
    }
    // The name space operations do not come through here: `ramfs::{create,remove,rename,link}` call `*_op` before any lock is taken.
    fn create(&self, _dir: DiskIno, _name: &str, _kind: NodeType, _attr: Attr, _target: Option<&str>) -> Result<DiskIno, Errno> {
        Err(EOPNOTSUPP)
    }
    fn link(&self, _dir: DiskIno, _name: &str, _ino: DiskIno) -> Result<(), Errno> {
        Err(EOPNOTSUPP)
    }
    fn unlink(&self, _dir: DiskIno, _name: &str, _ino: DiskIno, _is_dir: bool) -> Result<(), Errno> {
        Err(EOPNOTSUPP)
    }
    fn rename(&self, _od: DiskIno, _on: &str, _nd: DiskIno, _nn: &str, _ino: DiskIno, _r: Option<DiskIno>) -> Result<(), Errno> {
        Err(EOPNOTSUPP)
    }
    fn set_attr(&self, ino: DiskIno, attr: Attr) -> Result<(), Errno> {
        let mut valid = 0;
        let ty = self.table.lock().get(&ino).and_then(|s| s.weak.upgrade()).map_or(ramfs::S_IFREG, |i| i.mode() & ramfs::S_IFMT);
        if attr.perm.is_some() {
            valid |= FATTR_MODE;
        }
        if attr.uid.is_some() {
            valid |= FATTR_UID;
        }
        if attr.gid.is_some() {
            valid |= FATTR_GID;
        }
        if attr.mtime.is_some() {
            valid |= FATTR_MTIME;
        }
        if valid == 0 {
            return Ok(());
        }
        self.setattr(ino, valid, 0, ty | attr.perm.unwrap_or(0), attr.uid.unwrap_or(0), attr.gid.unwrap_or(0), attr.mtime.unwrap_or(0))
    }
    fn truncate(&self, ino: DiskIno, size: u64) -> Result<(), Errno> {
        self.setattr(ino, FATTR_SIZE, size, 0, 0, 0, 0)
    }
    /// Dirty pages exist only for files mapped writable (`MAP_SHARED`); they are written like `write(2)` does.
    fn write_pages(&self, ino: DiskIno, size: u64, pages: &[(u64, &[u8])]) -> Result<(), Errno> {
        for (idx, data) in pages {
            let start = idx * 4096;
            if start >= size {
                continue;
            }
            let n = (size - start).min(4096) as usize;
            self.write_raw(ino, &data[..n], start)?;
        }
        Ok(())
    }
    fn release(&self, ino: DiskIno) {
        if task::try_current_thread().is_some() {
            let _ = self.wb_flush(ino);
        }
        let gone = {
            let mut t = self.table.lock();
            match t.get(&ino) {
                Some(s) if s.weak.upgrade().is_none() => t.remove(&ino),
                _ => None, // not ours (or a new inode took the node over)
            }
        };
        let Some(s) = gone else { return };
        self.ra_drop(ino);
        self.wberr.lock().remove(&ino);
        let left = self.wb.lock().remove(&ino);
        if let (Some(w), Some((fh, _))) = (left, s.fh) {
            // No thread to wait for the server (inode dropped from a context that can not sleep): queued, in order before RELEASE.
            let mut a = Vec::new();
            put64(&mut a, fh);
            put64(&mut a, w.off);
            put32(&mut a, w.data.len() as u32);
            put32(&mut a, 0);
            put64(&mut a, 0);
            put32(&mut a, 2);
            put32(&mut a, 0);
            self.conn.post(WRITE, ino, &[&a, &w.data]);
        }
        if let Some(h) = self.dirs.lock().remove(&ino) {
            self.release_dir(ino, h);
        }
        if let Some((fh, _)) = s.fh {
            self.release_fh(ino, fh, s.written);
        }
        if ino != ROOT_ID {
            self.conn.forget(ino, s.nlookup);
        }
    }
    fn sync(&self) -> Result<(), Errno> {
        // The periodic flusher runs without a thread and can not sleep for the server.  Writes go straight to the server, so there is
        // nothing to flush there; only an explicit sync(2) / fsync(2) from a thread asks for FSYNC.
        if task::try_current_thread().is_none() {
            return Ok(());
        }
        let flushed = self.wb_flush_all();
        let list: Vec<(u64, u64)> = {
            let mut t = self.table.lock();
            t.iter_mut().filter_map(|(id, s)| s.fh.filter(|_| core::mem::take(&mut s.written)).map(|h| (*id, h.0))).collect()
        };
        for (id, fh) in list {
            let mut a = Vec::new();
            put64(&mut a, fh);
            put32(&mut a, 0);
            put32(&mut a, 0);
            match self.call(FSYNC, id, &[&a], 0) {
                Ok(_) => {}
                Err(e) if e == ENOSYS || e == ENOTCONN => {}
                Err(e) => return Err(e),
            }
        }
        flushed
    }
    fn stats(&self) -> FsStats {
        let mut s = FsStats { magic: FUSE_SUPER_MAGIC, block_size: 4096, name_max: 255, ..Default::default() };
        if let Ok(b) = self.call(STATFS, ROOT_ID, &[], 80) {
            if b.len() >= 80 {
                let bs = if rd32(&b, 52) != 0 { rd32(&b, 52) } else { rd32(&b, 40) };
                s = FsStats {
                    magic: FUSE_SUPER_MAGIC,
                    block_size: if bs == 0 { 4096 } else { bs as u64 },
                    blocks: rd64(&b, 0),
                    blocks_free: rd64(&b, 8),
                    blocks_available: rd64(&b, 16),
                    files: rd64(&b, 24),
                    files_free: rd64(&b, 32),
                    name_max: (rd32(&b, 44) as u64).clamp(1, 255),
                };
            }
        }
        s
    }
    /// Last step of `umount`: tell the server (DESTROY, waited for a little), then its next read fails with `ENODEV` and it exits.
    fn unmount(&self) {
        if task::try_current_thread().is_some() {
            let _ = self.wb_flush_all();
        }
        let c = &self.conn;
        let alive = !c.ci.lock().dead;
        if alive {
            if let Ok(req) = c.submit(DESTROY, 0, &[], 0, false, false) {
                let deadline = pic::ticks() + 5 * pic::HZ;
                while req.st.lock().reply.is_none() && pic::ticks() < deadline && !c.ci.lock().dead {
                    c.cli.sleep_until(Some(pic::ticks() + 5));
                }
            }
        }
        let mut ci = c.ci.lock();
        ci.unmounted = true;
        ci.forgets = Vec::new();
        ci.bound = false;
        drop(ci);
        c.srv.wake_all();
        notify();
    }
}

/// `mount -t fuse` / `fuse.<subtype>` / `fuseblk`: `data` is `fd=N,rootmode=40000,user_id=U,group_id=G[,allow_other][,max_read=N]...`.
/// Returns the root, the backend and the flags to apply.
pub fn mount(data: &str, flags: u64, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>, u64), Errno> {
    let (mut fd, mut rootmode, mut uid, mut gid) = (None, None, None, None);
    let (mut allow_other, mut max_read) = (false, MAX_IO);
    for opt in data.split(',') {
        match opt.split_once('=') {
            Some(("fd", v)) => fd = v.parse::<u64>().ok(),
            Some(("rootmode", v)) => rootmode = u32::from_str_radix(v, 8).ok(),
            Some(("user_id", v)) => uid = v.parse::<u32>().ok(),
            Some(("group_id", v)) => gid = v.parse::<u32>().ok(),
            Some(("max_read", v)) => max_read = v.parse::<usize>().map_err(|_| EINVAL)?.clamp(4096, MAX_IO),
            None if opt == "allow_other" => allow_other = true,
            _ => {} // default_permissions (always applied), blksize, subtype, ...: nothing to do
        }
    }
    let (fd, rootmode, uid, gid) = (fd.ok_or(EINVAL)?, rootmode.ok_or(EINVAL)?, uid.ok_or(EINVAL)?, gid.ok_or(EINVAL)?);
    if rootmode & ramfs::S_IFMT != ramfs::S_IFDIR {
        return Err(EINVAL);
    }
    let p = task::current();
    let cred = p.cred.lock().clone();
    // A set-uid helper (fusermount) mounts for the user who called it: never for somebody else, never with allow_other.
    if cred.ruid != 0 && (uid != cred.ruid || gid != cred.rgid || allow_other) {
        return Err(EPERM);
    }
    let file = p.files.lock().get(fd)?;
    let conn = file.as_object::<FuseDev>().ok_or(EINVAL)?.conn.clone();
    {
        let mut ci = conn.ci.lock();
        if ci.bound || ci.dead || ci.unmounted {
            return Err(EINVAL);
        }
        ci.bound = true;
    }
    let ro = flags & super::mount::MS_RDONLY != 0;
    let fs = Arc::new_cyclic(|me| FuseFs {
        conn: conn.clone(),
        dev,
        me: me.clone(),
        ro,
        user_id: uid,
        allow_other,
        max_read,
        table: Spinlock::new(BTreeMap::new()),
        no_create: AtomicBool::new(false),
        dirs: Spinlock::new(BTreeMap::new()),
        ra: Spinlock::new(BTreeMap::new()),
        wb: Spinlock::new(BTreeMap::new()),
        wberr: Spinlock::new(BTreeMap::new()),
    });
    let backend: Arc<dyn FsBackend> = fs.clone();
    let root = Inode::new_backed(ramfs::new_dir(), rootmode & 0o7777, uid, gid, ramfs::now(), dev, DiskLink { fs: backend.clone(), ino: ROOT_ID })?;
    fs.table.lock().insert(ROOT_ID, Slot { weak: Arc::downgrade(&root), home: (0, String::new()), nlookup: 1, entry_until: u64::MAX, attr_until: u64::MAX, fh: None, no_open: true, written: false });
    if let Err(e) = conn.send_init() {
        conn.ci.lock().bound = false;
        return Err(e);
    }
    // nosuid,nodev unless root asked for allow_other: nothing the server says can create a set-uid file or a device node.
    let trusted = cred.euid == 0 && cred.ruid == 0 && allow_other;
    let flags = if trusted { flags } else { flags | super::mount::MS_NOSUID | super::mount::MS_NODEV };
    Ok((root, backend, flags))
}
