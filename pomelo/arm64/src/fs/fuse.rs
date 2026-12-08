// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! FUSE for the aarch64 port: `/dev/fuse` and `mount -t fuse[.sshfs]` (sshfs, ntfs-3g ... run in user space).
//! The wire format and the checking of the untrusted server's replies are in the `fuse-proto` crate (shared with the
//! x86_64 and riscv64 kernels); this file is the queueing, waiting and VFS glue.
//!
//! Model: one connection per `/dev/fuse` open.  `mount(..., "fd=N,...")` binds a file system to it.  Directories are
//! listed (OPENDIR/READDIR + a LOOKUP per name) when first walked, regular files are read through the inode page
//! cache (OPEN on first read, READ, RELEASE + FORGET when the inode is dropped).  Attribute / entry timeouts are
//! not used: what was loaded stays until the inode is dropped.  Writes (WRITE of the dirty pages after each write(2),
//! CREATE, MKDIR, SYMLINK, UNLINK, RMDIR, RENAME, LINK, SETATTR for size / mode / owner) are sent when the mount is rw;
//! `utimensat` is not forwarded.
//! When the server closes `/dev/fuse` every request fails with ENOTCONN.

use super::*;
use fuse_proto as fp;

struct Req {
    unique: u64,
    bytes: Vec<u8>,
    max_out: usize,
    noreply: bool,
    sent: AtomicBool,
    reply: Spinlock<Option<Result<Vec<u8>, Errno>>>,
}

#[derive(Default)]
struct Inner {
    next: u64,
    pending: VecDeque<Arc<Req>>,
    processing: BTreeMap<u64, Arc<Req>>,
    /// 0 = no INIT yet, 1 = INIT sent, 2 = done.
    init: u8,
    max_write: usize,
    dead: bool,
    mounted: bool,
}

pub struct Conn {
    rw: AtomicBool,
    ci: Spinlock<Inner>,
    srv: WaitQueue,
    cli: WaitQueue,
}

const MAX_PENDING: usize = 8192;
/// Requests the server has taken and not answered: one per blocked caller, so never more than the task table; the request of a
/// caller that stopped waiting (signal) is reaped at once, so a server that never answers cannot make this table grow.
const MAX_PROCESSING: usize = crate::cred::MAX_TASKS as usize;

impl Conn {
    fn new() -> Arc<Conn> {
        Arc::new(Conn { rw: AtomicBool::new(false), ci: Spinlock::new(Inner { next: 1, ..Default::default() }), srv: WaitQueue::new(), cli: WaitQueue::new() })
    }

    fn cred() -> fp::Cred {
        let t = crate::sched::cur();
        fp::Cred { uid: t.proc.euid.load(Ordering::Relaxed), gid: t.proc.egid.load(Ordering::Relaxed), pid: t.proc.pid }
    }

    fn submit(&self, opcode: u32, nodeid: u64, args: &[&[u8]], max_out: usize, noreply: bool) -> Result<Arc<Req>, Errno> {
        let mut bytes = fp::build_request(opcode, nodeid, Self::cred(), args).map_err(|_| EINVAL)?;
        let mut ci = self.ci.lock();
        if ci.dead {
            return Err(ENOTCONN);
        }
        if noreply && ci.pending.len() >= MAX_PENDING {
            return Err(EAGAIN);
        }
        ci.next += 1;
        let unique = ci.next;
        fp::set_unique(&mut bytes, unique);
        let req = Arc::new(Req { unique, bytes, max_out, noreply, sent: AtomicBool::new(false), reply: Spinlock::new(None) });
        ci.pending.push_back(req.clone());
        drop(ci);
        self.srv.wake_all();
        notify();
        Ok(req)
    }

    /// Send a request and wait for the answer payload.  Normal requests wait for the INIT handshake first.
    fn call(&self, opcode: u32, nodeid: u64, args: &[&[u8]], max_out: usize) -> Result<Vec<u8>, Errno> {
        self.cli.wait_until(None, || {
            let ci = self.ci.lock();
            if ci.dead { Some(Err(ENOTCONN)) } else if ci.init == 2 { Some(Ok(())) } else { None }
        })??;
        let req = self.submit(opcode, nodeid, args, max_out, false)?;
        let r = self.cli.wait_until(None, || req.reply.lock().take());
        match r {
            Ok(v) => v,
            Err(e) => {
                // interrupted: take the request back if the server has not seen it; if it has, forget it (a late answer finds
                // nothing in `processing` and is dropped), otherwise a server that never answers keeps the entry forever
                let mut ci = self.ci.lock();
                ci.pending.retain(|r| !Arc::ptr_eq(r, &req));
                if ci.processing.remove(&req.unique).is_some() {
                    crate::secstat::FUSE_PROCESSING.fetch_sub(1, Ordering::Relaxed);
                    crate::secstat::FUSE_REAPED.fetch_add(1, Ordering::Relaxed);
                }
                drop(ci);
                Err(e)
            }
        }
    }

    fn post(&self, opcode: u32, nodeid: u64, args: &[&[u8]]) {
        let _ = self.submit(opcode, nodeid, args, 0, true);
    }

    fn abort(&self) {
        let (a, b) = {
            let mut ci = self.ci.lock();
            ci.dead = true;
            (core::mem::take(&mut ci.pending), core::mem::take(&mut ci.processing))
        };
        crate::secstat::FUSE_PROCESSING.fetch_sub(b.len() as u64, Ordering::Relaxed);
        for r in a.iter().chain(b.values()) {
            r.reply.lock().get_or_insert(Err(ENOTCONN));
        }
        self.cli.wake_all();
        self.srv.wake_all();
        notify();
    }

    fn start_init(&self) -> Result<(), Errno> {
        self.ci.lock().init = 1;
        let a = fp::init_args();
        self.submit(fp::op::INIT, 0, &[&a], 64, true).map(|_| ())
    }

    fn init_done(&self, payload: &[u8]) {
        match fp::parse_init(payload) {
            Ok(r) => {
                {
                    let mut ci = self.ci.lock();
                    ci.max_write = r.max_write;
                    ci.init = 2;
                }
                self.cli.wake_all();
            }
            Err(_) => self.abort(),
        }
    }

    fn forget(&self, nodeid: u64, n: u64) {
        self.post(fp::op::FORGET, nodeid, &[&n.to_le_bytes()]);
    }

    /// Server side: one request per read.
    fn dev_read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        let take = || -> Option<Result<Arc<Req>, Errno>> {
            let mut ci = self.ci.lock();
            if let Some(r) = ci.pending.front() {
                if r.bytes.len() > out.len() {
                    return Some(Err(EINVAL));
                }
                if ci.processing.len() >= MAX_PROCESSING && !r.noreply {
                    return None; // the server must answer something first
                }
                let r = ci.pending.pop_front().unwrap();
                if !r.noreply || r.bytes[4..8] == fp::op::INIT.to_le_bytes() {
                    if ci.processing.insert(r.unique, r.clone()).is_none() {
                        crate::secstat::FUSE_PROCESSING.fetch_add(1, Ordering::Relaxed);
                    }
                }
                return Some(Ok(r));
            }
            if ci.dead { Some(Err(ENODEV)) } else { None }
        };
        let r = if nonblock {
            take().ok_or(EAGAIN)??
        } else {
            self.srv.wait_until(None, take)??
        };
        r.sent.store(true, Ordering::Release);
        out[..r.bytes.len()].copy_from_slice(&r.bytes);
        Ok(r.bytes.len())
    }

    /// Server side: a reply.  Replies to nothing we wait for (FORGET, RELEASE) are accepted and dropped.
    fn dev_write(&self, msg: &[u8]) -> Result<usize, Errno> {
        if msg.len() < fp::OUT_HDR {
            return Err(EINVAL);
        }
        let unique = fp::rd64(msg, 8);
        let req = self.ci.lock().processing.remove(&unique);
        let Some(req) = req else { return Ok(msg.len()) };
        crate::secstat::FUSE_PROCESSING.fetch_sub(1, Ordering::Relaxed);
        let result = match fp::parse_reply(msg, req.max_out) {
            Ok(h) if h.errno == 0 => Ok(msg[fp::OUT_HDR..].to_vec()),
            Ok(h) => Err(Errno(h.errno)),
            Err(_) => {
                crate::println!("fuse: bad reply from the server, connection aborted");
                // the request was already taken off `processing`, so abort() cannot reach its waiter
                req.reply.lock().get_or_insert(Err(EIO));
                self.cli.wake_all();
                self.abort();
                return Err(EINVAL);
            }
        };
        if req.bytes[4..8] == fp::op::INIT.to_le_bytes() {
            match result {
                Ok(p) => self.init_done(&p),
                Err(_) => self.abort(),
            }
        } else {
            *req.reply.lock() = Some(result);
            self.cli.wake_all();
        }
        Ok(msg.len())
    }
}

/// An open /dev/fuse.
pub struct FuseDev {
    conn: Arc<Conn>,
}

pub fn open_dev() -> Box<dyn FileOps> {
    Box::new(FuseDev { conn: Conn::new() })
}

impl Drop for FuseDev {
    fn drop(&mut self) {
        self.conn.abort();
    }
}

impl FileOps for FuseDev {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        self.conn.dev_read(buf, f.nonblock())
    }
    fn write(&self, _f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        self.conn.dev_write(buf)
    }
    fn poll(&self, _f: &File) -> u32 {
        let ci = self.conn.ci.lock();
        (if ci.pending.is_empty() { 0 } else { POLLIN }) | POLLOUT | if ci.dead { POLLERR } else { 0 }
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o666, nlink: 1, rdev: (10 << 8) | 229, blksize: 4096, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "fuse"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The file system
// ---------------------------------------------------------------------------------------------------------------

const DEVNO: u32 = 0xa00;
const READ_CHUNK: usize = 1 << 17;
const FATTR_MODE: u32 = 1;
const FATTR_UID: u32 = 2;
const FATTR_GID: u32 = 4;
const FATTR_SIZE: u32 = 8;

fn map_err(_: fp::Error) -> Errno {
    EIO
}

fn cstr(s: &str) -> Vec<u8> {
    let mut a = s.as_bytes().to_vec();
    a.push(0);
    a
}

/// What this side knows of one server node: the connection, the node id, the file handle (files) and the
/// attributes last sent to the server.  The last reference gives the handle back and FORGETs the node.
struct Node {
    conn: Arc<Conn>,
    nodeid: u64,
    /// (handle, opened for writing)
    fh: Spinlock<Option<(u64, bool)>>,
    synced: Spinlock<(u32, u32, u32)>,
}

impl Node {
    fn new(conn: &Arc<Conn>, nodeid: u64, a: &fp::Attr) -> Arc<Node> {
        Arc::new(Node { conn: conn.clone(), nodeid, fh: Spinlock::new(None), synced: Spinlock::new((a.mode, a.uid, a.gid)) })
    }

    /// The file handle, opened on first use: read-write when the mount is rw and the server allows it.
    fn handle(&self, write: bool) -> Result<u64, Errno> {
        if let Some((h, w)) = *self.fh.lock() {
            return if write && !w { Err(EACCES) } else { Ok(h) };
        }
        let try_open = |flags: u32| -> Result<u64, Errno> {
            let mut a = Vec::new();
            fp::put32(&mut a, flags);
            fp::put32(&mut a, 0);
            fp::parse_open(&self.conn.call(fp::op::OPEN, self.nodeid, &[&a], fp::OPEN_OUT)?).map_err(map_err)
        };
        let (h, w) = if self.conn.rw.load(Ordering::Relaxed) {
            match try_open(O_RDWR) {
                Ok(h) => (h, true),
                Err(e) if e == EACCES || e == EPERM || e == EROFS => (try_open(O_RDONLY)?, false),
                Err(e) => return Err(e),
            }
        } else {
            (try_open(O_RDONLY)?, false)
        };
        let mut g = self.fh.lock();
        if let Some((old, ow)) = *g {
            drop(g);
            self.release(h);
            return if write && !ow { Err(EACCES) } else { Ok(old) };
        }
        *g = Some((h, w));
        if write && !w { Err(EACCES) } else { Ok(h) }
    }

    fn release(&self, fh: u64) {
        let mut ra = Vec::new();
        fp::put64(&mut ra, fh);
        fp::put32(&mut ra, 0);
        fp::put32(&mut ra, 0);
        fp::put64(&mut ra, 0);
        self.conn.post(fp::op::RELEASE, self.nodeid, &[&ra]);
    }

    fn setattr(&self, valid: u32, size: u64, mode: u32, uid: u32, gid: u32) -> Result<(), Errno> {
        let mut a = Vec::new();
        fp::put32(&mut a, valid);
        fp::put32(&mut a, 0);
        fp::put64(&mut a, 0); // fh
        fp::put64(&mut a, size);
        fp::put64(&mut a, 0); // lock_owner
        for _ in 0..3 {
            fp::put64(&mut a, 0); // atime, mtime, ctime
        }
        for _ in 0..3 {
            fp::put32(&mut a, 0); // nsec
        }
        fp::put32(&mut a, mode);
        fp::put32(&mut a, 0);
        fp::put32(&mut a, uid);
        fp::put32(&mut a, gid);
        fp::put32(&mut a, 0);
        let b = self.conn.call(fp::op::SETATTR, self.nodeid, &[&a], fp::ATTR_OUT)?;
        fp::parse_attr_out(&b).map_err(map_err)?;
        Ok(())
    }

    /// Send the dirty pages of the file to the server (the cache lock is not held while it answers).
    fn write_dirty(&self, inode: &Inode) -> Result<(), Errno> {
        let Kind::File(f) = &inode.kind else { return Ok(()) };
        let max_write = self.conn.ci.lock().max_write.max(4096);
        loop {
            let size = inode.size();
            // (page index, bytes) of up to 64 dirty pages
            let mut batch: Vec<(u64, Vec<u8>)> = Vec::new();
            {
                let cache = f.cache.lock();
                let mut dirty = f.dirty.lock();
                while batch.len() < 64 {
                    let Some(idx) = dirty.pop_first() else { break };
                    let Some(&pa) = cache.get(&idx) else { continue };
                    let start = idx * PAGE;
                    if start >= size {
                        continue;
                    }
                    let len = (size - start).min(PAGE) as usize;
                    let mut v = alloc::vec![0u8; len];
                    // SAFETY: `pa` is a whole 4 KiB frame of the page cache and `len <= 4096`.
                    unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(pa) as *const u8, v.as_mut_ptr(), len) };
                    batch.push((idx, v));
                }
            }
            if batch.is_empty() {
                return Ok(());
            }
            let fh = match self.handle(true) {
                Ok(h) => h,
                Err(e) => {
                    f.dirty.lock().extend(batch.iter().map(|b| b.0));
                    return Err(e);
                }
            };
            // contiguous pages go out as one request, up to max_write
            let mut i = 0;
            while i < batch.len() {
                let mut data = batch[i].1.clone();
                let first = batch[i].0;
                let mut j = i + 1;
                while j < batch.len() && batch[j].0 == batch[j - 1].0 + 1 && batch[j - 1].1.len() == PAGE as usize && data.len() + batch[j].1.len() <= max_write {
                    data.extend_from_slice(&batch[j].1);
                    j += 1;
                }
                let mut h = Vec::new();
                fp::put64(&mut h, fh);
                fp::put64(&mut h, first * PAGE);
                fp::put32(&mut h, data.len() as u32);
                for _ in 0..5 {
                    fp::put32(&mut h, 0); // write_flags, lock_owner (8), flags, padding
                }
                let r = self.conn.call(fp::op::WRITE, self.nodeid, &[&h, &data], 8).and_then(|b| {
                    if b.len() >= 4 && fp::rd32(&b, 0) as usize == data.len() { Ok(()) } else { Err(EIO) }
                });
                if let Err(e) = r {
                    f.dirty.lock().extend(batch[i..].iter().map(|b| b.0));
                    return Err(e);
                }
                i = j;
            }
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some((h, _)) = self.fh.lock().take() {
            self.release(h);
        }
        if self.nodeid != fp::ROOT_ID {
            self.conn.forget(self.nodeid, 1);
        }
    }
}

impl InodeWb for Node {
    fn disk_ino(&self) -> u32 {
        self.nodeid as u32
    }

    fn blocking(&self) -> bool {
        true
    }

    fn node_key(&self) -> (usize, u64) {
        (Arc::as_ptr(&self.conn) as usize, self.nodeid)
    }

    fn flush(&self, inode: &Inode) -> Result<(), Errno> {
        if !self.conn.rw.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.write_dirty(inode)?;
        let cur = (inode.mode.load(Ordering::Relaxed), inode.uid.load(Ordering::Relaxed), inode.gid.load(Ordering::Relaxed));
        let old = *self.synced.lock();
        if cur != old {
            let mut valid = 0;
            if cur.0 != old.0 {
                valid |= FATTR_MODE;
            }
            if cur.1 != old.1 {
                valid |= FATTR_UID;
            }
            if cur.2 != old.2 {
                valid |= FATTR_GID;
            }
            self.setattr(valid, 0, cur.0, cur.1, cur.2)?;
            *self.synced.lock() = cur;
        }
        Ok(())
    }

    fn truncate(&self, inode: &Inode, len: u64) -> Result<(), Errno> {
        // pages beyond the new end are gone from the cache; what is still dirty goes first
        self.write_dirty(inode)?;
        self.setattr(FATTR_SIZE, len, 0, 0, 0)
    }

    fn link(&self, name: &str, child: &Arc<Inode>) -> Result<(), Errno> {
        if !self.conn.rw.load(Ordering::Relaxed) {
            return Err(EROFS);
        }
        let c = &self.conn;
        let perm = child.mode.load(Ordering::Relaxed) & 0o7777;
        // An existing server node under a second name: hard link.
        if let Some(w) = child.wb.lock().clone() {
            let (cp, id) = w.node_key();
            if cp != Arc::as_ptr(c) as usize {
                return Err(EXDEV);
            }
            let mut a = Vec::new();
            fp::put64(&mut a, id);
            let b = c.call(fp::op::LINK, self.nodeid, &[&a, &cstr(name)], fp::ENTRY_OUT)?;
            let e = fp::parse_entry(&b).map_err(map_err)?;
            if e.nodeid != id {
                c.forget(e.nodeid, 1);
            }
            c.forget(id, 1); // the LINK reply counted one more lookup of the same node
            return Ok(());
        }
        match &child.kind {
            Kind::Dir(_) => {
                let mut a = Vec::new();
                fp::put32(&mut a, perm);
                fp::put32(&mut a, 0);
                let b = c.call(fp::op::MKDIR, self.nodeid, &[&a, &cstr(name)], fp::ENTRY_OUT)?;
                let e = fp::parse_entry(&b).map_err(map_err)?;
                let node = Node::new(c, e.nodeid, &e.attr);
                *node.synced.lock() = (child.mode.load(Ordering::Relaxed), child.uid.load(Ordering::Relaxed), child.gid.load(Ordering::Relaxed));
                child.set_wb(node);
                Ok(())
            }
            Kind::File(_) if child.mode.load(Ordering::Relaxed) & S_IFMT == S_IFREG => {
                let mut a = Vec::new();
                fp::put32(&mut a, O_RDWR | O_CREAT | O_EXCL);
                fp::put32(&mut a, perm);
                fp::put32(&mut a, 0);
                fp::put32(&mut a, 0);
                let b = c.call(fp::op::CREATE, self.nodeid, &[&a, &cstr(name)], fp::ENTRY_OUT + fp::OPEN_OUT)?;
                if b.len() < fp::ENTRY_OUT + fp::OPEN_OUT {
                    return Err(EIO);
                }
                let e = fp::parse_entry(&b[..fp::ENTRY_OUT]).map_err(map_err)?;
                let fh = fp::parse_open(&b[fp::ENTRY_OUT..]).map_err(map_err)?;
                let node = Node::new(c, e.nodeid, &e.attr);
                *node.synced.lock() = (child.mode.load(Ordering::Relaxed), child.uid.load(Ordering::Relaxed), child.gid.load(Ordering::Relaxed));
                *node.fh.lock() = Some((fh, true));
                child.set_wb(node);
                Ok(())
            }
            Kind::Symlink(t) => {
                let b = c.call(fp::op::SYMLINK, self.nodeid, &[&cstr(name), &cstr(t)], fp::ENTRY_OUT)?;
                let e = fp::parse_entry(&b).map_err(map_err)?;
                c.forget(e.nodeid, 1); // symlinks are not kept as nodes: removal goes by name
                Ok(())
            }
            _ => Err(EPERM), // device nodes, FIFOs, sockets
        }
    }

    fn unlink(&self, name: &str, child: &Arc<Inode>) -> Result<(), Errno> {
        if !self.conn.rw.load(Ordering::Relaxed) {
            return Err(EROFS);
        }
        let opc = if child.is_dir() { fp::op::RMDIR } else { fp::op::UNLINK };
        match self.conn.call(opc, self.nodeid, &[&cstr(name)], 0) {
            Err(e) if e == ENOENT => Ok(()),
            r => r.map(|_| ()),
        }
    }

    fn rename(&self, old: &str, new_dir: &Inode, new: &str, _node: &Arc<Inode>) -> Result<bool, Errno> {
        if !self.conn.rw.load(Ordering::Relaxed) {
            return Err(EROFS);
        }
        let Some(nw) = new_dir.wb.lock().clone() else { return Err(EXDEV) };
        let (cp, nid) = nw.node_key();
        if cp != Arc::as_ptr(&self.conn) as usize {
            return Err(EXDEV);
        }
        let mut a = Vec::new();
        fp::put64(&mut a, nid);
        self.conn.call(fp::op::RENAME, self.nodeid, &[&a, &cstr(old), &cstr(new)], 0)?;
        Ok(true)
    }
}

fn lookup_ino(conn: &Arc<Conn>, parent: u64, name: &str) -> Result<Option<Arc<Inode>>, Errno> {
    let b = match conn.call(fp::op::LOOKUP, parent, &[&cstr(name)], fp::ENTRY_OUT) {
        Ok(b) => b,
        Err(e) if e == ENOENT => return Ok(None),
        Err(e) => return Err(e),
    };
    let e = fp::parse_entry(&b).map_err(map_err)?;
    match make_inode(conn, e.nodeid, &e.attr) {
        Ok(i) => Ok(i),
        Err(err) => {
            conn.forget(e.nodeid, 1);
            Err(err)
        }
    }
}

/// An inode for a node the server has just told us about (one lookup count is owned by the new inode).
fn make_inode(conn: &Arc<Conn>, nodeid: u64, a: &fp::Attr) -> Result<Option<Arc<Inode>>, Errno> {
    let perm = a.mode & 0o7777;
    let rw = conn.rw.load(Ordering::Relaxed);
    let i = match a.mode & fp::S_IFMT {
        fp::S_IFDIR => {
            let node = Node::new(conn, nodeid, a);
            let i = Inode::new_lazy_dir(perm, DEVNO, Arc::new(Loader { node: node.clone() }));
            if rw {
                i.set_wb(node);
            }
            i
        }
        fp::S_IFREG => {
            let node = Node::new(conn, nodeid, a);
            let i = Inode::new_disk_file(perm, DEVNO, a.size, Arc::new(FileSrc { node: node.clone() }), rw);
            if rw {
                i.set_wb(node);
            }
            i
        }
        fp::S_IFLNK => {
            let r = conn.call(fp::op::READLINK, nodeid, &[], fp::MAX_LINK);
            conn.forget(nodeid, 1);
            let t = r?;
            Inode::new_symlink(fp::parse_link(&t).map_err(map_err)?)
        }
        _ => return Ok(None),
    };
    i.uid.store(a.uid, Ordering::Relaxed);
    i.gid.store(a.gid, Ordering::Relaxed);
    i.mtime.store(a.mtime.0, Ordering::Relaxed);
    i.nlink.store(a.nlink, Ordering::Relaxed);
    Ok(Some(i))
}

struct Loader {
    node: Arc<Node>,
}

impl DirLoader for Loader {
    fn load(&self) -> Result<Vec<(String, Arc<Inode>)>, Errno> {
        let c = &self.node.conn;
        let nodeid = self.node.nodeid;
        let mut oa = Vec::new();
        fp::put32(&mut oa, 0);
        fp::put32(&mut oa, 0);
        let fh = fp::parse_open(&c.call(fp::op::OPENDIR, nodeid, &[&oa], fp::OPEN_OUT)?).map_err(map_err)?;
        let mut names: Vec<String> = Vec::new();
        let mut budget = DirBudget::new(); // bytes, not just entries: the names, then one inode per name
        let mut off = 0u64;
        let res = (|| -> Result<(), Errno> {
            loop {
                let mut a = Vec::new();
                fp::put64(&mut a, fh);
                fp::put64(&mut a, off);
                fp::put32(&mut a, READ_CHUNK as u32);
                for _ in 0..5 {
                    fp::put32(&mut a, 0);
                }
                let b = c.call(fp::op::READDIR, nodeid, &[&a], READ_CHUNK)?;
                if b.is_empty() {
                    return Ok(());
                }
                let mut ents = Vec::new();
                fp::parse_dirents(&b, &mut ents).map_err(map_err)?;
                // the next offset comes from the last record, valid or not: walk the raw records
                let mut p = 0usize;
                let mut last = off;
                while p + 24 <= b.len() {
                    last = fp::rd64(&b, p + 8);
                    p += (24 + fp::rd32(&b, p + 16) as usize + 7) & !7;
                }
                for d in &ents {
                    if names.len() >= 1 << 20 {
                        return Err(EIO);
                    }
                    budget.entry(d.name.len())?;
                    if let Ok(s) = core::str::from_utf8(d.name) {
                        names.push(String::from(s));
                    }
                }
                if last == off {
                    return Err(EIO); // the server does not advance: refuse to loop
                }
                off = last;
            }
        })();
        let mut ra = Vec::new();
        fp::put64(&mut ra, fh);
        fp::put32(&mut ra, 0);
        fp::put32(&mut ra, 0);
        fp::put64(&mut ra, 0);
        c.post(fp::op::RELEASEDIR, nodeid, &[&ra]);
        res?;
        let mut out = Vec::new();
        for n in names {
            if let Some(i) = lookup_ino(c, nodeid, &n)? {
                out.push((n, i));
            }
        }
        Ok(out)
    }
}

struct FileSrc {
    node: Arc<Node>,
}

impl PageSource for FileSrc {
    fn blocking(&self) -> bool {
        true
    }

    fn read_pages(&self, first: u64, pas: &[u64]) -> Result<(), Errno> {
        let fh = self.node.handle(false)?;
        let total = pas.len() * 4096;
        let mut done = 0usize;
        while done < total {
            let want = (total - done).min(READ_CHUNK);
            let mut a = Vec::new();
            fp::put64(&mut a, fh);
            fp::put64(&mut a, first * 4096 + done as u64);
            fp::put32(&mut a, want as u32);
            for _ in 0..5 {
                fp::put32(&mut a, 0);
            }
            let b = self.node.conn.call(fp::op::READ, self.node.nodeid, &[&a], want)?;
            if b.is_empty() {
                break; // end of file: the rest stays zero
            }
            let mut p = 0usize;
            while p < b.len() {
                let pos = done + p;
                let (pg, po) = (pos / 4096, pos % 4096);
                let n = (b.len() - p).min(4096 - po);
                let dst = (crate::mm::paging::phys_to_virt(pas[pg]) + po as u64) as *mut u8;
                // SAFETY: `pas[pg]` is a whole 4 KiB frame owned by the page cache; po + n <= 4096.
                unsafe { core::ptr::copy_nonoverlapping(b[p..].as_ptr(), dst, n) };
                p += n;
            }
            if b.len() < want {
                break; // short read: end of file
            }
            done += want;
        }
        Ok(())
    }
}

/// Mount the connection of the open `/dev/fuse` file `f` (mount data `fd=N,...`); returns the root.
pub fn mount(f: &File, rw: bool) -> Result<Arc<Inode>, Errno> {
    let dev = f.ops.as_any().downcast_ref::<FuseDev>().ok_or(EINVAL)?;
    let conn = dev.conn.clone();
    {
        let mut ci = conn.ci.lock();
        if ci.mounted {
            return Err(EBUSY);
        }
        ci.mounted = true;
    }
    conn.rw.store(rw, Ordering::Relaxed);
    conn.start_init()?;
    let b = conn.call(fp::op::GETATTR, fp::ROOT_ID, &[&[0u8; 16]], fp::ATTR_OUT)?;
    let (_, attr) = fp::parse_attr_out(&b).map_err(map_err)?;
    if attr.mode & fp::S_IFMT != fp::S_IFDIR {
        return Err(EIO);
    }
    make_inode(&conn, fp::ROOT_ID, &attr)?.ok_or(EIO)
}

/// The `fd=N` of the mount data string.
pub fn parse_fd(data: &str) -> Option<u64> {
    data.split(',').find_map(|o| o.strip_prefix("fd=")).and_then(|v| v.parse().ok())
}
