// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Virtual file system of the aarch64 port.
//!
//! This is a *port*, not a share, of the x86_64 kernel's `src/fs/{mod,ramfs}.rs` ideas: those files are tied to
//! the x86 `Process`, the socket stack, inotify and the block layer by `use crate::...` and could not be
//! included without dragging half the kernel along (see docs/arm64.md, "What is shared").  What is the same:
//! reference-counted inodes with a per-file page cache of 4 KiB frames (the frames are what `mmap` maps),
//! directories that own their children (no parent pointers; path walking keeps the chain), initramfs files
//! copied into the cache, a global "something became ready" wait queue for poll/epoll.
//!
//! Layout of the tree: `/` is a ramfs filled from the initramfs (cpio newc); `/dev`, `/proc` are synthesised;
//! other file systems (ext2, read-only) are attached with `mount`.

pub mod cpio;
pub mod dev;
pub mod epoll;
pub mod fbdev;
pub mod flock;
pub mod inotify;
pub mod signalfd;
pub mod timerfd;
pub mod ext2;
pub mod ntfs;
pub mod fuse;
pub mod misc;
pub mod pipe;
pub mod procfs;
pub mod tty;

use crate::errno::*;
use crate::mm::paging::phys_to_virt;
use crate::mm::phys;
use crate::mm::uvm::Backing;
use crate::sched::WaitQueue;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// asm-generic (aarch64) open flags.  NOT the x86 values: O_DIRECTORY, O_NOFOLLOW and O_DIRECT differ.
pub const O_ACCMODE: u32 = 3;
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_NOCTTY: u32 = 0o400;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DIRECTORY: u32 = 0o40000;
pub const O_NOFOLLOW: u32 = 0o100000;
pub const O_DIRECT: u32 = 0o200000;
pub const O_LARGEFILE: u32 = 0o400000;
pub const O_CLOEXEC: u32 = 0o2000000;
pub const O_PATH: u32 = 0o10000000;
const O_TMPFILE: u32 = 0o20000000 | O_DIRECTORY;

pub const POLLIN: u32 = 1;
pub const POLLPRI: u32 = 2;
pub const POLLOUT: u32 = 4;
pub const POLLERR: u32 = 8;
pub const POLLHUP: u32 = 0x10;
pub const POLLNVAL: u32 = 0x20;
pub const POLLRDHUP: u32 = 0x2000;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IFBLK: u32 = 0o060000;

pub const PAGE: u64 = 4096;
/// Largest file of any file system here (and of the RAM file system): 1 TiB.
pub const MAX_FILE_SIZE: u64 = 1 << 40;

/// Memory budget of one directory load (ext2, FUSE, NTFS read a whole directory into inodes at once).  A directory entry costs
/// an inode, its page-cache and file-system bookkeeping and a map node, about `DIR_ENTRY_COST` bytes plus the name; a hostile
/// image or server with millions of tiny entries is cut off when the sum reaches 1/8 of the free memory (at least 1 MiB, at
/// most 256 MiB), with EIO, before the kernel heap is exhausted.
pub const DIR_ENTRY_COST: u64 = 512;

pub struct DirBudget {
    left: u64,
}

impl DirBudget {
    pub fn new() -> DirBudget {
        let (free, _) = phys::stats();
        let left = ((free as u64 * PAGE) / 8).clamp(1 << 20, 256 << 20);
        crate::secstat::DIR_BUDGET_LAST.store(left, Ordering::Relaxed);
        DirBudget { left }
    }

    /// Charge `bytes` (a directory's raw size, or one entry's cost); EIO when the budget is gone.
    pub fn charge(&mut self, bytes: u64) -> Result<(), Errno> {
        if bytes > self.left {
            self.left = 0;
            crate::secstat::DIR_REFUSED.fetch_add(1, Ordering::Relaxed);
            crate::audit::deny("dir-budget", bytes);
            return Err(EIO);
        }
        self.left -= bytes;
        Ok(())
    }

    pub fn entry(&mut self, name_len: usize) -> Result<(), Errno> {
        self.charge(DIR_ENTRY_COST + name_len as u64)
    }
}
const MAX_SYMLINKS: u32 = 40;

/// Everything sleeping in poll/epoll_wait: any readiness change wakes them all (they re-evaluate).
pub static POLL_WQ: WaitQueue = WaitQueue::new();

pub fn notify() {
    POLL_WQ.wake_all();
}

// -------------------------------------------------------------------------------------------------------------
// Inodes
// -------------------------------------------------------------------------------------------------------------

/// Where the pages of a file that are not in the cache come from (a disk).
pub trait PageSource: Send + Sync {
    /// Fill the zeroed frames `pas` with pages `first..first + pas.len()` of the file.
    fn read_pages(&self, first: u64, pas: &[u64]) -> Result<(), Errno>;
    /// `read_pages` may sleep (a user-space server answers it): the page cache must not hold its lock meanwhile.
    fn blocking(&self) -> bool {
        false
    }
}

/// Write-back side of a writable disk file system (ext2): one per inode that has a place on the disk.
/// Metadata is written through; `flush` stores the inode's data pages and its on-disk image.
pub trait InodeWb: Send + Sync {
    fn disk_ino(&self) -> u32;
    /// The operations below may sleep (a user-space server answers them): `add_child` / `remove_child` /
    /// `detach_child` then call them with no lock held.
    fn blocking(&self) -> bool {
        false
    }
    /// (connection, node) identity, to tell whether two directories belong to the same server.
    fn node_key(&self) -> (usize, u64) {
        (0, 0)
    }
    /// Directories: rename `old` of this directory to `new` of `new_dir` on the server itself (it cannot be
    /// expressed as link + unlink).  Ok(false): not handled, the VFS does link + unlink.
    fn rename(&self, _old: &str, _new_dir: &Inode, _new: &str, _node: &Arc<Inode>) -> Result<bool, Errno> {
        Ok(false)
    }
    fn flush(&self, _i: &Inode) -> Result<(), Errno> {
        Ok(())
    }
    /// The last reference to the inode is gone: free it on the disk if it has no links left.
    fn release(&self, _i: &Inode) {}
    fn truncate(&self, _i: &Inode, _len: u64) -> Result<(), Errno> {
        Ok(())
    }
    /// Largest file size this file system can hold (sparse or not).
    fn max_size(&self) -> u64 {
        u64::MAX
    }
    /// Directories: add / remove an entry (`link` allocates a disk inode for a child that has none yet).
    fn link(&self, _name: &str, _child: &Arc<Inode>) -> Result<(), Errno> {
        Err(EROFS)
    }
    fn unlink(&self, _name: &str, _child: &Arc<Inode>) -> Result<(), Errno> {
        Err(EROFS)
    }
}

pub trait DirLoader: Send + Sync {
    fn load(&self) -> Result<Vec<(String, Arc<Inode>)>, Errno>;
}

/// A directory whose entries are made up on demand (/proc).
pub trait DynDir: Send + Sync {
    fn lookup(&self, name: &str) -> Option<Arc<Inode>>;
    fn list(&self) -> Vec<(String, u32)>;
}

pub struct Dir {
    pub entries: Spinlock<BTreeMap<String, Arc<Inode>>>,
    loader: Option<Arc<dyn DirLoader>>,
    loaded: AtomicBool,
}

pub struct FileData {
    cache: Spinlock<BTreeMap<u64, u64>>,
    src: Option<Arc<dyn PageSource>>,
    /// Memory-backed files and files of a writable disk file system may be written.
    pub writable: bool,
    /// Pages written since the last flush (disk-backed files).
    dirty: Spinlock<alloc::collections::BTreeSet<u64>>,
}

pub enum Kind {
    Dir(Dir),
    File(FileData),
    Symlink(String),
    Char(dev::CharDev),
    /// A named pipe (mkfifo): the buffer is shared by every open of the inode.
    Fifo(Arc<pipe::Pipe>),
    Gen(Box<dyn Fn() -> Vec<u8> + Send + Sync>),
    /// A generated file that also accepts writes (a control file: /proc/net/netctl, /sys/class/backlight/*/brightness).
    GenW(Box<dyn Fn() -> Vec<u8> + Send + Sync>, Box<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync>),
    DynDir(Box<dyn DynDir>),
}

pub struct Inode {
    pub ino: u64,
    pub dev: u32,
    pub mode: AtomicU32,
    pub uid: AtomicU32,
    pub gid: AtomicU32,
    pub nlink: AtomicU32,
    pub size: AtomicU64,
    pub mtime: AtomicU64,
    pub kind: Kind,
    pub wb: Spinlock<Option<Arc<dyn InodeWb>>>,
    /// `min(InodeWb::max_size, MAX_FILE_SIZE)`, cached by `set_wb`: every write checks it (no lock on the write path).
    maxsz: core::sync::atomic::AtomicU64,
    /// W^X bookkeeping of the file's mappings (see `mm::uvm::WxTag`).
    pub wx: core::sync::atomic::AtomicU64,
    /// Control files that take secrets (a WiFi passphrase): the kernel-side copy of every write buffer is zeroized once the
    /// write handler has returned (`File::wipes_write_buf`).
    pub wipe: AtomicBool,
    /// Something is mounted on this directory (set by `mount_on` before the mount is visible, cleared by `umount`): path walks skip the
    /// mount table, and its lock, for every component without the flag.
    mounted: AtomicBool,
}

static NEXT_INO: AtomicU64 = AtomicU64::new(2);

impl Inode {
    pub fn new(kind: Kind, mode: u32, dev: u32) -> Arc<Inode> {
        Arc::new(Inode {
            ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
            dev,
            mode: AtomicU32::new(mode),
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            nlink: AtomicU32::new(1),
            size: AtomicU64::new(0),
            mtime: AtomicU64::new(crate::time::realtime_secs()),
            kind,
            wb: Spinlock::new(None),
            maxsz: core::sync::atomic::AtomicU64::new(MAX_FILE_SIZE),
            wx: core::sync::atomic::AtomicU64::new(0),
            wipe: AtomicBool::new(false),
            mounted: AtomicBool::new(false),
        })
    }

    pub fn new_dir(perm: u32) -> Arc<Inode> {
        let i = Inode::new(Kind::Dir(Dir { entries: Spinlock::new(BTreeMap::new()), loader: None, loaded: AtomicBool::new(true) }), S_IFDIR | perm, 1);
        i.nlink.store(2, Ordering::Relaxed);
        i
    }

    pub fn new_lazy_dir(perm: u32, dev: u32, loader: Arc<dyn DirLoader>) -> Arc<Inode> {
        let i = Inode::new(Kind::Dir(Dir { entries: Spinlock::new(BTreeMap::new()), loader: Some(loader), loaded: AtomicBool::new(false) }), S_IFDIR | perm, dev);
        i.nlink.store(2, Ordering::Relaxed);
        i
    }

    pub fn new_file(perm: u32) -> Arc<Inode> {
        Inode::new(Kind::File(FileData { cache: Spinlock::new(BTreeMap::new()), src: None, writable: true, dirty: Spinlock::new(alloc::collections::BTreeSet::new()) }), S_IFREG | perm, 1)
    }

    pub fn new_disk_file(perm: u32, dev: u32, size: u64, src: Arc<dyn PageSource>, writable: bool) -> Arc<Inode> {
        let i = Inode::new(Kind::File(FileData { cache: Spinlock::new(BTreeMap::new()), src: Some(src), writable, dirty: Spinlock::new(alloc::collections::BTreeSet::new()) }), S_IFREG | perm, dev);
        i.size.store(size, Ordering::Relaxed);
        i
    }

    pub fn new_symlink(target: &str) -> Arc<Inode> {
        let i = Inode::new(Kind::Symlink(String::from(target)), S_IFLNK | 0o777, 1);
        i.size.store(target.len() as u64, Ordering::Relaxed);
        i
    }

    pub fn new_gen(perm: u32, f: impl Fn() -> Vec<u8> + Send + Sync + 'static) -> Arc<Inode> {
        Inode::new(Kind::Gen(Box::new(f)), S_IFREG | perm, 2)
    }

    pub fn new_ctl(perm: u32, r: impl Fn() -> Vec<u8> + Send + Sync + 'static, w: impl Fn(&[u8]) -> Result<(), Errno> + Send + Sync + 'static) -> Arc<Inode> {
        Inode::new(Kind::GenW(Box::new(r), Box::new(w)), S_IFREG | perm, 2)
    }

    /// Like `new_ctl`, for a node that is written with secrets: after the write handler returns, the kernel's copy of the
    /// user buffer is zeroized (the handler must not keep a reference; it copies what it needs and wipes that itself).
    pub fn new_ctl_secret(perm: u32, r: impl Fn() -> Vec<u8> + Send + Sync + 'static, w: impl Fn(&[u8]) -> Result<(), Errno> + Send + Sync + 'static) -> Arc<Inode> {
        let i = Inode::new_ctl(perm, r, w);
        i.wipe.store(true, Ordering::Relaxed);
        i
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir(_) | Kind::DynDir(_))
    }

    pub fn file_type(&self) -> u32 {
        self.mode.load(Ordering::Relaxed) & S_IFMT
    }

    pub fn size(&self) -> u64 {
        self.size.load(Ordering::Acquire)
    }

    /// Entries of a directory (loading it first).
    pub fn entries(&self) -> Result<Vec<(String, Arc<Inode>)>, Errno> {
        match &self.kind {
            Kind::Dir(d) => {
                d.ensure_loaded()?;
                Ok(d.entries.lock().iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            }
            Kind::DynDir(d) => Ok(d.list().into_iter().filter_map(|(n, _)| d.lookup(&n).map(|i| (n, i))).collect()),
            _ => Err(ENOTDIR),
        }
    }

    pub fn child(&self, name: &str) -> Result<Option<Arc<Inode>>, Errno> {
        match &self.kind {
            Kind::Dir(d) => {
                d.ensure_loaded()?;
                Ok(d.entries.lock().get(name).cloned())
            }
            Kind::DynDir(d) => Ok(d.lookup(name)),
            _ => Err(ENOTDIR),
        }
    }

    pub fn add_child(&self, name: &str, inode: Arc<Inode>) -> Result<(), Errno> {
        match &self.kind {
            Kind::Dir(d) => {
                d.ensure_loaded()?;
                // a node made by an unprivileged process belongs to it (as in Linux; the kernel itself and root create root-owned nodes)
                if let Some(t) = crate::sched::try_cur() {
                    let (u, g) = (t.proc.euid.load(Ordering::Relaxed), t.proc.egid.load(Ordering::Relaxed));
                    if u != 0 && inode.uid.load(Ordering::Relaxed) == 0 && inode.gid.load(Ordering::Relaxed) == 0 {
                        inode.uid.store(u, Ordering::Relaxed);
                        inode.gid.store(g, Ordering::Relaxed);
                    }
                }
                let wb = self.wb.lock().clone();
                if let Some(w) = wb.as_ref().filter(|w| w.blocking()) {
                    if d.entries.lock().contains_key(name) {
                        return Err(EEXIST);
                    }
                    w.link(name, &inode)?; // sleeps: no lock held
                    let mut e = d.entries.lock();
                    if e.contains_key(name) {
                        return Err(EEXIST);
                    }
                    if inode.is_dir() {
                        self.nlink.fetch_add(1, Ordering::Relaxed);
                    }
                    e.insert(String::from(name), inode);
                    return Ok(());
                }
                let mut e = d.entries.lock();
                if e.contains_key(name) {
                    return Err(EEXIST);
                }
                if let Some(w) = &wb {
                    w.link(name, &inode)?;
                }
                if inode.is_dir() {
                    self.nlink.fetch_add(1, Ordering::Relaxed);
                }
                e.insert(String::from(name), inode.clone());
                if wb.is_some() {
                    let _ = inode.flush();
                    let _ = self.flush();
                }
                Ok(())
            }
            Kind::DynDir(_) => Err(EROFS),
            _ => Err(ENOTDIR),
        }
    }

    pub fn remove_child(&self, name: &str, want_dir: bool) -> Result<(), Errno> {
        match &self.kind {
            Kind::Dir(d) => {
                d.ensure_loaded()?;
                let wbb = self.wb.lock().clone();
                if let Some(w) = wbb.as_ref().filter(|w| w.blocking()) {
                    let c = d.entries.lock().get(name).ok_or(ENOENT)?.clone();
                    if want_dir {
                        if !c.is_dir() {
                            return Err(ENOTDIR);
                        }
                        if let Kind::Dir(cd) = &c.kind {
                            cd.ensure_loaded()?;
                            if !cd.entries.lock().is_empty() {
                                return Err(ENOTEMPTY);
                            }
                        }
                    } else if c.is_dir() {
                        return Err(EISDIR);
                    }
                    w.unlink(name, &c)?; // sleeps: no lock held
                    let mut e = d.entries.lock();
                    e.remove(name);
                    if want_dir {
                        self.nlink.fetch_sub(1, Ordering::Relaxed);
                        c.nlink.store(0, Ordering::Relaxed);
                    } else {
                        c.nlink.fetch_sub(1, Ordering::Relaxed);
                    }
                    return Ok(());
                }
                let mut e = d.entries.lock();
                let c = e.get(name).ok_or(ENOENT)?.clone();
                if want_dir {
                    if !c.is_dir() {
                        return Err(ENOTDIR);
                    }
                    if let Kind::Dir(cd) = &c.kind {
                        cd.ensure_loaded()?;
                        if !cd.entries.lock().is_empty() {
                            return Err(ENOTEMPTY);
                        }
                    }
                    self.nlink.fetch_sub(1, Ordering::Relaxed);
                } else if c.is_dir() {
                    return Err(EISDIR);
                }
                let wb = self.wb.lock().clone();
                if let Some(w) = &wb {
                    w.unlink(name, &c).map_err(|er| {
                        if want_dir {
                            self.nlink.fetch_add(1, Ordering::Relaxed);
                        }
                        er
                    })?;
                }
                if want_dir {
                    c.nlink.store(0, Ordering::Relaxed);
                } else {
                    c.nlink.fetch_sub(1, Ordering::Relaxed);
                }
                e.remove(name);
                if wb.is_some() {
                    if c.nlink.load(Ordering::Relaxed) > 0 {
                        let _ = c.flush();
                    }
                    let _ = self.flush();
                }
                Ok(())
            }
            _ => Err(EROFS),
        }
    }

    /// Take `name` out of the directory without touching the link count of the child (rename: the entry moves).
    pub fn detach_child(&self, name: &str) -> Result<(), Errno> {
        let Kind::Dir(d) = &self.kind else { return Err(EROFS) };
        d.ensure_loaded()?;
        let wb = self.wb.lock().clone();
        if let Some(w) = wb.as_ref().filter(|w| w.blocking()) {
            let c = d.entries.lock().get(name).ok_or(ENOENT)?.clone();
            w.unlink(name, &c)?;
            if c.is_dir() {
                self.nlink.fetch_sub(1, Ordering::Relaxed);
            }
            d.entries.lock().remove(name);
            return Ok(());
        }
        let mut e = d.entries.lock();
        let c = e.get(name).ok_or(ENOENT)?.clone();
        if let Some(w) = &wb {
            w.unlink(name, &c)?;
        }
        if c.is_dir() {
            self.nlink.fetch_sub(1, Ordering::Relaxed);
        }
        e.remove(name);
        if wb.is_some() {
            let _ = self.flush();
        }
        Ok(())
    }

    /// After a rename the server did itself: move the entry in the in-memory tree only.
    pub fn move_child_local(&self, oname: &str, ndir: &Inode, nname: &str, node: &Arc<Inode>) {
        if let Kind::Dir(od) = &self.kind {
            od.entries.lock().remove(oname);
        }
        if let Kind::Dir(nd) = &ndir.kind {
            nd.entries.lock().insert(String::from(nname), node.clone());
        }
        if node.is_dir() {
            self.nlink.fetch_sub(1, Ordering::Relaxed);
            ndir.nlink.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Store the inode (data pages and on-disk image) if it lives on a writable disk file system.
    pub fn flush(&self) -> Result<(), Errno> {
        let w = self.wb.lock().clone();
        match w {
            Some(w) => w.flush(self),
            None => Ok(()),
        }
    }

    pub fn read_only(&self) -> bool {
        match &self.kind {
            Kind::File(f) => !f.writable,
            Kind::Dir(d) => d.loader.is_some() && self.wb.lock().is_none(),
            Kind::DynDir(_) | Kind::Gen(_) => true,
            _ => false,
        }
    }

    // ----- page cache --------------------------------------------------------------------------------------

    /// The frame holding page `idx` of the file; reads it (with readahead) if it is not cached.
    pub fn page(&self, idx: u64) -> Result<u64, Errno> {
        let Kind::File(f) = &self.kind else { return Err(EINVAL) };
        let mut cache = f.cache.lock();
        if let Some(&pa) = cache.get(&idx) {
            return Ok(pa);
        }
        match &f.src {
            None => {
                // Memory-backed file: leave a reserve of frames for the kernel heap (a user filling /tmp with
                // sendfile from /dev/zero used to take every frame; the next kernel allocation then panicked).  The
                // limit is twice the user-frame reserve of mm/phys.rs: below one reserve every user allocation
                // fails (and the OOM killer fires), so the writer must see ENOSPC first and keep headroom to exit.
                let (free, _total) = phys::stats();
                if free < phys::reserve().saturating_mul(2) {
                    return Err(ENOSPC);
                }
                let pa = phys::alloc_ref().ok_or(ENOMEM)?;
                cache.insert(idx, pa);
                Ok(pa)
            }
            Some(src) if src.blocking() => {
                drop(cache);
                self.page_blocking(f, src, idx)
            }
            Some(src) => {
                let size_pages = self.size().div_ceil(PAGE);
                if idx >= size_pages {
                    // Beyond the end: a zero page that is not cached (the mapping layer takes its own ref).
                    let pa = phys::alloc_ref().ok_or(ENOMEM)?;
                    cache.insert(idx, pa);
                    return Ok(pa);
                }
                const RA: u64 = 32;
                let mut want: Vec<u64> = Vec::new();
                let mut last = idx;
                for i in idx..(idx + RA).min(size_pages) {
                    if i != idx && cache.contains_key(&i) {
                        break;
                    }
                    let Some(pa) = phys::alloc_ref() else { break };
                    want.push(pa);
                    last = i;
                }
                let _ = last;
                if want.is_empty() {
                    return Err(ENOMEM);
                }
                if let Err(e) = src.read_pages(idx, &want) {
                    for pa in want {
                        phys::put(pa);
                    }
                    return Err(e);
                }
                for (k, pa) in want.iter().enumerate() {
                    cache.insert(idx + k as u64, *pa);
                }
                Ok(want[0])
            }
        }
    }

    /// `page` for a source that sleeps: the cache lock is not held while the pages are read.
    fn page_blocking(&self, f: &FileData, src: &Arc<dyn PageSource>, idx: u64) -> Result<u64, Errno> {
        let size_pages = self.size().div_ceil(PAGE);
        if idx >= size_pages {
            let pa = phys::alloc_ref().ok_or(ENOMEM)?;
            let mut cache = f.cache.lock();
            if let Some(&have) = cache.get(&idx) {
                phys::put(pa);
                return Ok(have);
            }
            cache.insert(idx, pa);
            return Ok(pa);
        }
        const RA: u64 = 32;
        let mut want: Vec<u64> = Vec::new();
        {
            let cache = f.cache.lock();
            for i in idx..(idx + RA).min(size_pages) {
                if i != idx && cache.contains_key(&i) {
                    break;
                }
                let Some(pa) = phys::alloc_ref() else { break };
                want.push(pa);
            }
        }
        if want.is_empty() {
            return Err(ENOMEM);
        }
        if let Err(e) = src.read_pages(idx, &want) {
            for pa in want {
                phys::put(pa);
            }
            return Err(e);
        }
        let mut cache = f.cache.lock();
        for (k, pa) in want.iter().enumerate() {
            if cache.contains_key(&(idx + k as u64)) {
                phys::put(*pa); // somebody else cached it meanwhile (a writer may have changed it): keep theirs
            } else {
                cache.insert(idx + k as u64, *pa);
            }
        }
        Ok(*cache.get(&idx).unwrap())
    }

    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        match &self.kind {
            Kind::File(_) => {
                let size = self.size();
                if off >= size {
                    return Ok(0);
                }
                let n = buf.len().min((size - off) as usize);
                let mut done = 0;
                while done < n {
                    let pos = off + done as u64;
                    let pa = self.page(pos / PAGE)?;
                    let po = (pos % PAGE) as usize;
                    let c = (PAGE as usize - po).min(n - done);
                    unsafe { core::ptr::copy_nonoverlapping((phys_to_virt(pa) as *const u8).add(po), buf.as_mut_ptr().add(done), c) };
                    done += c;
                }
                Ok(n)
            }
            Kind::Gen(_) | Kind::GenW(..) => {
                let data = match &self.kind { Kind::Gen(g) => g(), Kind::GenW(g, _) => g(), _ => unreachable!() };
                if off as usize >= data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(data.len() - off as usize);
                buf[..n].copy_from_slice(&data[off as usize..off as usize + n]);
                Ok(n)
            }
            Kind::Dir(_) | Kind::DynDir(_) => Err(EISDIR),
            _ => Err(EINVAL),
        }
    }

    pub fn write_at(&self, off: u64, buf: &[u8]) -> Result<usize, Errno> {
        if let Kind::GenW(_, w) = &self.kind {
            w(buf)?;
            return Ok(buf.len());
        }
        let Kind::File(f) = &self.kind else { return Err(EINVAL) };
        if !f.writable {
            return Err(EROFS);
        }
        let end = off.checked_add(buf.len() as u64).ok_or(EFBIG)?;
        if end > self.max_file_size() {
            return Err(EFBIG);
        }
        let mut done = 0;
        while done < buf.len() {
            let pos = off + done as u64;
            let pa = self.page(pos / PAGE)?;
            let po = (pos % PAGE) as usize;
            let c = (PAGE as usize - po).min(buf.len() - done);
            unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr().add(done), (phys_to_virt(pa) as *mut u8).add(po), c) };
            f.dirty.lock().insert(pos / PAGE);
            done += c;
        }
        self.size.fetch_max(end, Ordering::AcqRel);
        self.mtime.store(crate::time::realtime_secs(), Ordering::Relaxed);
        Ok(buf.len())
    }

    /// Largest file size of this inode's file system: 1 TiB for the RAM file system, what the block map can address for ext2
    /// (`InodeWb::max_size`).  Sparse sizes are accounted like real ones: no file may claim more than this.
    pub fn max_file_size(&self) -> u64 {
        self.maxsz.load(Ordering::Relaxed)
    }

    /// Attach the file system's write-back object (and cache its size limit).
    pub fn set_wb(&self, w: Arc<dyn InodeWb>) {
        self.maxsz.store(w.max_size().min(MAX_FILE_SIZE), Ordering::Relaxed);
        *self.wb.lock() = Some(w);
    }

    pub fn truncate(&self, len: u64) -> Result<(), Errno> {
        let Kind::File(f) = &self.kind else { return Err(EINVAL) };
        if !f.writable {
            return Err(EROFS);
        }
        if len > self.max_file_size() {
            return Err(EFBIG);
        }
        let old = self.size.swap(len, Ordering::AcqRel);
        if len < old {
            let mut c = f.cache.lock();
            let keep = len.div_ceil(PAGE);
            let drop_keys: Vec<u64> = c.range(keep..).map(|(&k, _)| k).collect();
            for k in drop_keys {
                phys::put(c.remove(&k).unwrap());
            }
            if len % PAGE != 0 {
                if let Some(&pa) = c.get(&(len / PAGE)) {
                    unsafe { core::ptr::write_bytes((phys_to_virt(pa) as *mut u8).add((len % PAGE) as usize), 0, (PAGE - len % PAGE) as usize) };
                    f.dirty.lock().insert(len / PAGE);
                }
            }
        }
        let w = self.wb.lock().clone();
        if let Some(w) = w {
            w.truncate(self, len)?;
        }
        Ok(())
    }

    pub fn cached_pages(&self) -> usize {
        match &self.kind {
            Kind::File(f) => f.cache.lock().len(),
            _ => 0,
        }
    }
}

impl Dir {
    fn ensure_loaded(&self) -> Result<(), Errno> {
        if self.loaded.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(l) = &self.loader else { return Ok(()) };
        // The loader may sleep (FUSE): no lock while it runs.  Two tasks loading at once both load; the second
        // result is dropped (its inodes release what they hold).
        let list = l.load()?;
        let mut e = self.entries.lock();
        if self.loaded.load(Ordering::Acquire) {
            return Ok(());
        }
        for (n, i) in list {
            e.insert(n, i);
        }
        self.loaded.store(true, Ordering::Release);
        Ok(())
    }
}

impl Drop for Inode {
    fn drop(&mut self) {
        let w = self.wb.lock().take();
        if let Some(w) = w {
            w.release(self);
        }
        if let Kind::File(f) = &self.kind {
            for (_, pa) in core::mem::take(&mut *f.cache.lock()) {
                phys::put(pa);
            }
        }
    }
}

/// An inode as the backing of a file mapping.
pub struct InodeBacking {
    pub inode: Arc<Inode>,
    pub path: String,
}

impl Backing for InodeBacking {
    fn get_page(&self, index: u64) -> Result<u64, Errno> {
        self.inode.page(index)
    }
    fn describe(&self) -> (u64, u64, String) {
        (self.inode.dev as u64, self.inode.ino, self.path.clone())
    }
    fn wx(&self) -> Option<&core::sync::atomic::AtomicU64> {
        Some(&self.inode.wx)
    }
}

// -------------------------------------------------------------------------------------------------------------
// The tree: root, mounts, path walking
// -------------------------------------------------------------------------------------------------------------

/// The root directory: set once at boot (`init_root`, the reference is leaked on purpose), read lock-free by every path walk.
static ROOT: core::sync::atomic::AtomicPtr<Inode> = core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
/// (key of the directory mounted on, the mounted file system's root, description, the directory (weak: its `mounted` flag is cleared on umount)).
static MOUNTS: Spinlock<Vec<(usize, Arc<Inode>, String, alloc::sync::Weak<Inode>)>> = Spinlock::new(Vec::new());

pub fn root() -> Arc<Inode> {
    let p = ROOT.load(Ordering::Acquire);
    assert!(!p.is_null(), "no root file system");
    unsafe {
        Arc::increment_strong_count(p as *const Inode);
        Arc::from_raw(p as *const Inode)
    }
}

pub fn init_root() -> Arc<Inode> {
    let r = Inode::new_dir(0o755);
    ROOT.store(Arc::into_raw(r.clone()) as *mut Inode, Ordering::Release);
    r
}

fn key(i: &Arc<Inode>) -> usize {
    Arc::as_ptr(i) as usize
}

/// Attach `fs_root` on the directory `target`.
pub fn mount_on(target: &Arc<Inode>, fs_root: Arc<Inode>, desc: &str) -> Result<(), Errno> {
    if !target.is_dir() {
        return Err(ENOTDIR);
    }
    let mut m = MOUNTS.lock();
    if m.iter().any(|(k, _, _, _)| *k == key(target)) {
        return Err(EBUSY);
    }
    m.push((key(target), fs_root, String::from(desc), Arc::downgrade(target)));
    target.mounted.store(true, Ordering::Release); // the walk checks the flag first, then the table (under its lock)
    Ok(())
}

/// Detach the file system whose root is `fs_root` (umount2).
pub fn umount(fs_root: &Arc<Inode>) -> Result<(), Errno> {
    let mut m = MOUNTS.lock();
    let n = m.len();
    let mut gone = Vec::new();
    m.retain(|(_, r, _, t)| {
        let keep = !Arc::ptr_eq(r, fs_root);
        if !keep {
            gone.push(t.clone());
        }
        keep
    });
    for t in gone {
        if let Some(t) = t.upgrade() {
            // still mounted on by something else? (one entry per directory: `mount_on` refuses a second)
            t.mounted.store(m.iter().any(|(k, _, _, _)| *k == key(&t)), Ordering::Release);
        }
    }
    if m.len() == n { Err(EINVAL) } else { Ok(()) }
}

pub fn mount_list() -> Vec<String> {
    MOUNTS.lock().iter().map(|(_, _, d, _)| crate::mntflags::decorate(d)).collect()
}

fn cross(i: Arc<Inode>) -> Arc<Inode> {
    if !i.mounted.load(Ordering::Acquire) {
        return i;
    }
    let m = MOUNTS.lock();
    for (k, r, _, _) in m.iter() {
        if *k == key(&i) {
            return r.clone();
        }
    }
    i
}

pub struct Resolved {
    pub inode: Arc<Inode>,
    /// Normalised absolute path.
    pub path: String,
}

fn join(base: &str, path: &str) -> String {
    if path.starts_with('/') {
        String::from(path)
    } else {
        let mut s = String::from(base);
        if !s.ends_with('/') {
            s.push('/');
        }
        s.push_str(path);
        s
    }
}

/// The root directory of the calling process (`chroot`), a normalised global path (a shared string: no copy).
fn jail_path() -> Arc<str> {
    match crate::sched::try_cur() {
        Some(t) => t.proc.with_fs(|g| g.root.clone()),
        None => Arc::from("/"),
    }
}

/// Entries kept inline by `PStack` before it spills to the heap (a path that is deeper than this still works).
const PSTACK_INLINE: usize = 16;

/// The entries of the path walked so far: (end of the entry's name in the walker's path buffer, inode).  The first
/// `PSTACK_INLINE` entries live inline, so the usual short path walk allocates nothing.
struct PStack {
    inl: [Option<(usize, Arc<Inode>)>; PSTACK_INLINE],
    n: usize,
    spill: Vec<(usize, Arc<Inode>)>,
}

impl PStack {
    fn new() -> PStack {
        PStack { inl: [const { None }; PSTACK_INLINE], n: 0, spill: Vec::new() }
    }

    fn len(&self) -> usize {
        self.n + self.spill.len()
    }

    fn push(&mut self, e: (usize, Arc<Inode>)) {
        if self.n < PSTACK_INLINE {
            self.inl[self.n] = Some(e);
            self.n += 1;
        } else {
            self.spill.push(e);
        }
    }

    fn pop(&mut self) -> Option<(usize, Arc<Inode>)> {
        if let Some(e) = self.spill.pop() {
            return Some(e);
        }
        if self.n == 0 {
            return None;
        }
        self.n -= 1;
        self.inl[self.n].take()
    }

    fn last(&self) -> Option<&(usize, Arc<Inode>)> {
        if let Some(e) = self.spill.last() {
            return Some(e);
        }
        if self.n == 0 { None } else { self.inl[self.n - 1].as_ref() }
    }

    fn truncate(&mut self, len: usize) {
        while self.len() > len {
            self.pop();
        }
    }
}

/// Path walking state: the entries of the path so far (`ents`), and, when the caller wants the normalised path, that path
/// as one string (`pbuf`, "/a/b/c": entry i ends at its recorded offset).  `depth` entries are the root (`..` never goes above them;
/// an absolute path or absolute symlink starts there again); `root` is the directory of an empty stack.
struct Walker {
    ents: PStack,
    pbuf: String,
    want_path: bool,
    depth: usize,
    depth_end: usize,
    root: Arc<Inode>,
}

/// Components of a path fragment that are neither empty nor ".".
fn trivial(s: &str) -> bool {
    s.split('/').all(|c| c.is_empty() || c == ".")
}

impl Walker {
    fn new(root: Arc<Inode>, want_path: bool, cap: usize) -> Walker {
        Walker { ents: PStack::new(), pbuf: if want_path { String::with_capacity(cap) } else { String::new() }, want_path, depth: 0, depth_end: 0, root }
    }

    fn cur(&self) -> Arc<Inode> {
        self.ents.last().map(|e| e.1.clone()).unwrap_or_else(|| self.root.clone())
    }

    /// Back to the root.
    fn reset(&mut self) {
        self.ents.truncate(self.depth);
        self.pbuf.truncate(self.depth_end);
    }

    /// What has been walked so far becomes the root (the chroot directory).
    fn seal_root(&mut self) {
        self.depth = self.ents.len();
        self.depth_end = self.pbuf.len();
        self.root = self.cur();
    }

    /// Walk `full` starting from the current state (an absolute `full` starts at the root).  `perm`: check search permission and
    /// protected_symlinks.  Returns whether `full` ended in a slash.
    fn walk(&mut self, full: &str, follow: bool, perm: bool) -> Result<bool, Errno> {
        let trailing_slash = full.ends_with('/');
        if full.starts_with('/') {
            self.reset();
        }
        // The text still to be walked: `full` from `base_off`, and the targets of the symlinks being followed (frames, innermost last;
        // (index+1 into `keep`, offset)), whose inodes are kept alive in `keep` while their text is read.
        let mut base_off = 0usize;
        let mut keep: Vec<Arc<Inode>> = Vec::new();
        let mut frames: Vec<(usize, usize)> = Vec::new();
        let mut links = 0;
        fn frag<'a>(full: &'a str, keep: &'a [Arc<Inode>], src: usize) -> &'a str {
            if src == 0 {
                return full;
            }
            match &keep[src - 1].kind {
                Kind::Symlink(t) => t.as_str(),
                _ => "",
            }
        }
        loop {
            let (src, off) = frames.last().copied().unwrap_or((0, base_off));
            let rest = &frag(full, &keep, src)[off..];
            let t = rest.trim_start_matches('/');
            if t.is_empty() {
                if frames.pop().is_none() {
                    break;
                }
                continue;
            }
            let clen = t.find('/').unwrap_or(t.len());
            let name = &t[..clen];
            let new_off = off + (rest.len() - t.len()) + clen;
            match frames.last_mut() {
                Some(f) => f.1 = new_off,
                None => base_off = new_off,
            }
            if name == "." {
                continue;
            }
            if name == ".." {
                if self.ents.len() > self.depth {
                    self.ents.pop();
                    let end = self.ents.last().map(|e| e.0).unwrap_or(0);
                    if self.want_path {
                        self.pbuf.truncate(end);
                    }
                }
                continue;
            }
            if name.len() > 255 {
                return Err(ENAMETOOLONG);
            }
            let cur = self.ents.last().map(|e| &e.1).unwrap_or(&self.root);
            if !cur.is_dir() {
                return Err(ENOTDIR);
            }
            if perm && !crate::cred::search_ok(cur) {
                return Err(EACCES); // no search (x) permission on a directory of the path
            }
            let child = cur.child(name)?.ok_or(ENOENT)?;
            let child = cross(child);
            if let Kind::Symlink(t) = &child.kind {
                // is everything that remains (this fragment, the ones below it) just "." and slashes?
                let last = frames.iter().all(|&(s, o)| trivial(&frag(full, &keep, s)[o..])) && trivial(&full[base_off..]);
                if !last || follow || trailing_slash {
                    if perm {
                        crate::cred::symlink_follow_ok(cur, &child)?; // protected_symlinks
                    }
                    links += 1;
                    if links > MAX_SYMLINKS {
                        return Err(ELOOP);
                    }
                    let absolute = t.starts_with('/');
                    if absolute {
                        self.reset();
                    }
                    keep.push(child);
                    frames.push((keep.len(), 0));
                    continue;
                }
            }
            if self.want_path {
                self.pbuf.push('/');
                self.pbuf.push_str(name);
            }
            self.ents.push((self.pbuf.len(), child));
        }
        Ok(trailing_slash)
    }
}

/// The directory a relative `path` starts from and everything else `resolve` needs, then the walk itself.  `want_path`: build the
/// normalised path too.
fn resolve_walk(base: &str, path: &str, follow: bool, want_path: bool) -> Result<(Arc<Inode>, String), Errno> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() > 4096 {
        return Err(ENAMETOOLONG);
    }
    let jail = jail_path();
    let mut w = Walker::new(cross(root()), want_path, if want_path { base.len() + path.len() + 2 } else { 0 });
    let jailed = &*jail != "/";
    if jailed {
        w.walk(&jail, true, false)?;
        w.seal_root();
    }
    // Relative names start at `base`, which is a global path: find it under the root first.
    if !path.starts_with('/') {
        let rel = if !jailed {
            Some(base)
        } else if base == &*jail {
            Some("/")
        } else {
            base.strip_prefix(&*jail).filter(|r| r.starts_with('/'))
        };
        match rel {
            Some(r) => {
                w.walk(r, true, false)?;
            }
            None => w.reset(), // cwd outside the jail: start at the jail root
        }
    }
    let trailing_slash = w.walk(path, follow, true)?;
    let cur = w.cur();
    if trailing_slash && !cur.is_dir() {
        return Err(ENOTDIR);
    }
    if !want_path {
        return Ok((cur, String::new()));
    }
    let mut p = core::mem::take(&mut w.pbuf);
    if p.is_empty() {
        p.push('/');
    }
    Ok((cur, p))
}

/// Resolve `path` (relative to the directory path `base`, a global path).  `follow`: follow a symlink in the last
/// component.  A process that called `chroot` cannot name anything above its root: absolute paths and absolute
/// symlinks start there and `..` stops there.  The returned path is global (jail prefix included).
pub fn resolve(base: &str, path: &str, follow: bool) -> Result<Resolved, Errno> {
    let (inode, path) = resolve_walk(base, path, follow, true)?;
    Ok(Resolved { inode, path })
}

/// `resolve` for callers that only need the inode (stat, access, ...): the normalised path is not built.
pub fn resolve_inode(base: &str, path: &str, follow: bool) -> Result<Arc<Inode>, Errno> {
    Ok(resolve_walk(base, path, follow, false)?.0)
}

/// The path as the calling process sees it (without its chroot prefix).
pub fn user_path(global: &str) -> String {
    let jail = jail_path();
    if &*jail == "/" {
        return String::from(global);
    }
    match global.strip_prefix(&*jail) {
        Some("") => String::from("/"),
        Some(r) if r.starts_with('/') => String::from(r),
        _ => String::from("/"),
    }
}

/// Permission check of the calling process against `inode`: `want` is a mask of 4 (read), 2 (write), 1 (execute).
/// Processes with CAP_DAC_OVERRIDE (root) pass except that executing needs some execute bit on a regular file.
pub fn check_access(inode: &Inode, want: u32) -> Result<(), Errno> {
    crate::cred::inode_access(inode, want) // owner / group / other bits, CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH (cred.rs)
}

/// AF_UNIX bind: create the S_IFSOCK name `path` (relative to the caller's cwd) owned by the caller.  Returns (canonical path, inode number).
pub fn sock_node_create(path: &str) -> Result<(String, u64), Errno> {
    let p = crate::sched::cur().proc.clone();
    let (cwd, umask) = p.with_fs(|g| (g.cwd.clone(), g.umask));
    let (dir, dpath, name) = resolve_parent(&cwd, path)?;
    if dir.read_only() {
        return Err(EROFS);
    }
    check_access(&dir, 3)?;
    let ino = Inode::new_file(0o777 & !umask);
    ino.mode.store(S_IFSOCK | (0o777 & !umask), Ordering::Relaxed);
    ino.uid.store(p.euid.load(Ordering::Relaxed), Ordering::Relaxed);
    ino.gid.store(p.egid.load(Ordering::Relaxed), Ordering::Relaxed);
    dir.add_child(&name, ino.clone()).map_err(|e| if e == EEXIST { EADDRINUSE } else { e })?;
    let mut full = dpath;
    if !full.ends_with('/') {
        full.push('/');
    }
    full.push_str(&name);
    Ok((full, ino.ino))
}

/// AF_UNIX connect / sendto: the S_IFSOCK name `path` must exist and the caller needs write permission on it.  Returns (canonical path, inode number).
pub fn sock_node_lookup(path: &str) -> Result<(String, u64), Errno> {
    let cwd = crate::sched::cur().proc.with_fs(|g| g.cwd.clone());
    let r = resolve(&cwd, path, true)?;
    if r.inode.mode.load(Ordering::Relaxed) & S_IFMT != S_IFSOCK {
        return Err(ECONNREFUSED);
    }
    check_access(&r.inode, 2)?;
    Ok((r.path, r.inode.ino))
}

/// Resolve the directory part of `path`: (parent directory, normalised parent path, last component).
pub fn resolve_parent(base: &str, path: &str) -> Result<(Arc<Inode>, String, String), Errno> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(if path.is_empty() { ENOENT } else { EEXIST });
    }
    let (dir, name) = match trimmed.rfind('/') {
        Some(0) => ("/", &trimmed[1..]),
        Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
        None => (".", trimmed),
    };
    if name == "." || name == ".." {
        return Err(EINVAL);
    }
    if name.len() > 255 {
        return Err(ENAMETOOLONG);
    }
    let d = resolve(base, dir, true)?;
    if !d.inode.is_dir() {
        return Err(ENOTDIR);
    }
    Ok((d.inode, d.path, String::from(name)))
}

// -------------------------------------------------------------------------------------------------------------
// Open files
// -------------------------------------------------------------------------------------------------------------

pub trait FileOps: Send + Sync {
    /// `off`: the position (ignored by streams).
    fn read(&self, _f: &File, _buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        Err(EINVAL)
    }
    fn write(&self, _f: &File, _buf: &[u8], _off: u64) -> Result<usize, Errno> {
        Err(EINVAL)
    }
    fn seekable(&self) -> bool {
        false
    }
    fn poll(&self, _f: &File) -> u32 {
        POLLIN | POLLOUT
    }
    fn ioctl(&self, _f: &File, _req: u64, _arg: u64) -> Result<u64, Errno> {
        Err(ENOTTY)
    }
    fn getdents(&self, _f: &File, _pos: &mut u64, _max: usize) -> Result<Vec<u8>, Errno> {
        Err(ENOTDIR)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: S_IFCHR | 0o600, nlink: 1, ..Stat::default() }
    }
    fn backing(&self, _f: &File) -> Option<Arc<dyn Backing>> {
        None
    }
    fn truncate(&self, _f: &File, _len: u64) -> Result<(), Errno> {
        Err(EINVAL)
    }
    /// The node takes secrets: zeroize the kernel-side copy of a write buffer after `write` returned.
    fn wipe_write_buf(&self) -> bool {
        false
    }
    fn label(&self) -> &'static str {
        "anon_inode:[file]"
    }
    fn as_any(&self) -> &dyn core::any::Any;
}

pub struct File {
    pub ops: Box<dyn FileOps>,
    pub flags: AtomicU32,
    pub pos: Spinlock<u64>,
    /// Normalised path (for fd-relative lookups and /proc/self/fd).
    pub path: String,
    /// Per-uid object charge (`cred::charge_file`), released on drop; 0 = none.
    pub charge: core::sync::atomic::AtomicU64,
}

impl Drop for File {
    fn drop(&mut self) {
        let c = *self.charge.get_mut();
        if c != 0 {
            crate::cred::release_file(c);
        }
        if self.ops.as_any().is::<InodeFile>() && flock::any() {
            flock::release_file(self as *const File);
        }
        if inotify::active() && self.flags.load(Ordering::Relaxed) & O_ACCMODE != O_RDONLY {
            if let Some(i) = self.ops.as_any().downcast_ref::<InodeFile>() {
                if matches!(i.inode.kind, Kind::File(_)) {
                    inotify::self_event(&self.path, inotify::IN_CLOSE_WRITE);
                }
            }
        }
    }
}

impl File {
    pub fn new(ops: Box<dyn FileOps>, flags: u32, path: &str) -> Arc<File> {
        Self::with_path(ops, flags, String::from(path))
    }
    /// `new` taking over an already built path string (no copy).
    pub fn with_path(ops: Box<dyn FileOps>, flags: u32, path: String) -> Arc<File> {
        Arc::new(File { ops, flags: AtomicU32::new(flags), pos: Spinlock::new(0), path, charge: core::sync::atomic::AtomicU64::new(0) })
    }
    /// See `FileOps::wipe_write_buf`.
    pub fn wipes_write_buf(&self) -> bool {
        self.ops.wipe_write_buf()
    }
    pub fn nonblock(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & O_NONBLOCK != 0
    }
    pub fn readable(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & O_ACCMODE != O_WRONLY
    }
    pub fn writable(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & O_ACCMODE != O_RDONLY
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if !self.readable() {
            return Err(EBADF);
        }
        if self.ops.seekable() {
            let mut p = self.pos.lock();
            let n = self.ops.read(self, buf, *p)?;
            *p += n as u64;
            Ok(n)
        } else {
            self.ops.read(self, buf, 0)
        }
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        if !self.writable() {
            return Err(EBADF);
        }
        if self.ops.seekable() {
            let mut p = self.pos.lock();
            if self.flags.load(Ordering::Relaxed) & O_APPEND != 0 {
                *p = self.ops.stat(self).size;
            }
            let n = self.ops.write(self, buf, *p)?;
            *p += n as u64;
            Ok(n)
        } else {
            self.ops.write(self, buf, 0)
        }
    }

    pub fn pread(&self, buf: &mut [u8], off: u64) -> Result<usize, Errno> {
        if !self.readable() {
            return Err(EBADF);
        }
        if !self.ops.seekable() {
            return Err(ESPIPE);
        }
        self.ops.read(self, buf, off)
    }

    pub fn pwrite(&self, buf: &[u8], off: u64) -> Result<usize, Errno> {
        if !self.writable() {
            return Err(EBADF);
        }
        if !self.ops.seekable() {
            return Err(ESPIPE);
        }
        self.ops.write(self, buf, off)
    }

    pub fn lseek(&self, off: i64, whence: u32) -> Result<u64, Errno> {
        if !self.ops.seekable() {
            return Err(ESPIPE);
        }
        let mut p = self.pos.lock();
        let base = match whence {
            0 => 0i64,
            1 => *p as i64,
            2 => self.ops.stat(self).size as i64,
            _ => return Err(EINVAL),
        };
        let np = base.checked_add(off).ok_or(EINVAL)?;
        if np < 0 {
            return Err(EINVAL);
        }
        *p = np as u64;
        Ok(np as u64)
    }

    pub fn poll(&self) -> u32 {
        self.ops.poll(self)
    }
}

#[derive(Default, Clone, Copy)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blksize: u32,
    pub blocks: u64,
    pub mtime: u64,
}

impl Stat {
    /// asm-generic `struct stat` (128 bytes), as used by aarch64 `fstat` / `newfstatat`.
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut b = [0u8; 128];
        b[0..8].copy_from_slice(&self.dev.to_le_bytes());
        b[8..16].copy_from_slice(&self.ino.to_le_bytes());
        b[16..20].copy_from_slice(&self.mode.to_le_bytes());
        b[20..24].copy_from_slice(&self.nlink.to_le_bytes());
        b[24..28].copy_from_slice(&self.uid.to_le_bytes());
        b[28..32].copy_from_slice(&self.gid.to_le_bytes());
        b[32..40].copy_from_slice(&self.rdev.to_le_bytes());
        b[48..56].copy_from_slice(&self.size.to_le_bytes());
        b[56..60].copy_from_slice(&(if self.blksize == 0 { 4096 } else { self.blksize }).to_le_bytes());
        b[64..72].copy_from_slice(&self.blocks.to_le_bytes());
        for off in [72, 88, 104] {
            b[off..off + 8].copy_from_slice(&self.mtime.to_le_bytes());
        }
        b
    }

    /// `struct statx` (256 bytes).
    pub fn to_statx(&self) -> [u8; 256] {
        let mut b = [0u8; 256];
        b[0..4].copy_from_slice(&0x7ffu32.to_le_bytes()); // stx_mask: basic stats
        b[4..8].copy_from_slice(&(if self.blksize == 0 { 4096 } else { self.blksize }).to_le_bytes());
        b[16..20].copy_from_slice(&self.nlink.to_le_bytes());
        b[20..24].copy_from_slice(&self.uid.to_le_bytes());
        b[24..28].copy_from_slice(&self.gid.to_le_bytes());
        b[28..30].copy_from_slice(&(self.mode as u16).to_le_bytes());
        b[32..40].copy_from_slice(&self.ino.to_le_bytes());
        b[40..48].copy_from_slice(&self.size.to_le_bytes());
        b[48..56].copy_from_slice(&self.blocks.to_le_bytes());
        for off in [64, 80, 96, 112] {
            b[off..off + 8].copy_from_slice(&self.mtime.to_le_bytes());
        }
        let (maj, min) = ((self.rdev >> 8) as u32, (self.rdev & 0xff) as u32);
        b[128..132].copy_from_slice(&maj.to_le_bytes());
        b[132..136].copy_from_slice(&min.to_le_bytes());
        let (dmaj, dmin) = ((self.dev >> 8) as u32, (self.dev & 0xff) as u32);
        b[136..140].copy_from_slice(&dmaj.to_le_bytes());
        b[140..144].copy_from_slice(&dmin.to_le_bytes());
        b
    }
}

pub fn inode_stat(i: &Inode) -> Stat {
    let size = i.size();
    let mode = i.mode.load(Ordering::Relaxed);
    let size = match &i.kind {
        Kind::Gen(_) | Kind::GenW(..) | Kind::DynDir(_) => 0,
        Kind::Dir(_) => 4096.max(size),
        _ => size,
    };
    Stat {
        dev: i.dev as u64,
        ino: i.ino,
        mode,
        nlink: i.nlink.load(Ordering::Relaxed),
        uid: i.uid.load(Ordering::Relaxed),
        gid: i.gid.load(Ordering::Relaxed),
        rdev: match &i.kind {
            Kind::Char(c) => c.rdev(),
            _ => 0,
        },
        size,
        blksize: 4096,
        blocks: size.div_ceil(512),
        mtime: i.mtime.load(Ordering::Relaxed),
    }
}

/// A file or directory opened through the tree.
pub struct InodeFile {
    pub inode: Arc<Inode>,
}

impl FileOps for InodeFile {
    fn read(&self, _f: &File, buf: &mut [u8], off: u64) -> Result<usize, Errno> {
        self.inode.read_at(off, buf)
    }
    fn write(&self, f: &File, buf: &[u8], off: u64) -> Result<usize, Errno> {
        if matches!(self.inode.kind, Kind::File(_)) {
            crate::mntflags::check_write(&f.path)?; // a descriptor opened writable before `mount -o remount,ro`: EROFS
        }
        let buf = if let Kind::File(_) = self.inode.kind { &buf[..crate::cred::fsize_clip(off, buf.len())?] } else { buf }; // RLIMIT_FSIZE
        if self.inode.mode.load(Ordering::Relaxed) & 0o6000 != 0 {
            crate::cred::clear_priv_on_write(&self.inode); // a write clears setuid / setgid (no CAP_FSETID)
        }
        let r = self.inode.write_at(off, buf);
        if r.is_ok() {
            self.inode.flush()?;
        }
        if inotify::active() && matches!(r, Ok(n) if n > 0) && matches!(self.inode.kind, Kind::File(_)) {
            inotify::self_event(&f.path, inotify::IN_MODIFY);
        }
        r
    }
    fn seekable(&self) -> bool {
        true
    }
    fn getdents(&self, _f: &File, pos: &mut u64, max: usize) -> Result<Vec<u8>, Errno> {
        let ents = self.inode.entries()?;
        let mut all: Vec<(String, u64, u8)> = Vec::new();
        all.push((String::from("."), self.inode.ino, 4));
        all.push((String::from(".."), self.inode.ino, 4));
        for (n, i) in ents {
            let t = match i.file_type() {
                S_IFDIR => 4,
                S_IFCHR => 2,
                S_IFBLK => 6,
                S_IFLNK => 10,
                S_IFIFO => 1,
                S_IFSOCK => 12,
                _ => 8,
            };
            all.push((n, i.ino, t));
        }
        let mut out = Vec::new();
        let mut idx = *pos as usize;
        while idx < all.len() {
            let (n, ino, t) = &all[idx];
            let reclen = (19 + n.len() + 1 + 7) & !7;
            if out.len() + reclen > max {
                if out.is_empty() {
                    return Err(EINVAL);
                }
                break;
            }
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&ino.to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&((idx + 1) as u64).to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18] = *t;
            out[start + 19..start + 19 + n.len()].copy_from_slice(n.as_bytes());
            idx += 1;
        }
        *pos = idx as u64;
        Ok(out)
    }
    fn stat(&self, _f: &File) -> Stat {
        inode_stat(&self.inode)
    }
    fn backing(&self, f: &File) -> Option<Arc<dyn Backing>> {
        matches!(self.inode.kind, Kind::File(_)).then(|| Arc::new(InodeBacking { inode: self.inode.clone(), path: f.path.clone() }) as Arc<dyn Backing>)
    }
    fn truncate(&self, f: &File, len: u64) -> Result<(), Errno> {
        crate::mntflags::check_write(&f.path)?;
        self.inode.truncate(len)
    }
    fn wipe_write_buf(&self) -> bool {
        self.inode.wipe.load(Ordering::Relaxed)
    }
    fn label(&self) -> &'static str {
        "file"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// open(2) on a resolved path.  `base`: the directory path for relative names.
pub fn open_at(base: &str, path: &str, flags: u32, mode: u32, umask: u32) -> Result<Arc<File>, Errno> {
    let follow = flags & O_NOFOLLOW == 0;
    let resolved = match resolve(base, path, follow) {
        Ok(r) => {
            if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return Err(EEXIST);
            }
            if flags & O_CREAT != 0 {
                crate::cred::protected_creat(base, path, &r.inode)?; // protected_fifos / protected_regular
            }
            r
        }
        Err(e) if e == ENOENT && flags & O_CREAT != 0 => {
            let (dir, dpath, name) = resolve_parent(base, path)?;
            let inode = Inode::new_file(mode & !umask & 0o7777);
            if dir.read_only() {
                return Err(EROFS);
            }
            crate::mntflags::check_write(&dpath)?;
            check_access(&dir, 3)?;
            dir.add_child(&name, inode.clone())?;
            let mut p = dpath;
            if !p.ends_with('/') {
                p.push('/');
            }
            p.push_str(&name);
            inotify::self_event(&p, inotify::IN_CREATE);
            Resolved { inode, path: p }
        }
        Err(e) => return Err(e),
    };
    let inode = resolved.inode;
    if let Kind::Symlink(_) = inode.kind {
        if flags & O_PATH == 0 {
            return Err(ELOOP);
        }
    }
    if flags & O_DIRECTORY != 0 && flags != O_TMPFILE && !inode.is_dir() {
        return Err(ENOTDIR);
    }
    let acc = flags & O_ACCMODE;
    if flags & O_PATH == 0 {
        let want = (if acc != O_WRONLY { 4 } else { 0 }) | (if acc != O_RDONLY { 2 } else { 0 });
        check_access(&inode, want)?;
        if acc != O_RDONLY {
            crate::mntflags::check_write(&resolved.path)?; // mount remounted read-only
        }
        if let Kind::Char(_) = inode.kind {
            crate::mntflags::check_dev(&resolved.path)?; // MS_NODEV
        }
    }
    if inode.is_dir() && (acc != O_RDONLY || flags & O_TRUNC != 0) && flags & O_PATH == 0 {
        return Err(EISDIR);
    }
    if flags & O_PATH == 0 && acc != O_RDONLY && inode.read_only() && !matches!(inode.kind, Kind::Char(_)) {
        return Err(EROFS);
    }
    if flags & O_TRUNC != 0 && matches!(inode.kind, Kind::File(_)) && acc != O_RDONLY {
        inode.truncate(0)?;
    }
    let ops: Box<dyn FileOps> = match &inode.kind {
        Kind::Char(c) => c.open()?,
        Kind::Fifo(p) => pipe::open_fifo(p, flags)?,
        _ => Box::new(InodeFile { inode: inode.clone() }),
    };
    let file = File::with_path(ops, flags & !(O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC | O_NOCTTY), resolved.path);
    if flags & O_NOCTTY == 0 && matches!(inode.kind, Kind::Char(dev::CharDev::Pts(_))) {
        tty::open_ctty(&file);
    }
    Ok(file)
}

// -------------------------------------------------------------------------------------------------------------
// Descriptor tables
// -------------------------------------------------------------------------------------------------------------

#[derive(Clone)]
pub struct FdEntry {
    pub file: Arc<File>,
    pub cloexec: bool,
}

pub struct FdTable {
    slots: Spinlock<Vec<Option<FdEntry>>>,
}

pub const MAX_FDS: usize = 1 << 16;

impl FdTable {
    pub fn new() -> Arc<FdTable> {
        Arc::new(FdTable { slots: Spinlock::new(Vec::new()) })
    }

    pub fn get(&self, fd: i64) -> Result<Arc<File>, Errno> {
        if fd < 0 {
            return Err(EBADF);
        }
        let s = self.slots.lock();
        // Spectre v1: the index that reaches the slot array is clamped whatever the branch below predicts.
        let i = crate::spec::index_nospec(fd as usize, s.len());
        if (fd as usize) >= s.len() {
            return Err(EBADF);
        }
        s[i].as_ref().map(|e| e.file.clone()).ok_or(EBADF)
    }

    pub fn entry(&self, fd: i64) -> Result<FdEntry, Errno> {
        if fd < 0 {
            return Err(EBADF);
        }
        let s = self.slots.lock();
        let i = crate::spec::index_nospec(fd as usize, s.len());
        if (fd as usize) >= s.len() {
            return Err(EBADF);
        }
        s[i].clone().ok_or(EBADF)
    }

    /// Lowest free descriptor >= `min`.
    pub fn alloc(&self, file: Arc<File>, min: usize, cloexec: bool, limit: usize) -> Result<usize, Errno> {
        let mut s = self.slots.lock();
        let mut i = min;
        while i < s.len() && s[i].is_some() {
            i += 1;
        }
        if i >= limit.min(MAX_FDS) {
            return Err(EMFILE);
        }
        if i >= s.len() {
            s.resize(i + 1, None);
        }
        s[i] = Some(FdEntry { file, cloexec });
        Ok(i)
    }

    pub fn set(&self, fd: usize, file: Arc<File>, cloexec: bool) -> Result<(), Errno> {
        if fd >= MAX_FDS {
            return Err(EBADF);
        }
        let old = {
            let mut s = self.slots.lock();
            if fd >= s.len() {
                s.resize(fd + 1, None);
            }
            s[fd].replace(FdEntry { file, cloexec })
        };
        drop(old);
        Ok(())
    }

    pub fn close(&self, fd: i64) -> Result<(), Errno> {
        if fd < 0 {
            return Err(EBADF);
        }
        let old = {
            let mut s = self.slots.lock();
            s.get_mut(fd as usize).and_then(|x| x.take())
        };
        match old {
            Some(e) => {
                drop(e);
                notify();
                Ok(())
            }
            None => Err(EBADF),
        }
    }

    pub fn set_cloexec(&self, fd: i64, v: bool) -> Result<(), Errno> {
        let mut s = self.slots.lock();
        match s.get_mut(fd.max(0) as usize).and_then(|x| x.as_mut()) {
            Some(e) if fd >= 0 => {
                e.cloexec = v;
                Ok(())
            }
            _ => Err(EBADF),
        }
    }

    pub fn dup_table(&self) -> Arc<FdTable> {
        Arc::new(FdTable { slots: Spinlock::new(self.slots.lock().clone()) })
    }

    pub fn close_cloexec(&self) {
        let dropped: Vec<FdEntry> = {
            let mut s = self.slots.lock();
            s.iter_mut().filter_map(|x| if x.as_ref().is_some_and(|e| e.cloexec) { x.take() } else { None }).collect()
        };
        drop(dropped);
    }

    pub fn open_fds(&self) -> Vec<usize> {
        self.slots.lock().iter().enumerate().filter(|(_, s)| s.is_some()).map(|(i, _)| i).collect()
    }
}

impl Drop for FdTable {
    fn drop(&mut self) {
        let v = core::mem::take(&mut *self.slots.lock());
        drop(v);
        notify();
    }
}

/// fds 0, 1, 2 of pid 1: the console.
pub fn setup_stdio(t: &Arc<FdTable>) {
    for fd in 0..3usize {
        let f = dev::open_console(O_RDWR);
        let _ = t.set(fd, f, false);
    }
}
