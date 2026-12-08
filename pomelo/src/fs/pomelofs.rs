// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PomeloFS as a mountable file system: the copy-on-write, authenticated,
//! snapshotting engine in the `pomelofs` crate, plugged in through
//! [`FsBackend`].
//!
//! Mount options (the `data` string of `mount(2)`):
//!   `subvol=NAME`      mount that subvolume or snapshot (default `default`)
//!   `passphrase=TEXT`  unlock an encrypted subvolume (no commas in the text)
//!   `errors=remount-ro|continue|panic`  what a damaged-metadata or I/O error does.  The engine always stops
//!                      all changes to the volume after such an error (remount-ro, the default; `continue` is the
//!                      same: a file data block that fails its tag only fails that read); `panic` also stops the kernel.
//! Snapshots are mounted read-only.  Device nodes, FIFOs and sockets cannot be
//! stored yet.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use crate::rng;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use pomelofs::disk::{BS, BlockIo};
use pomelofs::error::{Error, Result as PResult};
use pomelofs::fs::{Fs, Rng, ROOT_INO, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};

const PAGE: usize = 4096;
const PFS_MAGIC: u64 = 0x504d_4c46;

pub const CTL_SNAPSHOT: u32 = 1;
pub const CTL_LIST: u32 = 2;
pub const CTL_DELETE: u32 = 3;
pub const CTL_CHANGED: u32 = 4;
pub const CTL_GENERATION: u32 = 5;
pub const CTL_TAGS: u32 = 7;
pub const CTL_SEAL: u32 = 8;
/// [mode: 0 = start, 1 = step, 2 = status][budget in blocks: u64, for step]  ->  text, one `key=value` per line
pub const CTL_SCRUB: u32 = 9;

struct KernelRng;
impl Rng for KernelRng {
    fn fill(&mut self, buf: &mut [u8]) {
        rng::fill(buf);
    }
}

/// Profiling counters (TSC cycles, calls, bytes), shown in /proc/pomelofs_stat.
pub mod prof {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
    pub const N: usize = 16;
    pub static C: [AtomicU64; N] = [const { AtomicU64::new(0) }; N]; // cycles
    pub static K: [AtomicU64; N] = [const { AtomicU64::new(0) }; N]; // calls
    pub static B: [AtomicU64; N] = [const { AtomicU64::new(0) }; N]; // bytes / pages
    pub const NAMES: [&str; N] = ["io_read", "io_write", "io_write_async", "io_write_vec", "io_flush", "eng_all", "eng_read", "eng_write_pages", "eng_sync", "eng_other", "w_open", "w_close", "x", "y", "z", "t"];
    pub fn add(i: usize, t0: u64, bytes: u64) {
        C[i].fetch_add(crate::arch::cpu::rdtsc().wrapping_sub(t0), Relaxed);
        K[i].fetch_add(1, Relaxed);
        B[i].fetch_add(bytes, Relaxed);
    }
    pub fn text() -> alloc::string::String {
        use alloc::fmt::Write;
        let mut s = alloc::string::String::new();
        let (sc, sk) = (pomelofs::block::prof::SEAL_CYCLES.load(Relaxed), pomelofs::block::prof::SEAL_CALLS.load(Relaxed));
        let (oc, ok) = (pomelofs::block::prof::OPEN_CYCLES.load(Relaxed), pomelofs::block::prof::OPEN_CALLS.load(Relaxed));
        let _ = writeln!(s, "seal {sc} {sk} 0\nopen {oc} {ok} 0");
        for i in 0..N {
            let k = K[i].load(Relaxed);
            if k != 0 {
                let _ = writeln!(s, "{} {} {} {}", NAMES[i], C[i].load(Relaxed), k, B[i].load(Relaxed));
            }
        }
        s
    }
    pub fn reset() {
        for i in 0..N {
            C[i].store(0, Relaxed);
            K[i].store(0, Relaxed);
            B[i].store(0, Relaxed);
        }
        pomelofs::block::prof::SEAL_CYCLES.store(0, Relaxed);
        pomelofs::block::prof::SEAL_CALLS.store(0, Relaxed);
        pomelofs::block::prof::OPEN_CYCLES.store(0, Relaxed);
        pomelofs::block::prof::OPEN_CALLS.store(0, Relaxed);
    }
}

/// A kernel block device seen as 4 KiB blocks.
struct Disk(Arc<dyn BlockDevice>);

fn io_err(_: Errno) -> Error {
    Error::Io
}

impl BlockIo for Disk {
    fn blocks(&self) -> u64 {
        self.0.capacity_sectors() * 512 / BS as u64
    }
    fn read(&mut self, block: u64, buf: &mut [u8]) -> PResult<()> {
        let t0 = crate::arch::cpu::rdtsc();
        let r = self.0.read(block * BS as u64, buf).map_err(io_err);
        prof::add(0, t0, buf.len() as u64);
        r
    }
    fn read_many(&mut self, reqs: &mut [(u64, &mut [u8])]) -> PResult<()> {
        let t0 = crate::arch::cpu::rdtsc();
        let n: u64 = reqs.iter().map(|r| r.1.len() as u64).sum();
        let mut v: Vec<(u64, &mut [u8])> = reqs.iter_mut().map(|(b, buf)| (*b * BS as u64, &mut **buf)).collect();
        let r = self.0.read_many(&mut v).map_err(io_err);
        prof::add(0, t0, n);
        r
    }
    fn write(&mut self, block: u64, buf: &[u8]) -> PResult<()> {
        let t0 = crate::arch::cpu::rdtsc();
        let r = self.0.write(block * BS as u64, buf).map_err(io_err);
        prof::add(1, t0, buf.len() as u64);
        r
    }
    fn write_async(&mut self, block: u64, buf: Vec<u8>) -> PResult<()> {
        let t0 = crate::arch::cpu::rdtsc();
        let n = buf.len() as u64;
        let r = self.0.write_async(block * BS as u64, buf).map_err(io_err);
        prof::add(2, t0, n);
        r
    }
    fn write_async_gather(&mut self, block: u64, bufs: Vec<Vec<u8>>) -> PResult<()> {
        let t0 = crate::arch::cpu::rdtsc();
        let n: u64 = bufs.iter().map(|b| b.len() as u64).sum();
        let r = self.0.write_async_gather(block * BS as u64, bufs).map_err(io_err);
        prof::add(3, t0, n);
        r
    }
    fn write_vectored(&mut self, block: u64, bufs: &[&[u8]]) -> PResult<()> {
        let t0 = crate::arch::cpu::rdtsc();
        let r = self.0.write_vectored(block * BS as u64, bufs).map_err(io_err);
        prof::add(3, t0, bufs.iter().map(|b| b.len() as u64).sum());
        r
    }
    fn flush(&mut self) -> PResult<()> {
        let t0 = crate::arch::cpu::rdtsc();
        let r = self.0.flush().map_err(io_err);
        prof::add(4, t0, 0);
        r
    }
}

fn errno(e: Error) -> Errno {
    match e {
        Error::Io | Error::Corrupt | Error::Auth | Error::Rollback => EIO,
        Error::NoSpace => ENOSPC,
        Error::NotFound => ENOENT,
        Error::Exists => EEXIST,
        Error::NotDir => ENOTDIR,
        Error::IsDir => EISDIR,
        Error::NotEmpty => ENOTEMPTY,
        Error::Invalid => EINVAL,
        Error::ReadOnly => EROFS,
        Error::Locked => EACCES,
        Error::NameTooLong => ENAMETOOLONG,
        Error::TooBig => EFBIG,
        Error::Busy => EBUSY,
        Error::Immutable => EPERM,
    }
}

/// One opened device.  Several subvolumes (the live one and snapshots) can be
/// mounted at the same time; they share this engine.
struct Engine {
    key: usize,
    fs: Spinlock<Fs<Disk>>,
    read_only: bool,
    /// `errors=panic`
    panic_on_error: bool,
    /// Subvolumes with a mount at the moment.
    mounted: Spinlock<Vec<u64>>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        let mut engines = ENGINES.lock();
        engines.retain(|(k, _)| *k != self.key);
        if engines.is_empty() {
            *engines = Vec::new(); // give the allocation back too (leak check)
        }
    }
}

static ENGINES: Spinlock<Vec<(usize, alloc::sync::Weak<Engine>)>> = Spinlock::new(Vec::new());

struct Pfs {
    me: alloc::sync::Weak<Pfs>,
    eng: Arc<Engine>,
    sub: u64,
    read_only: bool,
}

impl Drop for Pfs {
    fn drop(&mut self) {
        let mut m = self.eng.mounted.lock();
        if let Some(i) = m.iter().position(|s| *s == self.sub) {
            m.remove(i);
        }
    }
}

impl Pfs {
    fn with<R>(&self, f: impl FnOnce(&mut Fs<Disk>) -> PResult<R>) -> Result<R, Errno> {
        let t0 = crate::arch::cpu::rdtsc();
        let mut fs = self.eng.fs.lock();
        prof::add(10, t0, 0); // lock wait
        let t1 = crate::arch::cpu::rdtsc();
        fs.set_time(ramfs::now());
        let r = f(&mut fs).map_err(errno);
        prof::add(5, t1, 0);
        if self.eng.panic_on_error && fs.is_failed() {
            panic!("pomelofs: errors=panic: the volume stopped after an I/O or metadata error");
        }
        r
    }
}

struct PFile {
    fs: Arc<Pfs>,
    ino: u64,
}

impl PageSource for PFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.fs.with(|fs| fs.read(self.fs.sub, self.ino, index * PAGE as u64, buf)).map(|_| ())
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        // One engine read for the whole window: physically adjacent blocks
        // then go to the device in a single request.
        // The engine fills every byte (holes as zeros): no need to clear the buffer first.
        let mut tmp: Vec<u8> = Vec::with_capacity(pages.len() * PAGE);
        // Safety: u8 has no invalid values, and `Fs::read` overwrites all `pages.len() * PAGE` bytes or fails (then `tmp` is dropped unread).
        unsafe { tmp.set_len(pages.len() * PAGE) };
        let t0 = crate::arch::cpu::rdtsc();
        let got = self.fs.with(|fs| fs.read(self.fs.sub, self.ino, index * PAGE as u64, &mut tmp))?;
        tmp[got..].fill(0); // past the end of the file nothing was read
        prof::add(6, t0, pages.len() as u64);
        for (i, page) in pages.iter_mut().enumerate() {
            page.copy_from_slice(&tmp[i * PAGE..(i + 1) * PAGE]);
        }
        Ok(())
    }
}

fn option<'a>(data: &'a str, key: &str) -> Option<&'a str> {
    data.split(',').find_map(|o| o.strip_prefix(key)?.strip_prefix('='))
}

pub fn mount(disk: Arc<dyn BlockDevice>, read_only: bool, dev: u32, data: &str) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let key = Arc::as_ptr(&disk) as *const () as usize;
    let existing = {
        let mut engines = ENGINES.lock();
        engines.retain(|(_, w)| w.strong_count() > 0);
        engines.iter().find(|(k, _)| *k == key).and_then(|(_, w)| w.upgrade())
    };
    let eng = match existing {
        Some(e) => {
            if e.read_only && !read_only {
                return Err(EBUSY); // already mounted read-only: cannot also be writable
            }
            e
        }
        None => {
            // `rollback=tpm`: refuse a disk older than the TPM's counter (restored backup / downgrade attack).
            let guard: Option<Box<dyn pomelofs::guard::RollbackGuard>> = match option(data, "rollback") {
                Some("tpm") => {
                    if !crate::drivers::tpm::available() {
                        println!("pomelofs: rollback=tpm requested but there is no TPM");
                        return Err(ENODEV);
                    }
                    Some(Box::new(crate::drivers::tpm::TpmCounter::open().map_err(errno)?))
                }
                Some(_) => return Err(EINVAL),
                None => None,
            };
            let bind = option(data, "bind") == Some("1");
            let panic_on_error = match option(data, "errors") {
                None | Some("remount-ro") | Some("continue") => false,
                Some("panic") => true,
                Some(_) => return Err(EINVAL),
            };
            let fs = Fs::mount_guarded(Disk(disk), Box::new(KernelRng), read_only, guard, bind).map_err(|e| match e {
                Error::Corrupt => EINVAL,
                Error::Rollback => {
                    println!("pomelofs: this disk is OLDER than the TPM counter allows (rolled back, or never bound: use rollback=tpm,bind=1 once); refusing to mount");
                    EIO
                }
                e => errno(e),
            })?;
            let e = Arc::new(Engine { key, fs: Spinlock::new(fs), read_only, panic_on_error, mounted: Spinlock::new(Vec::new()) });
            ENGINES.lock().push((key, Arc::downgrade(&e)));
            e
        }
    };
    let name = option(data, "subvol").unwrap_or("default");
    let (sub, info, label) = {
        let mut fs = eng.fs.lock();
        let sub = fs.find_subvolume(name).map_err(errno)?;
        let info = fs.list_subvolumes().map_err(errno)?.into_iter().find(|s| s.id == sub).ok_or(ENOENT)?;
        if info.encrypted {
            if option(data, "key") == Some("tpm") {
                if !crate::drivers::tpm::available() {
                    return Err(ENODEV);
                }
                fs.unlock_sealed(sub, &mut crate::drivers::tpm::TpmStore).map_err(|e| {
                    if e == Error::Auth {
                        println!("pomelofs: the TPM refuses to release the key (different boot measurement?)");
                        EACCES
                    } else {
                        errno(e)
                    }
                })?;
            } else {
                let pass = option(data, "passphrase").ok_or(EACCES)?;
                fs.unlock(sub, pass.as_bytes()).map_err(|e| if e == Error::Auth { EACCES } else { errno(e) })?;
            }
        }
        (sub, info, fs.label())
    };
    if eng.mounted.lock().contains(&sub) {
        return Err(EBUSY);
    }
    let read_only = read_only || eng.read_only || info.readonly;
    println!("pomelofs: \"{}\", subvolume \"{}\"{}{}", label, name, if info.encrypted { " (encrypted)" } else { "" }, if read_only { ", read-only" } else { "" });
    eng.mounted.lock().push(sub);
    let this = Arc::new_cyclic(|me| Pfs { me: me.clone(), eng: eng.clone(), sub, read_only });
    let backend: Arc<dyn FsBackend> = this.clone();
    let root_stat = this.with(|fs| fs.stat(sub, ROOT_INO))?;
    let root = Inode::new_backed(ramfs::new_dir(), root_stat.mode & 0o7777, root_stat.uid, root_stat.gid, root_stat.mtime, dev, DiskLink { fs: backend.clone(), ino: ROOT_INO })?;
    let mut seen: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
    seen.insert(ROOT_INO, root.clone());
    let mut stack: Vec<(u64, Arc<Inode>)> = alloc::vec![(ROOT_INO, root.clone())];
    while let Some((dir, dir_inode)) = stack.pop() {
        let mut cookie = 0;
        loop {
            let page = this.with(|fs| fs.readdir(sub, dir, cookie, 256))?;
            if page.is_empty() {
                break;
            }
            cookie = page.last().map(|e| e.cookie).unwrap_or(0);
            for e in page {
                let inode = if let Some(existing) = seen.get(&e.ino) {
                    existing.clone() // another name for a file we already know
                } else {
                    let st = this.with(|fs| fs.stat(sub, e.ino))?;
                    let kind = match st.mode & S_IFMT {
                        S_IFDIR => ramfs::new_dir(),
                        S_IFLNK => {
                            let mut t = alloc::vec![0u8; st.size as usize];
                            this.with(|fs| fs.read(sub, e.ino, 0, &mut t))?;
                            Kind::Symlink(String::from_utf8_lossy(&t).into_owned())
                        }
                        S_IFREG if st.size > 0 => Kind::File(Spinlock::new(FileData::from_source(st.size, Arc::new(PFile { fs: this.clone(), ino: e.ino })))),
                        S_IFREG => ramfs::new_file(),
                        _ => continue, // not representable yet
                    };
                    let inode = Inode::new_backed(kind, st.mode & 0o7777, st.uid, st.gid, st.mtime, dev, DiskLink { fs: backend.clone(), ino: e.ino })?;
                    inode.nlink.store(st.nlink, core::sync::atomic::Ordering::Relaxed);
                    inode.iflags.store(st.attr_flags(), core::sync::atomic::Ordering::Relaxed);
                    seen.insert(e.ino, inode.clone());
                    if st.mode & S_IFMT == S_IFDIR {
                        stack.push((e.ino, inode.clone()));
                    }
                    inode
                };
                ramfs::attach(&dir_inode, &e.name, inode)?;
            }
        }
    }
    Ok((root, backend))
}

impl FsBackend for Pfs {
    fn fs_type(&self) -> &'static str {
        "pomelofs"
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn create(&self, dir: DiskIno, name: &str, kind: NodeType, attr: Attr, target: Option<&str>) -> Result<DiskIno, Errno> {
        let (ty, default) = match kind {
            NodeType::File => (S_IFREG, 0o644),
            NodeType::Dir => (S_IFDIR, 0o755),
            NodeType::Symlink => (S_IFLNK, 0o777),
        };
        let mode = ty | (attr.perm.unwrap_or(default) & 0o7777);
        self.with(|fs| {
            let ino = fs.create(self.sub, dir, name, mode, attr.uid.unwrap_or(0), attr.gid.unwrap_or(0))?;
            if let Some(t) = target {
                if let Err(e) = fs.write(self.sub, ino, 0, t.as_bytes()) {
                    let _ = fs.remove(self.sub, dir, name, false);
                    let _ = fs.release(self.sub, ino);
                    return Err(e);
                }
            }
            Ok(ino)
        })
    }

    fn link(&self, dir: DiskIno, name: &str, ino: DiskIno) -> Result<(), Errno> {
        self.with(|fs| fs.link(self.sub, dir, name, ino))
    }

    fn unlink(&self, dir: DiskIno, name: &str, _ino: DiskIno, is_dir: bool) -> Result<(), Errno> {
        self.with(|fs| fs.remove(self.sub, dir, name, is_dir)).map(|_| ())
    }

    fn rename(&self, old_dir: DiskIno, old_name: &str, new_dir: DiskIno, new_name: &str, _ino: DiskIno, _replaced: Option<DiskIno>) -> Result<(), Errno> {
        self.with(|fs| fs.rename(self.sub, old_dir, old_name, new_dir, new_name)).map(|_| ())
    }

    fn set_attr(&self, ino: DiskIno, attr: Attr) -> Result<(), Errno> {
        self.with(|fs| fs.set_attr(self.sub, ino, attr.perm, attr.uid, attr.gid, attr.mtime))
    }

    fn write_pages(&self, ino: DiskIno, size: u64, pages: &[(u64, &[u8])]) -> Result<(), Errno> {
        // The engine takes the page-cache slices as they are: one copy, into the buffer that goes to the device.
        let t0 = crate::arch::cpu::rdtsc();
        let r = self.with(|fs| fs.write_pages(self.sub, ino, size, pages));
        prof::add(7, t0, pages.len() as u64);
        r
    }

    fn truncate(&self, ino: DiskIno, size: u64) -> Result<(), Errno> {
        self.with(|fs| fs.truncate(self.sub, ino, size))
    }

    fn release(&self, ino: DiskIno) {
        if !self.read_only {
            let _ = self.with(|fs| fs.release(self.sub, ino));
        }
    }

    fn sync(&self) -> Result<(), Errno> {
        if self.read_only {
            return Ok(());
        }
        let t0 = crate::arch::cpu::rdtsc();
        let r = self.with(|fs| fs.sync());
        prof::add(8, t0, 0);
        r
    }

    fn stats(&self) -> FsStats {
        let sp = self.eng.fs.lock().space();
        FsStats {
            magic: PFS_MAGIC,
            block_size: sp.block_size,
            blocks: sp.total,
            blocks_free: sp.free,
            blocks_available: sp.free,
            files: 0,
            files_free: 0,
            name_max: 255,
        }
    }

    fn reflink(&self, src: DiskIno, dst: DiskIno) -> Result<u64, Errno> {
        self.with(|fs| {
            fs.reflink(self.sub, src, self.sub, dst)?;
            Ok(fs.stat(self.sub, dst)?.size)
        })
    }

    fn reflink_range(&self, src: DiskIno, src_off: u64, dst: DiskIno, dst_off: u64, len: u64) -> Result<(u64, u64), Errno> {
        self.with(|fs| {
            let n = fs.reflink_range(self.sub, src, src_off, self.sub, dst, dst_off, len)?;
            Ok((n, fs.stat(self.sub, dst)?.size))
        })
    }

    fn attr_flags(&self, ino: DiskIno) -> u32 {
        self.with(|fs| fs.get_flags(self.sub, ino)).unwrap_or(0)
    }

    fn set_attr_flags(&self, ino: DiskIno, flags: u32) -> Result<(), Errno> {
        self.with(|fs| fs.set_flags(self.sub, ino, flags))
    }

    fn page_source(&self, ino: DiskIno) -> Option<Arc<dyn PageSource>> {
        let fs = self.me.upgrade()?;
        Some(Arc::new(PFile { fs, ino }))
    }

    fn control(&self, cmd: u32, arg: &[u8]) -> Result<Vec<u8>, Errno> {
        let text = || core::str::from_utf8(arg).map_err(|_| EINVAL);
        match cmd {
            // [flags: bit0 = read-only][name]  ->  id (u64)
            CTL_SNAPSHOT => {
                let (flags, name) = arg.split_first().ok_or(EINVAL)?;
                let name = core::str::from_utf8(name).map_err(|_| EINVAL)?;
                let id = self.with(|fs| fs.snapshot(self.sub, name, flags & 1 != 0))?;
                Ok(id.to_le_bytes().to_vec())
            }
            // -> one line per subvolume: id name parent flags
            CTL_LIST => {
                let list = self.with(|fs| fs.list_subvolumes())?;
                let mut out = String::new();
                for s in list {
                    out.push_str(&alloc::format!(
                        "{} {} {} {}{}{}\n",
                        s.id,
                        s.name,
                        s.parent,
                        if s.readonly { "ro" } else { "rw" },
                        if s.encrypted { ",encrypted" } else { "" },
                        if self.eng.mounted.lock().contains(&s.id) { ",mounted" } else { "" }
                    ));
                }
                Ok(out.into_bytes())
            }
            // [name]
            CTL_DELETE => {
                let name = text()?;
                let id = self.with(|fs| fs.find_subvolume(name))?;
                if self.eng.mounted.lock().contains(&id) {
                    return Err(EBUSY);
                }
                self.with(|fs| fs.delete_subvolume(id))?;
                Ok(Vec::new())
            }
            // [since: u64]  ->  generation u64, then (ino u64, deleted u64) pairs
            CTL_CHANGED => {
                let since = u64::from_le_bytes(arg.get(..8).ok_or(EINVAL)?.try_into().map_err(|_| EINVAL)?);
                let (generation, list) = self.with(|fs| {
                    fs.sync()?;
                    Ok((fs.generation(), fs.changed_since(self.sub, since)?))
                })?;
                let mut out = generation.to_le_bytes().to_vec();
                for (ino, deleted) in list {
                    out.extend_from_slice(&ino.to_le_bytes());
                    out.extend_from_slice(&(deleted as u64).to_le_bytes());
                }
                Ok(out)
            }
            // Seal this (unlocked) subvolume's key to the TPM boot measurement.
            CTL_SEAL => {
                if !crate::drivers::tpm::available() {
                    return Err(ENODEV);
                }
                self.with(|fs| fs.seal_key(self.sub, &mut crate::drivers::tpm::TpmStore).and_then(|_| fs.sync()))?;
                Ok(Vec::new())
            }
            CTL_SCRUB => {
                let mode = *arg.first().ok_or(EINVAL)?;
                let budget = arg.get(1..9).map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))).unwrap_or(4096);
                let st = self.with(|fs| match mode {
                    0 => fs.scrub_start().map(|_| fs.scrub_status()),
                    1 => fs.scrub_step(budget),
                    2 => Ok(fs.scrub_status()),
                    _ => Err(Error::Invalid),
                })?;
                if st.finished {
                    println!("pomelofs: scrub finished: {} data blocks, {} bad, {} metadata errors", st.data_blocks, st.bad_blocks, st.meta_errors);
                }
                let mut out = alloc::format!(
                    "running={} finished={} data_blocks={} bad_blocks={} meta_errors={} skipped_locked={}\n",
                    st.running as u8, st.finished as u8, st.data_blocks, st.bad_blocks, st.meta_errors, st.skipped_locked
                );
                for e in &st.first_errors {
                    out.push_str(e);
                    out.push('\n');
                }
                Ok(out.into_bytes())
            }
            CTL_GENERATION => {
                let g = self.with(|fs| fs.sync().map(|_| fs.generation()))?;
                Ok(g.to_le_bytes().to_vec())
            }
            // [ino: u64]  ->  (file block u64, 16-byte tag) per data block
            CTL_TAGS => {
                let ino = u64::from_le_bytes(arg.get(..8).ok_or(EINVAL)?.try_into().map_err(|_| EINVAL)?);
                let tags = self.with(|fs| fs.data_tags(self.sub, ino))?;
                let mut out = Vec::new();
                for (blk, tag) in tags {
                    out.extend_from_slice(&blk.to_le_bytes());
                    out.extend_from_slice(&tag);
                }
                Ok(out)
            }
            _ => Err(ENOTTY),
        }
    }

    fn unmount(&self) {
        if !self.read_only {
            // `finish` also advances the TPM counter when the volume is guarded.
            let _ = self.with(|fs| fs.finish());
        }
    }
}
