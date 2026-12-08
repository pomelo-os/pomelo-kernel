// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! NTFS, read-only, for the aarch64 port, on top of the `ntfs-ro` crate (which does all the parsing).
//!
//! Directories are read when first walked (`DirLoader`); file contents come through the inode page cache
//! (`PageSource`), so read, `mmap` and readahead share one cache.  Nothing can be written (`EROFS`).
//! Mapping: all objects belong to root; directories 0755, files 0644, the DOS read-only attribute removes the
//! write bits; symlinks and junctions are symlinks; other reparse points and EFS files are listed but reading
//! them fails (EOPNOTSUPP / EACCES).  A volume that was not shut down cleanly is mounted anyway (it is only read).

use super::*;
use crate::drivers::{self, BlockDev};
use ntfs_ro::{Kind as NKind, ReadAt, Volume};

const PAGE_SZ: usize = 4096;
const MAX_NAME: usize = 255;
/// Device numbers 0x900 + disk index (ext2 uses 0x800 + index).
const DEVNO_BASE: u32 = 0x900;

struct Dev(Arc<dyn BlockDev>);

impl ReadAt for Dev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        drivers::read_bytes(&self.0, off, buf).map_err(|_| ())
    }
}

pub struct Ntfs {
    vol: Volume<Dev>,
    devno: u32,
}

fn errno_of(e: ntfs_ro::Error) -> Errno {
    Errno(e.errno())
}

fn perm_for(flags: u32, is_dir: bool) -> u32 {
    match (is_dir, flags & ntfs_ro::FLAG_READONLY != 0) {
        (true, false) => 0o755,
        (true, true) => 0o555,
        (false, false) => 0o644,
        (false, true) => 0o444,
    }
}

struct FileSrc {
    fs: Arc<Ntfs>,
    record: u64,
    size: u64,
}

impl PageSource for FileSrc {
    fn read_pages(&self, first: u64, pas: &[u64]) -> Result<(), Errno> {
        let start = first * PAGE_SZ as u64;
        if start >= self.size {
            return Ok(());
        }
        let want = (self.size - start).min((pas.len() * PAGE_SZ) as u64) as usize;
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(want).map_err(|_| ENOMEM)?;
        tmp.resize(want, 0);
        // Bytes past the initialised size come back as zero; a short read is the end of the data.
        self.fs.vol.read_file(self.record, None, start, &mut tmp).map_err(errno_of)?;
        for (k, chunk) in tmp.chunks(PAGE_SZ).enumerate() {
            let dst = crate::mm::paging::phys_to_virt(pas[k]) as *mut u8;
            // SAFETY: `pas[k]` is a whole, zeroed 4 KiB frame owned by the page cache; chunk <= 4096 bytes.
            unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), dst, chunk.len()) };
        }
        Ok(())
    }
}

/// A file whose contents cannot be interpreted: every read fails with `err`.
struct Unreadable(Errno);

impl PageSource for Unreadable {
    fn read_pages(&self, _first: u64, _pas: &[u64]) -> Result<(), Errno> {
        Err(self.0)
    }
}

struct Loader {
    fs: Arc<Ntfs>,
    record: u64,
    depth: usize,
}

const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 1 << 20;

impl DirLoader for Loader {
    fn load(&self) -> Result<Vec<(String, Arc<Inode>)>, Errno> {
        // entries per directory (MAX_ENTRIES) and bytes (the memory budget, 1/8 of the free memory): EIO when either is exceeded
        let mut budget = DirBudget::new();
        let mut over = Ok(());
        let mut entries = Vec::new();
        self.fs.vol.read_dir(self.record, &mut |e| {
            if let Err(x) = budget.entry(e.name.len()) {
                over = Err(x);
                return false;
            }
            entries.push(e.clone());
            entries.len() < MAX_ENTRIES
        }).map_err(errno_of)?;
        over?;
        let mut out = Vec::new();
        for e in entries {
            if e.name.is_empty() || e.name.len() > MAX_NAME || e.name.contains('/') || e.name.contains('\0') {
                continue;
            }
            // The index copy of size/flags can be stale; the record is authoritative.
            let Ok(s) = self.fs.vol.stat_checked(e.record, e.seq).or_else(|_| self.fs.vol.stat(e.record)) else { continue };
            if let Some(i) = make_inode(&self.fs, e.record, &s, self.depth + 1) {
                out.push((e.name.clone(), i));
            }
        }
        Ok(out)
    }
}

fn make_inode(fs: &Arc<Ntfs>, record: u64, s: &ntfs_ro::Stat, depth: usize) -> Option<Arc<Inode>> {
    let mtime = if s.modified.0 > 0 { s.modified.0 as u64 } else { 0 };
    let perm = perm_for(s.dos_flags, s.kind == NKind::Dir);
    let i = match s.kind {
        NKind::Dir => {
            if depth > MAX_DEPTH {
                return None; // nested too deep (corruption)
            }
            Inode::new_lazy_dir(perm, fs.devno, Arc::new(Loader { fs: fs.clone(), record, depth }))
        }
        NKind::Symlink => Inode::new_symlink(&fs.vol.readlink(record).ok()?),
        NKind::File | NKind::Opaque(_) => {
            let src: Arc<dyn PageSource> = if matches!(s.kind, NKind::Opaque(_)) || s.encrypted {
                Arc::new(Unreadable(if s.encrypted { EACCES } else { EOPNOTSUPP }))
            } else {
                Arc::new(FileSrc { fs: fs.clone(), record, size: s.size })
            };
            Inode::new_disk_file(perm, fs.devno, s.size, src, false)
        }
    };
    i.mtime.store(mtime, Ordering::Relaxed);
    i.nlink.store(s.nlink.max(1), Ordering::Relaxed);
    Some(i)
}

/// Disk indexes with an NTFS mount (the volume is read-only, so sharing is harmless, but one mount per disk keeps umount simple).
static MOUNTED: Spinlock<Vec<usize>> = Spinlock::new(Vec::new());

pub fn on_umount(devno: u32) {
    if devno >= DEVNO_BASE && devno < DEVNO_BASE + 0x100 {
        let idx = (devno - DEVNO_BASE) as usize;
        MOUNTED.lock().retain(|&i| i != idx);
    }
}

pub fn mount_device(dev: &Resolved) -> Result<Arc<Inode>, Errno> {
    let Kind::Char(dev::CharDev::Blk(idx)) = dev.inode.kind else { return Err(Errno(15)) };
    mount_disk(idx as usize)
}

fn mount_disk(idx: usize) -> Result<Arc<Inode>, Errno> {
    let disk = drivers::disk(idx).ok_or(ENODEV)?;
    if MOUNTED.lock().contains(&idx) {
        return Err(EBUSY);
    }
    let len = disk.capacity_sectors() * 512;
    let vol = Volume::open(Dev(disk), len).map_err(|e| if e == ntfs_ro::Error::NotNtfs { EINVAL } else { errno_of(e) })?;
    let fs = Arc::new(Ntfs { vol, devno: DEVNO_BASE + idx as u32 });
    let st = fs.vol.stat(ntfs_ro::ROOT_RECORD).map_err(errno_of)?;
    let root = make_inode(&fs, ntfs_ro::ROOT_RECORD, &st, 0).filter(|i| i.is_dir()).ok_or(EINVAL)?;
    let v = &fs.vol;
    crate::println!(
        "ntfs: \"{}\" NTFS {}.{}, {} KiB clusters, {} clusters, read-only{}",
        v.label(),
        v.version().0,
        v.version().1,
        v.cluster_size() / 1024,
        v.total_clusters(),
        if v.is_clean() { "" } else { " (volume not cleanly shut down: hibernated, fast startup or crash)" }
    );
    MOUNTED.lock().push(idx);
    Ok(root)
}
