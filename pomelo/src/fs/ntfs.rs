// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! NTFS, read-only, on top of the `ntfs-ro` crate (which does all the parsing).
//!
//! The directory tree is built at mount time like for the other disk file
//! systems (the ramfs inodes are the directory cache); file contents are read
//! lazily through a page source that calls into the crate.  Everything that
//! would change the volume fails with `EROFS`: a write mode would have to
//! replay or refuse to touch `$LogFile` and is not implemented.
//!
//! Mapping notes
//! * NTFS has no owners or modes: all objects belong to root, directories are
//!   0755, files 0644, and the DOS read-only attribute removes the write bits.
//! * Symbolic links and junctions are exposed as symlinks (target text
//!   converted from the NT path, see `ntfs-ro`).  Other reparse points
//!   (OneDrive placeholders, dedup, WOF), EFS-encrypted and WOF-compressed
//!   files are listed, but reading them fails (`EOPNOTSUPP` / `EACCES`).
//! * A volume that Windows did not shut down cleanly (hibernation, fast
//!   startup) is mounted anyway, as it is only read, and the log says so.
//! * Names that Linux cannot represent (containing `/` or NUL, unpaired
//!   surrogates) and hard-link duplicates beyond the first name's tree
//!   position are handled by the crate/attach: the former are not listed.
//! * The whole tree is read at mount time: mounting a volume with several
//!   hundred thousand files takes a while and is capped at `MAX_ENTRIES`.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use ntfs_ro::{Kind as NKind, ReadAt, Volume};

const PAGE: usize = 4096;
const NTFS_MAGIC: u64 = 0x5346_544e;
const MAX_ENTRIES: usize = 500_000;
const MAX_DEPTH: usize = 64;

struct Dev(Arc<dyn BlockDevice>);

impl ReadAt for Dev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read(off, buf).map_err(|_| ())
    }
}

pub struct Ntfs {
    vol: Volume<Dev>,
    stats: FsStats,
}

fn errno_of(e: ntfs_ro::Error) -> Errno {
    Errno(e.errno())
}

struct NtfsFile {
    fs: Arc<Ntfs>,
    record: u64,
    size: u64,
}

impl PageSource for NtfsFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.read_pages(index, &mut [buf])
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        let start = index * PAGE as u64;
        if start >= self.size {
            return Ok(());
        }
        let want = (self.size - start).min((pages.len() * PAGE) as u64) as usize;
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(want).map_err(|_| ENOMEM)?;
        tmp.resize(want, 0);
        // Bytes beyond the initialised size come back as zero; a short read is the end of the data.
        self.fs.vol.read_file(self.record, None, start, &mut tmp).map_err(errno_of)?;
        for (i, chunk) in tmp.chunks(PAGE).enumerate() {
            pages[i][..chunk.len()].copy_from_slice(chunk);
        }
        Ok(())
    }
}

/// A file whose contents we cannot interpret: every read fails with `err`.
struct Unreadable(Errno);

impl PageSource for Unreadable {
    fn read_page(&self, _index: u64, _buf: &mut [u8]) -> Result<(), Errno> {
        Err(self.0)
    }
}

fn perm_for(flags: u32, is_dir: bool) -> u32 {
    match (is_dir, flags & ntfs_ro::FLAG_READONLY != 0) {
        (true, false) => 0o755,
        (true, true) => 0o555,
        (false, false) => 0o644,
        (false, true) => 0o444,
    }
}

pub fn mount(disk: Arc<dyn BlockDevice>, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let len = disk.capacity_sectors() * 512;
    let vol = Volume::open(Dev(disk), len).map_err(|e| if e == ntfs_ro::Error::NotNtfs { EINVAL } else { errno_of(e) })?;
    let st = vol.statfs().ok();
    let stats = FsStats {
        magic: NTFS_MAGIC,
        block_size: vol.cluster_size(),
        blocks: st.map_or(0, |s| s.total_clusters),
        blocks_free: st.map_or(0, |s| s.free_clusters),
        blocks_available: st.map_or(0, |s| s.free_clusters),
        files: st.map_or(0, |s| s.mft_records),
        files_free: 0,
        name_max: 255,
    };
    let this = Arc::new(Ntfs { vol, stats });
    let backend: Arc<dyn FsBackend> = this.clone();
    let root_mtime = this.vol.stat(ntfs_ro::ROOT_RECORD).map_or(0, |s| if s.modified.0 > 0 { s.modified.0 as u64 } else { 0 });
    let root = Inode::new_backed(ramfs::new_dir(), 0o755, 0, 0, root_mtime, dev, DiskLink { fs: backend.clone(), ino: ntfs_ro::ROOT_RECORD })?;

    let mut created = 0usize;
    let mut skipped = 0usize;
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    visited.insert(ntfs_ro::ROOT_RECORD);
    let mut stack: Vec<(u64, Arc<Inode>, usize)> = alloc::vec![(ntfs_ro::ROOT_RECORD, root.clone(), 0)];
    while let Some((record, dir_inode, depth)) = stack.pop() {
        let mut entries = Vec::new();
        let listed = this.vol.read_dir(record, &mut |e| {
            entries.push(e.clone());
            entries.len() < MAX_ENTRIES
        });
        if let Err(e) = listed {
            println!("ntfs: directory {} unreadable ({:?}), skipped", record, e);
            skipped += 1;
            continue;
        }
        for e in entries {
            if created >= MAX_ENTRIES {
                println!("ntfs: too many entries, the rest is not listed");
                stack.clear();
                break;
            }
            // The index copy of size/flags can be stale; the record is authoritative.
            let Ok(s) = this.vol.stat_checked(e.record, e.seq).or_else(|_| this.vol.stat(e.record)) else {
                skipped += 1;
                continue;
            };
            let link = DiskLink { fs: backend.clone(), ino: e.record };
            let mtime = if s.modified.0 > 0 { s.modified.0 as u64 } else { 0 };
            let perm = perm_for(s.dos_flags, s.kind == NKind::Dir);
            let inode = match s.kind {
                NKind::Dir => {
                    let inode = Inode::new_backed(ramfs::new_dir(), perm, 0, 0, mtime, dev, link)?;
                    if depth + 1 <= MAX_DEPTH && visited.insert(e.record) {
                        stack.push((e.record, inode.clone(), depth + 1));
                    } else {
                        skipped += 1; // a directory reachable twice (corruption) or nested too deep
                    }
                    inode
                }
                NKind::Symlink => match this.vol.readlink(e.record) {
                    Ok(t) => Inode::new_backed(Kind::Symlink(t), 0o777, 0, 0, mtime, dev, link)?,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                },
                NKind::File | NKind::Opaque(_) => {
                    let kind = if matches!(s.kind, NKind::Opaque(_)) || s.encrypted {
                        // Visible but unreadable, with the right reason.
                        let err = if s.encrypted { EACCES } else { EOPNOTSUPP };
                        Kind::File(crate::sync::Spinlock::new(FileData::from_source(s.size, Arc::new(Unreadable(err)))))
                    } else if s.size > 0 {
                        Kind::File(crate::sync::Spinlock::new(FileData::from_source(s.size, Arc::new(NtfsFile { fs: this.clone(), record: e.record, size: s.size }))))
                    } else {
                        ramfs::new_file()
                    };
                    Inode::new_backed(kind, perm, 0, 0, mtime, dev, link)?
                }
            };
            inode.nlink.store(s.nlink.max(1), core::sync::atomic::Ordering::Relaxed);
            match ramfs::attach(&dir_inode, &e.name, inode) {
                Ok(()) => created += 1,
                Err(_) => skipped += 1, // case-only duplicates or unusable names
            }
        }
    }
    let v = &this.vol;
    println!(
        "ntfs: \"{}\" NTFS {}.{}, {} KiB clusters, {} clusters ({} free), {} entries{}, read-only{}",
        v.label(),
        v.version().0,
        v.version().1,
        v.cluster_size() / 1024,
        this.stats.blocks,
        this.stats.blocks_free,
        created,
        if skipped > 0 { alloc::format!(", {} skipped", skipped) } else { String::new() },
        if v.is_clean() { "" } else { " (volume not cleanly shut down: hibernated, fast startup or crash)" }
    );
    Ok((root, backend))
}

impl FsBackend for Ntfs {
    fn fs_type(&self) -> &'static str {
        "ntfs"
    }

    fn read_only(&self) -> bool {
        true
    }

    fn create(&self, _dir: DiskIno, _name: &str, _kind: NodeType, _attr: Attr, _target: Option<&str>) -> Result<DiskIno, Errno> {
        Err(EROFS)
    }

    fn link(&self, _dir: DiskIno, _name: &str, _ino: DiskIno) -> Result<(), Errno> {
        Err(EROFS)
    }

    fn unlink(&self, _dir: DiskIno, _name: &str, _ino: DiskIno, _is_dir: bool) -> Result<(), Errno> {
        Err(EROFS)
    }

    fn rename(&self, _od: DiskIno, _on: &str, _nd: DiskIno, _nn: &str, _ino: DiskIno, _rep: Option<DiskIno>) -> Result<(), Errno> {
        Err(EROFS)
    }

    fn set_attr(&self, _ino: DiskIno, _attr: Attr) -> Result<(), Errno> {
        Err(EROFS)
    }

    fn write_pages(&self, _ino: DiskIno, _size: u64, _pages: &[(u64, &[u8])]) -> Result<(), Errno> {
        Err(EROFS)
    }

    fn truncate(&self, _ino: DiskIno, _size: u64) -> Result<(), Errno> {
        Err(EROFS)
    }

    fn release(&self, _ino: DiskIno) {}

    fn sync(&self) -> Result<(), Errno> {
        Ok(())
    }

    fn stats(&self) -> FsStats {
        self.stats
    }
}
