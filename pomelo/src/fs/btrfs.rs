// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Btrfs, read-only, on top of the `btrfs-ro` crate (which does all the parsing).
//!
//! Same shape as the NTFS driver: the tree is built at mount time (the ramfs
//! inodes are the directory cache), contents are read lazily through a page
//! source, and anything that would modify the volume fails with `EROFS`.
//!
//! Mapping notes
//! * Btrfs stores real modes and owners; they are used as they are.
//! * Subvolumes and snapshots appear as ordinary directories.  Inode numbers
//!   are `subvolume id << 40 | object id`, unique across subvolumes.
//! * FIFOs, sockets and device nodes are not listed (the in-memory tree has
//!   no representation for them on disk file systems).
//! * LZO- and ZSTD-compressed files are listed but fail to read with
//!   `EOPNOTSUPP`; zlib and uncompressed data work.
//! * The log tree is not replayed: after a crash the view may miss the last
//!   fsync'ed changes (reported at mount).  Data checksums are not verified.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use btrfs_ro::{Kind as BKind, ReadAt, Volume};

const PAGE: usize = 4096;
const BTRFS_MAGIC: u64 = 0x9123_683e;
const MAX_ENTRIES: usize = 500_000;
const MAX_DEPTH: usize = 64;

struct Dev(Arc<dyn BlockDevice>);

impl ReadAt for Dev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read(off, buf).map_err(|_| ())
    }
}

pub struct Btrfs {
    vol: Volume<Dev>,
    stats: FsStats,
}

fn errno_of(e: btrfs_ro::Error) -> Errno {
    Errno(e.errno())
}

struct BtrfsFile {
    fs: Arc<Btrfs>,
    record: u64,
    size: u64,
}

impl PageSource for BtrfsFile {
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
        self.fs.vol.read_file(self.record, start, &mut tmp).map_err(errno_of)?;
        for (i, chunk) in tmp.chunks(PAGE).enumerate() {
            pages[i][..chunk.len()].copy_from_slice(chunk);
        }
        Ok(())
    }
}

fn secs(t: (i64, u32)) -> u64 {
    if t.0 > 0 { t.0 as u64 } else { 0 }
}

pub fn mount(disk: Arc<dyn BlockDevice>, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let len = disk.capacity_sectors() * 512;
    let vol = Volume::open(Dev(disk), len).map_err(errno_of)?;
    let st = vol.statfs().ok();
    let stats = FsStats {
        magic: BTRFS_MAGIC,
        block_size: vol.cluster_size(),
        blocks: st.map_or(0, |s| s.total_clusters),
        blocks_free: st.map_or(0, |s| s.free_clusters),
        blocks_available: st.map_or(0, |s| s.free_clusters),
        files: 0,
        files_free: 0,
        name_max: 255,
    };
    let this = Arc::new(Btrfs { vol, stats });
    let backend: Arc<dyn FsBackend> = this.clone();
    let root_record = this.vol.root();
    let root_mtime = this.vol.stat(root_record).map_or(0, |s| secs(s.mtime));
    let root = Inode::new_backed(ramfs::new_dir(), 0o755, 0, 0, root_mtime, dev, DiskLink { fs: backend.clone(), ino: root_record })?;

    let mut created = 0usize;
    let mut skipped = 0usize;
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    visited.insert(root_record);
    let mut stack: Vec<(u64, Arc<Inode>, usize)> = alloc::vec![(root_record, root.clone(), 0)];
    while let Some((record, dir_inode, depth)) = stack.pop() {
        let mut entries = Vec::new();
        let listed = this.vol.read_dir(record, &mut |e| {
            entries.push(e.clone());
            entries.len() < MAX_ENTRIES
        });
        if let Err(e) = listed {
            println!("btrfs: directory {:#x} unreadable ({:?}), skipped", record, e);
            skipped += 1;
            continue;
        }
        for e in entries {
            if created >= MAX_ENTRIES {
                println!("btrfs: too many entries, the rest is not listed");
                stack.clear();
                break;
            }
            let Ok(s) = this.vol.stat(e.record) else {
                skipped += 1;
                continue;
            };
            let link = DiskLink { fs: backend.clone(), ino: e.record };
            let (mtime, perm) = (secs(s.mtime), s.mode & 0o7777);
            let inode = match s.kind {
                BKind::Dir => {
                    let inode = Inode::new_backed(ramfs::new_dir(), perm, s.uid, s.gid, mtime, dev, link)?;
                    if depth < MAX_DEPTH && visited.insert(e.record) {
                        stack.push((e.record, inode.clone(), depth + 1));
                    } else {
                        skipped += 1;
                    }
                    inode
                }
                BKind::Symlink => match this.vol.readlink(e.record) {
                    Ok(t) => Inode::new_backed(Kind::Symlink(t), 0o777, s.uid, s.gid, mtime, dev, link)?,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                },
                BKind::File => {
                    let kind = if s.size > 0 {
                        Kind::File(crate::sync::Spinlock::new(FileData::from_source(s.size, Arc::new(BtrfsFile { fs: this.clone(), record: e.record, size: s.size }))))
                    } else {
                        ramfs::new_file()
                    };
                    Inode::new_backed(kind, perm, s.uid, s.gid, mtime, dev, link)?
                }
                BKind::Fifo | BKind::Socket | BKind::CharDev | BKind::BlockDev => {
                    skipped += 1;
                    continue;
                }
            };
            inode.nlink.store(s.nlink.max(1), core::sync::atomic::Ordering::Relaxed);
            match ramfs::attach(&dir_inode, &e.name, inode) {
                Ok(()) => created += 1,
                Err(_) => skipped += 1,
            }
        }
    }
    let v = &this.vol;
    println!(
        "btrfs: \"{}\" generation {}, {} KiB sectors, {} blocks ({} free), {} entries{}, read-only{}",
        v.label(),
        v.generation(),
        v.cluster_size() / 1024,
        this.stats.blocks,
        this.stats.blocks_free,
        created,
        if skipped > 0 { alloc::format!(", {} skipped", skipped) } else { String::new() },
        if v.has_log_tree() { " (unreplayed log tree: the view may miss the last fsync'ed changes)" } else { "" }
    );
    Ok((root, backend))
}

impl FsBackend for Btrfs {
    fn fs_type(&self) -> &'static str {
        "btrfs"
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
