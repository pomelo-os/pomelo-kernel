// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! HFS+ / HFSX, read-only, on top of the `hfsplus-ro` crate (which does all the parsing; docs/DMG.md).
//!
//! Like NTFS the directory tree is built at mount time (the ramfs inodes are the directory cache) and file contents
//! are read lazily through a page source.  Everything that would change the volume fails with `EROFS`.
//!
//! Mapping notes
//! * Owners and permission bits are those of the volume (the "ignore ownership" id 99 becomes root); set-user-ID and
//!   set-group-ID bits are dropped because the medium is not trusted.
//! * Hard links to files, symbolic links and decmpfs files (zlib 3/4, LZVN 7/8, LZFSE 11/12 incl. bvx2 blocks) work; other decmpfs types are listed
//!   but reading fails with `EOPNOTSUPP`; device nodes, FIFOs and sockets are not created.
//! * The journal is not replayed: a volume that was not cleanly unmounted is mounted anyway (it is only read) and
//!   the log says so.  Only the data fork of a file is visible.
//! * The whole tree is read at mount time and capped at `MAX_ENTRIES`.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use hfsplus_ro::hfs::{File, Kind as HKind, Stat, Volume};
use hfsplus_ro::ReadAt;

const PAGE: usize = 4096;
const HFSPLUS_MAGIC: u64 = 0x482b;
const MAX_ENTRIES: usize = 500_000;
const MAX_DEPTH: usize = 64;

struct Dev(Arc<dyn BlockDevice>);

impl ReadAt for Dev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read(off, buf).map_err(|_| ())
    }
}

pub struct HfsPlus {
    vol: Volume<Dev>,
    stats: FsStats,
}

fn errno_of(e: hfsplus_ro::Error) -> Errno {
    Errno(e.errno())
}

struct HfsFile {
    fs: Arc<HfsPlus>,
    stat: Stat,
    size: u64,
    file: crate::sync::Spinlock<Option<Arc<File>>>,
}

impl HfsFile {
    fn opened(&self) -> Result<Arc<File>, Errno> {
        if let Some(f) = self.file.lock().as_ref() {
            return Ok(f.clone());
        }
        let f = Arc::new(self.fs.vol.open_file(&self.stat).map_err(errno_of)?);
        *self.file.lock() = Some(f.clone());
        Ok(f)
    }
}

impl PageSource for HfsFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.read_pages(index, &mut [buf])
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        let start = index * PAGE as u64;
        if start >= self.size {
            return Ok(());
        }
        let want = (self.size - start).min((pages.len() * PAGE) as u64) as usize;
        let f = self.opened()?;
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(want).map_err(|_| ENOMEM)?;
        tmp.resize(want, 0);
        self.fs.vol.read_file(&f, start, &mut tmp).map_err(errno_of)?;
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

pub fn mount(disk: Arc<dyn BlockDevice>, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let len = disk.capacity_sectors() * 512;
    let vol = Volume::open(Dev(disk), len).map_err(|e| {
        println!("hfsplus: {}", e.why());
        errno_of(e)
    })?;
    let st = vol.statfs();
    let stats = FsStats {
        magic: HFSPLUS_MAGIC,
        block_size: st.block_size as u64,
        blocks: st.total_blocks as u64,
        blocks_free: st.free_blocks as u64,
        blocks_available: st.free_blocks as u64,
        files: (st.files + st.folders) as u64,
        files_free: 0,
        name_max: 255,
    };
    let this = Arc::new(HfsPlus { vol, stats });
    let backend: Arc<dyn FsBackend> = this.clone();
    let root_id = hfsplus_ro::hfs::ROOT_ID as u64;
    let root = Inode::new_backed(ramfs::new_dir(), 0o755, 0, 0, this.vol.created().max(0) as u64, dev, DiskLink { fs: backend.clone(), ino: root_id })?;

    let mut created = 0usize;
    let mut skipped = 0usize;
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    visited.insert(hfsplus_ro::hfs::ROOT_ID);
    let mut stack: Vec<(u32, Arc<Inode>, usize)> = alloc::vec![(hfsplus_ro::hfs::ROOT_ID, root.clone(), 0)];
    while let Some((id, dir_inode, depth)) = stack.pop() {
        let mut entries = Vec::new();
        let listed = this.vol.read_dir(id, &mut |e| {
            entries.push(e.clone());
            entries.len() < MAX_ENTRIES
        });
        if let Err(e) = listed {
            println!("hfsplus: directory {} unreadable ({}), skipped", id, e.why());
            skipped += 1;
            continue;
        }
        for e in entries {
            if created >= MAX_ENTRIES {
                println!("hfsplus: too many entries, the rest is not listed");
                stack.clear();
                break;
            }
            let s = &e.stat;
            let link = DiskLink { fs: backend.clone(), ino: s.id as u64 };
            let mtime = s.mtime.max(0) as u64;
            let perm = s.mode & 0o1777; // no set-user-ID / set-group-ID from an untrusted medium
            let inode = match s.kind {
                HKind::Dir => {
                    let inode = Inode::new_backed(ramfs::new_dir(), perm, s.uid, s.gid, mtime, dev, link)?;
                    if depth < MAX_DEPTH && visited.insert(s.id) {
                        stack.push((s.id, inode.clone(), depth + 1));
                    } else {
                        skipped += 1; // a directory reachable twice (corruption) or nested too deep
                    }
                    inode
                }
                HKind::Symlink => match this.vol.readlink(s) {
                    Ok(t) => Inode::new_backed(Kind::Symlink(t), 0o777, s.uid, s.gid, mtime, dev, link)?,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                },
                HKind::Special => {
                    skipped += 1;
                    continue;
                }
                HKind::File => {
                    let kind = if s.compressed {
                        match this.vol.open_file(s) {
                            Ok(f) if f.size() > 0 => {
                                let size = f.size();
                                Kind::File(crate::sync::Spinlock::new(FileData::from_source(
                                    size,
                                    Arc::new(HfsFile { fs: this.clone(), stat: s.clone(), size, file: crate::sync::Spinlock::new(Some(Arc::new(f))) }),
                                )))
                            }
                            Ok(_) => ramfs::new_file(),
                            Err(err) => {
                                let sz = this.vol.compressed_size(s).unwrap_or(0).min(1 << 44);
                                Kind::File(crate::sync::Spinlock::new(FileData::from_source(sz, Arc::new(Unreadable(errno_of(err))))))
                            }
                        }
                    } else if s.size > 0 {
                        Kind::File(crate::sync::Spinlock::new(FileData::from_source(
                            s.size,
                            Arc::new(HfsFile { fs: this.clone(), stat: s.clone(), size: s.size, file: crate::sync::Spinlock::new(None) }),
                        )))
                    } else {
                        ramfs::new_file()
                    };
                    Inode::new_backed(kind, perm, s.uid, s.gid, mtime, dev, link)?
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
    let extra = v.skipped() as usize;
    println!(
        "hfsplus: \"{}\" {}, {} KiB blocks, {} blocks ({} free), {} entries{}, read-only{}{}",
        v.label(),
        if v.is_hfsx() { if v.is_case_sensitive() { "HFSX (case-sensitive)" } else { "HFSX" } } else { "HFS+" },
        v.block_size() / 1024,
        this.stats.blocks,
        this.stats.blocks_free,
        created,
        if skipped + extra > 0 { alloc::format!(", {} skipped", skipped + extra) } else { String::new() },
        if v.is_journaled() { ", journaled (journal not replayed)" } else { "" },
        if v.is_clean() { "" } else { " (volume not cleanly unmounted: metadata may be stale)" }
    );
    Ok((root, backend))
}

impl FsBackend for HfsPlus {
    fn fs_type(&self) -> &'static str {
        "hfsplus"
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
