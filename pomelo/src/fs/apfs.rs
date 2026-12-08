// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! APFS, read-only, on top of the `hfsplus-ro` crate (module `apfs`, which does all the parsing; docs/DMG.md).
//!
//! One volume of the container is mounted: `mount -t apfs -o vol=N /dev/xxx dir` selects it by position in the
//! container; without the option the first volume whose role is none, user or data is used.  The directory tree is built at
//! mount time like for NTFS and HFS+; file contents are read lazily.  Everything that would change the volume fails
//! with `EROFS`.
//!
//! Honest limits: encrypted (FileVault) volumes fail with `EACCES`; sealed system volumes, fusion drives, unknown
//! incompatible features and decmpfs types other than zlib/LZVN/LZFSE(bvx1,bvxn) fail the mount or the read with `EOPNOTSUPP`; only the
//! current state is shown (snapshots are ignored); extended attributes and resource forks are not exposed.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use hfsplus_ro::apfs::{Container, File, Kind as AKind, Stat, Volume};
use hfsplus_ro::ReadAt;

const PAGE: usize = 4096;
const APFS_MAGIC: u64 = 0x4253_584e; // "NXSB", what Linux-derived tools report for APFS
const MAX_ENTRIES: usize = 500_000;
const MAX_DEPTH: usize = 64;
const ROOT_ID: u64 = 2;

struct Dev(Arc<dyn BlockDevice>);

impl ReadAt for Dev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read(off, buf).map_err(|_| ())
    }
}

pub struct Apfs {
    vol: Volume<Dev>,
    stats: FsStats,
}

fn errno_of(e: hfsplus_ro::Error) -> Errno {
    Errno(e.errno())
}

struct ApfsFile {
    fs: Arc<Apfs>,
    stat: Stat,
    size: u64,
    file: crate::sync::Spinlock<Option<Arc<File>>>,
}

impl ApfsFile {
    fn opened(&self) -> Result<Arc<File>, Errno> {
        if let Some(f) = self.file.lock().as_ref() {
            return Ok(f.clone());
        }
        let f = Arc::new(self.fs.vol.open_file(&self.stat).map_err(errno_of)?);
        *self.file.lock() = Some(f.clone());
        Ok(f)
    }
}

impl PageSource for ApfsFile {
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

struct Unreadable(Errno);

impl PageSource for Unreadable {
    fn read_page(&self, _index: u64, _buf: &mut [u8]) -> Result<(), Errno> {
        Err(self.0)
    }
}

/// `data` is the mount option string; `vol=N` selects the volume.
pub fn mount(disk: Arc<dyn BlockDevice>, dev: u32, data: &str) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let len = disk.capacity_sectors() * 512;
    let container = Container::open(Dev(disk), len).map_err(|e| {
        println!("apfs: {}", e.why());
        errno_of(e)
    })?;
    let want: Option<usize> = data.split(',').find_map(|o| o.strip_prefix("vol=")).and_then(|v| v.parse().ok());
    let volumes = container.volumes();
    let idx = match want.or_else(|| container.default_volume()) {
        Some(i) => i,
        None => {
            println!("apfs: the container holds no volume");
            return Err(ENOENT);
        }
    };
    println!("apfs: container with {} volume(s): {}", volumes.len(), {
        let mut s = String::new();
        for v in &volumes {
            s += &alloc::format!("[{}] \"{}\" role {:#x}{}{} ", v.index, v.name, v.role, if v.encrypted { " ENCRYPTED" } else { "" }, if v.sealed { " sealed" } else { "" });
        }
        s
    });
    let bs = container.block_size() as u64;
    let vol = container.open_volume(idx).map_err(|e| {
        println!("apfs: volume {}: {}", idx, e.why());
        errno_of(e)
    })?;
    let st = vol.statfs();
    let stats = FsStats {
        magic: APFS_MAGIC,
        block_size: bs,
        blocks: st.total_blocks,
        blocks_free: st.total_blocks.saturating_sub(st.used_blocks),
        blocks_available: st.total_blocks.saturating_sub(st.used_blocks),
        files: st.files + st.dirs,
        files_free: 0,
        name_max: 255,
    };
    let this = Arc::new(Apfs { vol, stats });
    let backend: Arc<dyn FsBackend> = this.clone();
    let root = Inode::new_backed(ramfs::new_dir(), 0o755, 0, 0, 0, dev, DiskLink { fs: backend.clone(), ino: ROOT_ID })?;

    let mut created = 0usize;
    let mut skipped = 0usize;
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    visited.insert(ROOT_ID);
    let mut stack: Vec<(u64, Arc<Inode>, usize)> = alloc::vec![(ROOT_ID, root.clone(), 0)];
    while let Some((id, dir_inode, depth)) = stack.pop() {
        let mut entries = Vec::new();
        let listed = this.vol.read_dir(id, &mut |e| {
            entries.push(e.clone());
            entries.len() < MAX_ENTRIES
        });
        if let Err(e) = listed {
            println!("apfs: directory {} unreadable ({}), skipped", id, e.why());
            skipped += 1;
            continue;
        }
        for e in entries {
            if created >= MAX_ENTRIES {
                println!("apfs: too many entries, the rest is not listed");
                stack.clear();
                break;
            }
            let s = &e.stat;
            let link = DiskLink { fs: backend.clone(), ino: s.id };
            let mtime = s.mtime.max(0) as u64;
            let perm = s.mode & 0o1777; // no set-user-ID / set-group-ID from an untrusted medium
            let inode = match s.kind {
                AKind::Dir => {
                    let inode = Inode::new_backed(ramfs::new_dir(), perm, s.uid, s.gid, mtime, dev, link)?;
                    if depth < MAX_DEPTH && visited.insert(s.id) {
                        stack.push((s.id, inode.clone(), depth + 1));
                    } else {
                        skipped += 1;
                    }
                    inode
                }
                AKind::Symlink => match this.vol.readlink(s) {
                    Ok(t) => Inode::new_backed(Kind::Symlink(t), 0o777, s.uid, s.gid, mtime, dev, link)?,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                },
                AKind::Special => {
                    skipped += 1;
                    continue;
                }
                AKind::File => {
                    let kind = if s.compressed {
                        match this.vol.open_file(s) {
                            Ok(f) if f.size() > 0 => {
                                let size = f.size();
                                Kind::File(crate::sync::Spinlock::new(FileData::from_source(
                                    size,
                                    Arc::new(ApfsFile { fs: this.clone(), stat: s.clone(), size, file: crate::sync::Spinlock::new(Some(Arc::new(f))) }),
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
                            Arc::new(ApfsFile { fs: this.clone(), stat: s.clone(), size: s.size, file: crate::sync::Spinlock::new(None) }),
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
    println!(
        "apfs: volume {} \"{}\"{}, {} KiB blocks, {} entries{}, read-only",
        idx,
        this.vol.name(),
        if this.vol.is_case_insensitive() { " (case-insensitive)" } else { "" },
        bs / 1024,
        created,
        if skipped > 0 { alloc::format!(", {} skipped", skipped) } else { String::new() }
    );
    Ok((root, backend))
}

impl FsBackend for Apfs {
    fn fs_type(&self) -> &'static str {
        "apfs"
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
