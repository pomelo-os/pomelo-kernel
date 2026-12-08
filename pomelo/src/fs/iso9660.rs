// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ISO 9660 (CD/DVD images, install discs), read-only, on top of the `iso9660-ro` crate (which does all the parsing).
//!
//! Same shape as the other read-only drivers: the tree is built at mount time (the ramfs inodes are the directory
//! cache), file contents are read lazily through a page source, anything that would modify the volume fails with `EROFS`.
//!
//! Mapping notes
//! * Rock Ridge (modes, owners, times, symlinks, long names) is used when the volume has it, else Joliet (UCS-2 names),
//!   else plain ISO 9660 names in lower case with the `;1` version stripped.  Without Rock Ridge every object is
//!   `r-xr-xr-x` root:root, as on Linux.
//! * Inode numbers are the byte position of the directory record in the volume (stable for a given image); Rock Ridge
//!   hard links (same serial number, link count above 1, same data) share one inode.
//! * Multi-extent files and files above 4 GiB are read as one file.  Interleaved files are listed but fail to read
//!   with `EOPNOTSUPP`.  FIFOs, sockets and device nodes are not listed.
//! * A directory that is unreadable or reached twice (a loop) is skipped, counted in the mount message.
//! * Mounted from the start of the block device; an ISO inside a partition works through the partition device.

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use iso9660_ro::{Error as IError, Kind as IKind, Node, ReadAt, Volume, WalkLimits};

const PAGE: usize = 4096;
const ISOFS_MAGIC: u64 = 0x9660;
const MAX_ENTRIES: usize = 500_000;
const MAX_DEPTH: usize = 255;

struct Dev(Arc<dyn BlockDevice>);

impl ReadAt for Dev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read(off, buf).map_err(|_| ())
    }
}

pub struct Iso {
    vol: Volume<Dev>,
    stats: FsStats,
}

fn errno_of(e: IError) -> Errno {
    Errno(e.errno())
}

struct IsoFile {
    fs: Arc<Iso>,
    node: Node,
}

impl IsoFile {
    /// Fill `buf` with the file from byte `start`; everything past the end of the file is zero.
    fn fill(&self, start: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let avail = self.node.size.saturating_sub(start).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < avail {
            let n = self.fs.vol.read(&self.node, start + done as u64, &mut buf[done..avail]).map_err(errno_of)?;
            if n == 0 {
                return Err(EIO);
            }
            done += n;
        }
        buf[avail..].fill(0);
        Ok(())
    }
}

impl PageSource for IsoFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.fill(index.checked_mul(PAGE as u64).ok_or(EFBIG)?, buf)
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        // One device read for the whole run: the pages are separate buffers, so go through a temporary.
        let start = index.checked_mul(PAGE as u64).ok_or(EFBIG)?;
        if start >= self.node.size {
            return Ok(());
        }
        let want = (self.node.size - start).min((pages.len() * PAGE) as u64) as usize;
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(want).map_err(|_| ENOMEM)?;
        tmp.resize(want, 0);
        self.fill(start, &mut tmp)?;
        for (i, chunk) in tmp.chunks(PAGE).enumerate() {
            pages[i][..chunk.len()].copy_from_slice(chunk);
        }
        Ok(())
    }

    fn read_pages_direct(&self, index: u64, buf: &mut [u8]) -> Option<Result<(), Errno>> {
        if buf.is_empty() || buf.len() % PAGE != 0 {
            return None;
        }
        Some(index.checked_mul(PAGE as u64).ok_or(EFBIG).and_then(|start| self.fill(start, buf)))
    }
}

fn secs(t: i64) -> u64 {
    if t > 0 { t as u64 } else { 0 }
}

pub fn mount(disk: Arc<dyn BlockDevice>, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let len = disk.capacity_sectors() * 512;
    let vol = Volume::open(Dev(disk), 0, len).map_err(|e| {
        if e != IError::NotIso {
            println!("iso9660: {}", e.message());
        }
        errno_of(e)
    })?;
    let stats = FsStats { magic: ISOFS_MAGIC, block_size: vol.block_size(), blocks: vol.blocks(), blocks_free: 0, blocks_available: 0, files: 0, files_free: 0, name_max: 255 };
    let this = Arc::new(Iso { vol, stats });
    let backend: Arc<dyn FsBackend> = this.clone();
    let rn = this.vol.root();
    let root = Inode::new_backed(ramfs::new_dir(), rn.mode, rn.uid, rn.gid, secs(rn.mtime), dev, DiskLink { fs: backend.clone(), ino: rn.ino })?;
    root.set_times((secs(rn.atime), 0), (secs(rn.ctime), 0), (secs(rn.mtime), 0));

    // handle = index into `dirs` (only directories need one)
    let mut dirs: Vec<Arc<Inode>> = alloc::vec![root.clone()];
    let mut links: BTreeMap<(u64, u64, u64), Arc<Inode>> = BTreeMap::new();
    let mut skipped = 0usize;
    let lim = WalkLimits { max_entries: MAX_ENTRIES, max_depth: MAX_DEPTH, max_dir_bytes: len };
    let stats = this.vol.walk(0, &lim, &mut |parent, name, n| {
        let link = DiskLink { fs: backend.clone(), ino: n.ino };
        let (mtime, perm) = (secs(n.mtime), n.mode & 0o7777);
        // hard links: link count above 1 and the same serial number (or, without one, the very same non-empty extent)
        let shared = n.kind == IKind::File && n.nlink > 1 && (n.serial != 0 || n.size > 0);
        let lkey = (n.serial, n.key(), n.size);
        if shared {
            if let Some(i) = links.get(&lkey) {
                return match ramfs::attach(&dirs[parent as usize], name, i.clone()) {
                    Ok(()) => Ok(0),
                    Err(_) => {
                        skipped += 1;
                        Ok(0)
                    }
                };
            }
        }
        let mut handle = 0u64;
        let inode = match n.kind {
            IKind::Dir => {
                let i = Inode::new_backed(ramfs::new_dir(), perm, n.uid, n.gid, mtime, dev, link).map_err(|_| IError::NoMem)?;
                dirs.push(i.clone());
                handle = dirs.len() as u64 - 1;
                i
            }
            IKind::Symlink => {
                let t = n.target.clone().ok_or(IError::Corrupt("symlink without target"))?;
                Inode::new_backed(Kind::Symlink(t), 0o777, n.uid, n.gid, mtime, dev, link).map_err(|_| IError::NoMem)?
            }
            IKind::File => {
                let kind = if n.size > 0 {
                    Kind::File(crate::sync::Spinlock::new(FileData::from_source(n.size, Arc::new(IsoFile { fs: this.clone(), node: n.clone() }))))
                } else {
                    ramfs::new_file()
                };
                Inode::new_backed(kind, perm, n.uid, n.gid, mtime, dev, link).map_err(|_| IError::NoMem)?
            }
            IKind::Fifo | IKind::Socket | IKind::CharDev | IKind::BlockDev => {
                skipped += 1;
                return Ok(0);
            }
        };
        inode.set_times((secs(n.atime), 0), (secs(n.ctime), 0), (mtime, 0));
        if n.kind != IKind::Dir {
            inode.nlink.store(n.nlink.max(1), core::sync::atomic::Ordering::Relaxed);
        }
        if shared {
            links.insert(lkey, inode.clone());
        }
        if ramfs::attach(&dirs[parent as usize], name, inode).is_err() {
            skipped += 1;
        }
        Ok(handle)
    });
    let st = match stats {
        Ok(s) => s,
        Err(e) => {
            println!("iso9660: cannot read the directory tree: {}", e.message());
            return Err(errno_of(e));
        }
    };
    println!(
        "iso9660: \"{}\" ({}), {} KiB blocks x {}, {} entries in {} directories{}{}, read-only",
        this.vol.label(),
        match this.vol.flavor() {
            iso9660_ro::Flavor::RockRidge => "Rock Ridge",
            iso9660_ro::Flavor::Joliet => "Joliet",
            iso9660_ro::Flavor::Plain => "plain ISO 9660",
        },
        this.stats.block_size / 1024,
        this.stats.blocks,
        st.entries,
        st.dirs,
        if st.skipped + skipped > 0 { alloc::format!(", {} skipped", st.skipped + skipped) } else { alloc::string::String::new() },
        if st.loops + st.too_deep > 0 { alloc::format!(", {} directory loops/too deep ignored", st.loops + st.too_deep) } else { alloc::string::String::new() }
    );
    Ok((root, backend))
}

impl FsBackend for Iso {
    fn fs_type(&self) -> &'static str {
        "iso9660"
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
