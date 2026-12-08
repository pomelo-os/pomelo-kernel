// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SquashFS 4.0, read-only, on top of the `squashfs-ro` crate (which does all the parsing and decompression).
//!
//! Same shape as the other read-only disk drivers: the directory tree is built at mount time (the ramfs inodes are
//! the directory cache), file contents are read lazily through a page source (the page cache holds the decompressed
//! pages; the crate keeps a few decoded blocks), and everything that would change the volume fails with `EROFS`.
//!
//! The image can sit on a block device (`mount -t squashfs /dev/vdb /mnt`, `root=` + `rootfstype=squashfs`) or in a
//! regular file on any other mounted file system (`mount -t squashfs /path/image.sqsh /mnt`, also with `-o loop`):
//! the file is read through its own page cache, read-only; the file system holding it cannot be unmounted while the
//! image is mounted (`EBUSY`).  There are no loop devices (`/dev/loopN`, `losetup`).
//!
//! Mapping notes
//! * Modes, owners and mtimes are the image's own; hard links (inodes with a link count above one) share one inode.
//! * Block / char devices, FIFOs and sockets are parsed by the crate but have no representation in the in-memory
//!   tree of disk file systems: they are not listed (counted in the mount line).  Names that are not UTF-8 are not
//!   listed either.
//! * Extended attributes are not exposed (the image's xattr table is ignored); the NFS export table is ignored.
//! * Compressors: gzip, zstd, lz4, xz (no BCJ filters).  lzo and lzma fail the mount with `EOPNOTSUPP` and a log line.
//! * The whole tree is read at mount time: memory use grows with the number of entries (capped at `MAX_ENTRIES`).

use super::backend::{Attr, DiskIno, DiskLink, FsBackend, FsStats, NodeType};
use super::ramfs::{self, FileData, Inode, Kind, PageSource};
use crate::drivers::block::BlockDevice;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use squashfs_ro::{Error as SqError, Kind as SKind, ReadAt, Squashfs};

const PAGE: usize = 4096;
const SQUASHFS_MAGIC: u64 = 0x7371_7368;
const MAX_ENTRIES: usize = 500_000;
const MAX_DEPTH: usize = 255;

enum Source {
    Block(Arc<dyn BlockDevice>),
    File(Arc<Inode>),
}

struct Dev(Source);

impl ReadAt for Dev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        match &self.0 {
            Source::Block(d) => d.read(off, buf).map_err(|_| ()),
            Source::File(inode) => {
                let Kind::File(data) = &inode.kind else { return Err(()) };
                let mut done = 0;
                while done < buf.len() {
                    let n = data.lock().read_at(&mut buf[done..], off + done as u64).map_err(|_| ())?;
                    if n == 0 {
                        return Err(()); // the file is shorter than the image claims
                    }
                    done += n;
                }
                Ok(())
            }
        }
    }
}

pub struct Squash {
    vol: Spinlock<Squashfs<Dev>>,
    stats: FsStats,
    /// device number of this mount
    dev: u32,
}

/// (mount device, device of the file system holding its image file) of every image-file mount.
static BACKING: Spinlock<Vec<(u32, u32)>> = Spinlock::new(Vec::new());

/// Does a mounted squashfs image live in a file on file system `dev`?  Then `dev` cannot be unmounted.
pub fn backing_busy(dev: u32) -> bool {
    BACKING.lock().iter().any(|&(_, host)| host == dev)
}

fn errno_of(e: SqError) -> Errno {
    Errno(e.errno())
}

struct SqFile {
    fs: Arc<Squash>,
    iref: u64,
}

impl PageSource for SqFile {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.read_pages(index, &mut [buf])
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        let start = index * PAGE as u64;
        let mut vol = self.fs.vol.lock();
        let inode = vol.inode(self.iref).map_err(errno_of)?;
        for (i, page) in pages.iter_mut().enumerate() {
            let off = start + (i * PAGE) as u64;
            if off >= inode.size {
                break;
            }
            let want = (inode.size - off).min(PAGE as u64) as usize;
            let n = vol.read_file(&inode, off, &mut page[..want]).map_err(errno_of)?;
            if n != want {
                return Err(EIO);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Tally {
    created: usize,
    skipped: usize,
    special: usize,
}

/// Build the in-memory tree of `this` below `root`.  `merge`: `root` already has content (the boot root), existing
/// directories are descended into and existing non-directories win.
fn build(this: &Arc<Squash>, root: &Arc<Inode>, dev: u32, merge: bool) -> Result<Tally, Errno> {
    let backend: Arc<dyn FsBackend> = this.clone();
    let root_ref = this.vol.lock().root();
    let mut t = Tally::default();
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    visited.insert(root_ref);
    let mut links: BTreeMap<u32, Arc<Inode>> = BTreeMap::new();
    let mut stack: Vec<(u64, Arc<Inode>, usize)> = alloc::vec![(root_ref, root.clone(), 0)];
    while let Some((dref, dir_node, depth)) = stack.pop() {
        let mut vol = this.vol.lock();
        let dir = match vol.inode(dref) {
            Ok(d) => d,
            Err(e) => {
                println!("squashfs: directory {:#x} unreadable ({:?}), skipped", dref, e);
                t.skipped += 1;
                continue;
            }
        };
        let mut entries: Vec<(String, u64, u32)> = Vec::new();
        let mut bad_names = 0usize;
        let listed = vol.read_dir(&dir, &mut |e| {
            match core::str::from_utf8(e.name) {
                Ok(n) if !n.contains('\0') && n != "." && n != ".." => entries.push((String::from(n), e.iref, e.ino)),
                _ => bad_names += 1,
            }
            entries.len() < MAX_ENTRIES
        });
        t.skipped += bad_names;
        if let Err(e) = listed {
            // what was read before the damage is still listed
            println!("squashfs: directory {:#x} damaged ({:?}), listing is incomplete", dref, e);
            t.skipped += 1;
        }
        for (name, iref, ino) in entries {
            if t.created >= MAX_ENTRIES {
                println!("squashfs: too many entries, the rest is not listed");
                stack.clear();
                break;
            }
            let s = match vol.inode(iref) {
                Ok(s) => s,
                Err(_) => {
                    t.skipped += 1;
                    continue;
                }
            };
            let existing = if merge { ramfs::child(&dir_node, &name) } else { None };
            let link = DiskLink { fs: backend.clone(), ino: ino as u64 };
            let (mtime, perm) = (s.mtime as u64, s.mode & 0o7777);
            let inode = match s.kind {
                SKind::Dir => {
                    if let Some(ex) = existing {
                        if ex.is_dir() && depth < MAX_DEPTH && visited.insert(iref) {
                            stack.push((iref, ex, depth + 1));
                        } else {
                            t.skipped += 1;
                        }
                        continue;
                    }
                    let inode = Inode::new_backed(ramfs::new_dir(), perm, s.uid, s.gid, mtime, dev, link)?;
                    if depth < MAX_DEPTH && visited.insert(iref) {
                        stack.push((iref, inode.clone(), depth + 1));
                    } else {
                        t.skipped += 1; // too deep, or a directory that is its own ancestor
                    }
                    inode
                }
                _ if existing.is_some() => {
                    t.skipped += 1;
                    continue;
                }
                SKind::Symlink => {
                    let target = vol.read_link(&s).ok().and_then(|b| String::from_utf8(b).ok());
                    match target {
                        Some(tg) => Inode::new_backed(Kind::Symlink(tg), 0o777, s.uid, s.gid, mtime, dev, link)?,
                        None => {
                            t.skipped += 1;
                            continue;
                        }
                    }
                }
                SKind::File => {
                    if s.nlink > 1 {
                        if let Some(prev) = links.get(&ino) {
                            match ramfs::attach(&dir_node, &name, prev.clone()) {
                                Ok(()) => t.created += 1,
                                Err(_) => t.skipped += 1,
                            }
                            continue;
                        }
                    }
                    let kind = if s.size > 0 {
                        Kind::File(Spinlock::new(FileData::from_source(s.size, Arc::new(SqFile { fs: this.clone(), iref }))))
                    } else {
                        ramfs::new_file()
                    };
                    let inode = Inode::new_backed(kind, perm, s.uid, s.gid, mtime, dev, link)?;
                    if s.nlink > 1 {
                        links.insert(ino, inode.clone());
                    }
                    inode
                }
                SKind::Fifo | SKind::Socket | SKind::CharDev | SKind::BlockDev => {
                    t.special += 1;
                    continue;
                }
            };
            inode.nlink.store(s.nlink.max(1), core::sync::atomic::Ordering::Relaxed);
            match ramfs::attach(&dir_node, &name, inode) {
                Ok(()) => t.created += 1,
                Err(_) => t.skipped += 1,
            }
        }
    }
    Ok(t)
}

fn open(src: Source, len: u64, dev: u32) -> Result<Arc<Squash>, Errno> {
    let vol = match Squashfs::open(Dev(src), len) {
        Ok(v) => v,
        Err(SqError::Compression(id)) => {
            println!(
                "squashfs: compressor {} ({}) is not supported (gzip, zstd, lz4 and xz are); not mounted",
                id,
                squashfs_ro::compressor_name(id)
            );
            return Err(EOPNOTSUPP);
        }
        Err(SqError::Unsupported) => {
            println!("squashfs: this squashfs version / feature is not supported; not mounted");
            return Err(EOPNOTSUPP);
        }
        Err(e) => {
            println!("squashfs: not a usable squashfs image ({:?})", e);
            return Err(errno_of(e));
        }
    };
    let bs = vol.block_size() as u64;
    let stats = FsStats {
        magic: SQUASHFS_MAGIC,
        block_size: bs,
        blocks: vol.bytes_used().div_ceil(bs),
        blocks_free: 0,
        blocks_available: 0,
        files: vol.inode_count() as u64,
        files_free: 0,
        name_max: 256,
    };
    Ok(Arc::new(Squash { vol: Spinlock::new(vol), stats, dev }))
}

fn describe(this: &Squash, t: &Tally, what: &str) {
    let v = this.vol.lock();
    println!(
        "squashfs: {} {}, {} KiB blocks, {} inodes, {} KiB, {} entries{}{}{}, read-only",
        what,
        squashfs_ro::compressor_name(v.compressor()),
        v.block_size() / 1024,
        v.inode_count(),
        v.bytes_used() / 1024,
        t.created,
        if t.skipped > 0 { alloc::format!(", {} skipped", t.skipped) } else { String::new() },
        if t.special > 0 { alloc::format!(", {} device/fifo/socket nodes not listed", t.special) } else { String::new() },
        if v.has_xattr_table() { ", xattrs not exposed" } else { "" }
    );
}

fn mount_source(src: Source, len: u64, dev: u32, what: &str) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let this = open(src, len, dev)?;
    let backend: Arc<dyn FsBackend> = this.clone();
    let rinode = {
        let mut v = this.vol.lock();
        let r = v.root();
        v.inode(r).map_err(errno_of)?
    };
    let root = Inode::new_backed(
        ramfs::new_dir(),
        rinode.mode & 0o7777,
        rinode.uid,
        rinode.gid,
        rinode.mtime as u64,
        dev,
        DiskLink { fs: backend.clone(), ino: rinode.ino as u64 },
    )?;
    let t = build(&this, &root, dev, false)?;
    describe(&this, &t, what);
    Ok((root, backend))
}

/// Mount the image on block device `disk`.
pub fn mount(disk: Arc<dyn BlockDevice>, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let len = disk.capacity_sectors() * 512;
    mount_source(Source::Block(disk), len, dev, "image,")
}

/// Mount the image stored in the regular file `file` (a read-only "loop" mount).
pub fn mount_file(file: Arc<Inode>, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    let len = file.size();
    let host = file.dev;
    let r = mount_source(Source::File(file), len, dev, "image file,")?;
    BACKING.lock().push((dev, host));
    Ok(r)
}

/// Merge the image on `disk` into the root directory (`root=` / `rootfstype=squashfs`): the image supplies `/usr`,
/// `/lib`, ... next to the initramfs.  Returns (entries, KiB of image).
pub fn mount_root(disk: &Arc<dyn BlockDevice>) -> Result<(usize, u64), Errno> {
    let root = ramfs::root();
    let this = open(Source::Block(disk.clone()), disk.capacity_sectors() * 512, root.dev)?;
    let t = build(&this, &root, root.dev, true)?;
    describe(&this, &t, "root image,");
    let kib = this.vol.lock().bytes_used() / 1024;
    Ok((t.created, kib))
}

impl FsBackend for Squash {
    fn fs_type(&self) -> &'static str {
        "squashfs"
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

    fn unmount(&self) {
        let mut b = BACKING.lock();
        b.retain(|&(m, _)| m != self.dev);
        if b.is_empty() {
            *b = Vec::new(); // give the allocation back too (the shutdown leak check)
        }
    }
}
