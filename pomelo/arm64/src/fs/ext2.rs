// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Read-only ext2 (and the read side of ext4: extents, 64-bit descriptors, flex_bg; no journal replay, no
//! inline data, no encryption).  Written for the aarch64 port; the x86_64 kernel's src/fs/ext2.rs is tied to its
//! page cache and block layer (see docs/arm64.md).  File data comes through the inode page cache of `fs::Inode`
//! (`PageSource`), so reading, `mmap` and readahead share one cache; metadata blocks have a small cache of their
//! own.  Directories are read when first walked.

use super::*;
use crate::drivers::{self, BlockDev};

const MAGIC: u16 = 0xef53;
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_RECOVER: u32 = 0x4;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_FLEX_BG: u32 = 0x200;
const EXTENTS_FL: u32 = 0x80000;

pub struct Ext2 {
    dev: Arc<dyn BlockDev>,
    devno: u32,
    bs: u64,
    inodes_per_group: u32,
    inode_size: u64,
    desc_size: u64,
    first_data_block: u64,
    groups: u32,
    incompat: u32,
    meta: Spinlock<BTreeMap<u64, Arc<Vec<u8>>>>,
    reads: AtomicU64,
    // ---- write support (only when mounted rw)
    rw: bool,
    idx: usize,
    bpg: u64,
    nblocks: u64,
    first_ino: u32,
    /// Serialises allocation and metadata updates.
    wl: Spinlock<()>,
    /// In-memory copy of the superblock (1024 bytes).
    sb: Spinlock<Vec<u8>>,
    /// The on-disk state field says "valid" (clean) right now.
    clean: AtomicBool,
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

#[derive(Clone)]
struct RawInode {
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
    links: u32,
    flags: u32,
    block: [u8; 60],
    iblocks: u64,
    file_acl: u32,
}

impl Ext2 {
    fn read_block(&self, n: u64) -> Result<Arc<Vec<u8>>, Errno> {
        if let Some(b) = self.meta.lock().get(&n) {
            return Ok(b.clone());
        }
        let mut v = alloc::vec![0u8; self.bs as usize];
        drivers::read_bytes(&self.dev, n.checked_mul(self.bs).ok_or(EIO)?, &mut v)?;
        self.reads.fetch_add(1, Ordering::Relaxed);
        let a = Arc::new(v);
        let mut m = self.meta.lock();
        if m.len() > 8192 {
            m.clear();
        }
        m.insert(n, a.clone());
        Ok(a)
    }

    fn inode(&self, ino: u32) -> Result<RawInode, Errno> {
        if ino == 0 {
            return Err(EINVAL);
        }
        let group = (ino - 1) / self.inodes_per_group;
        let idx = ((ino - 1) % self.inodes_per_group) as u64;
        if group >= self.groups {
            return Err(EINVAL);
        }
        let gd_pos = (self.first_data_block + 1) * self.bs + group as u64 * self.desc_size;
        let gdb = self.read_block(gd_pos / self.bs)?;
        let o = (gd_pos % self.bs) as usize;
        let mut table = le32(&gdb, o + 8) as u64;
        if self.incompat & INCOMPAT_64BIT != 0 && self.desc_size >= 64 {
            table |= (le32(&gdb, o + 0x28) as u64) << 32;
        }
        let pos = table.checked_mul(self.bs).and_then(|t| t.checked_add(idx * self.inode_size)).ok_or(EIO)?;
        let b = self.read_block(pos / self.bs)?;
        let o = (pos % self.bs) as usize;
        let i = &b[o..o + self.inode_size as usize];
        let mode = le16(i, 0) as u32;
        let mut size = le32(i, 4) as u64;
        if mode & S_IFMT == S_IFREG {
            size |= (le32(i, 108) as u64) << 32;
        }
        let mut block = [0u8; 60];
        block.copy_from_slice(&i[40..100]);
        Ok(RawInode { mode, uid: le16(i, 2) as u32 | (le16(i, 120) as u32) << 16, gid: le16(i, 24) as u32 | (le16(i, 122) as u32) << 16, size, mtime: le32(i, 16) as u64, links: le16(i, 26) as u32, flags: le32(i, 32), block, iblocks: le32(i, 28) as u64, file_acl: le32(i, 104) })
    }

    /// Disk block of file block `lb` (0 = hole).
    fn map(&self, ri: &RawInode, lb: u64) -> Result<u64, Errno> {
        if ri.flags & EXTENTS_FL != 0 {
            return self.extent_map(&ri.block, lb, 0);
        }
        let n = self.bs / 4;
        let ptr = |k: usize| le32(&ri.block, k * 4) as u64;
        if lb < 12 {
            return Ok(ptr(lb as usize));
        }
        let ind = |blk: u64, i: u64| -> Result<u64, Errno> {
            if blk == 0 {
                return Ok(0);
            }
            let b = self.read_block(blk)?;
            // the index is out of the block when the file offset is beyond what the pointer tree can map
            if i as usize * 4 + 4 > b.len() {
                return Err(EIO);
            }
            Ok(le32(&b, i as usize * 4) as u64)
        };
        let lb = lb - 12;
        if lb < n {
            return ind(ptr(12), lb);
        }
        let lb = lb - n;
        if lb < n * n {
            let l1 = ind(ptr(13), lb / n)?;
            return ind(l1, lb % n);
        }
        let lb = lb - n * n;
        let l1 = ind(ptr(14), lb / (n * n))?;
        let l2 = ind(l1, lb / n % n)?;
        ind(l2, lb % n)
    }

    fn extent_map(&self, node: &[u8], lb: u64, depth_guard: u32) -> Result<u64, Errno> {
        if depth_guard > 6 || le16(node, 0) != 0xf30a {
            return Err(EIO);
        }
        let (entries, depth) = (le16(node, 2) as usize, le16(node, 6));
        if entries > (node.len() - 12) / 12 {
            return Err(EIO); // more entries than the node can hold
        }
        let ent = |i: usize| &node[12 + i * 12..24 + i * 12];
        if depth == 0 {
            for i in 0..entries {
                let e = ent(i);
                let (first, mut len) = (le32(e, 0) as u64, le16(e, 4) as u64);
                if len > 32768 {
                    len -= 32768;
                }
                if lb >= first && lb < first + len {
                    let start = le32(e, 8) as u64 | (le16(e, 6) as u64) << 32;
                    return Ok(start + (lb - first));
                }
            }
            Ok(0)
        } else {
            let mut pick = None;
            for i in 0..entries {
                if le32(ent(i), 0) as u64 <= lb {
                    pick = Some(i);
                }
            }
            let Some(i) = pick else { return Ok(0) };
            let e = ent(i);
            let leaf = le32(e, 4) as u64 | (le16(e, 8) as u64) << 32;
            let b = self.read_block(leaf)?;
            self.extent_map(&b, lb, depth_guard + 1)
        }
    }

    fn read_all(&self, ri: &RawInode) -> Result<Vec<u8>, Errno> {
        if ri.size > 8 << 20 {
            return Err(EIO); // a directory or link of this size is a corrupt inode, not something to allocate
        }
        let mut out = alloc::vec![0u8; ri.size as usize];
        let mut off = 0usize;
        while off < out.len() {
            let lb = off as u64 / self.bs;
            let pb = self.map(ri, lb)?;
            let n = (self.bs as usize).min(out.len() - off);
            if pb != 0 {
                let b = self.read_block(pb)?;
                out[off..off + n].copy_from_slice(&b[..n]);
            }
            off += n;
        }
        Ok(out)
    }
}

pub struct DiskNode {
    fs: Arc<Ext2>,
    ino: u32,
    ri: Spinlock<RawInode>,
}

struct FileSrc {
    node: Arc<DiskNode>,
}

impl PageSource for FileSrc {
    fn read_pages(&self, first: u64, pas: &[u64]) -> Result<(), Errno> {
        let fs = &self.node.fs;
        let ri = self.node.ri.lock().clone();
        let per_page = (4096 / fs.bs).max(1);
        let sec_per_blk = fs.bs / 512;
        // Gather (sector, pa, len) per block, merge runs that are contiguous on disk, one request per run.
        let mut run_start = 0u64;
        let mut run_next = 0u64;
        let mut segs: Vec<(u64, usize)> = Vec::new();
        let mut flush = |start: u64, segs: &mut Vec<(u64, usize)>| -> Result<(), Errno> {
            if !segs.is_empty() {
                fs.dev.read(start, segs)?;
                segs.clear();
            }
            Ok(())
        };
        for (k, &pa) in pas.iter().enumerate() {
            let page = first + k as u64;
            for j in 0..per_page {
                let lb = page * per_page + j;
                if lb * fs.bs >= ri.size {
                    break;
                }
                let pb = fs.map(&ri, lb)?;
                if pb == 0 {
                    continue; // hole: the frame is already zero
                }
                let sector = pb * sec_per_blk;
                if !segs.is_empty() && sector != run_next {
                    flush(run_start, &mut segs)?;
                }
                if segs.is_empty() {
                    run_start = sector;
                }
                segs.push((pa + j * fs.bs, fs.bs as usize));
                run_next = sector + sec_per_blk;
            }
        }
        flush(run_start, &mut segs)?;
        // Bytes past the end of the file read as zero.
        let end_page = ri.size / 4096;
        if ri.size % 4096 != 0 && end_page >= first && end_page < first + pas.len() as u64 {
            let pa = pas[(end_page - first) as usize];
            let keep = (ri.size % 4096) as usize;
            unsafe { core::ptr::write_bytes((crate::mm::paging::phys_to_virt(pa) as *mut u8).add(keep), 0, 4096 - keep) };
        }
        Ok(())
    }
}

struct Loader {
    fs: Arc<Ext2>,
    ri: RawInode,
}

impl DirLoader for Loader {
    fn load(&self) -> Result<Vec<(String, Arc<Inode>)>, Errno> {
        // Memory budget: the raw directory is read into the heap whole, and every entry becomes an inode.  A hostile image with
        // millions of tiny entries gets EIO instead of exhausting the kernel heap.
        let mut budget = DirBudget::new();
        budget.charge(self.ri.size)?;
        let data = self.fs.read_all(&self.ri)?;
        let mut out = Vec::new();
        let mut p = 0usize;
        while p + 8 <= data.len() {
            let (ino, rec, nl) = (le32(&data, p), le16(&data, p + 4) as usize, data[p + 6] as usize);
            if rec < 8 || p + rec > data.len() {
                break;
            }
            if ino != 0 && nl > 0 && 8 + nl <= rec {
                let name = String::from_utf8_lossy(&data[p + 8..p + 8 + nl]).into_owned();
                if name != "." && name != ".." {
                    budget.entry(name.len())?;
                    if let Some(i) = make_inode(&self.fs, ino)? {
                        out.push((name, i));
                    }
                }
            }
            p += rec;
        }
        Ok(out)
    }
}

fn make_inode(fs: &Arc<Ext2>, ino: u32) -> Result<Option<Arc<Inode>>, Errno> {
    let ri = fs.inode(ino)?;
    let perm = ri.mode & 0o7777;
    let node = Arc::new(DiskNode { fs: fs.clone(), ino, ri: Spinlock::new(ri.clone()) });
    let extents = ri.flags & EXTENTS_FL != 0;
    let i = match ri.mode & S_IFMT {
        S_IFDIR => Inode::new_lazy_dir(perm, fs.devno, Arc::new(Loader { fs: fs.clone(), ri: ri.clone() })),
        S_IFREG => Inode::new_disk_file(perm, fs.devno, ri.size, Arc::new(FileSrc { node: node.clone() }), fs.rw && !extents),
        S_IFLNK => {
            let target = if ri.size < 60 && ri.flags & EXTENTS_FL == 0 {
                ri.block[..ri.size as usize].to_vec()
            } else {
                fs.read_all(&ri)?
            };
            Inode::new_symlink(&String::from_utf8_lossy(&target))
        }
        _ => return Ok(None),
    };
    i.uid.store(ri.uid, Ordering::Relaxed);
    i.gid.store(ri.gid, Ordering::Relaxed);
    i.mtime.store(ri.mtime, Ordering::Relaxed);
    i.nlink.store(ri.links.max(1), Ordering::Relaxed);
    if fs.rw {
        i.set_wb(node);
    }
    Ok(Some(i))
}

static RWFS: Spinlock<Vec<Arc<Ext2>>> = Spinlock::new(Vec::new());
/// (disk index, writable) of every ext2 mount.
static MOUNTED: Spinlock<Vec<(usize, bool)>> = Spinlock::new(Vec::new());

/// A file system of device number `devno` was unmounted (umount2): mark it clean and release the disk.
pub fn on_umount(devno: u32) {
    if devno < 0x800 {
        return;
    }
    let idx = (devno - 0x800) as usize;
    sync_all();
    RWFS.lock().retain(|f| f.idx != idx);
    let mut m = MOUNTED.lock();
    if let Some(p) = m.iter().position(|&(i, _)| i == idx) {
        m.remove(p);
    }
}

/// Mark every writable file system clean (sync, umount, power off).
pub fn sync_all() {
    let l = RWFS.lock().clone();
    for fs in l {
        let _w = fs.wl.lock();
        fs.set_state(true);
    }
}

pub fn mount_label(label: &str, rw: bool) -> Result<(Arc<Inode>, bool), Errno> {
    for (idx, (_, d)) in drivers::disks().iter().enumerate() {
        let mut sb = alloc::vec![0u8; 1024];
        if drivers::read_bytes(d, 1024, &mut sb).is_err() || le16(&sb, 56) != MAGIC {
            continue;
        }
        let name = &sb[120..136];
        let n = name.iter().position(|&c| c == 0).unwrap_or(16);
        if &name[..n] == label.as_bytes() {
            return mount_disk(idx, rw);
        }
    }
    Err(ENOENT)
}

pub fn mount_device(dev: &Resolved, rw: bool) -> Result<(Arc<Inode>, bool), Errno> {
    let Kind::Char(dev::CharDev::Blk(idx)) = dev.inode.kind else { return Err(ENOTBLK) };
    mount_disk(idx as usize, rw)
}

fn mount_disk(idx: usize, want_rw: bool) -> Result<(Arc<Inode>, bool), Errno> {
    let disk = drivers::disk(idx).ok_or(ENODEV)?;
    let mut sb = alloc::vec![0u8; 1024];
    drivers::read_bytes(&disk, 1024, &mut sb)?;
    if le16(&sb, 56) != MAGIC {
        return Err(EINVAL);
    }
    let incompat = le32(&sb, 96);
    let supported = INCOMPAT_FILETYPE | INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG;
    if incompat & INCOMPAT_RECOVER != 0 || incompat & !supported != 0 {
        crate::println!("ext2: unsupported incompatible features {:#x}", incompat);
        return Err(EINVAL);
    }
    if le32(&sb, 24) > 6 {
        return Err(EINVAL); // block size above 64 KiB (also keeps the shift in range)
    }
    let bs = 1024u64 << le32(&sb, 24);
    let rev = le32(&sb, 76);
    let blocks = le32(&sb, 4) as u64;
    let bpg = le32(&sb, 32) as u64;
    let first_data = le32(&sb, 20) as u64;
    // Writable: plain ext2 layout (32-byte descriptors in one run, no checksums); ext4 images qualify when they were
    // made without extents/flex_bg/64bit/metadata_csum (existing extent-mapped files stay read-only).
    let ro_compat = le32(&sb, 100);
    let rw_ok = incompat & (INCOMPAT_64BIT | INCOMPAT_FLEX_BG) == 0 && ro_compat & !(0x1 | 0x2 | 0x8 | 0x20 | 0x40) == 0 && bs <= 4096 && rev >= 1;
    let rw = want_rw && rw_ok && le16(&sb, 58) & 2 == 0;
    if want_rw && !rw {
        crate::println!("ext2: mounting read-only (features incompat {:#x} ro_compat {:#x} state {:#x})", incompat, ro_compat, le16(&sb, 58));
    }
    // one writer per disk, and no second view of a disk somebody writes: a disk mounted rw is exclusive
    {
        let m = MOUNTED.lock();
        if m.iter().any(|&(i, w)| i == idx && (w || rw)) {
            return Err(EBUSY);
        }
    }
    // fields of a corrupt superblock that later code divides by or slices with
    let inode_size = if rev >= 1 { le16(&sb, 88) as u64 } else { 128 };
    let desc_size = if incompat & INCOMPAT_64BIT != 0 { le16(&sb, 254).max(32) as u64 } else { 32 };
    if bpg == 0 || le32(&sb, 40) == 0 || first_data > blocks || inode_size < 128 || inode_size > bs || desc_size > bs {
        return Err(EINVAL);
    }
    let clean0 = le16(&sb, 58) & 1 != 0;
    let fs = Arc::new(Ext2 {
        dev: disk,
        devno: 0x800 + idx as u32,
        bs,
        inodes_per_group: le32(&sb, 40),
        inode_size,
        desc_size,
        first_data_block: first_data,
        groups: (blocks - first_data).div_ceil(bpg) as u32,
        incompat,
        meta: Spinlock::new(BTreeMap::new()),
        reads: AtomicU64::new(0),
        rw,
        idx,
        bpg,
        nblocks: blocks,
        first_ino: if rev >= 1 { le32(&sb, 84) } else { 11 },
        wl: Spinlock::new(()),
        sb: Spinlock::new(sb),
        clean: AtomicBool::new(clean0),
    });
    if fs.inodes_per_group == 0 || bpg == 0 {
        return Err(EINVAL);
    }
    crate::println!("ext2: mounted /dev/{} {}: {} MiB, {} KiB blocks, {} groups", drivers::disks().get(idx).map_or("?", |d| d.0.as_str()), if rw { "rw" } else { "ro" }, blocks * bs >> 20, bs >> 10, fs.groups);
    if rw {
        RWFS.lock().push(fs.clone());
    }
    MOUNTED.lock().push((idx, rw));
    let root = make_inode(&fs, 2)?.filter(|i| i.is_dir()).ok_or(EINVAL)?;
    Ok((root, rw))
}

const ENOTBLK: Errno = Errno(15);

// =============================================================================================================
// Write support.  Metadata (bitmaps, descriptors, superblock counters, inodes, directory blocks) is written
// through, file data is written when a write(2) returns (and on fsync).  There is no journal: the order of the
// writes is data, then the inode that points to it; the "valid" flag of the superblock is cleared while the file
// system is mounted and set again by sync/umount/power off, so fsck always checks a file system that was not shut
// down cleanly.
// =============================================================================================================

const STATE_VALID: u16 = 1;

impl Ext2 {
    fn write_block(&self, n: u64, data: &[u8]) -> Result<(), Errno> {
        drivers::write_bytes(&self.dev, n * self.bs, data)?;
        self.meta.lock().insert(n, Arc::new(data.to_vec()));
        Ok(())
    }

    /// Superblock: the valid flag (state field at 58) and, when `counts`, the free counters.
    fn write_sb(&self) -> Result<(), Errno> {
        let sb = self.sb.lock().clone();
        drivers::write_bytes(&self.dev, 1024, &sb)?;
        self.meta.lock().remove(&(1024 / self.bs));
        Ok(())
    }

    fn set_state(&self, valid: bool) {
        if !self.rw || self.clean.load(Ordering::Acquire) == valid {
            return;
        }
        {
            let mut sb = self.sb.lock();
            let st = le16(&sb, 58);
            let st = if valid { st | STATE_VALID } else { st & !STATE_VALID };
            sb[58..60].copy_from_slice(&st.to_le_bytes());
            // s_wtime
            sb[48..52].copy_from_slice(&(crate::time::realtime_secs() as u32).to_le_bytes());
        }
        if self.write_sb().is_ok() {
            self.clean.store(valid, Ordering::Release);
        }
    }

    /// Called under `wl` before the first metadata write after a clean state.
    fn dirty(&self) -> Result<(), Errno> {
        if self.clean.load(Ordering::Acquire) {
            self.set_state(false);
            if self.clean.load(Ordering::Acquire) {
                return Err(EIO);
            }
        }
        Ok(())
    }

    fn gd_loc(&self, g: u32) -> (u64, usize) {
        let pos = (self.first_data_block + 1) * self.bs + g as u64 * self.desc_size;
        (pos / self.bs, (pos % self.bs) as usize)
    }

    /// (block bitmap, inode bitmap, inode table, free blocks, free inodes) of group `g`.
    fn gd(&self, g: u32) -> Result<(u64, u64, u64, u32, u32), Errno> {
        let (blk, o) = self.gd_loc(g);
        let b = self.read_block(blk)?;
        Ok((le32(&b, o) as u64, le32(&b, o + 4) as u64, le32(&b, o + 8) as u64, le16(&b, o + 12) as u32, le16(&b, o + 14) as u32))
    }

    fn gd_update(&self, g: u32, dblocks: i32, dinodes: i32, ddirs: i32) -> Result<(), Errno> {
        let (blk, o) = self.gd_loc(g);
        let mut b = self.read_block(blk)?.to_vec();
        let fb = (le16(&b, o + 12) as i32 + dblocks) as u16;
        let fi = (le16(&b, o + 14) as i32 + dinodes) as u16;
        let ud = (le16(&b, o + 16) as i32 + ddirs) as u16;
        b[o + 12..o + 14].copy_from_slice(&fb.to_le_bytes());
        b[o + 14..o + 16].copy_from_slice(&fi.to_le_bytes());
        b[o + 16..o + 18].copy_from_slice(&ud.to_le_bytes());
        self.write_block(blk, &b)?;
        {
            let mut sb = self.sb.lock();
            let a = (le32(&sb, 12) as i64 + dblocks as i64) as u32;
            let c = (le32(&sb, 16) as i64 + dinodes as i64) as u32;
            sb[12..16].copy_from_slice(&a.to_le_bytes());
            sb[16..20].copy_from_slice(&c.to_le_bytes());
        }
        // The superblock's free counters are advisory (the group descriptors, written above, are what the allocator trusts, and e2fsck recomputes
        // them after an unclean stop): they go to disk with the valid flag at sync / umount / power off (`set_state`), not on every allocation.
        // This saves one synchronous host round trip per allocated block.
        Ok(())
    }

    fn alloc_block(&self, goal: u64) -> Result<u64, Errno> {
        self.dirty()?;
        let gg = if goal >= self.first_data_block { ((goal - self.first_data_block) / self.bpg) as u32 } else { 0 };
        let gg = gg.min(self.groups - 1);
        let goal_bit = if goal > self.first_data_block { ((goal - self.first_data_block) % self.bpg) as usize } else { 0 };
        for k in 0..=self.groups {
            let (g, start) = if k == self.groups { (gg, 0) } else { ((gg + k) % self.groups, if k == 0 { goal_bit } else { 0 }) };
            let (bb, _, _, free, _) = self.gd(g)?;
            if free == 0 {
                continue;
            }
            let gstart = self.first_data_block + g as u64 * self.bpg;
            let nbits = self.bpg.min(self.nblocks - gstart) as usize;
            let mut bm = self.read_block(bb)?.to_vec();
            let mut bit = start;
            while bit < nbits {
                if bit % 8 == 0 && bm[bit / 8] == 0xff {
                    bit += 8;
                    continue;
                }
                if bm[bit / 8] & (1 << (bit % 8)) == 0 {
                    bm[bit / 8] |= 1 << (bit % 8);
                    self.write_block(bb, &bm)?;
                    self.gd_update(g, -1, 0, 0)?;
                    return Ok(gstart + bit as u64);
                }
                bit += 1;
            }
        }
        Err(ENOSPC)
    }

    fn free_block(&self, b: u64) -> Result<(), Errno> {
        if b < self.first_data_block || b >= self.nblocks {
            return Err(EIO);
        }
        self.dirty()?;
        let g = ((b - self.first_data_block) / self.bpg) as u32;
        let bit = ((b - self.first_data_block) % self.bpg) as usize;
        let (bb, _, _, _, _) = self.gd(g)?;
        let mut bm = self.read_block(bb)?.to_vec();
        if bm[bit / 8] & (1 << (bit % 8)) == 0 {
            return Ok(());
        }
        bm[bit / 8] &= !(1 << (bit % 8));
        self.write_block(bb, &bm)?;
        self.meta.lock().remove(&b);
        self.gd_update(g, 1, 0, 0)
    }

    fn alloc_inode(&self, is_dir: bool, goal: u32) -> Result<u32, Errno> {
        self.dirty()?;
        for k in 0..self.groups {
            let g = (goal + k) % self.groups;
            let (_, ib, _, _, free) = self.gd(g)?;
            if free == 0 {
                continue;
            }
            let mut bm = self.read_block(ib)?.to_vec();
            let lo = if g == 0 { self.first_ino as usize - 1 } else { 0 };
            for bit in lo..self.inodes_per_group as usize {
                if bm[bit / 8] & (1 << (bit % 8)) == 0 {
                    bm[bit / 8] |= 1 << (bit % 8);
                    self.write_block(ib, &bm)?;
                    self.gd_update(g, 0, -1, is_dir as i32)?;
                    return Ok(g * self.inodes_per_group + bit as u32 + 1);
                }
            }
        }
        Err(ENOSPC)
    }

    fn free_inode(&self, ino: u32, was_dir: bool) -> Result<(), Errno> {
        self.dirty()?;
        let g = (ino - 1) / self.inodes_per_group;
        let bit = ((ino - 1) % self.inodes_per_group) as usize;
        let (_, ib, _, _, _) = self.gd(g)?;
        let mut bm = self.read_block(ib)?.to_vec();
        bm[bit / 8] &= !(1 << (bit % 8));
        self.write_block(ib, &bm)?;
        self.gd_update(g, 0, 1, -(was_dir as i32))
    }

    /// Read-modify-write the on-disk inode `ino`.
    fn patch_inode(&self, ino: u32, f: impl FnOnce(&mut [u8])) -> Result<(), Errno> {
        let group = (ino - 1) / self.inodes_per_group;
        let idx = ((ino - 1) % self.inodes_per_group) as u64;
        let (_, _, table, _, _) = self.gd(group)?;
        let pos = table * self.bs + idx * self.inode_size;
        let blk = pos / self.bs;
        let mut b = self.read_block(blk)?.to_vec();
        let o = (pos % self.bs) as usize;
        f(&mut b[o..o + self.inode_size as usize]);
        self.write_block(blk, &b)
    }

    /// Where the pointer for file block `lb` lives.
    fn slots(&self, lb: u64) -> Result<(usize, [usize; 3], usize), Errno> {
        let n = self.bs / 4;
        if lb < 12 {
            return Ok((lb as usize, [0; 3], 0));
        }
        let l = lb - 12;
        if l < n {
            return Ok((12, [l as usize, 0, 0], 1));
        }
        let l = l - n;
        if l < n * n {
            return Ok((13, [(l / n) as usize, (l % n) as usize, 0], 2));
        }
        let l = l - n * n;
        if l < n * n * n {
            return Ok((14, [(l / (n * n)) as usize, (l / n % n) as usize, (l % n) as usize], 3));
        }
        Err(EFBIG)
    }

    /// Block of file block `lb`, allocating it (and the indirect blocks on the way) if it is a hole.
    fn bmap_alloc(&self, ri: &mut RawInode, ino: u32, lb: u64, goal: u64) -> Result<u64, Errno> {
        if ri.flags & EXTENTS_FL != 0 {
            return Err(EROFS);
        }
        let (top, offs, depth) = self.slots(lb)?;
        let sectors = self.bs / 512;
        let goal = if goal != 0 { goal } else { self.first_data_block + ((ino - 1) / self.inodes_per_group) as u64 * self.bpg };
        let mut cur = le32(&ri.block, top * 4) as u64;
        // `parent`: where `cur` is stored: None = the inode, Some((block, index)).
        let mut parent: Option<(u64, usize)> = None;
        let mut top_slot = Some(top);
        for level in 0..=depth {
            if cur == 0 {
                let nb = self.alloc_block(goal)?;
                ri.iblocks += sectors;
                if level < depth {
                    self.write_block(nb, &alloc::vec![0u8; self.bs as usize])?;
                }
                match (top_slot.take(), parent) {
                    (Some(t), _) => ri.block[t * 4..t * 4 + 4].copy_from_slice(&(nb as u32).to_le_bytes()),
                    (None, Some((pb, pi))) => {
                        let mut b = self.read_block(pb)?.to_vec();
                        b[pi * 4..pi * 4 + 4].copy_from_slice(&(nb as u32).to_le_bytes());
                        self.write_block(pb, &b)?;
                    }
                    _ => return Err(EIO),
                }
                cur = nb;
            }
            top_slot = None;
            if level == depth {
                return Ok(cur);
            }
            let b = self.read_block(cur)?;
            let i = offs[level];
            parent = Some((cur, i));
            cur = le32(&b, i * 4) as u64;
        }
        Err(EIO)
    }

    /// Free the blocks of file blocks `from..` (and indirect blocks that become empty).
    fn free_from(&self, ri: &mut RawInode, from: u64) -> Result<(), Errno> {
        if ri.flags & EXTENTS_FL != 0 {
            return Err(EROFS);
        }
        let n = self.bs / 4;
        let sectors = self.bs / 512;
        for k in 0..12u64 {
            let p = le32(&ri.block, k as usize * 4) as u64;
            if p != 0 && k >= from {
                self.free_block(p)?;
                ri.block[k as usize * 4..k as usize * 4 + 4].copy_from_slice(&[0; 4]);
                ri.iblocks -= sectors;
            }
        }
        let mut first = 12u64;
        for (t, level) in [(12usize, 1u32), (13, 2), (14, 3)] {
            let span = n.pow(level);
            let p = le32(&ri.block, t * 4) as u64;
            if p != 0 && first + span > from {
                if self.free_ind(p, level, first, from, &mut ri.iblocks)? {
                    ri.block[t * 4..t * 4 + 4].copy_from_slice(&[0; 4]);
                }
            }
            first += span;
        }
        Ok(())
    }

    /// Returns true when the block `blk` itself was freed.
    fn free_ind(&self, blk: u64, level: u32, first: u64, from: u64, iblocks: &mut u64) -> Result<bool, Errno> {
        let n = self.bs / 4;
        let sectors = self.bs / 512;
        let mut b = self.read_block(blk)?.to_vec();
        let span = n.pow(level - 1);
        let (mut changed, mut all_zero) = (false, true);
        for i in 0..n as usize {
            let p = le32(&b, i * 4) as u64;
            if p == 0 {
                continue;
            }
            let ef = first + i as u64 * span;
            if level == 1 {
                if ef >= from {
                    self.free_block(p)?;
                    *iblocks -= sectors;
                    b[i * 4..i * 4 + 4].copy_from_slice(&[0; 4]);
                    changed = true;
                } else {
                    all_zero = false;
                }
            } else if ef + span <= from {
                all_zero = false;
            } else if self.free_ind(p, level - 1, ef, from, iblocks)? {
                b[i * 4..i * 4 + 4].copy_from_slice(&[0; 4]);
                changed = true;
            } else {
                all_zero = false;
            }
        }
        if all_zero && first >= from {
            self.free_block(blk)?;
            *iblocks -= sectors;
            return Ok(true);
        }
        if changed {
            self.write_block(blk, &b)?;
        }
        Ok(false)
    }

    /// Write the on-disk image of an inode.
    fn store_inode(&self, ino: u32, ri: &RawInode, i: &Inode) -> Result<(), Errno> {
        let mode = i.mode.load(Ordering::Relaxed);
        let isreg = mode & S_IFMT == S_IFREG;
        let size = if isreg { i.size() } else { ri.size };
        let (uid, gid) = (i.uid.load(Ordering::Relaxed), i.gid.load(Ordering::Relaxed));
        let mt = i.mtime.load(Ordering::Relaxed) as u32;
        let links = i.nlink.load(Ordering::Relaxed);
        let isz = self.inode_size;
        self.patch_inode(ino, |d| {
            d[0..2].copy_from_slice(&(mode as u16).to_le_bytes());
            d[2..4].copy_from_slice(&(uid as u16).to_le_bytes());
            d[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            d[12..16].copy_from_slice(&mt.to_le_bytes());
            d[16..20].copy_from_slice(&mt.to_le_bytes());
            d[24..26].copy_from_slice(&(gid as u16).to_le_bytes());
            d[26..28].copy_from_slice(&(links as u16).to_le_bytes());
            d[28..32].copy_from_slice(&(ri.iblocks as u32).to_le_bytes());
            d[32..36].copy_from_slice(&ri.flags.to_le_bytes());
            d[40..100].copy_from_slice(&ri.block);
            d[104..108].copy_from_slice(&ri.file_acl.to_le_bytes());
            if isreg {
                d[108..112].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
            }
            d[120..122].copy_from_slice(&((uid >> 16) as u16).to_le_bytes());
            d[122..124].copy_from_slice(&((gid >> 16) as u16).to_le_bytes());
            if isz > 128 && le16(d, 128) == 0 {
                d[128..130].copy_from_slice(&32u16.to_le_bytes());
            }
        })
    }

    // ---- directory blocks

    fn dir_nblocks(&self, ri: &RawInode) -> u64 {
        ri.size / self.bs
    }

    fn dir_add_entry(&self, dn: &DiskNode, ri: &mut RawInode, name: &str, ino: u32, ftype: u8) -> Result<(), Errno> {
        if name.len() > 255 {
            return Err(ENAMETOOLONG);
        }
        let need = 8 + ((name.len() + 3) & !3);
        let nb = self.dir_nblocks(ri);
        let put = |b: &mut [u8], p: usize, rec: usize| {
            b[p..p + 4].copy_from_slice(&ino.to_le_bytes());
            b[p + 4..p + 6].copy_from_slice(&(rec as u16).to_le_bytes());
            b[p + 6] = name.len() as u8;
            b[p + 7] = if self.incompat & INCOMPAT_FILETYPE != 0 { ftype } else { 0 };
            b[p + 8..p + 8 + name.len()].copy_from_slice(name.as_bytes());
        };
        ri.flags &= !0x1000; // an indexed directory becomes linear
        let mut last = 0u64;
        for lb in 0..nb {
            let pb = self.map(ri, lb)?;
            if pb == 0 {
                continue;
            }
            last = pb;
            let mut b = self.read_block(pb)?.to_vec();
            let mut p = 0usize;
            while p + 8 <= b.len() {
                let (eino, rec, nl) = (le32(&b, p), le16(&b, p + 4) as usize, b[p + 6] as usize);
                if rec < 8 || p + rec > b.len() {
                    break;
                }
                let used = if eino == 0 { 0 } else { 8 + ((nl + 3) & !3) };
                if rec - used >= need {
                    if eino == 0 {
                        put(&mut b, p, rec);
                    } else {
                        b[p + 4..p + 6].copy_from_slice(&(used as u16).to_le_bytes());
                        put(&mut b, p + used, rec - used);
                    }
                    return self.write_block(pb, &b);
                }
                p += rec;
            }
        }
        // no room: a new block at the end
        let pb = self.bmap_alloc(ri, dn.ino, nb, last)?;
        let mut b = alloc::vec![0u8; self.bs as usize];
        put(&mut b, 0, self.bs as usize);
        self.write_block(pb, &b)?;
        ri.size += self.bs;
        Ok(())
    }

    fn dir_del_entry(&self, ri: &RawInode, name: &str) -> Result<u32, Errno> {
        for lb in 0..self.dir_nblocks(ri) {
            let pb = self.map(ri, lb)?;
            if pb == 0 {
                continue;
            }
            let mut b = self.read_block(pb)?.to_vec();
            let (mut p, mut prev) = (0usize, None::<usize>);
            while p + 8 <= b.len() {
                let (eino, rec, nl) = (le32(&b, p), le16(&b, p + 4) as usize, b[p + 6] as usize);
                if rec < 8 || p + rec > b.len() {
                    break;
                }
                if eino != 0 && &b[p + 8..p + 8 + nl] == name.as_bytes() {
                    match prev {
                        Some(q) => {
                            let r = le16(&b, q + 4) as usize + rec;
                            b[q + 4..q + 6].copy_from_slice(&(r as u16).to_le_bytes());
                        }
                        None => b[p..p + 4].copy_from_slice(&0u32.to_le_bytes()),
                    }
                    self.write_block(pb, &b)?;
                    return Ok(eino);
                }
                prev = Some(p);
                p += rec;
            }
        }
        Err(ENOENT)
    }

    fn dir_set_dotdot(&self, ri: &RawInode, parent: u32) -> Result<(), Errno> {
        let pb = self.map(ri, 0)?;
        let mut b = self.read_block(pb)?.to_vec();
        let p = le16(&b, 4) as usize; // ".." follows "."
        b[p..p + 4].copy_from_slice(&parent.to_le_bytes());
        self.write_block(pb, &b)
    }
}

fn ftype_of(i: &Inode) -> u8 {
    match i.mode.load(Ordering::Relaxed) & S_IFMT {
        S_IFDIR => 2,
        S_IFLNK => 7,
        _ => 1,
    }
}

impl DiskNode {
    fn goal_of(&self, ri: &RawInode, lb: u64) -> u64 {
        if lb > 0 {
            if let Ok(p) = self.fs.map(ri, lb - 1) {
                if p != 0 {
                    return p + 1;
                }
            }
        }
        0
    }
}

impl InodeWb for DiskNode {
    fn disk_ino(&self) -> u32 {
        self.ino
    }

    fn flush(&self, inode: &Inode) -> Result<(), Errno> {
        let fs = &self.fs;
        if let Kind::File(f) = &inode.kind {
            let cache = f.cache.lock();
            let _w = fs.wl.lock();
            fs.dirty()?;
            let dirty = core::mem::take(&mut *f.dirty.lock());
            let size = inode.size();
            let ppb = (4096 / fs.bs).max(1);
            let mut ri = self.ri.lock().clone();
            let mut res = Ok(());
            'pages: for idx in dirty {
                let Some(&pa) = cache.get(&idx) else { continue };
                for j in 0..ppb {
                    let lb = idx * ppb + j;
                    if lb * fs.bs >= size {
                        break;
                    }
                    let goal = self.goal_of(&ri, lb);
                    let pb = match fs.bmap_alloc(&mut ri, self.ino, lb, goal) {
                        Ok(b) => b,
                        Err(e) => {
                            res = Err(e);
                            f.dirty.lock().insert(idx);
                            break 'pages;
                        }
                    };
                    if let Err(e) = fs.dev.write(pb * fs.bs / 512, &[(pa + j * fs.bs, fs.bs as usize)]) {
                        res = Err(e);
                        f.dirty.lock().insert(idx);
                        break 'pages;
                    }
                }
            }
            ri.size = size;
            *self.ri.lock() = ri.clone();
            fs.store_inode(self.ino, &ri, inode)?;
            res
        } else {
            let _w = fs.wl.lock();
            fs.dirty()?;
            let ri = self.ri.lock().clone();
            fs.store_inode(self.ino, &ri, inode)
        }
    }

    fn max_size(&self) -> u64 {
        // direct + single + double + triple indirect blocks
        let n = self.fs.bs / 4;
        (12 + n + n * n + n * n * n).saturating_mul(self.fs.bs)
    }

    fn truncate(&self, inode: &Inode, len: u64) -> Result<(), Errno> {
        let fs = &self.fs;
        {
            let _w = fs.wl.lock();
            fs.dirty()?;
            let mut ri = self.ri.lock().clone();
            if len < ri.size {
                fs.free_from(&mut ri, len.div_ceil(fs.bs))?;
                ri.size = len;
            }
            *self.ri.lock() = ri;
        }
        self.flush(inode)
    }

    fn release(&self, inode: &Inode) {
        if inode.nlink.load(Ordering::Relaxed) != 0 {
            return;
        }
        let fs = &self.fs;
        let _w = fs.wl.lock();
        let mut ri = self.ri.lock().clone();
        if ri.flags & EXTENTS_FL != 0 || fs.dirty().is_err() {
            return;
        }
        let was_dir = ri.mode & S_IFMT == S_IFDIR;
        let fast = ri.mode & S_IFMT == S_IFLNK && ri.iblocks == 0;
        if !fast && fs.free_from(&mut ri, 0).is_err() {
            return;
        }
        if ri.file_acl != 0 {
            let _ = fs.free_block(ri.file_acl as u64);
            ri.file_acl = 0;
        }
        let _ = fs.patch_inode(self.ino, |d| {
            d[26..28].copy_from_slice(&0u16.to_le_bytes());
            d[20..24].copy_from_slice(&(crate::time::realtime_secs() as u32).to_le_bytes());
            d[4..8].copy_from_slice(&0u32.to_le_bytes());
            d[28..32].copy_from_slice(&0u32.to_le_bytes());
            d[40..100].fill(0);
        });
        let _ = fs.free_inode(self.ino, was_dir);
    }

    fn link(&self, name: &str, child: &Arc<Inode>) -> Result<(), Errno> {
        let fs = &self.fs;
        let _w = fs.wl.lock();
        fs.dirty()?;
        let mut dri = self.ri.lock().clone();
        let existing = child.wb.lock().clone();
        let new = existing.is_none();
        let (cino, ft) = match existing {
            Some(n) => {
                if child.is_dir() {
                    // moved directory: ".." now names this directory
                    let ino = n.disk_ino();
                    let cri = fs.inode(ino)?;
                    fs.dir_set_dotdot(&cri, self.ino)?;
                }
                (n.disk_ino(), ftype_of(child))
            }
            None => {
                let mode = child.mode.load(Ordering::Relaxed);
                let kind = mode & S_IFMT;
                if !matches!(kind, S_IFREG | S_IFDIR | S_IFLNK) {
                    return Err(EPERM);
                }
                let is_dir = kind == S_IFDIR;
                let ino = fs.alloc_inode(is_dir, (self.ino - 1) / fs.inodes_per_group)?;
                let mut ri = RawInode { mode, uid: 0, gid: 0, size: 0, mtime: 0, links: 1, flags: 0, block: [0; 60], iblocks: 0, file_acl: 0 };
                // a clean on-disk inode first (extra fields included)
                fs.patch_inode(ino, |d| d.fill(0))?;
                let node = Arc::new(DiskNode { fs: fs.clone(), ino, ri: Spinlock::new(ri.clone()) });
                match kind {
                    S_IFDIR => {
                        let nb = fs.bmap_alloc(&mut ri, ino, 0, 0)?;
                        let mut b = alloc::vec![0u8; fs.bs as usize];
                        let ft = if fs.incompat & INCOMPAT_FILETYPE != 0 { 2 } else { 0 };
                        b[0..4].copy_from_slice(&ino.to_le_bytes());
                        b[4..6].copy_from_slice(&12u16.to_le_bytes());
                        b[6] = 1;
                        b[7] = ft;
                        b[8] = b'.';
                        b[12..16].copy_from_slice(&self.ino.to_le_bytes());
                        b[16..18].copy_from_slice(&((fs.bs - 12) as u16).to_le_bytes());
                        b[18] = 2;
                        b[19] = ft;
                        b[20..22].copy_from_slice(b"..");
                        fs.write_block(nb, &b)?;
                        ri.size = fs.bs;
                        child.nlink.store(2, Ordering::Relaxed);
                    }
                    S_IFLNK => {
                        let Kind::Symlink(t) = &child.kind else { return Err(EIO) };
                        let t = t.as_bytes();
                        ri.size = t.len() as u64;
                        if t.len() < 60 {
                            ri.block[..t.len()].copy_from_slice(t);
                        } else {
                            let nb = fs.bmap_alloc(&mut ri, ino, 0, 0)?;
                            let mut b = alloc::vec![0u8; fs.bs as usize];
                            if t.len() > b.len() {
                                return Err(ENAMETOOLONG);
                            }
                            b[..t.len()].copy_from_slice(t);
                            fs.write_block(nb, &b)?;
                        }
                    }
                    _ => {}
                }
                *node.ri.lock() = ri.clone();
                fs.store_inode(ino, &ri, child)?;
                child.set_wb(node);
                (ino, ftype_of(child))
            }
        };
        let r = fs.dir_add_entry(self, &mut dri, name, cino, ft);
        *self.ri.lock() = dri;
        if r.is_err() && new {
            child.nlink.store(0, Ordering::Relaxed); // freed when the caller drops it
        }
        r
    }

    fn unlink(&self, name: &str, child: &Arc<Inode>) -> Result<(), Errno> {
        let fs = &self.fs;
        if let Some(w) = child.wb.lock().clone() {
            // files this file system cannot free (extent-mapped) stay
            if fs.inode(w.disk_ino())?.flags & EXTENTS_FL != 0 {
                return Err(EROFS);
            }
        }
        let _w = fs.wl.lock();
        fs.dirty()?;
        let mut dri = self.ri.lock().clone();
        fs.dir_del_entry(&dri, name)?;
        dri.flags &= !0x1000;
        *self.ri.lock() = dri;
        Ok(())
    }
}
