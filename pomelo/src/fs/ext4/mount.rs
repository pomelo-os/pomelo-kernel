// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Opening a volume: superblock, features, group descriptors, journal
//! recovery, orphans, and building the in-memory tree.

use super::crc::crc32c;
use super::dir::*;
use super::inode::*;
use super::util::*;
use super::*;
use crate::drivers::block::SECTOR_SIZE;
use crate::errno::*;
use crate::fs::backend::{DiskLink, FsBackend};
use crate::fs::ramfs::{self, FileData, Inode, Kind, PageSource};
use alloc::string::String;

fn reject<T>(why: core::fmt::Arguments) -> Result<T, Errno> {
    println!("ext4: cannot mount: {}", why);
    Err(EINVAL)
}

/// Read and validate superblock and group descriptors.
fn open_fs(disk: &Arc<dyn BlockDevice>, dev: u32, want_ro: bool) -> Result<Fs, Errno> {
    let disk_bytes = disk.capacity_sectors().saturating_mul(SECTOR_SIZE as u64);
    if disk_bytes < 2048 + 1024 {
        return Err(ENODEV);
    }
    let mut sb = zeroed(1024)?;
    disk.read(1024, &mut sb)?;
    if le16(&sb, 0x38) != MAGIC {
        return Err(ENODEV);
    }
    let rev = le32(&sb, 0x4C);
    let (mut compat, mut incompat, mut ro_compat) = (le32(&sb, 0x5C), le32(&sb, 0x60), le32(&sb, 0x64));
    let (inode_size, first_ino) = match rev {
        0 => {
            compat = 0;
            incompat = 0;
            ro_compat = 0;
            (128usize, 11u32)
        }
        1 => (le16(&sb, 0x58) as usize, le32(&sb, 0x54)),
        _ => return reject(format_args!("unknown revision {}", rev)),
    };
    let mut force_ro = want_ro || disk.read_only();
    if incompat & INCOMPAT_REFUSED != 0 || incompat & !INCOMPAT_SUPPORTED & !INCOMPAT_REFUSED != 0 {
        return reject(format_args!("unsupported INCOMPAT features {:#x}", incompat & !(INCOMPAT_SUPPORTED & !INCOMPAT_REFUSED)));
    }
    if ro_compat & RO_REFUSED != 0 {
        return reject(format_args!("unsupported feature bigalloc"));
    }
    if incompat & INCOMPAT_RO_ONLY != 0 || ro_compat & RO_READONLY_ONLY != 0 || ro_compat & !(RO_SUPPORTED | RO_READONLY_ONLY | RO_REFUSED) != 0 {
        println!(
            "ext4: features incompat {:#x} ro_compat {:#x} cannot be written: mounting read-only",
            incompat & INCOMPAT_RO_ONLY,
            ro_compat & !RO_SUPPORTED
        );
        force_ro = true;
    }
    let csum = ro_compat & RO_METADATA_CSUM != 0;
    if csum {
        if sb[0x175] != 1 {
            return reject(format_args!("unknown checksum type {}", sb[0x175]));
        }
        if crc32c(!0, &sb[..0x3FC]) != le32(&sb, 0x3FC) {
            return reject(format_args!("superblock checksum mismatch"));
        }
    }
    let log_bs = le32(&sb, 0x18);
    if log_bs > 2 || le32(&sb, 0x1C) != log_bs {
        return reject(format_args!("unsupported block size / cluster size"));
    }
    let bs = 1024usize << log_bs;
    let bs_shift = 10 + log_bs;
    let b64 = incompat & INCOMPAT_64BIT != 0;
    let blocks_count = le32(&sb, 4) as u64 | if b64 { (le32(&sb, 0x150) as u64) << 32 } else { 0 };
    let r_blocks = le32(&sb, 8) as u64 | if b64 { (le32(&sb, 0x154) as u64) << 32 } else { 0 };
    let first_data = le32(&sb, 0x14);
    let bpg = le32(&sb, 0x20);
    let ipg = le32(&sb, 0x28);
    let inodes_count = le32(&sb, 0);
    if first_data != (bs == 1024) as u32 {
        return reject(format_args!("first data block {} does not fit block size {}", first_data, bs));
    }
    if blocks_count == 0 || blocks_count > disk_bytes / bs as u64 {
        return reject(format_args!("{} blocks of {} bytes do not fit on a disk of {} bytes", blocks_count, bs, disk_bytes));
    }
    if bpg == 0 || bpg as usize > bs * 8 || ipg == 0 || ipg as usize > bs * 8 || ipg % 8 != 0 {
        return reject(format_args!("bad group geometry ({} blocks, {} inodes per group)", bpg, ipg));
    }
    if !inode_size.is_power_of_two() || inode_size < 128 || inode_size > bs {
        return reject(format_args!("bad inode size {}", inode_size));
    }
    if first_data as u64 >= blocks_count {
        return reject(format_args!("first data block is past the end"));
    }
    let groups = (blocks_count - first_data as u64).div_ceil(bpg as u64);
    if groups > MAX_GROUPS {
        return reject(format_args!("too many block groups ({})", groups));
    }
    let groups = groups as u32;
    if inodes_count == 0 || inodes_count as u64 > groups as u64 * ipg as u64 || first_ino < 11 && rev != 0 {
        return reject(format_args!("inode count {} does not match {} groups", inodes_count, groups));
    }
    let desc_size = if b64 {
        let d = le16(&sb, 0xFE) as usize;
        if !(64..=1024).contains(&d) || !d.is_power_of_two() {
            return reject(format_args!("bad descriptor size {}", d));
        }
        d
    } else {
        32
    };
    let gdt_blocks = (groups as usize * desc_size).div_ceil(bs) as u32;
    let reserved_gdt = le16(&sb, 0xCE) as u32;
    if first_data as u64 + 1 + gdt_blocks as u64 + reserved_gdt as u64 >= blocks_count.min(bpg as u64 + first_data as u64) {
        return reject(format_args!("descriptor table does not fit in the first group"));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&sb[0x68..0x78]);
    let seed = if incompat & INCOMPAT_CSUM_SEED != 0 { le32(&sb, 0x270) } else { crc32c(!0, &uuid) };
    let itable_blocks = ((ipg as u64 * inode_size as u64).div_ceil(bs as u64)) as u32;

    let mut gdt = zeroed(gdt_blocks as usize * bs)?;
    disk.read((first_data as u64 + 1) * bs as u64, &mut gdt)?;
    gdt.truncate(groups as usize * desc_size);

    let mut label = [0u8; 16];
    for (dst, &src) in label.iter_mut().zip(&sb[0x78..0x88]) {
        if src == 0 {
            break;
        }
        *dst = if src.is_ascii_graphic() || src == b' ' { src } else { b'?' };
    }
    let extra = match le16(&sb, 0x15E) as usize {
        0 => 32,
        n => n,
    };
    let mut fs = Fs {
        disk: disk.clone(),
        dev,
        ro: force_ro,
        bs,
        bs_shift,
        blocks_count,
        first_data,
        bpg,
        ipg,
        groups,
        inode_size,
        inodes_count,
        desc_size,
        gdt_blocks,
        first_ino,
        compat,
        incompat,
        ro_compat,
        csum,
        gdt_csum: !csum && ro_compat & RO_GDT_CSUM != 0,
        seed,
        uuid,
        r_blocks,
        reserved_gdt,
        backup_bgs: [le32(&sb, 0x24C), le32(&sb, 0x250)],
        extra_isize: if inode_size > 128 { extra.min(inode_size - 128) } else { 0 },
        itable_blocks,
        sb,
        gdt,
        gd_dirty: alloc::vec![false; groups as usize],
        gdt_dirty: false,
        bad_groups: BTreeSet::new(),
        cache: BTreeMap::new(),
        clock: 0,
        bms: BTreeMap::new(),
        free_blocks: 0,
        free_inodes: 0,
        orphans: BTreeSet::new(),
        zone: Vec::new(),
        errors: false,
        kbytes: 0,
        sb_dirty: false,
        rng: 0x9E37_79B9_7F4A_7C15 ^ crate::arch::cpu::rdtsc(),
        dir_rotor: 0,
        dir_hint: (0, 0),
        cache_max: cache_bytes(),
        dir_loc: BTreeMap::new(),
        warnings: 0,
        label,
    };
    fs.check_groups(&mut force_ro)?;
    fs.ro = force_ro;
    Ok(fs)
}

impl Fs {
    /// Validate every group descriptor, collect the metadata zone and totals.
    fn check_groups(&mut self, force_ro: &mut bool) -> Result<(), Errno> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut free_b = 0u64;
        let mut free_i = 0u64;
        // Superblock and descriptor table copies.
        for g in 0..self.groups {
            if self.has_super(g) {
                let s = self.group_start(g);
                let e = (s + 1 + self.gdt_blocks as u64 + self.reserved_gdt as u64).min(self.blocks_count);
                ranges.push((s, e));
            }
        }
        for g in 0..self.groups {
            let (bb, ib, it) = (self.gd_block_bitmap(g), self.gd_inode_bitmap(g), self.gd_inode_table(g));
            let t = self.itable_blocks as u64;
            let in_fs = |b: u64, n: u64| b >= self.first_data as u64 && b.checked_add(n).is_some_and(|e| e <= self.blocks_count);
            let mut bad = !(in_fs(bb, 1) && in_fs(ib, 1) && in_fs(it, t));
            if !bad && (self.csum || self.gdt_csum) && self.gd16(g, 0x1E) != self.gd_checksum(g) {
                self.note_error(format_args!("group {}: descriptor checksum mismatch", g));
                bad = true;
            } else if bad {
                self.note_error(format_args!("group {}: descriptor points outside the volume", g));
            }
            if bad {
                self.bad_groups.insert(g);
                continue;
            }
            ranges.push((bb, bb + 1));
            ranges.push((ib, ib + 1));
            ranges.push((it, it + t));
            let fb = self.gd_free_blocks(g);
            let fi = self.gd_free_inodes(g);
            if fb > self.group_nblocks(g) || fi > self.ipg {
                self.note_error(format_args!("group {}: impossible free counts", g));
                self.bad_groups.insert(g);
                continue;
            }
            free_b += fb as u64;
            free_i += fi as u64;
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        let mut overlap = false;
        for (s, e) in ranges {
            if let Some(last) = merged.last_mut() {
                if s < last.1 {
                    overlap = true;
                }
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        if overlap {
            self.note_error(format_args!("group metadata overlaps: damaged descriptors"));
        }
        self.zone = merged;
        self.free_blocks = free_b;
        self.free_inodes = free_i;
        if self.errors {
            println!("ext4: metadata damage found: mounting read-only");
            *force_ro = true;
        }
        Ok(())
    }

    /// One orphan (an unlinked-but-open file, or a truncate in progress when
    /// the system stopped): finish the job.  Returns the next inode of the
    /// list in `s_last_orphan` style chains.
    fn handle_orphan(&mut self, ino: u32) -> Result<u32, Errno> {
        let mut di = self.read_inode(ino)?;
        let next = di.dtime();
        if di.links() == 0 {
            println!("ext4: orphan inode {}: deleted", ino);
            self.free_inode_full(&mut di)?;
        } else {
            let size = self.di_size(&di);
            println!("ext4: orphan inode {}: truncated to {} bytes", ino, size);
            di.set_dtime(0);
            self.truncate_to(&mut di, size, true)?;
        }
        Ok(next)
    }

    /// Free what the orphan list (from a crash) still refers to.
    fn process_orphans(&mut self) {
        let mut ino = le32(&self.sb, 0xE8);
        let mut n = 0;
        while ino != 0 && n < 100_000 {
            n += 1;
            match self.handle_orphan(ino) {
                Ok(next) => ino = next,
                Err(_) => {
                    self.note_error(format_args!("orphan inode {} could not be processed, list abandoned", ino));
                    break;
                }
            }
        }
        put32(&mut self.sb, 0xE8, 0);
        self.sb_dirty = true;
    }

    /// The same for the orphan file (`orphan_file` feature): an array of
    /// inode numbers in the blocks of a hidden inode.
    fn process_orphan_file(&mut self) -> Result<(), Errno> {
        let oino = le32(&self.sb, 0x280);
        if oino == 0 {
            return Err(EIO);
        }
        let di = self.read_inode(oino)?;
        let (exts, _) = self.load_map(&di)?;
        let seed = self.di_seed(&di);
        let per = (self.bs - 8) / 4;
        let mut blocks: Vec<u64> = Vec::new();
        for e in &exts {
            for k in 0..e.len as u64 {
                if blocks.len() >= 4096 {
                    return Err(EIO);
                }
                blocks.push(e.p + k);
            }
        }
        let mut inos: Vec<u32> = Vec::new();
        for &blk in &blocks {
            let buf = self.rd(blk, false, |d| d.to_vec())?;
            if le32(&buf, self.bs - 8) != 0x0b10_ca04 {
                println!("ext4: orphan file block {}: bad magic", blk);
                return Err(EIO);
            }
            if self.csum && crc32c(crc32c(seed, &blk.to_le_bytes()), &buf[..per * 4]) != le32(&buf, self.bs - 4) {
                println!("ext4: orphan file block {}: checksum mismatch", blk);
                return Err(EIO);
            }
            for i in 0..per {
                let v = le32(&buf, i * 4);
                if v != 0 {
                    inos.push(v);
                }
            }
        }
        for ino in inos {
            self.handle_orphan(ino)?;
        }
        for &blk in &blocks {
            let mut buf = zeroed(self.bs)?;
            put32(&mut buf, self.bs - 8, 0x0b10_ca04);
            if self.csum {
                let c = crc32c(crc32c(seed, &blk.to_le_bytes()), &buf[..per * 4]);
                put32(&mut buf, self.bs - 4, c);
            }
            self.put(blk, &buf)?;
        }
        self.ro_compat &= !RO_ORPHAN_PRESENT;
        put32(&mut self.sb, 0x64, self.ro_compat);
        self.sb_dirty = true;
        Ok(())
    }
}

/// The contents of one regular file, fetched page by page on demand.
struct Ext4File {
    fs: Arc<Ext4>,
    ino: u32,
}

impl PageSource for Ext4File {
    fn read_page(&self, index: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.fs.fs.lock().read_page(self.ino, index, buf)
    }

    fn read_pages(&self, index: u64, pages: &mut [&mut [u8]]) -> Result<(), Errno> {
        self.fs.fs.lock().read_pages(self.ino, index, pages)
    }

    fn read_pages_direct(&self, index: u64, buf: &mut [u8]) -> Option<Result<(), Errno>> {
        // Not for tiny files (inline data, chunked reads): only the big ones that readahead windows are about.
        Some(self.fs.fs.lock().read_pages_direct(self.ino, index, buf))
    }

    fn prefetchable(&self) -> bool {
        true
    }
}

struct Walker {
    ext: Arc<Ext4>,
    dynfs: Arc<dyn FsBackend>,
    dev: u32,
    seen_dirs: BTreeSet<u32>,
    links: BTreeMap<u32, Arc<Inode>>,
    created: usize,
    skipped: usize,
    visits: usize,
    warnings: u32,
}

impl Walker {
    fn warn(&mut self, what: core::fmt::Arguments) {
        self.warnings += 1;
        if self.warnings <= MAX_WARNINGS {
            println!("ext4: {}", what);
        } else if self.warnings == MAX_WARNINGS + 1 {
            println!("ext4: further messages suppressed");
        }
    }

    fn backed(&self, kind: Kind, di: &Di, ino: u32) -> Result<Arc<Inode>, Errno> {
        let perm = if di.is_symlink() { 0o777 } else { (di.mode() & 0o7777) as u32 };
        let node =
            Inode::new_backed(kind, perm, di.uid(), di.gid(), di.mtime(), self.dev, DiskLink { fs: self.dynfs.clone(), ino: ino as u64 })?;
        let links = if di.is_dir() { (di.links() as u32).max(2) } else { (di.links() as u32).max(1) };
        node.nlink.store(links, core::sync::atomic::Ordering::Relaxed);
        node.set_times(di.time_ns(Time::Atime), di.time_ns(Time::Ctime), di.time_ns(Time::Mtime));
        Ok(node)
    }

    /// The ramfs node for inode `ino`, if it is a kind we represent.
    /// Returns (node, directory to descend into).
    fn node_for(&mut self, name: &str, ino: u32) -> Option<(Arc<Inode>, Option<Di>, bool)> {
        let read = self.ext.fs.lock().read_inode(ino);
        let di = match read {
            Ok(di) => di,
            Err(_) => {
                self.warn(format_args!("\"{}\": cannot read inode {}, skipped", name, ino));
                self.skipped += 1;
                return None;
            }
        };
        if di.links() == 0 && !di.is_dir() {
            self.warn(format_args!("\"{}\": inode {} has no links, skipped", name, ino));
            self.skipped += 1;
            return None;
        }
        let kind = match di.mode() & S_IFMT {
            S_IFDIR => {
                if !self.seen_dirs.insert(ino) {
                    self.warn(format_args!("\"{}\": directory inode {} is linked more than once, skipped", name, ino));
                    self.skipped += 1;
                    return None;
                }
                if di.flags() & FL_INLINE_DATA != 0 {
                    self.warn(format_args!("\"{}\": inline-data directory, contents not visible", name));
                }
                Kind::Dir(crate::sync::Spinlock::new(BTreeMap::new()))
            }
            S_IFREG => {
                let size = self.ext.fs.lock().di_size(&di);
                if size > ramfs::MAX_FILE_SIZE as u64 {
                    self.warn(format_args!("\"{}\": {} bytes is larger than the kernel supports, skipped", name, size));
                    self.skipped += 1;
                    return None;
                }
                if di.flags() & FL_INLINE_DATA != 0 {
                    self.warn(format_args!("\"{}\": inline-data file not supported, skipped", name));
                    self.skipped += 1;
                    return None;
                }
                let src: Arc<dyn PageSource> = Arc::new(Ext4File { fs: self.ext.clone(), ino });
                Kind::File(crate::sync::Spinlock::new(FileData::from_source(size, src)))
            }
            S_IFLNK => {
                let target = self.ext.fs.lock().read_symlink(&di);
                match target {
                    Ok(t) => Kind::Symlink(t),
                    Err(_) => {
                        self.warn(format_args!("\"{}\": unreadable symlink (inode {}), skipped", name, ino));
                        self.skipped += 1;
                        return None;
                    }
                }
            }
            _ => {
                self.skipped += 1;
                return None;
            }
        };
        let is_dir = matches!(kind, Kind::Dir(_));
        match self.backed(kind, &di, ino) {
            Ok(node) => Some((node, if is_dir { Some(di) } else { None }, true)),
            Err(_) => {
                self.skipped += 1;
                None
            }
        }
    }

    fn walk(&mut self, root_di: Di, root: Arc<Inode>) {
        let mut todo: Vec<(u32, Di, Arc<Inode>, u32)> = Vec::new();
        self.seen_dirs.insert(ROOT_INO);
        todo.push((ROOT_INO, root_di, root, 0));
        while let Some((dir_ino, dir, node, depth)) = todo.pop() {
            let (nblocks, bs) = {
                let fs = self.ext.fs.lock();
                (fs.dir_nblocks(&dir), fs.bs)
            };
            if nblocks * bs as u64 > MAX_DIR_BYTES {
                self.warn(format_args!("directory inode {}: only the first {} bytes are read", dir_ino, MAX_DIR_BYTES));
            }
            for n in 0..nblocks.min(MAX_DIR_BYTES / bs as u64) {
                let blk = self.ext.fs.lock().dir_block(&dir, n);
                let buf = match blk {
                    Ok(Some((_, b))) => b,
                    Ok(None) => continue,
                    Err(_) => {
                        self.warn(format_args!("directory inode {}: cannot read block {}, entries lost", dir_ino, n));
                        continue;
                    }
                };
                let mut entries: Vec<(u32, String)> = Vec::new();
                let limit = if self.ext.fs.lock().csum && has_tail(&buf) { bs - 12 } else { bs };
                let r = for_each_entry(&buf[..limit], |_, ino, name, _| {
                    if ino != 0 && name != b"." && name != b".." {
                        match core::str::from_utf8(name) {
                            Ok(s) if !s.contains(['/', '\0']) => entries.push((ino, String::from(s))),
                            _ => {}
                        }
                    }
                });
                if let Err(off) = r {
                    self.warn(format_args!("directory inode {}: corrupt entry at block {} offset {}, rest of block skipped", dir_ino, n, off));
                }
                for (ino, name) in entries {
                    self.visits += 1;
                    if self.created >= MAX_ENTRIES || self.visits > MAX_VISITS {
                        let (c, v) = (self.created, self.visits);
                        self.warn(format_args!("too many directory entries ({} created, {} examined); the rest is not visible", c, v));
                        return;
                    }
                    if ino > self.ext.fs.lock().inodes_count {
                        self.warn(format_args!("directory inode {}: entry points to inode {}, skipped", dir_ino, ino));
                        self.skipped += 1;
                        continue;
                    }
                    if let Some(shared) = self.links.get(&ino).cloned() {
                        match ramfs::attach(&node, &name, shared) {
                            Ok(()) => self.created += 1,
                            Err(_) => self.skipped += 1,
                        }
                        continue;
                    }
                    if ramfs::child(&node, &name).is_some() {
                        self.skipped += 1;
                        continue;
                    }
                    if depth + 1 > MAX_DEPTH {
                        self.warn(format_args!("\"{}\": directories nested deeper than {}, skipped", name, MAX_DEPTH));
                        self.skipped += 1;
                        continue;
                    }
                    let Some((child, subdir, _)) = self.node_for(&name, ino) else { continue };
                    if ramfs::attach(&node, &name, child.clone()).is_err() {
                        self.skipped += 1;
                        continue;
                    }
                    self.created += 1;
                    match subdir {
                        Some(di) => {
                            if todo.try_reserve(1).is_ok() {
                                todo.push((ino, di, child, depth + 1));
                            }
                        }
                        None => {
                            if !matches!(child.kind, Kind::Dir(_)) {
                                let links = self.ext.fs.lock().read_inode(ino).map(|d| d.links()).unwrap_or(1);
                                if links > 1 {
                                    self.links.insert(ino, child);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Mount the ext2/3/4 volume on `disk`.  Returns the root directory and the
/// backend through which the generic code writes changes.
pub fn mount(disk: Arc<dyn BlockDevice>, read_only: bool, dev: u32) -> Result<(Arc<Inode>, Arc<dyn FsBackend>), Errno> {
    mount_with_info(disk, read_only, dev).map(|(r, b, _)| (r, b))
}

pub fn mount_with_info(
    disk: Arc<dyn BlockDevice>,
    read_only: bool,
    dev: u32,
) -> Result<(Arc<Inode>, Arc<dyn FsBackend>, MountInfo), Errno> {
    let mut fs = open_fs(&disk, dev, read_only)?;
    let mut replayed = false;
    let mut ro_reason: Option<&'static str> = None;
    if fs.incompat & INCOMPAT_RECOVER != 0 {
        if disk.read_only() {
            println!("ext4: journal needs recovery but the device is read-only: contents may be stale");
            ro_reason = Some("journal not replayed");
        } else {
            // Replay needs a writable view even for a read-only mount.
            let mut w = open_fs(&disk, dev, false)?;
            let can = !w.ro && w.compat & COMPAT_HAS_JOURNAL != 0;
            w.ro = !can;
            match if can { w.journal_replay() } else { Err(EOPNOTSUPP) } {
                Ok(r) => {
                    println!("ext4: journal recovered: {} transactions, {} blocks", r.transactions, r.blocks);
                    // The superblock may have been replaced by the replay.
                    let mut sb = zeroed(1024)?;
                    disk.read(1024, &mut sb)?;
                    let inc = le32(&sb, 0x60) & !INCOMPAT_RECOVER;
                    put32(&mut sb, 0x60, inc);
                    if le32(&sb, 0x64) & RO_METADATA_CSUM != 0 {
                        let c = crc32c(!0, &sb[..0x3FC]);
                        put32(&mut sb, 0x3FC, c);
                    }
                    disk.write(1024, &sb)?;
                    disk.flush()?;
                    drop(w);
                    fs = open_fs(&disk, dev, read_only)?;
                    replayed = true;
                }
                Err(e) => {
                    println!("ext4: journal recovery failed (errno {}): mounting read-only without replay", e.0);
                    ro_reason = Some("journal recovery failed");
                }
            }
        }
    }
    if ro_reason.is_some() {
        fs.ro = true;
    }
    if !fs.ro && fs.ro_compat & RO_ORPHAN_PRESENT != 0 {
        match fs.process_orphan_file() {
            Ok(()) => {}
            Err(_) => {
                println!("ext4: orphan file cannot be processed: mounting read-only");
                fs.ro = true;
            }
        }
    }
    if !fs.ro {
        fs.process_orphans();
    }
    if !fs.ro {
        // Mark the volume "in use": not valid until a clean unmount.
        let state = le16(&fs.sb, 0x3A);
        put16(&mut fs.sb, 0x3A, state & !STATE_VALID);
        let mc = le16(&fs.sb, 0x34);
        put16(&mut fs.sb, 0x34, mc.wrapping_add(1));
        put32(&mut fs.sb, 0x2C, ramfs::now() as u32);
        let now = ramfs::now();
        fs.write_super(now)?;
        disk.flush()?;
    }
    let read_only = fs.ro;
    let block_size = fs.bs as u32;
    let ext = Arc::new(Ext4 { fs: crate::sync::Spinlock::new(fs), ro: read_only });
    let dynfs: Arc<dyn FsBackend> = ext.clone();
    let root_di = ext.fs.lock().read_inode(ROOT_INO)?;
    if !root_di.is_dir() {
        println!("ext4: cannot mount: the root inode is not a directory");
        return Err(EINVAL);
    }
    let mut walker = Walker {
        ext: ext.clone(),
        dynfs: dynfs.clone(),
        dev,
        seen_dirs: BTreeSet::new(),
        links: BTreeMap::new(),
        created: 0,
        skipped: 0,
        visits: 0,
        warnings: 0,
    };
    let root = walker.backed(ramfs::new_dir(), &root_di, ROOT_INO).map_err(|e| e)?;
    walker.walk(root_di, root.clone());
    let info = MountInfo { entries: walker.created, skipped: walker.skipped, block_size, read_only, journal_replayed: replayed };
    drop(walker);
    Ok((root, dynfs, info))
}
