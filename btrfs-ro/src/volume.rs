use crate::crc::{crc32c, name_hash};
use crate::error::{Error, Result};
use crate::inflate::zlib_decompress;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// The device, addressed in bytes from the start of the Btrfs volume.
pub trait ReadAt {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()>;
}

const SB_OFFSETS: [u64; 3] = [64 << 10, 64 << 20, 256 << 30];
const HDR: usize = 101;
const ITEM_SZ: usize = 25;
const PTR_SZ: usize = 33;
const MAX_LEVEL: u8 = 7;
const MAX_CHUNKS: usize = 1 << 16;
const MAX_DIR_ENTRIES: u64 = 1 << 24;
const MAX_NODE_VISITS: u32 = 1 << 22;
const MAX_EXTENT: usize = 1 << 20;

// Keys
const INODE_ITEM: u8 = 1;
const DIR_ITEM: u8 = 84;
const DIR_INDEX: u8 = 96;
const EXTENT_DATA: u8 = 108;
const ROOT_ITEM: u8 = 132;
const CHUNK_ITEM: u8 = 228;
const CHUNK_TREE: u64 = 3;
const FS_TREE: u64 = 5;
const FIRST_INO: u64 = 256;

const INCOMPAT_KNOWN: u64 = 1 | 2 | 4 | 8 | 16 | 32 | 64 | 256 | 512 | 1024 | 2048 | 65536;
const METADATA_UUID: u64 = 1024;

/// Subvolume ids are kept in the upper bits of a record number, object ids in the lower 40.
const OBJ_BITS: u32 = 40;
const OBJ_MASK: u64 = (1 << OBJ_BITS) - 1;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Key {
    obj: u64,
    ty: u8,
    off: u64,
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
fn key_at(b: &[u8], o: usize) -> Key {
    Key { obj: le64(b, o), ty: b[o + 8], off: le64(b, o + 9) }
}

/// Pack (subvolume id, object id) into the single number used as inode number.
pub fn pack(subvol: u64, obj: u64) -> Option<u64> {
    if obj > OBJ_MASK || subvol >= 1 << (64 - OBJ_BITS) {
        return None;
    }
    Some(subvol << OBJ_BITS | obj)
}

/// Split a record number into (subvolume id, object id).
pub fn unpack(record: u64) -> (u64, u64) {
    (record >> OBJ_BITS, record & OBJ_MASK)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    CharDev,
    BlockDev,
}

#[derive(Clone, Debug)]
pub struct Stat {
    /// Packed (subvolume, object id).
    pub record: u64,
    pub kind: Kind,
    /// Full st_mode including the type bits.
    pub mode: u32,
    pub size: u64,
    /// Bytes allocated (inode `nbytes`).
    pub allocated: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    /// Inode flags (NODATASUM 1, NODATACOW 2, READONLY 4, COMPRESS 0x10 ...).
    pub flags: u64,
    /// (seconds since 1970, nanoseconds)
    pub atime: (i64, u32),
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
    pub otime: (i64, u32),
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    /// Packed (subvolume, object id); for a subvolume entry the root directory of that subvolume.
    pub record: u64,
    pub kind: Kind,
    pub is_dir: bool,
    /// True if the entry is a subvolume (its record belongs to another FS tree).
    pub is_subvolume: bool,
    /// DIR_INDEX sequence number (creation order within the directory).
    pub index: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct StatFs {
    pub cluster_size: u64,
    pub total_clusters: u64,
    pub free_clusters: u64,
}

struct Chunk {
    logical: u64,
    length: u64,
    /// Physical offset of the copy we read (first stripe on this device).
    phys: u64,
}

pub struct Volume<R: ReadAt> {
    dev: R,
    sectorsize: u32,
    nodesize: u32,
    fsid: [u8; 16],
    generation: u64,
    root_bytenr: u64,
    total_bytes: u64,
    bytes_used: u64,
    label: String,
    log_root: u64,
    default_subvol: u64,
    chunks: Vec<Chunk>,
    /// (subvolume id, bytenr of its FS tree root), sorted by id; read once at open.
    subvols: Vec<(u64, u64)>,
}

struct Node {
    buf: Vec<u8>,
    level: u8,
    n: usize,
}

impl Node {
    fn key(&self, i: usize) -> Key {
        key_at(&self.buf, HDR + i * if self.level == 0 { ITEM_SZ } else { PTR_SZ })
    }
    fn item(&self, i: usize) -> &[u8] {
        let o = HDR + i * ITEM_SZ;
        let (off, size) = (le32(&self.buf, o + 17) as usize, le32(&self.buf, o + 21) as usize);
        &self.buf[HDR + off..HDR + off + size] // bounds validated in read_node
    }
    fn child(&self, i: usize) -> u64 {
        le64(&self.buf, HDR + i * PTR_SZ + 17)
    }
}

impl<R: ReadAt> Volume<R> {
    pub fn open(dev: R, device_len: u64) -> Result<Self> {
        let mut best: Option<(u64, Vec<u8>)> = None;
        let mut saw_magic = false;
        for &off in &SB_OFFSETS {
            if off.checked_add(4096).is_none_or(|e| e > device_len) {
                continue;
            }
            let mut sb = vec![0u8; 4096];
            if dev.read_at(off, &mut sb).is_err() {
                continue;
            }
            if &sb[64..72] != b"_BHRfS_M" {
                continue;
            }
            saw_magic = true;
            if le64(&sb, 48) != off || le32(&sb, 0) != crc32c(&sb[32..]) {
                continue;
            }
            let g = le64(&sb, 72);
            if best.as_ref().is_none_or(|(bg, _)| g > *bg) {
                best = Some((g, sb));
            }
        }
        let Some((generation, sb)) = best else { return Err(if saw_magic { Error::Corrupt } else { Error::NotBtrfs }) };
        if le16(&sb, 196) != 0 {
            return Err(Error::Unsupported); // only crc32c
        }
        let (sectorsize, nodesize) = (le32(&sb, 144), le32(&sb, 148));
        let ok = |v: u32, lo: u32| v.is_power_of_two() && (lo..=65536).contains(&v);
        if !ok(sectorsize, 512) || !ok(nodesize, 4096) || nodesize < sectorsize {
            return Err(Error::Corrupt);
        }
        let incompat = le64(&sb, 188);
        if incompat & !INCOMPAT_KNOWN != 0 {
            return Err(Error::Unsupported); // RAID56, zoned, extent-tree-v2, raid-stripe-tree, ...
        }
        if le64(&sb, 136) != 1 {
            return Err(Error::Unsupported); // multi-device
        }
        let total_bytes = le64(&sb, 112);
        if total_bytes == 0 {
            return Err(Error::Corrupt);
        }
        let mut fsid = [0u8; 16];
        fsid.copy_from_slice(if incompat & METADATA_UUID != 0 { &sb[571..587] } else { &sb[32..48] });
        let end = sb[299..555].iter().position(|&c| c == 0).unwrap_or(256);
        let label: String = sb[299..299 + end].iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect();
        let mut v = Volume {
            dev,
            sectorsize,
            nodesize,
            fsid,
            generation,
            root_bytenr: le64(&sb, 80),
            total_bytes,
            bytes_used: le64(&sb, 120),
            label,
            log_root: le64(&sb, 96),
            default_subvol: FS_TREE,
            chunks: Vec::new(),
            subvols: Vec::new(),
        };
        // Bootstrap chunks from the superblock, then the real chunk tree.
        let sz = le32(&sb, 160) as usize;
        if sz > 2048 {
            return Err(Error::Corrupt);
        }
        let arr = &sb[811..811 + sz];
        let mut p = 0;
        while p < arr.len() {
            if arr.len() - p < 17 + 48 {
                return Err(Error::Corrupt);
            }
            let k = key_at(arr, p);
            if k.ty != CHUNK_ITEM {
                return Err(Error::Corrupt);
            }
            let used = v.add_chunk(k.off, &arr[p + 17..])?;
            p += 17 + used;
        }
        let chunk_root = le64(&sb, 88);
        let mut found: Vec<(u64, Vec<u8>)> = Vec::new();
        v.walk(chunk_root, Key { obj: 0, ty: 0, off: 0 }, &mut |k, d| {
            if k.obj == 256 && k.ty == CHUNK_ITEM {
                if found.len() >= MAX_CHUNKS {
                    return Err(Error::TooBig);
                }
                found.push((k.off, d.to_vec()));
            }
            Ok(true)
        })?;
        for (logical, d) in found {
            v.add_chunk(logical, &d)?;
        }
        let _ = CHUNK_TREE;
        // Subvolume roots (ROOT_ITEMs of FS trees), kept in memory: every operation needs one.
        let mut subs: Vec<(u64, u64)> = Vec::new();
        v.walk(v.root_bytenr, Key { obj: 0, ty: 0, off: 0 }, &mut |k, d| {
            if k.ty == ROOT_ITEM && (k.obj == FS_TREE || k.obj >= FIRST_INO) && d.len() >= 239 {
                let b = le64(d, 176);
                // snapshots can carry several ROOT_ITEMs per id: the highest key offset is current
                if b != 0 {
                    if subs.len() >= MAX_CHUNKS {
                        return Err(Error::TooBig);
                    }
                    match subs.last_mut() {
                        Some(l) if l.0 == k.obj => l.1 = b,
                        _ => subs.push((k.obj, b)),
                    }
                }
            }
            Ok(true)
        })?;
        v.subvols = subs;
        // Default subvolume: DIR_ITEM "default" in the root tree directory (objectid = root_dir_objectid).
        let rd = le64(&sb, 128);
        if let Some((_, d)) = v.find_dir_item(v.root_bytenr, rd, b"default")? {
            if d.0.ty == ROOT_ITEM && d.0.obj >= FS_TREE {
                v.default_subvol = d.0.obj;
            }
        }
        // The default subvolume must exist.
        v.subvol_root(v.default_subvol)?;
        Ok(v)
    }

    /// Parse one chunk item (after its key); returns the number of bytes it occupies.
    fn add_chunk(&mut self, logical: u64, d: &[u8]) -> Result<usize> {
        if d.len() < 48 {
            return Err(Error::Corrupt);
        }
        let (length, ty, ns) = (le64(d, 0), le64(d, 24), le16(d, 44) as usize);
        let used = 48 + ns * 32;
        if ns == 0 || ns > 16 || d.len() < used || length == 0 || logical.checked_add(length).is_none() {
            return Err(Error::Corrupt);
        }
        if ty & (0x8 | 0x40 | 0x80 | 0x100) != 0 {
            return Err(Error::Unsupported); // striped or parity profiles need several devices
        }
        // One device: any stripe is on it (DUP / RAID1 keep identical copies); take the first.
        let phys = le64(d, 48 + 8);
        if self.chunks.iter().any(|c| c.logical == logical) {
            return Ok(used);
        }
        if self.chunks.len() >= MAX_CHUNKS {
            return Err(Error::TooBig);
        }
        let at = self.chunks.partition_point(|c| c.logical < logical);
        self.chunks.insert(at, Chunk { logical, length, phys });
        Ok(used)
    }

    fn read_logical(&self, mut logical: u64, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let i = self.chunks.partition_point(|c| c.logical <= logical);
            let c = i.checked_sub(1).and_then(|i| self.chunks.get(i)).ok_or(Error::Corrupt)?;
            let rel = logical - c.logical;
            if rel >= c.length {
                return Err(Error::Corrupt);
            }
            let n = ((c.length - rel).min(buf.len() as u64)) as usize;
            let phys = c.phys.checked_add(rel).ok_or(Error::Corrupt)?;
            let (head, tail) = buf.split_at_mut(n);
            self.dev.read_at(phys, head).map_err(|_| Error::Io)?;
            buf = tail;
            logical = logical.checked_add(n as u64).ok_or(Error::Corrupt)?;
        }
        Ok(())
    }

    // ---- tree access -------------------------------------------------------

    fn read_node(&self, bytenr: u64, expect_level: Option<u8>) -> Result<Node> {
        let mut buf = vec![0u8; self.nodesize as usize];
        self.read_logical(bytenr, &mut buf)?;
        if le32(&buf, 0) != crc32c(&buf[32..]) || le64(&buf, 48) != bytenr || buf[32..48] != self.fsid {
            return Err(Error::Corrupt);
        }
        let level = buf[100];
        if level > MAX_LEVEL || expect_level.is_some_and(|e| e != level) {
            return Err(Error::Corrupt);
        }
        let n = le32(&buf, 96) as usize;
        let per = if level == 0 { ITEM_SZ } else { PTR_SZ };
        if n.checked_mul(per).is_none_or(|b| HDR + b > buf.len()) {
            return Err(Error::Corrupt);
        }
        let node = Node { buf, level, n };
        let mut prev: Option<Key> = None;
        for i in 0..n {
            let k = node.key(i);
            if prev.is_some_and(|p| k < p) {
                return Err(Error::Corrupt);
            }
            prev = Some(k);
            if level == 0 {
                let o = HDR + i * ITEM_SZ;
                let (off, size) = (le32(&node.buf, o + 17) as usize, le32(&node.buf, o + 21) as usize);
                if off.checked_add(size).is_none_or(|e| HDR + e > node.buf.len()) {
                    return Err(Error::Corrupt);
                }
            }
        }
        Ok(node)
    }

    /// Visit items with key >= `from` in order until the callback returns false.
    fn walk(&self, root: u64, from: Key, cb: &mut dyn FnMut(&Key, &[u8]) -> Result<bool>) -> Result<()> {
        let mut visits = 0u32;
        self.walk_node(root, None, from, cb, &mut visits)?;
        Ok(())
    }

    fn walk_node(&self, bytenr: u64, level: Option<u8>, from: Key, cb: &mut dyn FnMut(&Key, &[u8]) -> Result<bool>, visits: &mut u32) -> Result<bool> {
        *visits += 1;
        if *visits > MAX_NODE_VISITS {
            return Err(Error::TooBig);
        }
        let node = self.read_node(bytenr, level)?;
        if node.level == 0 {
            for i in 0..node.n {
                let k = node.key(i);
                if k < from {
                    continue;
                }
                if !cb(&k, node.item(i))? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let mut start = 0;
        for i in 0..node.n {
            if node.key(i) <= from {
                start = i;
            }
        }
        for i in start..node.n {
            if !self.walk_node(node.child(i), Some(node.level - 1), from, cb, visits)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The item with the greatest key <= `key`.
    fn find_le(&self, root: u64, key: Key) -> Result<Option<(Key, Vec<u8>)>> {
        let mut node = self.read_node(root, None)?;
        let mut hops = 0;
        loop {
            hops += 1;
            if hops > 9 {
                return Err(Error::Corrupt);
            }
            let mut pick = None;
            for i in 0..node.n {
                if node.key(i) <= key {
                    pick = Some(i);
                }
            }
            let Some(i) = pick else { return Ok(None) };
            if node.level == 0 {
                return Ok(Some((node.key(i), node.item(i).to_vec())));
            }
            node = self.read_node(node.child(i), Some(node.level - 1))?;
        }
    }

    /// First item with key >= `from` whose objectid and type are those of `from` (or None).
    fn first_at(&self, root: u64, from: Key) -> Result<Option<(Key, Vec<u8>)>> {
        let mut out = None;
        self.walk(root, from, &mut |k, d| {
            if k.obj == from.obj && k.ty == from.ty {
                out = Some((*k, d.to_vec()));
            }
            Ok(false)
        })?;
        Ok(out)
    }

    /// Bytenr of the root node of subvolume `id`'s FS tree.
    fn subvol_root(&self, id: u64) -> Result<u64> {
        match self.subvols.binary_search_by_key(&id, |s| s.0) {
            Ok(i) => Ok(self.subvols[i].1),
            Err(_) => Err(Error::NotFound),
        }
    }

    /// Parse the packed dir items of `d`; callback gets (location key, type, name).
    fn dir_items(d: &[u8], f: &mut dyn FnMut(Key, u8, &[u8]) -> bool) -> Result<()> {
        let mut p = 0;
        while p < d.len() {
            if d.len() - p < 30 {
                return Err(Error::Corrupt);
            }
            let (dl, nl) = (le16(d, p + 25) as usize, le16(d, p + 27) as usize);
            let end = p + 30 + nl + dl;
            if end > d.len() {
                return Err(Error::Corrupt);
            }
            if !f(key_at(d, p), d[p + 29], &d[p + 30..p + 30 + nl]) {
                return Ok(());
            }
            p = end;
        }
        Ok(())
    }

    /// Look up `name` in directory `dir` of the tree at `root` through the DIR_ITEM hash.
    fn find_dir_item(&self, root: u64, dir: u64, name: &[u8]) -> Result<Option<(u64, (Key, u8))>> {
        let k = Key { obj: dir, ty: DIR_ITEM, off: name_hash(name) };
        let Some((fk, d)) = self.find_le(root, k)? else { return Ok(None) };
        if fk != k {
            return Ok(None);
        }
        let mut hit = None;
        Self::dir_items(&d, &mut |loc, ty, n| {
            if n == name {
                hit = Some((loc, ty));
                return false;
            }
            true
        })?;
        Ok(hit.map(|h| (0, h)))
    }

    // ---- public API ----------------------------------------------------------

    /// Record number of the root directory of the default subvolume.
    pub fn root(&self) -> u64 {
        pack(self.default_subvol, FIRST_INO).unwrap_or(0)
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn uuid(&self) -> [u8; 16] {
        self.fsid
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn sector_size(&self) -> u32 {
        self.sectorsize
    }
    pub fn node_size(&self) -> u32 {
        self.nodesize
    }
    pub fn cluster_size(&self) -> u64 {
        self.sectorsize as u64
    }
    pub fn default_subvolume(&self) -> u64 {
        self.default_subvol
    }
    /// True if the filesystem has a log tree (fsync data not yet replayed: the view may be stale).
    pub fn has_log_tree(&self) -> bool {
        self.log_root != 0
    }
    /// No unreplayed log tree.  Reading never needs it, but a read-write mode would.
    pub fn is_clean(&self) -> bool {
        self.log_root == 0
    }

    pub fn statfs(&self) -> Result<StatFs> {
        let s = self.sectorsize as u64;
        let total = self.total_bytes / s;
        let used = self.bytes_used.div_ceil(s).min(total);
        Ok(StatFs { cluster_size: s, total_clusters: total, free_clusters: total - used })
    }

    fn inode_item(&self, record: u64) -> Result<(u64, u64, Vec<u8>)> {
        let (sub, obj) = unpack(record);
        let root = self.subvol_root(sub)?;
        let k = Key { obj, ty: INODE_ITEM, off: 0 };
        match self.find_le(root, k)? {
            Some((fk, d)) if fk == k && d.len() >= 160 => Ok((root, sub, d)),
            Some((fk, _)) if fk == k => Err(Error::Corrupt),
            _ => Err(Error::NotFound),
        }
    }

    pub fn stat(&self, record: u64) -> Result<Stat> {
        let (_, _, d) = self.inode_item(record)?;
        let mode = le32(&d, 52);
        let kind = match mode & 0o170000 {
            0o040000 => Kind::Dir,
            0o120000 => Kind::Symlink,
            0o010000 => Kind::Fifo,
            0o140000 => Kind::Socket,
            0o020000 => Kind::CharDev,
            0o060000 => Kind::BlockDev,
            0o100000 => Kind::File,
            _ => return Err(Error::Corrupt),
        };
        let ts = |o: usize| (le64(&d, o) as i64, le32(&d, o + 8).min(999_999_999));
        Ok(Stat {
            record,
            kind,
            mode,
            size: le64(&d, 16),
            allocated: le64(&d, 24),
            nlink: le32(&d, 40),
            uid: le32(&d, 44),
            gid: le32(&d, 48),
            rdev: le64(&d, 56),
            flags: le64(&d, 64),
            atime: ts(112),
            ctime: ts(124),
            mtime: ts(136),
            otime: ts(148),
        })
    }

    fn make_entry(&self, sub: u64, index: u64, loc: Key, ty: u8, name: &[u8]) -> Option<DirEntry> {
        let name = core::str::from_utf8(name).ok()?;
        if name.is_empty() || name.contains(['/', '\0']) {
            return None;
        }
        let kind = match ty & 0x7f {
            1 => Kind::File,
            2 => Kind::Dir,
            3 => Kind::CharDev,
            4 => Kind::BlockDev,
            5 => Kind::Fifo,
            6 => Kind::Socket,
            7 => Kind::Symlink,
            _ => return None,
        };
        let (record, is_subvolume) = match loc.ty {
            INODE_ITEM => (pack(sub, loc.obj)?, false),
            ROOT_ITEM => (pack(loc.obj, FIRST_INO)?, true),
            _ => return None,
        };
        Some(DirEntry { name: String::from(name), record, kind, is_dir: kind == Kind::Dir || is_subvolume, is_subvolume, index })
    }

    /// Visit the entries of directory `dir` in creation order.  The callback returns false to stop.
    pub fn read_dir(&self, dir: u64, visit: &mut dyn FnMut(&DirEntry) -> bool) -> Result<()> {
        let (root, sub, d) = self.inode_item(dir)?;
        if le32(&d, 52) & 0o170000 != 0o040000 {
            return Err(Error::NotDir);
        }
        let obj = unpack(dir).1;
        let mut count = 0u64;
        self.walk(root, Key { obj, ty: DIR_INDEX, off: 0 }, &mut |k, item| {
            if k.obj != obj || k.ty != DIR_INDEX {
                return Ok(false);
            }
            count += 1;
            if count > MAX_DIR_ENTRIES {
                return Err(Error::TooBig);
            }
            let mut go = true;
            Self::dir_items(item, &mut |loc, ty, name| {
                if let Some(e) = self.make_entry(sub, k.off, loc, ty, name) {
                    go = visit(&e);
                }
                go
            })?;
            Ok(go)
        })
    }

    pub fn lookup(&self, dir: u64, name: &str) -> Result<DirEntry> {
        let (root, sub, d) = self.inode_item(dir)?;
        if le32(&d, 52) & 0o170000 != 0o040000 {
            return Err(Error::NotDir);
        }
        match self.find_dir_item(root, unpack(dir).1, name.as_bytes())? {
            Some((_, (loc, ty))) => self.make_entry(sub, 0, loc, ty, name.as_bytes()).ok_or(Error::Corrupt),
            None => Err(Error::NotFound),
        }
    }

    /// Decompress or copy the bytes of one extent item: returns (data, start of the file range it covers, length of range).
    fn extent_bytes(&self, item: &[u8], off_in_ext: u64, want: usize, out: &mut [u8]) -> Result<usize> {
        // `item` is the file extent item; copies up to `want` bytes starting at `off_in_ext` of the extent's range.
        if item.len() < 21 {
            return Err(Error::Corrupt);
        }
        let (comp, enc, other, ty) = (item[16], item[17], le16(item, 18), item[20]);
        if enc != 0 || other != 0 {
            return Err(Error::Unsupported);
        }
        let ram = le64(item, 8);
        let dec = |raw: &[u8], skip: u64| -> Result<Vec<u8>> {
            let limit = ram.min(MAX_EXTENT as u64) as usize;
            if ram > MAX_EXTENT as u64 {
                return Err(Error::TooBig);
            }
            let v = match comp {
                1 => zlib_decompress(raw, limit)?,
                c => return Err(Error::Compression(c)),
            };
            let _ = skip;
            Ok(v)
        };
        if ty == 0 {
            // inline
            let raw = &item[21..];
            let data: Vec<u8>;
            let src: &[u8] = if comp == 0 {
                raw
            } else {
                data = dec(raw, 0)?;
                &data
            };
            let start = usize::try_from(off_in_ext).map_err(|_| Error::Corrupt)?;
            let avail = src.len().saturating_sub(start);
            let n = avail.min(want);
            out[..n].copy_from_slice(&src[start..start + n]);
            return Ok(n);
        }
        if item.len() < 53 {
            return Err(Error::Corrupt);
        }
        let (disk, disk_len, offset, num) = (le64(item, 21), le64(item, 29), le64(item, 37), le64(item, 45));
        let n = (num.saturating_sub(off_in_ext)).min(want as u64) as usize;
        if ty == 2 || disk == 0 {
            out[..n].fill(0); // preallocated or hole extent
            return Ok(n);
        }
        if ty != 1 {
            return Err(Error::Corrupt);
        }
        if comp == 0 {
            let at = disk.checked_add(offset).and_then(|v| v.checked_add(off_in_ext)).ok_or(Error::Corrupt)?;
            if offset.checked_add(num).is_none_or(|e| e > disk_len) {
                return Err(Error::Corrupt);
            }
            self.read_logical(at, &mut out[..n])?;
            return Ok(n);
        }
        if disk_len > MAX_EXTENT as u64 {
            return Err(Error::TooBig);
        }
        let mut raw = vec![0u8; disk_len as usize];
        self.read_logical(disk, &mut raw)?;
        let plain = dec(&raw, 0)?;
        let start = offset.checked_add(off_in_ext).ok_or(Error::Corrupt)? as usize;
        let got = plain.len().saturating_sub(start).min(n);
        out[..got].copy_from_slice(&plain[start..start + got]);
        out[got..n].fill(0); // the extent is shorter than it claims: reads as zeros
        Ok(n)
    }

    /// Read from regular file `record` at `offset`.  Returns fewer bytes than asked only at end of file.
    pub fn read_file(&self, record: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (root, _, d) = self.inode_item(record)?;
        match le32(&d, 52) & 0o170000 {
            0o100000 | 0o120000 => {}
            0o040000 => return Err(Error::IsDir),
            _ => return Err(Error::Unsupported),
        }
        let size = le64(&d, 16);
        let obj = unpack(record).1;
        if offset >= size {
            return Ok(0);
        }
        let total = ((size - offset).min(buf.len() as u64)) as usize;
        let mut done = 0usize;
        while done < total {
            let pos = offset + done as u64;
            let left = total - done;
            let found = self.find_le(root, Key { obj, ty: EXTENT_DATA, off: pos })?;
            let mut step = 0usize;
            if let Some((k, item)) = found.filter(|(k, _)| k.obj == obj && k.ty == EXTENT_DATA) {
                // Length of the range this item covers.
                let covers = if item.len() >= 21 && item[20] == 0 { le64(&item, 8) } else if item.len() >= 53 { le64(&item, 45) } else { return Err(Error::Corrupt) };
                let end = k.off.checked_add(covers).ok_or(Error::Corrupt)?;
                if pos < end {
                    let take = left.min((end - pos).min(usize::MAX as u64) as usize);
                    step = self.extent_bytes(&item, pos - k.off, take, &mut buf[done..done + take])?;
                    if step == 0 {
                        // inline data shorter than ram_bytes: the rest of the range is zero
                        buf[done..done + take].fill(0);
                        step = take;
                    }
                }
            }
            if step == 0 {
                // A hole: up to the next extent of this file (or the end of the request).
                let next = self.first_at(root, Key { obj, ty: EXTENT_DATA, off: pos.saturating_add(1) })?;
                let until = next.map_or(u64::MAX, |(k, _)| k.off);
                step = left.min(until.saturating_sub(pos).max(1).min(usize::MAX as u64) as usize);
                buf[done..done + step].fill(0);
            }
            done += step;
        }
        Ok(total)
    }

    pub fn readlink(&self, record: u64) -> Result<String> {
        let st = self.stat(record)?;
        if st.kind != Kind::Symlink {
            return Err(Error::Unsupported);
        }
        if st.size == 0 || st.size > 4096 {
            return Err(Error::Corrupt);
        }
        let mut b = vec![0u8; st.size as usize];
        let n = self.read_file(record, 0, &mut b)?;
        b.truncate(n);
        String::from_utf8(b).map_err(|_| Error::Corrupt)
    }
}
