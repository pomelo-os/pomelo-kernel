//! Read-only APFS.  Written from Apple's public "Apple File System Reference" (object layout, Fletcher-64 checksum,
//! container superblock and checkpoint area, object map, B-trees, volume superblock, file-system records).
//!
//! # Supported
//! Container superblock (`NXSB`) and the checkpoint descriptor area (the newest valid checkpoint by transaction id);
//! the container object map; several volumes per container (selectable by index, default: the first volume whose
//! role is none/user/data); volume superblock (`APSB`); the volume object map; the file-system B-tree with inode,
//! directory-record, file-extent, extended-attribute and sibling-map records; data streams (sparse and zero-filled
//! extents read as zeros); symbolic links (`com.apple.fs.symlink`); hard links; decmpfs zlib files (types 3, 4).
//! Every object's Fletcher-64 checksum is verified.  Only the current state is read (snapshots are ignored).
//!
//! # Not supported (distinct errors)
//! Encrypted volumes / files ([`Error::Encrypted`]); fusion drives and unknown incompatible feature bits; sealed
//! system volumes; a non-contiguous checkpoint descriptor area; software-encrypted or "ghost"/cloned-crypto extents;
//! compressed-extent or "dataless" files; decmpfs types other than 3/4; extended attributes other than decmpfs,
//! resource forks and symlink targets are not exposed; resource forks as files; snapshots.
//!
//! # Limits (hostile input)
//! One object is read per B-tree node (<= 64 KiB); tree depth <= 16, node visits per query <= 2^20; <= 2^20
//! extents per file; every block number is checked against the container size before it is read.
use crate::decmpfs::{self, Decmpfs};
use crate::{Error, ReadAt, Result};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

pub const ROOT_DIR_ID: u64 = 2;
const MAX_DEPTH: usize = 16;
const MAX_VISITS: u32 = 1 << 20;
const MAX_EXTENTS: usize = 1 << 20;
const MAX_ENTRIES: usize = 4_000_000;
const MAX_LINK: usize = 4096;
const MAX_DESC_SCAN: u32 = 1 << 14;

const T_INODE: u64 = 3;
const T_XATTR: u64 = 4;
const T_FILE_EXTENT: u64 = 8;
const T_DIR_REC: u64 = 9;
const T_SIBLING_MAP: u64 = 12;
const OBJ_ID_MASK: u64 = 0x0fff_ffff_ffff_ffff;

fn le16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Fletcher-64 over the object minus its first eight bytes, as the reference defines it.
pub fn fletcher64(block: &[u8]) -> u64 {
    const M: u64 = 0xffff_ffff;
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in block.get(8..).unwrap_or(&[]).chunks_exact(4) {
        s1 += u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64;
        s2 += s1;
        // keep the sums small: block sizes are <= 64 KiB, so one reduction per word is not needed, but cheap enough per 256 words
        if s2 >= 1 << 60 {
            s1 %= M;
            s2 %= M;
        }
    }
    s1 %= M;
    s2 %= M;
    let c1 = M - ((s1 + s2) % M);
    let c2 = M - ((s1 + c1) % M);
    (c2 << 32) | c1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Special,
}

#[derive(Debug, Clone)]
pub struct Stat {
    pub id: u64,
    pub parent: u64,
    pub kind: Kind,
    /// Permission bits (0o7777).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub nlink: u32,
    pub mtime: i64,
    pub atime: i64,
    pub ctime: i64,
    pub bsd_flags: u32,
    pub rdev: u32,
    /// Id under which the file's extents are stored.
    pub private_id: u64,
    pub compressed: bool,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub stat: Stat,
}

#[derive(Debug, Clone)]
pub struct VolInfo {
    pub index: usize,
    pub oid: u64,
    pub name: String,
    pub role: u16,
    pub encrypted: bool,
    pub sealed: bool,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Copy)]
struct Extent {
    logical: u64,
    len: u64,
    phys: u64,
}

pub struct File {
    pub stat: Stat,
    ext: Vec<Extent>,
    size: u64,
    comp: Option<Decmpfs>,
    rsrc: Vec<Extent>,
    rsrc_size: u64,
}

impl File {
    pub fn size(&self) -> u64 {
        self.size
    }
}

struct Bnode {
    buf: Vec<u8>,
    flags: u16,
    level: u16,
    nkeys: usize,
    toc: usize,
    toc_len: usize,
    key_start: usize,
    val_end: usize,
}

const BT_ROOT: u16 = 1;
const BT_LEAF: u16 = 2;
const BT_FIXED: u16 = 4;

impl Bnode {
    fn parse(buf: Vec<u8>) -> Result<Bnode> {
        let bs = buf.len();
        let flags = le16(&buf, 32);
        let level = le16(&buf, 34);
        let nkeys = le32(&buf, 36) as usize;
        let (toc_off, toc_len) = (le16(&buf, 40) as usize, le16(&buf, 42) as usize);
        let toc = 56 + toc_off;
        let key_start = toc + toc_len;
        let val_end = if flags & BT_ROOT != 0 { bs.checked_sub(40).ok_or(Error::Corrupt)? } else { bs };
        let esize = if flags & BT_FIXED != 0 { 4 } else { 8 };
        if key_start > val_end || nkeys.checked_mul(esize).is_none_or(|n| n > toc_len) || (flags & BT_LEAF != 0) != (level == 0) {
            return Err(Error::Corrupt);
        }
        Ok(Bnode { buf, flags, level, nkeys, toc, toc_len, key_start, val_end })
    }

    fn leaf(&self) -> bool {
        self.flags & BT_LEAF != 0
    }

    /// Entry `i` as (key, value).  `fixed` gives (key size, value size) for fixed-size trees.
    fn entry(&self, i: usize, fixed: (usize, usize)) -> Result<(&[u8], &[u8])> {
        if i >= self.nkeys || self.toc_len == 0 {
            return Err(Error::Corrupt);
        }
        let (ko, kl, vo, vl) = if self.flags & BT_FIXED != 0 {
            let o = self.toc + i * 4;
            (le16(&self.buf, o) as usize, fixed.0, le16(&self.buf, o + 2) as usize, if self.leaf() { fixed.1 } else { 8 })
        } else {
            let o = self.toc + i * 8;
            (le16(&self.buf, o) as usize, le16(&self.buf, o + 2) as usize, le16(&self.buf, o + 4) as usize, le16(&self.buf, o + 6) as usize)
        };
        let ks = self.key_start.checked_add(ko).ok_or(Error::Corrupt)?;
        let ke = ks.checked_add(kl).ok_or(Error::Corrupt)?;
        if ke > self.val_end || vo == 0xffff || vo > self.val_end || vo < vl {
            return Err(Error::Corrupt);
        }
        let vs = self.val_end - vo;
        if vs < self.key_start {
            return Err(Error::Corrupt);
        }
        Ok((&self.buf[ks..ke], &self.buf[vs..vs + vl]))
    }
}

pub struct Container<R: ReadAt> {
    dev: R,
    bs: usize,
    block_count: u64,
    xid: u64,
    omap_root: u64,
    fs_oids: Vec<u64>,
}

struct VolSb {
    oid: u64,
    xid: u64,
    block: Vec<u8>,
}

impl<R: ReadAt> Container<R> {
    fn read_obj(dev: &R, bs: usize, block_count: u64, paddr: u64) -> Result<Vec<u8>> {
        if paddr >= block_count {
            return Err(Error::Corrupt);
        }
        let mut b = Vec::new();
        b.try_reserve_exact(bs).map_err(|_| Error::TooBig)?;
        b.resize(bs, 0);
        dev.read_at(paddr * bs as u64, &mut b).map_err(|_| Error::Io)?;
        if le64(&b, 0) != fletcher64(&b) {
            return Err(Error::Corrupt);
        }
        Ok(b)
    }

    pub fn open(dev: R, len: u64) -> Result<Self> {
        let mut b0 = alloc::vec![0u8; 4096];
        if len < 4096 || dev.read_at(0, &mut b0).is_err() {
            return Err(Error::NotApfs);
        }
        if &b0[32..36] != b"NXSB" {
            return Err(Error::NotApfs);
        }
        let bs = le32(&b0, 36) as usize;
        if !bs.is_power_of_two() || !(4096..=65536).contains(&bs) {
            return Err(Error::Corrupt);
        }
        let block_count = le64(&b0, 40);
        if block_count == 0 || block_count.checked_mul(bs as u64).is_none_or(|n| n > len) {
            return Err(Error::Corrupt); // truncated image, or a lying header
        }
        let sb0 = Self::read_obj(&dev, bs, block_count, 0)?;
        let mut best = sb0;
        // the checkpoint descriptor area holds newer copies of the superblock
        let desc_blocks = le32(&best, 104);
        if desc_blocks & 0x8000_0000 != 0 {
            return Err(Error::Unsupported("APFS container with a non-contiguous checkpoint area"));
        }
        let desc_base = le64(&best, 112);
        if desc_blocks == 0 || desc_base.checked_add(desc_blocks as u64).is_none_or(|e| e > block_count) {
            return Err(Error::Corrupt);
        }
        let mut blk = alloc::vec![0u8; bs];
        for i in 0..desc_blocks.min(MAX_DESC_SCAN) as u64 {
            if dev.read_at((desc_base + i) * bs as u64, &mut blk).is_err() {
                return Err(Error::Io);
            }
            if le32(&blk, 24) & 0xffff != 1 || &blk[32..36] != b"NXSB" || le64(&blk, 0) != fletcher64(&blk) || le32(&blk, 36) as usize != bs {
                continue;
            }
            if le64(&blk, 16) > le64(&best, 16) && le64(&blk, 40) == block_count {
                best.copy_from_slice(&blk);
            }
        }
        let sb = best;
        let incompat = le64(&sb, 64);
        if incompat & 0x100 != 0 {
            return Err(Error::Unsupported("APFS fusion drive container (needs the second device): not supported"));
        }
        if incompat & !0x3 != 0 {
            return Err(Error::Unsupported("APFS container with unknown incompatible features"));
        }
        if incompat & 0x2 == 0 {
            return Err(Error::Unsupported("APFS container version 1 (pre-release format): not supported"));
        }
        let max_fs = le32(&sb, 180) as usize;
        if max_fs > 100 {
            return Err(Error::Corrupt);
        }
        let fs_oids: Vec<u64> = (0..max_fs).map(|i| le64(&sb, 184 + 8 * i)).filter(|&o| o != 0).collect();
        // container object map
        let omap = Self::read_obj(&dev, bs, block_count, le64(&sb, 160))?;
        if le32(&omap, 24) & 0xffff != 0x0b {
            return Err(Error::Corrupt);
        }
        if le32(&omap, 32) & 0x1e != 0 {
            return Err(Error::Encrypted); // the object map itself is (de|en)crypting or rolling keys
        }
        Ok(Container { dev, bs, block_count, xid: le64(&sb, 16), omap_root: le64(&omap, 48), fs_oids })
    }

    fn block(&self, paddr: u64) -> Result<Vec<u8>> {
        Self::read_obj(&self.dev, self.bs, self.block_count, paddr)
    }

    fn vol_sb(&self, oid: u64) -> Result<VolSb> {
        let (paddr, _) = omap_lookup(&|p| self.block(p), self.bs, self.omap_root, oid, self.xid)?.ok_or(Error::Corrupt)?;
        let block = self.block(paddr)?;
        if le32(&block, 24) & 0xffff != 0x0d || &block[32..36] != b"APSB" {
            return Err(Error::Corrupt);
        }
        Ok(VolSb { oid, xid: le64(&block, 16), block })
    }

    pub fn transaction_id(&self) -> u64 {
        self.xid
    }

    pub fn block_size(&self) -> usize {
        self.bs
    }

    pub fn block_count(&self) -> u64 {
        self.block_count
    }

    /// The volumes of the container (a volume whose superblock cannot be read is left out).
    pub fn volumes(&self) -> Vec<VolInfo> {
        let mut v = Vec::new();
        for (i, &oid) in self.fs_oids.iter().enumerate() {
            if let Ok(sb) = self.vol_sb(oid) {
                v.push(info_of(i, &sb));
            }
        }
        v
    }

    /// Index of the volume to use when none is asked for: the first with role none, user or data.
    pub fn default_volume(&self) -> Option<usize> {
        let vols = self.volumes();
        vols.iter().find(|v| matches!(v.role, 0 | 2 | 0x40)).or(vols.first()).map(|v| v.index)
    }

    /// Open volume `idx` (position in `nx_fs_oid`); consumes the container.
    pub fn open_volume(self, idx: usize) -> Result<Volume<R>> {
        let oid = *self.fs_oids.get(idx).ok_or(Error::NotFound)?;
        let sb = self.vol_sb(oid)?;
        let b = &sb.block;
        let (incompat, fs_flags) = (le64(b, 56), le64(b, 264));
        if fs_flags & 1 == 0 {
            return Err(Error::Encrypted);
        }
        if incompat & 0x20 != 0 {
            return Err(Error::Unsupported("sealed APFS system volume: not supported"));
        }
        if incompat & 0x10 != 0 {
            return Err(Error::Unsupported("APFS volume with an incomplete restore"));
        }
        if incompat & !0x4f != 0 {
            return Err(Error::Unsupported("APFS volume with unknown incompatible features"));
        }
        // the volume's own object map (physical)
        let vom = self.block(le64(b, 128))?;
        if le32(&vom, 24) & 0xffff != 0x0b {
            return Err(Error::Corrupt);
        }
        if le32(&vom, 32) & 0x1e != 0 {
            return Err(Error::Encrypted);
        }
        let name_end = b[704..960].iter().position(|&c| c == 0).unwrap_or(256);
        let name = String::from_utf8_lossy(&b[704..704 + name_end]).into_owned();
        Ok(Volume {
            dev: self.dev,
            bs: self.bs,
            block_count: self.block_count,
            xid: sb.xid,
            omap_root: le64(&vom, 48),
            root_oid: le64(b, 136),
            name,
            role: le16(b, 964),
            case_insensitive: incompat & 0x9 != 0,
            alloc_count: le64(b, 88),
            num_files: le64(b, 184),
            num_dirs: le64(b, 192),
            vol_oid: sb.oid,
        })
    }
}

fn info_of(i: usize, sb: &VolSb) -> VolInfo {
    let b = &sb.block;
    let name_end = b[704..960].iter().position(|&c| c == 0).unwrap_or(256);
    VolInfo {
        index: i,
        oid: sb.oid,
        name: String::from_utf8_lossy(&b[704..704 + name_end]).into_owned(),
        role: le16(b, 964),
        encrypted: le64(b, 264) & 1 == 0,
        sealed: le64(b, 56) & 0x20 != 0,
        case_insensitive: le64(b, 56) & 0x9 != 0,
    }
}

/// Object map lookup: the newest mapping of `oid` with xid <= `xid`.  Returns (paddr, flags).
fn omap_lookup(read: &dyn Fn(u64) -> Result<Vec<u8>>, bs: usize, root: u64, oid: u64, xid: u64) -> Result<Option<(u64, u32)>> {
    let mut node = Bnode::parse(read(root)?)?;
    if node.flags & BT_ROOT == 0 || node.flags & BT_FIXED == 0 {
        return Err(Error::Corrupt);
    }
    let info = &node.buf[bs - 40..];
    if le32(info, 8) != 16 || le32(info, 12) != 16 {
        return Err(Error::Corrupt);
    }
    let want = (oid, xid);
    for _ in 0..=MAX_DEPTH {
        let n = node.nkeys;
        let mut chosen = None;
        for i in 0..n {
            let (k, _) = node.entry(i, (16, 16))?;
            if (le64(k, 0), le64(k, 8)) <= want {
                chosen = Some(i);
            } else {
                break;
            }
        }
        let Some(i) = chosen else { return Ok(None) };
        let (k, v) = node.entry(i, (16, 16))?;
        if node.leaf() {
            if le64(k, 0) != oid {
                return Ok(None);
            }
            let flags = le32(v, 0);
            if flags & 1 != 0 {
                return Ok(None); // deleted mapping
            }
            if flags & 0x4 != 0 {
                return Err(Error::Encrypted);
            }
            return Ok(Some((le64(v, 8), flags)));
        }
        let child = Bnode::parse(read(le64(v, 0))?)?;
        if child.level + 1 != node.level || child.flags & BT_ROOT != 0 {
            return Err(Error::Corrupt);
        }
        node = child;
    }
    Err(Error::Corrupt)
}

pub struct Volume<R: ReadAt> {
    dev: R,
    bs: usize,
    block_count: u64,
    xid: u64,
    omap_root: u64,
    root_oid: u64,
    name: String,
    role: u16,
    case_insensitive: bool,
    alloc_count: u64,
    num_files: u64,
    num_dirs: u64,
    vol_oid: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct StatFs {
    pub block_size: u32,
    pub total_blocks: u64,
    pub used_blocks: u64,
    pub files: u64,
    pub dirs: u64,
}

fn key_id_type(k: &[u8]) -> (u64, u64) {
    let h = le64(k, 0);
    (h & OBJ_ID_MASK, h >> 60)
}

impl<R: ReadAt> Volume<R> {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn role(&self) -> u16 {
        self.role
    }
    pub fn is_case_insensitive(&self) -> bool {
        self.case_insensitive
    }
    pub fn object_id(&self) -> u64 {
        self.vol_oid
    }
    pub fn statfs(&self) -> StatFs {
        StatFs { block_size: self.bs as u32, total_blocks: self.block_count, used_blocks: self.alloc_count.min(self.block_count), files: self.num_files, dirs: self.num_dirs }
    }

    fn block(&self, paddr: u64) -> Result<Vec<u8>> {
        Container::<R>::read_obj(&self.dev, self.bs, self.block_count, paddr)
    }

    /// A virtual object of the volume (a tree node): resolved through the volume object map.
    fn virt(&self, oid: u64) -> Result<Vec<u8>> {
        let (paddr, _) = omap_lookup(&|p| self.block(p), self.bs, self.omap_root, oid, self.xid)?.ok_or(Error::Corrupt)?;
        self.block(paddr)
    }

    /// Visit the leaf records of the file-system tree in key order, starting at the first key that does not compare
    /// `Less` than the target; the visitor returns false to stop.
    fn scan(&self, ord: &dyn Fn(&[u8]) -> Ordering, visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool>) -> Result<()> {
        let root = Bnode::parse(self.virt(self.root_oid)?)?;
        if root.flags & BT_ROOT == 0 || root.flags & BT_FIXED != 0 || root.level as usize >= MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        let mut budget = MAX_VISITS;
        self.scan_node(&root, ord, visit, &mut budget, true)?;
        Ok(())
    }

    fn scan_node(&self, node: &Bnode, ord: &dyn Fn(&[u8]) -> Ordering, visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool>, budget: &mut u32, seeking: bool) -> Result<bool> {
        if node.leaf() {
            for i in 0..node.nkeys {
                let (k, v) = node.entry(i, (0, 0))?;
                if seeking && ord(k) == Ordering::Less {
                    continue;
                }
                if !visit(k, v)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let mut start = 0;
        if seeking {
            for i in 0..node.nkeys {
                let (k, _) = node.entry(i, (0, 0))?;
                if ord(k) == Ordering::Less {
                    start = i;
                } else {
                    break;
                }
            }
        }
        for i in start..node.nkeys {
            if *budget == 0 {
                return Err(Error::Corrupt);
            }
            *budget -= 1;
            let (_, v) = node.entry(i, (0, 0))?;
            if v.len() < 8 {
                return Err(Error::Corrupt);
            }
            let child = Bnode::parse(self.virt(le64(v, 0))?)?;
            if child.level + 1 != node.level || child.flags & BT_ROOT != 0 || child.flags & BT_FIXED != 0 {
                return Err(Error::Corrupt);
            }
            if !self.scan_node(&child, ord, visit, budget, seeking && i == start)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// All records of (`id`, `ty`): calls `f(key, value)` for each.
    fn records(&self, id: u64, ty: u64, f: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool>) -> Result<()> {
        let ord = |k: &[u8]| key_id_type(k).cmp(&(id, ty));
        self.scan(&ord, &mut |k, v| match key_id_type(k).cmp(&(id, ty)) {
            Ordering::Less => Ok(true),
            Ordering::Equal => f(k, v),
            Ordering::Greater => Ok(false),
        })
    }

    fn parse_inode(&self, id: u64, v: &[u8]) -> Result<Stat> {
        if v.len() < 92 {
            return Err(Error::Corrupt);
        }
        let mode = le16(v, 80) as u32;
        let kind = match mode & 0o170000 {
            0o040000 => Kind::Dir,
            0o120000 => Kind::Symlink,
            0o100000 | 0 => Kind::File,
            _ => Kind::Special,
        };
        let mut st = Stat {
            id,
            parent: le64(v, 0),
            kind,
            mode: mode & 0o7777,
            uid: le32(v, 72),
            gid: le32(v, 76),
            size: 0,
            nlink: if kind == Kind::Dir { 2 } else { (le32(v, 56) as i32).max(1) as u32 },
            mtime: (le64(v, 24) / 1_000_000_000) as i64,
            atime: (le64(v, 40) / 1_000_000_000) as i64,
            ctime: (le64(v, 32) / 1_000_000_000) as i64,
            bsd_flags: le32(v, 68),
            rdev: 0,
            private_id: le64(v, 8),
            compressed: le32(v, 68) & 0x20 != 0,
        };
        // extended fields: a blob of (type, flags, size) descriptors followed by their 8-byte aligned data
        let x = &v[92..];
        if x.len() >= 4 {
            let num = le16(x, 0) as usize;
            let used = le16(x, 2) as usize;
            let hdr = 4 + num * 4;
            if hdr > x.len() || used > x.len() - 4 || num > 64 {
                return Err(Error::Corrupt);
            }
            let mut off = hdr;
            for i in 0..num {
                let (ty, sz) = (x[4 + i * 4], le16(x, 6 + i * 4) as usize);
                let data = x.get(off..off + sz).ok_or(Error::Corrupt)?;
                match ty {
                    8 => st.size = le64(data, 0),
                    14 => st.rdev = le32(data, 0),
                    _ => {}
                }
                off += (sz + 7) & !7;
            }
        }
        if st.kind == Kind::Dir {
            st.size = 0;
        }
        if st.compressed && st.size == 0 {
            st.size = le64(v, 84); // uncompressed size is also in the fixed part
        }
        Ok(st)
    }

    fn inode(&self, id: u64) -> Result<Option<Stat>> {
        let mut found = None;
        let mut err = None;
        self.records(id, T_INODE, &mut |_, v| {
            match self.parse_inode(id, v) {
                Ok(s) => found = Some(s),
                Err(e) => err = Some(e),
            }
            Ok(false)
        })?;
        err.map_or(Ok(found), Err)
    }

    /// List a directory.  The private directory is hidden; hard links resolve to the shared inode.
    pub fn read_dir(&self, dir: u64, visit: &mut dyn FnMut(&DirEntry) -> bool) -> Result<()> {
        let mut raw: Vec<(String, u64)> = Vec::new();
        let mut err = None;
        self.records(dir, T_DIR_REC, &mut |k, v| {
            if raw.len() >= MAX_ENTRIES {
                err = Some(Error::TooBig);
                return Ok(false);
            }
            let nm = k.get(8..).unwrap_or(&[]);
            // hashed key: (len+hash u32, name); plain key: (len u16, name).  Choose by what fits the key length exactly.
            let hashed_len = (le32(nm, 0) & 0x3ff) as usize;
            let (name_bytes, ok) = if nm.len() >= 4 && hashed_len >= 1 && 4 + hashed_len == nm.len() {
                (&nm[4..4 + hashed_len], true)
            } else {
                let l = le16(nm, 0) as usize;
                (nm.get(2..2 + l).unwrap_or(&[]), l >= 1 && 2 + l == nm.len())
            };
            if !ok || name_bytes.last() != Some(&0) {
                err = Some(Error::Corrupt);
                return Ok(false);
            }
            let Ok(name) = core::str::from_utf8(&name_bytes[..name_bytes.len() - 1]) else {
                return Ok(true); // not representable
            };
            if name.is_empty() || name.contains('/') || name.contains('\0') || name == "." || name == ".." {
                return Ok(true);
            }
            raw.push((String::from(name), le64(v, 0)));
            Ok(true)
        })?;
        if let Some(e) = err {
            return Err(e);
        }
        for (name, file_id) in raw {
            let st = match self.inode(file_id)? {
                Some(s) => s,
                None => {
                    // hard-link maps: the record may name a sibling id instead of the inode
                    let mut target = None;
                    self.records(file_id, T_SIBLING_MAP, &mut |_, v| {
                        target = Some(le64(v, 0));
                        Ok(false)
                    })?;
                    match target.and_then(|t| self.inode(t).transpose()) {
                        Some(r) => r?,
                        None => continue,
                    }
                }
            };
            if st.id == 3 && st.parent == 1 {
                continue; // "private-dir"
            }
            if !visit(&DirEntry { name, stat: st }) {
                break;
            }
        }
        Ok(())
    }

    pub fn lookup(&self, dir: u64, name: &str) -> Result<DirEntry> {
        let mut found = None;
        let ci = self.case_insensitive;
        let want: String = if ci { name.chars().flat_map(|c| c.to_lowercase()).collect() } else { String::from(name) };
        self.read_dir(dir, &mut |e| {
            let n: String = if ci { e.name.chars().flat_map(|c| c.to_lowercase()).collect() } else { e.name.clone() };
            if n == want {
                found = Some(e.clone());
                return false;
            }
            true
        })?;
        found.ok_or(Error::NotFound)
    }

    /// An extended attribute: `Ok(Some((embedded data or stream descriptor, is_stream)))`.
    fn xattr_raw(&self, id: u64, name: &str) -> Result<Option<(Vec<u8>, bool)>> {
        let mut out = None;
        let mut err = None;
        self.records(id, T_XATTR, &mut |k, v| {
            let l = le16(k, 8) as usize;
            let Some(n) = k.get(10..10 + l) else {
                err = Some(Error::Corrupt);
                return Ok(false);
            };
            if n.last() != Some(&0) || &n[..n.len() - 1] != name.as_bytes() {
                return Ok(true);
            }
            let (flags, dl) = (le16(v, 0), le16(v, 2) as usize);
            match v.get(4..4 + dl) {
                Some(d) if flags & 2 != 0 => out = Some((Vec::from(d), false)),
                Some(d) if flags & 1 != 0 => out = Some((Vec::from(d), true)),
                _ => err = Some(Error::Corrupt),
            }
            Ok(false)
        })?;
        err.map_or(Ok(out), Err)
    }

    fn extents_of(&self, id: u64) -> Result<Vec<Extent>> {
        let mut v: Vec<Extent> = Vec::new();
        let mut err = None;
        let bs = self.bs as u64;
        self.records(id, T_FILE_EXTENT, &mut |k, val| {
            if v.len() >= MAX_EXTENTS {
                err = Some(Error::TooBig);
                return Ok(false);
            }
            let (logical, lf, phys, crypto) = (le64(k, 8), le64(val, 0), le64(val, 8), le64(val, 16));
            let len = lf & 0x00ff_ffff_ffff_ffff;
            if crypto != 0 {
                err = Some(Error::Encrypted);
                return Ok(false);
            }
            let end_ok = phys == 0 || phys.checked_add(len.div_ceil(bs)).is_some_and(|e| e <= self.block_count);
            let prev_end = v.last().map_or(0, |p| p.logical + p.len);
            if len == 0 || len % bs != 0 || logical % bs != 0 || !end_ok || logical < prev_end || logical.checked_add(len).is_none() {
                err = Some(Error::Corrupt);
                return Ok(false);
            }
            v.push(Extent { logical, len, phys });
            Ok(true)
        })?;
        err.map_or(Ok(v), Err)
    }

    fn read_extents(&self, ext: &[Extent], size: u64, off: u64, buf: &mut [u8]) -> Result<usize> {
        if off >= size {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(size - off) as usize;
        let mut done = 0usize;
        let mut pos = off;
        let mut idx = ext.partition_point(|e| e.logical + e.len <= pos);
        while done < n {
            let want = n - done;
            match ext.get(idx) {
                Some(e) if e.logical <= pos => {
                    let inside = pos - e.logical;
                    let c = ((e.len - inside) as usize).min(want);
                    if e.phys == 0 {
                        buf[done..done + c].fill(0);
                    } else {
                        let at = e.phys.checked_mul(self.bs as u64).and_then(|b| b.checked_add(inside)).ok_or(Error::Corrupt)?;
                        self.dev.read_at(at, &mut buf[done..done + c]).map_err(|_| Error::Io)?;
                    }
                    done += c;
                    pos += c as u64;
                    idx += 1;
                }
                other => {
                    // a hole before the next extent (or after the last): zeros
                    let gap = other.map_or(u64::MAX, |e| e.logical - pos).min(want as u64) as usize;
                    buf[done..done + gap].fill(0);
                    done += gap;
                    pos += gap as u64;
                }
            }
        }
        Ok(n)
    }

    /// Announced size of a compressed file we cannot decode (so the file keeps its real size and reads fail with the error).
    pub fn compressed_size(&self, st: &Stat) -> Option<u64> {
        let (x, stream) = self.xattr_raw(st.id, decmpfs::XATTR_NAME).ok()??;
        if stream {
            return None;
        }
        decmpfs::header_size(&x)
    }

    pub fn open_file(&self, st: &Stat) -> Result<File> {
        if st.kind == Kind::Dir {
            return Err(Error::IsDir);
        }
        if st.compressed {
            if let Some((x, stream)) = self.xattr_raw(st.id, decmpfs::XATTR_NAME)? {
                if stream {
                    return Err(Error::Unsupported("decmpfs attribute stored in a stream"));
                }
                let (rsrc, rsrc_size) = if decmpfs::needs_resource_fork(&x) {
                    let (d, stream) = self.xattr_raw(st.id, "com.apple.ResourceFork")?.ok_or(Error::Corrupt)?;
                    if !stream || d.len() < 8 + 8 {
                        return Err(Error::Unsupported("embedded resource fork in a compressed file"));
                    }
                    (self.extents_of(le64(&d, 0))?, le64(&d, 8))
                } else {
                    (Vec::new(), 0)
                };
                let comp = Decmpfs::open(&x, rsrc_size, &|o, b| self.read_extents(&rsrc, rsrc_size, o, b))?;
                return Ok(File { stat: st.clone(), ext: Vec::new(), size: comp.size(), comp: Some(comp), rsrc, rsrc_size });
            }
        }
        let ext = if st.size > 0 { self.extents_of(st.private_id)? } else { Vec::new() };
        Ok(File { stat: st.clone(), ext, size: st.size, comp: None, rsrc: Vec::new(), rsrc_size: 0 })
    }

    pub fn read_file(&self, f: &File, off: u64, buf: &mut [u8]) -> Result<usize> {
        match &f.comp {
            None => self.read_extents(&f.ext, f.size, off, buf),
            Some(d) => d.read(off, buf, &|o, b| self.read_extents(&f.rsrc, f.rsrc_size, o, b)),
        }
    }

    pub fn readlink(&self, st: &Stat) -> Result<String> {
        if st.kind != Kind::Symlink {
            return Err(Error::Corrupt);
        }
        let (d, stream) = self.xattr_raw(st.id, "com.apple.fs.symlink")?.ok_or(Error::Corrupt)?;
        if stream || d.len() > MAX_LINK {
            return Err(Error::Corrupt);
        }
        let end = d.iter().position(|&c| c == 0).unwrap_or(d.len());
        Ok(String::from_utf8_lossy(&d[..end]).into_owned())
    }
}
