//! Read-only HFS+ and HFSX.  Written from Apple's public Technical Note TN1150 ("HFS Plus Volume Format").
//!
//! # Supported
//! HFS+ (version 4) and HFSX (version 5, case-sensitive when the catalog says binary compare); B-tree catalog,
//! extents-overflow and attributes files; data forks with overflow extents; hard links to files (`hlnk`/`hfs+`
//! pointing into the private data directory); symbolic links; device nodes / FIFOs / sockets (listed as special);
//! decmpfs-compressed files: type 3 (zlib in the `com.apple.decmpfs` attribute) and type 4 (zlib blocks in the
//! resource fork).
//!
//! # Not supported (distinct errors)
//! The classic HFS "BD" signature and HFS wrappers; directory hard links (skipped, counted in
//! [`Volume::skipped`]); decmpfs types other than 3/4 (LZVN, LZFSE, ...: `Unsupported`); resource forks as files
//! (only the data fork is exposed); the journal is not replayed (a volume that was not cleanly unmounted may show
//! stale metadata, see [`Volume::is_clean`]); extended attributes other than decmpfs are not exposed.
//!
//! # Names
//! Names are UTF-16 (decomposed) on disk and UTF-8 here, unchanged.  A `/` stored on disk is shown as `:`.
//! Case-insensitive volumes compare names by Unicode simple lower-casing; HFSX compares exactly.
use crate::decmpfs::{self, Decmpfs};
use crate::{Error, ReadAt, Result};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering as AO};
use core::cmp::Ordering;

pub const ROOT_ID: u32 = 2;
const MAX_EXTENTS: usize = 1 << 20;
const MAX_ENTRIES: usize = 4_000_000;
const MAX_TREE_DEPTH: u16 = 16;
const UNIX_EPOCH_1904: i64 = 2_082_844_800;
const MAX_LINK: u64 = 4096;
pub const HIDDEN_DATA_DIR: &str = "\0\0\0\0HFS+ Private Data";
const HIDDEN_DIR_DIR: &str = ".HFS+ Private Directory Data\r";

fn be16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}
fn be32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn be64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ext {
    pub start: u32,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Fork {
    pub size: u64,
    pub blocks: u32,
    pub ext: [Ext; 8],
}

fn fork(b: &[u8], o: usize) -> Fork {
    let mut f = Fork { size: be64(b, o), blocks: be32(b, o + 12), ext: [Ext::default(); 8] };
    for (i, e) in f.ext.iter_mut().enumerate() {
        *e = Ext { start: be32(b, o + 16 + i * 8), count: be32(b, o + 20 + i * 8) };
    }
    f
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    /// Character/block device, FIFO or socket.
    Special,
}

#[derive(Debug, Clone)]
pub struct Stat {
    pub id: u32,
    pub kind: Kind,
    /// Permission bits (0o7777).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Logical size of the data fork (for decmpfs files see [`Volume::open_file`]).
    pub size: u64,
    pub nlink: u32,
    pub mtime: i64,
    pub atime: i64,
    pub ctime: i64,
    /// BSD flags (owner flags | admin flags << 16 in the on-disk layout).
    pub flags: u32,
    pub rdev: u32,
    pub data: Fork,
    pub rsrc: Fork,
    pub compressed: bool,
    pub file_type: [u8; 4],
    pub creator: [u8; 4],
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub stat: Stat,
}

#[derive(Clone, Copy)]
struct Run {
    fb: u64,
    start: u32,
    count: u32,
}

struct Tree {
    runs: Vec<Run>,
    size: u64,
    node_size: u32,
    depth: u16,
    root: u32,
    first_leaf: u32,
    total_nodes: u32,
}

impl Tree {
    fn empty() -> Tree {
        Tree { runs: Vec::new(), size: 0, node_size: 0, depth: 0, root: 0, first_leaf: 0, total_nodes: 0 }
    }
}

struct Node(Vec<u8>);

impl Node {
    fn kind(&self) -> i8 {
        self.0.get(8).copied().unwrap_or(0) as i8
    }
    fn height(&self) -> u8 {
        self.0.get(9).copied().unwrap_or(0)
    }
    fn nrec(&self) -> usize {
        be16(&self.0, 10) as usize
    }
    fn flink(&self) -> u32 {
        be32(&self.0, 0)
    }
    fn rec(&self, i: usize) -> Result<&[u8]> {
        let sz = self.0.len();
        let n = self.nrec();
        if i >= n {
            return Err(Error::Corrupt);
        }
        let a = be16(&self.0, sz - 2 * (i + 1)) as usize;
        let b = be16(&self.0, sz - 2 * (i + 2)) as usize;
        let table = sz - 2 * (n + 1);
        if a < 14 || a > b || b > table {
            return Err(Error::Corrupt);
        }
        Ok(&self.0[a..b])
    }
}

/// Key and payload of a record (the payload starts at the next even offset after the key).
fn split_key(r: &[u8]) -> Result<(&[u8], &[u8])> {
    let kl = be16(r, 0) as usize + 2;
    let ds = (kl + 1) & !1;
    if kl > r.len() || ds > r.len() {
        return Err(Error::Corrupt);
    }
    Ok((&r[..kl], &r[ds..]))
}

pub struct Volume<R: ReadAt> {
    dev: R,
    block_size: u32,
    total_blocks: u32,
    free_blocks: u32,
    attributes: u32,
    file_count: u32,
    folder_count: u32,
    version: u16,
    case_sensitive: bool,
    created: i64,
    extents: Tree,
    catalog: Tree,
    attrs: Option<Tree>,
    private_dir: u32,
    skipped: AtomicU32,
    label: String,
}

#[derive(Debug, Clone, Copy)]
pub struct StatFs {
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub files: u32,
    pub folders: u32,
}

/// An opened file: resolved extents of the data fork and, for decmpfs files, the compression state.
pub struct File {
    pub stat: Stat,
    runs: Vec<Run>,
    size: u64,
    comp: Option<Decmpfs>,
    rsrc_runs: Vec<Run>,
    rsrc_size: u64,
}

impl File {
    /// Size of the file as the user sees it (the uncompressed size for decmpfs files).
    pub fn size(&self) -> u64 {
        self.size
    }
}

fn utf16_name(units: &[u8]) -> Option<String> {
    let it = units.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
    let mut s = String::new();
    for r in char::decode_utf16(it) {
        let c = r.ok()?;
        s.push(if c == '/' { ':' } else { c });
    }
    Some(s)
}

fn fold(s: &str) -> String {
    s.chars().flat_map(|c| c.to_lowercase()).collect()
}

fn time(t: u32) -> i64 {
    if t == 0 { 0 } else { t as i64 - UNIX_EPOCH_1904 }
}

impl<R: ReadAt> Volume<R> {
    pub fn open(dev: R, len: u64) -> Result<Self> {
        if len < 1024 + 512 {
            return Err(Error::NotHfs);
        }
        let mut vh = [0u8; 512];
        dev.read_at(1024, &mut vh).map_err(|_| Error::Io)?;
        let sig = be16(&vh, 0);
        let version = be16(&vh, 2);
        let hfsx = match (sig, version) {
            (0x482b, 4) => false,
            (0x4858, 5) => true,
            (0x482b, _) | (0x4858, _) => return Err(Error::Unsupported("unknown HFS+ volume header version")),
            _ => {
                let mut mdb = [0u8; 2];
                if dev.read_at(1024, &mut mdb).is_ok() && mdb == *b"BD" {
                    return Err(Error::Unsupported("classic HFS (or an HFS wrapper around HFS+): not supported"));
                }
                return Err(Error::NotHfs);
            }
        };
        let block_size = be32(&vh, 40);
        let total_blocks = be32(&vh, 44);
        if !block_size.is_power_of_two() || !(512..=(1 << 24)).contains(&block_size) || total_blocks == 0 {
            return Err(Error::Corrupt);
        }
        if (total_blocks as u64) * (block_size as u64) > len {
            return Err(Error::Corrupt); // the volume claims more space than the medium has (truncated image)
        }
        let mut v = Volume {
            dev,
            block_size,
            total_blocks,
            free_blocks: be32(&vh, 48),
            attributes: be32(&vh, 4),
            file_count: be32(&vh, 32),
            folder_count: be32(&vh, 36),
            version,
            case_sensitive: false,
            created: time(be32(&vh, 16)),
            extents: Tree::empty(),
            catalog: Tree::empty(),
            attrs: None,
            private_dir: 0,
            skipped: AtomicU32::new(0),
            label: String::new(),
        };
        let (ext_f, cat_f, attr_f) = (fork(&vh, 192), fork(&vh, 272), fork(&vh, 352));
        // The extents file has no overflow of its own: its eight header extents are all there is.
        let runs = v.runs_from_header(&ext_f)?;
        v.extents = v.open_tree(runs, ext_f.size)?;
        let runs = v.fork_runs(4, 0, &cat_f)?;
        v.catalog = v.open_tree(runs, cat_f.size)?;
        if attr_f.size > 0 {
            let runs = v.fork_runs(8, 0, &attr_f)?;
            v.attrs = Some(v.open_tree(runs, attr_f.size)?);
        }
        if v.catalog.total_nodes == 0 {
            return Err(Error::Corrupt);
        }
        // case sensitivity: HFSX with the binary-compare key compare type
        if hfsx {
            let h = v.read_node_raw(&v.catalog, 0)?;
            v.case_sensitive = h.0.get(14 + 37).copied() == Some(0xbc);
        }
        // the volume name is the name of the thread record of the root folder
        let mut label = String::new();
        // The folder thread for id 2 has key (parentID 2, ""), its data holds (parent 1, "volume name").
        let mut name_from_thread = None;
        v.scan_group(&v.catalog, ROOT_ID, &mut |k, d| {
            if be16(k, 6) == 0 && be16(d, 0) == 3 {
                let n = be16(d, 8) as usize;
                name_from_thread = d.get(10..10 + 2 * n).and_then(utf16_name);
            }
            true
        })?;
        if let Some(n) = name_from_thread {
            label = n;
        }
        v.label = label;
        let mut private = 0u32;
        v.read_dir_raw(ROOT_ID, &mut |n, s| {
            if n == HIDDEN_DATA_DIR && s.kind == Kind::Dir {
                private = s.id;
                return false;
            }
            true
        })?;
        v.private_dir = private;
        Ok(v)
    }

    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn block_size(&self) -> u32 {
        self.block_size
    }
    pub fn is_case_sensitive(&self) -> bool {
        self.case_sensitive
    }
    pub fn is_hfsx(&self) -> bool {
        self.version == 5
    }
    pub fn created(&self) -> i64 {
        self.created
    }
    /// False when the volume was not cleanly unmounted or is flagged inconsistent (the journal is not replayed).
    pub fn is_clean(&self) -> bool {
        self.attributes & 0x100 != 0 && self.attributes & 0x800 == 0
    }
    pub fn is_journaled(&self) -> bool {
        self.attributes & 0x2000 != 0
    }
    /// Entries skipped because they could not be represented or resolved (dangling hard links, directory hard links).
    pub fn skipped(&self) -> u32 {
        self.skipped.load(AO::Relaxed)
    }
    pub fn statfs(&self) -> StatFs {
        StatFs { block_size: self.block_size, total_blocks: self.total_blocks, free_blocks: self.free_blocks.min(self.total_blocks), files: self.file_count, folders: self.folder_count }
    }

    // ---- forks and extents -------------------------------------------------------------------------------

    fn push_run(&self, runs: &mut Vec<Run>, mapped: &mut u64, e: Ext) -> Result<()> {
        if e.count == 0 {
            return Ok(());
        }
        if e.start as u64 + e.count as u64 > self.total_blocks as u64 {
            return Err(Error::Corrupt);
        }
        if runs.len() >= MAX_EXTENTS {
            return Err(Error::TooBig);
        }
        runs.try_reserve(1).map_err(|_| Error::TooBig)?;
        runs.push(Run { fb: *mapped, start: e.start, count: e.count });
        *mapped += e.count as u64;
        Ok(())
    }

    fn runs_from_header(&self, f: &Fork) -> Result<Vec<Run>> {
        let mut runs = Vec::new();
        let mut mapped = 0u64;
        for e in f.ext {
            if e.count == 0 {
                break;
            }
            self.push_run(&mut runs, &mut mapped, e)?;
        }
        Ok(runs)
    }

    /// All extents of a fork: the eight in the record plus those of the extents-overflow file.
    fn fork_runs(&self, id: u32, ftype: u8, f: &Fork) -> Result<Vec<Run>> {
        let mut runs = self.runs_from_header(f)?;
        let mut mapped: u64 = runs.last().map_or(0, |r| r.fb + r.count as u64);
        let mut guard = 0usize;
        while mapped < f.blocks as u64 {
            guard += 1;
            if guard > MAX_EXTENTS || self.extents.node_size == 0 {
                return Err(Error::Corrupt);
            }
            let rec = self.overflow_lookup(id, ftype, mapped as u32)?.ok_or(Error::Corrupt)?;
            let before = mapped;
            for i in 0..8 {
                let e = Ext { start: be32(&rec, i * 8), count: be32(&rec, i * 8 + 4) };
                if e.count == 0 {
                    break;
                }
                self.push_run(&mut runs, &mut mapped, e)?;
            }
            if mapped == before {
                return Err(Error::Corrupt);
            }
        }
        if mapped * (self.block_size as u64) < f.size {
            return Err(Error::Corrupt);
        }
        Ok(runs)
    }

    fn overflow_lookup(&self, id: u32, ftype: u8, start: u32) -> Result<Option<[u8; 64]>> {
        let ord = |k: &[u8]| (be32(k, 4), k.get(2).copied().unwrap_or(0), be32(k, 8)).cmp(&(id, ftype, start));
        let Some(leaf) = self.find_leaf(&self.extents, &ord, false)? else { return Ok(None) };
        let mut found = None;
        self.scan(&self.extents, leaf, &mut |k, d| match ord(k) {
            Ordering::Less => Ok(true),
            Ordering::Equal => {
                if d.len() >= 64 {
                    let mut a = [0u8; 64];
                    a.copy_from_slice(&d[..64]);
                    found = Some(a);
                }
                Ok(false)
            }
            Ordering::Greater => Ok(false),
        })?;
        Ok(found)
    }

    fn read_runs(&self, runs: &[Run], size: u64, off: u64, buf: &mut [u8]) -> Result<usize> {
        if off >= size {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(size - off) as usize;
        let bs = self.block_size as u64;
        let mut pos = off;
        let mut done = 0usize;
        let mut idx = runs.partition_point(|r| (r.fb + r.count as u64) * bs <= pos);
        while done < n {
            let r = runs.get(idx).ok_or(Error::Corrupt)?;
            let rstart = r.fb * bs;
            if pos < rstart {
                return Err(Error::Corrupt);
            }
            let inside = pos - rstart;
            let avail = r.count as u64 * bs - inside;
            let chunk = avail.min((n - done) as u64) as usize;
            self.dev.read_at(r.start as u64 * bs + inside, &mut buf[done..done + chunk]).map_err(|_| Error::Io)?;
            done += chunk;
            pos += chunk as u64;
            idx += 1;
        }
        Ok(n)
    }

    // ---- B-trees ----------------------------------------------------------------------------------------

    fn open_tree(&self, runs: Vec<Run>, size: u64) -> Result<Tree> {
        let mut t = Tree { runs, size, node_size: 512, depth: 0, root: 0, first_leaf: 0, total_nodes: 1 };
        let mut hdr = [0u8; 512];
        if self.read_runs(&t.runs, t.size, 0, &mut hdr)? < 512 {
            return Err(Error::Corrupt);
        }
        if hdr[8] as i8 != 1 {
            return Err(Error::Corrupt);
        }
        let node_size = be16(&hdr, 14 + 18) as u32;
        if !node_size.is_power_of_two() || !(512..=65536).contains(&node_size) {
            return Err(Error::Corrupt);
        }
        let total = be32(&hdr, 14 + 22);
        if total == 0 || total as u64 * node_size as u64 > size {
            return Err(Error::Corrupt);
        }
        let depth = be16(&hdr, 14);
        if depth > MAX_TREE_DEPTH {
            return Err(Error::Corrupt);
        }
        let root = be32(&hdr, 14 + 2);
        let first_leaf = be32(&hdr, 14 + 10);
        if depth > 0 && (root == 0 || root >= total) || first_leaf >= total {
            return Err(Error::Corrupt);
        }
        t.node_size = node_size;
        t.total_nodes = total;
        t.depth = depth;
        t.root = if depth == 0 { 0 } else { root };
        t.first_leaf = first_leaf;
        Ok(t)
    }

    fn read_node_raw(&self, t: &Tree, n: u32) -> Result<Node> {
        if n >= t.total_nodes {
            return Err(Error::Corrupt);
        }
        let ns = t.node_size as usize;
        let mut buf = Vec::new();
        buf.try_reserve_exact(ns).map_err(|_| Error::TooBig)?;
        buf.resize(ns, 0);
        if self.read_runs(&t.runs, t.size, n as u64 * ns as u64, &mut buf)? < ns {
            return Err(Error::Corrupt);
        }
        let node = Node(buf);
        if 14 + 2 * (node.nrec() + 1) > ns {
            return Err(Error::Corrupt);
        }
        Ok(node)
    }

    /// Descend to the leaf where records `>= target` (strict: records `>= target` after the last key `< target`) begin.
    fn find_leaf(&self, t: &Tree, ord: &dyn Fn(&[u8]) -> Ordering, strict: bool) -> Result<Option<u32>> {
        if t.depth == 0 || t.root == 0 {
            return Ok(None);
        }
        let mut node = t.root;
        let mut height = t.depth as i32;
        for _ in 0..=t.depth {
            let nd = self.read_node_raw(t, node)?;
            match nd.kind() {
                -1 => return Ok(Some(node)),
                0 => {}
                _ => return Err(Error::Corrupt),
            }
            if nd.height() as i32 != height || nd.nrec() == 0 {
                return Err(Error::Corrupt);
            }
            height -= 1;
            let mut chosen = 0usize;
            for i in 0..nd.nrec() {
                let (k, _) = split_key(nd.rec(i)?)?;
                let c = ord(k);
                if (strict && c == Ordering::Less) || (!strict && c != Ordering::Greater) {
                    chosen = i;
                } else {
                    break;
                }
            }
            let r = nd.rec(chosen)?;
            let kl = be16(r, 0) as usize + 2;
            if kl + 4 > r.len() {
                return Err(Error::Corrupt);
            }
            node = be32(r, kl);
        }
        Err(Error::Corrupt)
    }

    /// Visit leaf records from the first record of leaf `start` onwards, following the forward links, until the
    /// visitor returns `false`.
    fn scan(&self, t: &Tree, start: u32, visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool>) -> Result<()> {
        let mut node = start;
        let mut visited = 0u64;
        loop {
            let nd = self.read_node_raw(t, node)?;
            if nd.kind() != -1 {
                return Err(Error::Corrupt);
            }
            for i in 0..nd.nrec() {
                let (k, d) = split_key(nd.rec(i)?)?;
                if !visit(k, d)? {
                    return Ok(());
                }
            }
            node = nd.flink();
            if node == 0 {
                return Ok(());
            }
            visited += 1;
            if visited > t.total_nodes as u64 {
                return Err(Error::Corrupt); // a cycle in the leaf chain
            }
        }
    }

    /// Visit all catalog records whose key has parent `id` (the visitor returns false to stop).
    fn scan_group(&self, t: &Tree, id: u32, visit: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        let Some(start) = self.find_leaf(t, &|k| be32(k, 2).cmp(&id), true)? else { return Ok(()) };
        self.scan(t, start, &mut |k, d| {
            let p = be32(k, 2);
            if p < id {
                return Ok(true);
            }
            if p > id {
                return Ok(false);
            }
            Ok(visit(k, d))
        })
    }

    // ---- catalog ------------------------------------------------------------------------------------------

    fn parse_record(&self, d: &[u8]) -> Option<Stat> {
        let t = be16(d, 0);
        let dir = match t {
            1 if d.len() >= 88 => true,
            2 if d.len() >= 248 => false,
            _ => return None,
        };
        let id = be32(d, 8);
        let bsd = 32;
        let (uid, gid) = (be32(d, bsd), be32(d, bsd + 4));
        let (admin, owner) = (d[bsd + 8] as u32, d[bsd + 9] as u32);
        let imode = be16(d, bsd + 10) as u32;
        let special = be32(d, bsd + 12);
        let fmt = imode & 0o170000;
        let kind = if dir {
            Kind::Dir
        } else {
            match fmt {
                0o120000 => Kind::Symlink,
                0 | 0o100000 => Kind::File,
                _ => Kind::Special,
            }
        };
        let perm = if imode & 0o7777 == 0 && fmt == 0 { if dir { 0o755 } else { 0o644 } } else { imode & 0o7777 };
        let mut st = Stat {
            id,
            kind,
            mode: perm,
            uid: if uid == 99 { 0 } else { uid },
            gid: if gid == 99 { 0 } else { gid },
            size: 0,
            nlink: 1,
            mtime: time(be32(d, 16)),
            atime: time(be32(d, 24)),
            ctime: time(be32(d, 20)),
            flags: owner | (admin << 16),
            rdev: 0,
            data: Fork::default(),
            rsrc: Fork::default(),
            compressed: false,
            file_type: [0; 4],
            creator: [0; 4],
        };
        if dir {
            st.nlink = 2;
        } else {
            st.file_type.copy_from_slice(&d[48..52]);
            st.creator.copy_from_slice(&d[52..56]);
            st.data = fork(d, 88);
            st.rsrc = fork(d, 168);
            st.size = st.data.size;
            st.compressed = owner & 0x20 != 0;
            st.rdev = special; // device number, or the inode number of a hard link record, or the link count of an inode record
        }
        Some(st)
    }

    /// Directory contents exactly as stored (no filtering, hard links not resolved).
    fn read_dir_raw(&self, dir: u32, visit: &mut dyn FnMut(&str, &Stat) -> bool) -> Result<()> {
        let mut err = None;
        let mut count = 0usize;
        self.scan_group(&self.catalog, dir, &mut |k, d| {
            let t = be16(d, 0);
            if t != 1 && t != 2 {
                return true;
            }
            let n = be16(k, 6) as usize;
            let Some(units) = k.get(8..8 + 2 * n) else {
                err = Some(Error::Corrupt);
                return false;
            };
            let Some(name) = utf16_name(units) else {
                self.skipped.fetch_add(1, AO::Relaxed);
                return true;
            };
            let Some(st) = self.parse_record(d) else {
                err = Some(Error::Corrupt);
                return false;
            };
            count += 1;
            if count > MAX_ENTRIES {
                err = Some(Error::TooBig);
                return false;
            }
            visit(&name, &st)
        })?;
        err.map_or(Ok(()), Err)
    }

    /// The inode record `iNode<num>` of the private data directory (a binary search of the catalog: the names there
    /// are ASCII, which every case rule orders the same way up to ASCII case folding).
    fn lookup_inode(&self, num: u32) -> Result<Option<Stat>> {
        if self.private_dir == 0 {
            return Ok(None);
        }
        let want: Vec<u16> = alloc::format!("iNode{}", num).encode_utf16().collect();
        let (parent, cs) = (self.private_dir, self.case_sensitive);
        let ord = |k: &[u8]| {
            let c = be32(k, 2).cmp(&parent);
            if c != Ordering::Equal {
                return c;
            }
            let n = be16(k, 6) as usize;
            let f = |u: u16| if !cs && (0x41..=0x5a).contains(&u) { u + 32 } else { u };
            for i in 0..n.min(want.len()) {
                let c = f(be16(k, 8 + 2 * i)).cmp(&f(want[i]));
                if c != Ordering::Equal {
                    return c;
                }
            }
            n.cmp(&want.len())
        };
        let Some(leaf) = self.find_leaf(&self.catalog, &ord, false)? else { return Ok(None) };
        let mut found = None;
        self.scan(&self.catalog, leaf, &mut |k, d| match ord(k) {
            Ordering::Less => Ok(true),
            Ordering::Equal => {
                found = self.parse_record(d);
                Ok(false)
            }
            Ordering::Greater => Ok(false),
        })?;
        Ok(found)
    }

    fn resolve_link(&self, st: &Stat, raw_special: u32) -> Result<Option<Stat>> {
        let _ = st;
        self.lookup_inode(raw_special)
    }

    /// List a directory.  Hidden metadata directories are not listed; file hard links are resolved to the shared
    /// inode (same `id`, `nlink` from the link count); names that cannot be represented are skipped.
    pub fn read_dir(&self, dir: u32, visit: &mut dyn FnMut(&DirEntry) -> bool) -> Result<()> {
        let mut stop_err = None;
        let mut pending: Vec<(String, Stat, u32)> = Vec::new();
        // Collect first: resolving links reads other parts of the catalog, which must not nest in the scan.
        self.read_dir_raw(dir, &mut |n, s| {
            pending.push((String::from(n), s.clone(), 0));
            pending.len() < MAX_ENTRIES
        })?;
        for (name, mut st, _) in pending {
            if name.is_empty() || name == "." || name == ".." || name.contains('\0') {
                if !(name.starts_with("\0\0\0\0HFS+")) {
                    self.skipped.fetch_add(1, AO::Relaxed);
                }
                continue;
            }
            if dir == ROOT_ID && name == HIDDEN_DIR_DIR {
                continue;
            }
            if st.kind == Kind::File && &st.file_type == b"hlnk" && &st.creator == b"hfs+" {
                // the inode number is in the BSD "special" field of the link record; re-read it from the record
                let num = st.rdev_or_link();
                match self.resolve_link(&st, num) {
                    Ok(Some(mut target)) => {
                        target.nlink = target.rdev.max(1);
                        target.rdev = 0;
                        st = target;
                    }
                    Ok(None) => {
                        self.skipped.fetch_add(1, AO::Relaxed);
                        continue;
                    }
                    Err(e) => {
                        stop_err = Some(e);
                        break;
                    }
                }
            } else if st.kind == Kind::File && &st.file_type == b"fdrp" && &st.creator == b"MACS" {
                self.skipped.fetch_add(1, AO::Relaxed); // directory hard link (Time Machine): not supported
                continue;
            } else if st.kind == Kind::File && st.mode & 0o170000 == 0 && &st.file_type == b"slnk" && &st.creator == b"rhap" {
                st.kind = Kind::Symlink;
            }
            // hard-linked inode records carry the link count in the same field
            if !visit(&DirEntry { name, stat: st }) {
                break;
            }
        }
        stop_err.map_or(Ok(()), Err)
    }

    /// Find `name` in `dir` (comparison per the volume's case rule).
    pub fn lookup(&self, dir: u32, name: &str) -> Result<DirEntry> {
        let want = if self.case_sensitive { String::from(name) } else { fold(name) };
        let mut found = None;
        self.read_dir(dir, &mut |e| {
            let n = if self.case_sensitive { e.name.clone() } else { fold(&e.name) };
            if n == want {
                found = Some(e.clone());
                return false;
            }
            true
        })?;
        found.ok_or(Error::NotFound)
    }

    /// Resolve an absolute path of directory names ("/" separated; no symlink following).
    pub fn lookup_path(&self, path: &str) -> Result<Option<DirEntry>> {
        let mut cur: Option<DirEntry> = None;
        let mut id = ROOT_ID;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let e = self.lookup(id, part)?;
            if e.stat.kind != Kind::Dir {
                id = 0;
            } else {
                id = e.stat.id;
            }
            cur = Some(e);
        }
        Ok(cur)
    }

    // ---- attributes and files -----------------------------------------------------------------------------

    /// Inline extended attribute `name` of file `id`.
    pub fn xattr(&self, id: u32, name: &str) -> Result<Option<Vec<u8>>> {
        let Some(t) = &self.attrs else { return Ok(None) };
        let Some(start) = self.find_leaf(t, &|k| be32(k, 4).cmp(&id), true)? else { return Ok(None) };
        let want: Vec<u16> = name.encode_utf16().collect();
        let mut out = None;
        let mut err = None;
        self.scan(t, start, &mut |k, d| {
            let fid = be32(k, 4);
            if fid < id {
                return Ok(true);
            }
            if fid > id {
                return Ok(false);
            }
            let n = be16(k, 12) as usize;
            let Some(units) = k.get(14..14 + 2 * n) else {
                err = Some(Error::Corrupt);
                return Ok(false);
            };
            let same = n == want.len() && units.chunks_exact(2).zip(&want).all(|(c, w)| u16::from_be_bytes([c[0], c[1]]) == *w);
            if !same {
                return Ok(true);
            }
            match be32(d, 0) {
                0x10 => {
                    let len = be32(d, 12) as usize;
                    match d.get(16..16usize.saturating_add(len)) {
                        Some(v) => out = Some(Vec::from(v)),
                        None => err = Some(Error::Corrupt),
                    }
                }
                _ => err = Some(Error::Unsupported("extended attribute stored in a fork")),
            }
            Ok(false)
        })?;
        err.map_or(Ok(out), Err)
    }

    /// Resolve extents and, for compressed files, the decmpfs state.
    pub fn open_file(&self, st: &Stat) -> Result<File> {
        if st.kind == Kind::Dir {
            return Err(Error::IsDir);
        }
        if st.compressed {
            return self.open_compressed(st);
        }
        let runs = self.fork_runs(st.id, 0, &st.data)?;
        Ok(File { stat: st.clone(), runs, size: st.data.size, comp: None, rsrc_runs: Vec::new(), rsrc_size: 0 })
    }

    /// Announced size of a compressed file we cannot decode (so the file keeps its real size and reads fail with the error).
    pub fn compressed_size(&self, st: &Stat) -> Option<u64> {
        decmpfs::header_size(&self.xattr(st.id, decmpfs::XATTR_NAME).ok()??)
    }

    fn open_compressed(&self, st: &Stat) -> Result<File> {
        let x = self.xattr(st.id, decmpfs::XATTR_NAME)?.ok_or(Error::Corrupt)?;
        let (rsrc_runs, rsrc_size) = if decmpfs::needs_resource_fork(&x) { (self.fork_runs(st.id, 0xff, &st.rsrc)?, st.rsrc.size) } else { (Vec::new(), 0) };
        let d = Decmpfs::open(&x, rsrc_size, &|off, buf| self.read_runs(&rsrc_runs, rsrc_size, off, buf))?;
        Ok(File { stat: st.clone(), runs: Vec::new(), size: d.size(), comp: Some(d), rsrc_runs, rsrc_size })
    }

    /// Read from a file; a short count means end of file.
    pub fn read_file(&self, f: &File, off: u64, buf: &mut [u8]) -> Result<usize> {
        match &f.comp {
            None => self.read_runs(&f.runs, f.size, off, buf),
            Some(d) => d.read(off, buf, &|o, b| self.read_runs(&f.rsrc_runs, f.rsrc_size, o, b)),
        }
    }

    pub fn readlink(&self, st: &Stat) -> Result<String> {
        if st.kind != Kind::Symlink {
            return Err(Error::Corrupt);
        }
        let f = self.open_file(st)?;
        if f.size() > MAX_LINK {
            return Err(Error::TooBig);
        }
        let mut b = alloc::vec![0u8; f.size() as usize];
        let n = self.read_file(&f, 0, &mut b)?;
        b.truncate(n);
        Ok(String::from_utf8_lossy(&b).into_owned())
    }
}

impl Stat {
    fn rdev_or_link(&self) -> u32 {
        self.rdev
    }
}
