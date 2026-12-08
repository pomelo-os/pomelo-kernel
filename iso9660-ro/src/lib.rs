//! Read-only ISO 9660 for untrusted media (`no_std` + `alloc`, no dependencies, no `unsafe`).
//!
//! Written from the public format descriptions: ECMA-119 (ISO 9660), the System Use Sharing Protocol
//! and Rock Ridge Interchange Protocol (IEEE P1281 / P1282) and the Joliet specification.
//!
//! # Use
//! Implement [`ReadAt`] for the device (byte offsets; the medium may be a 2048-byte-sector CD or a hybrid
//! disk image read in 512-byte units, the crate only issues byte-addressed reads), then
//! [`Volume::open`]`(dev, start, len)` where `start` is the byte offset of the ISO inside the device (a
//! partition or a file) and `len` its length.  [`Volume::root`] is the root directory; [`Volume::walk`]
//! visits the whole tree with loop, depth and entry limits; [`Volume::read_dir`], [`Volume::read`] give
//! single-step access.
//!
//! # Supported
//! Primary volume descriptor, Joliet (supplementary descriptor with UCS-2 names) when the volume has no
//! Rock Ridge, Rock Ridge (SP, CE continuation areas, NM, PX, SL, TF, PN, CL/PL/RE relocation), ISO levels
//! 1-3 names (`;1` stripped, shown in lower case like Linux), multi-extent files, files above 4 GiB,
//! logical block sizes 512/1024/2048, CD-XA system-use offsets, ISO images inside a partition or file.
//!
//! # Not supported (distinct errors)
//! Interleaved files (`Error::Unsupported`), sparse-file (SF) entries, logical block sizes other than
//! 512/1024/2048, UDF, multi-session volumes (the first session's tree is shown), El Torito is ignored.
//!
//! # Limits
//! A directory may be 32 MiB, a file may have 65536 extents, a Rock Ridge name is cut at 255 bytes, a
//! symlink target at 4095 bytes, continuation chains at 32 areas of 64 KiB.  Nothing here panics on
//! corrupt input; directory loops are detected by directory location.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
mod rr;

pub use error::{Error, Result};

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

/// Byte-addressed access to the device.
pub trait ReadAt {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Symlink,
    Fifo,
    Socket,
    CharDev,
    BlockDev,
}

/// One contiguous piece of a file.
#[derive(Clone, Copy, Debug)]
pub struct Extent {
    /// First logical block.
    pub lba: u32,
    /// Length in bytes.
    pub len: u32,
    /// Offset of this extent within the file.
    foff: u64,
}

/// A directory, file or other object, as described by its directory record (plus Rock Ridge).
#[derive(Clone, Debug)]
pub struct Node {
    /// Stable inode number: the byte position of the directory record inside the volume (never 0).
    pub ino: u64,
    pub kind: Kind,
    pub size: u64,
    /// Permission bits (0o7777).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Link count from Rock Ridge PX, else 1.
    pub nlink: u32,
    /// Rock Ridge file serial number (hard links share it); 0 if absent.
    pub serial: u64,
    pub mtime: i64,
    pub atime: i64,
    pub ctime: i64,
    /// Device number of character and block devices (Rock Ridge PN).
    pub rdev: u64,
    /// Target of a symbolic link.
    pub target: Option<String>,
    extents: Vec<Extent>,
    unsupported: Option<&'static str>,
}

impl Node {
    /// First logical block of the data; identifies a directory for loop detection.
    pub fn key(&self) -> u64 {
        self.extents.first().map_or(0, |e| e.lba as u64)
    }
}

pub const MAX_DIR_BYTES: u64 = 32 << 20;
const MAX_EXTENTS: usize = 65536;
const SECTOR: u64 = 2048;
const MAX_VD: u64 = 128;

/// Limits for [`Volume::walk`].
#[derive(Clone, Copy, Debug)]
pub struct WalkLimits {
    pub max_entries: usize,
    pub max_depth: usize,
    /// Total directory bytes the walk may read (the volume length is a sound choice: directories do not overlap).
    pub max_dir_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct WalkStats {
    pub entries: usize,
    pub dirs: usize,
    /// Entries or directories that could not be shown (bad names, unreadable directories, unsupported kinds).
    pub skipped: usize,
    /// Directories not entered because their location was seen already.
    pub loops: usize,
    /// Directories not entered because of the depth limit.
    pub too_deep: usize,
}

/// Which tree of the volume is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// Plain ISO 9660 names.
    Plain,
    /// Joliet (UCS-2) names.
    Joliet,
    /// Rock Ridge names, modes, owners, symlinks.
    RockRidge,
}

pub struct Volume<D> {
    dev: D,
    start: u64,
    pub(crate) len: u64,
    pub(crate) bsize: u64,
    root: Node,
    label: String,
    flavor: Flavor,
    su_skip: usize,
    blocks: u64,
    created: [u8; 17],
    /// Bytes of Rock Ridge continuation areas still allowed to be read (a hostile image could point every entry at 2 MiB).
    pub(crate) ce_budget: core::sync::atomic::AtomicU64,
}

pub(crate) fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// A both-endian 32-bit field; the two halves must agree.
fn both32(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 8)?;
    let (l, m) = (u32::from_le_bytes([s[0], s[1], s[2], s[3]]), u32::from_be_bytes([s[4], s[5], s[6], s[7]]));
    (l == m).then_some(l)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

fn epoch(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, gmt_quarters: i64) -> i64 {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return 0;
    }
    days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - gmt_quarters * 900
}

/// The 7-byte directory-record time.
pub(crate) fn time7(b: &[u8]) -> i64 {
    if b.len() < 7 {
        return 0;
    }
    epoch(b[0] as i64 + 1900, b[1] as i64, b[2] as i64, b[3] as i64, b[4] as i64, b[5] as i64, b[6] as i8 as i64)
}

/// The 17-byte ASCII time ("YYYYMMDDHHMMSSCC" + zone).
pub(crate) fn time17(b: &[u8]) -> i64 {
    if b.len() < 17 {
        return 0;
    }
    let num = |o: usize, n: usize| -> Option<i64> {
        let mut v = 0i64;
        for &c in &b[o..o + n] {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Some(v)
    };
    match (num(0, 4), num(4, 2), num(6, 2), num(8, 2), num(10, 2), num(12, 2)) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) => epoch(y, mo, d, h, mi, s, b[16] as i8 as i64),
        _ => 0,
    }
}

/// What the fixed part of a directory record says.
pub(crate) struct Rec<'a> {
    pub rl: usize,
    pub pos: u64,
    pub flags: u8,
    pub lba: u32,
    pub len: u32,
    pub unit: u8,
    pub gap: u8,
    pub mtime: i64,
    pub name: &'a [u8],
    pub su: &'a [u8],
}

/// Parse the record at the start of `b` (`b[0]` is its length, non-zero).
fn parse_rec(b: &[u8], pos: u64) -> Result<Rec<'_>> {
    let l = b[0] as usize;
    if l < 34 || l > b.len() {
        return Err(Error::Corrupt("directory record length"));
    }
    let nl = b[32] as usize;
    if nl == 0 || 33 + nl > l {
        return Err(Error::Corrupt("directory record name length"));
    }
    let lba = both32(b, 2).ok_or(Error::Corrupt("extent location fields disagree"))?;
    let len = both32(b, 10).ok_or(Error::Corrupt("data length fields disagree"))?;
    let mut su = 33 + nl;
    if nl % 2 == 0 {
        su += 1;
    }
    Ok(Rec { rl: l, pos, flags: b[25], lba, len, unit: b[26], gap: b[27], mtime: time7(&b[18..25]), name: &b[33..33 + nl], su: if su < l { &b[su..l] } else { &[] } })
}

impl<D: ReadAt> Volume<D> {
    /// Open the volume whose first byte is at `start` of the device, `len` bytes long.
    pub fn open(dev: D, start: u64, len: u64) -> Result<Self> {
        let mut pvd: Option<[u8; 2048]> = None;
        let mut joliet: Option<([u8; 2048], u64)> = None;
        let mut found = false;
        for i in 0..MAX_VD {
            let off = 16 * SECTOR + i * SECTOR;
            if off + SECTOR > len {
                break;
            }
            let mut s = [0u8; 2048];
            dev.read_at(start.checked_add(off).ok_or(Error::Io)?, &mut s).map_err(|_| Error::Io)?;
            if &s[1..6] != b"CD001" || s[6] != 1 {
                if i == 0 {
                    return Err(Error::NotIso);
                }
                break;
            }
            found = true;
            match s[0] {
                1 if pvd.is_none() => pvd = Some(s),
                2 if joliet.is_none() && matches!(&s[88..91], b"%/@" | b"%/C" | b"%/E") => joliet = Some((s, off)),
                255 => break,
                _ => {}
            }
        }
        if !found {
            return Err(Error::NotIso);
        }
        let p = pvd.ok_or(Error::Corrupt("no primary volume descriptor"))?;
        let bs = both16(&p, 128).ok_or(Error::Corrupt("block size fields disagree"))?;
        if !matches!(bs, 512 | 1024 | 2048) {
            return Err(Error::Unsupported("logical block size other than 512, 1024 or 2048"));
        }
        let blocks = both32(&p, 80).ok_or(Error::Corrupt("volume size fields disagree"))? as u64;
        let label = {
            let t = &p[40..72];
            let t = &t[..t.iter().rposition(|&c| c != b' ' && c != 0).map_or(0, |i| i + 1)];
            t.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect::<String>()
        };
        let mut created = [0u8; 17];
        created.copy_from_slice(&p[813..830]);
        let mut v = Volume { dev, start, len, bsize: bs as u64, root: placeholder(), label, flavor: Flavor::Plain, su_skip: 0, blocks, created, ce_budget: core::sync::atomic::AtomicU64::new(len.min(256 << 20)) };
        // Rock Ridge announces itself with an SP entry in the root's "." record.
        let mut root = v.node_from_root_record(&p[156..190], 16 * SECTOR + 156, Flavor::Plain, 0)?;
        let sp = v.detect_sp(&root);
        if let Some((at, skip)) = sp {
            v.flavor = Flavor::RockRidge;
            v.su_skip = skip;
            root = v.node_from_root_record(&p[156..190], 16 * SECTOR + 156, Flavor::RockRidge, at)?;
        } else if let Some((s, off)) = joliet {
            v.flavor = Flavor::Joliet;
            root = v.node_from_root_record(&s[156..190], off + 156, Flavor::Joliet, 0)?;
        }
        for e in &root.extents {
            if (e.lba as u64 * v.bsize).checked_add(e.len as u64).is_none_or(|end| end > len) {
                return Err(Error::Corrupt("root directory beyond the end of the medium"));
            }
        }
        v.root = root;
        Ok(v)
    }

    pub fn root(&self) -> &Node {
        &self.root
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn flavor(&self) -> Flavor {
        self.flavor
    }
    /// Logical block size in bytes.
    pub fn block_size(&self) -> u64 {
        self.bsize
    }
    /// Volume size in logical blocks as the descriptor states it.
    pub fn blocks(&self) -> u64 {
        self.blocks
    }
    /// Creation date as "YYYYMMDDHHMMSSCC" (ASCII digits), for a volume id.
    pub fn created(&self) -> &[u8] {
        &self.created[..16]
    }

    fn node_from_root_record(&self, rec: &[u8], pos: u64, flavor: Flavor, rr_at: usize) -> Result<Node> {
        let r = parse_rec(rec, pos)?;
        if r.flags & 2 == 0 || r.unit != 0 || r.gap != 0 {
            return Err(Error::Corrupt("root record is not a plain directory"));
        }
        let mut n = self.base_node(&r, alloc::vec![Extent { lba: r.lba, len: r.len, foff: 0 }])?;
        if flavor == Flavor::RockRidge {
            // The root's own attributes live in its "." record.
            if let Some(d) = self.dot_record(&n)? {
                let r2 = parse_rec(&d, 0)?;
                if let Ok(a) = rr::parse(self, r2.su.get(rr_at..).unwrap_or(&[])) {
                    let _ = rr::apply(&mut n, &a, true);
                }
            }
        }
        n.ino = pos;
        Ok(n)
    }

    /// The first record ("." entry) of directory `d`.
    fn dot_record(&self, d: &Node) -> Result<Option<Vec<u8>>> {
        let want = d.size.min(self.bsize) as usize;
        if want < 34 {
            return Ok(None);
        }
        let mut b = alloc::vec![0u8; want];
        self.read(d, 0, &mut b)?;
        let l = b[0] as usize;
        Ok((34..=want).contains(&l).then(|| b[..l].to_vec()))
    }

    fn detect_sp(&self, root: &Node) -> Option<(usize, usize)> {
        let dot = self.dot_record(root).ok()??;
        let r = parse_rec(&dot, 0).ok()?;
        for at in [0usize, 14] {
            let s = r.su.get(at..)?;
            if s.len() >= 7 && &s[0..2] == b"SP" && s[2] == 7 && s[4] == 0xbe && s[5] == 0xef {
                if at == 14 && r.su.get(6..8) != Some(b"XA") {
                    continue;
                }
                return Some((at, s[6] as usize));
            }
        }
        None
    }

    fn base_node(&self, r: &Rec, extents: Vec<Extent>) -> Result<Node> {
        let size = extents.last().map_or(0, |e| e.foff + e.len as u64);
        let dir = r.flags & 2 != 0;
        Ok(Node {
            ino: r.pos,
            kind: if dir { Kind::Dir } else { Kind::File },
            size,
            mode: 0o555,
            uid: 0,
            gid: 0,
            nlink: 1,
            serial: 0,
            mtime: r.mtime,
            atime: r.mtime,
            ctime: r.mtime,
            rdev: 0,
            target: None,
            extents,
            unsupported: if r.unit != 0 || r.gap != 0 { Some("interleaved file (file unit size set) is not supported") } else { None },
        })
    }

    /// Read from the device at `off` inside the volume.
    pub(crate) fn dev_read(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let end = off.checked_add(buf.len() as u64).ok_or(Error::Io)?;
        if end > self.len {
            return Err(Error::Io);
        }
        self.dev.read_at(self.start + off, buf).map_err(|_| Error::Io)
    }

    /// Read file or directory data of `n` at byte offset `off`; returns the bytes read (0 at the end).
    pub fn read(&self, n: &Node, off: u64, buf: &mut [u8]) -> Result<usize> {
        if let Some(m) = n.unsupported {
            return Err(Error::Unsupported(m));
        }
        if off >= n.size {
            return Ok(0);
        }
        let total = (n.size - off).min(buf.len() as u64) as usize;
        let mut done = 0usize;
        let mut idx = n.extents.partition_point(|e| e.foff + e.len as u64 <= off);
        while done < total {
            let e = n.extents.get(idx).ok_or(Error::Corrupt("extent list shorter than size"))?;
            let within = off + done as u64 - e.foff;
            let take = ((e.len as u64 - within) as usize).min(total - done);
            let dev_off = (e.lba as u64 * self.bsize).checked_add(within).ok_or(Error::Io)?;
            self.dev_read(dev_off, &mut buf[done..done + take])?;
            done += take;
            idx += 1;
        }
        Ok(done)
    }

    /// List directory `dir`.  `f` gets each entry (not "." or "..") and returns false to stop.  Returns the
    /// number of entries skipped (names that cannot be represented, unreadable relocations, ...).
    pub fn read_dir(&self, dir: &Node, f: &mut dyn FnMut(&str, Node) -> bool) -> Result<usize> {
        if dir.kind != Kind::Dir {
            return Err(Error::Corrupt("not a directory"));
        }
        if dir.size > MAX_DIR_BYTES {
            return Err(Error::TooBig("directory larger than 32 MiB"));
        }
        for e in &dir.extents {
            if (e.lba as u64 * self.bsize).checked_add(e.len as u64).is_none_or(|end| end > self.len) {
                return Err(Error::Io);
            }
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(dir.size as usize).map_err(|_| Error::NoMem)?;
        buf.resize(dir.size as usize, 0);
        if self.read(dir, 0, &mut buf)? != buf.len() {
            return Err(Error::Io);
        }
        let base = dir.key() * self.bsize;
        let mut i = 0usize;
        let mut skipped = 0usize;
        while i < buf.len() {
            if buf[i] == 0 {
                // padding up to the next logical block
                i = (i / self.bsize as usize + 1) * self.bsize as usize;
                continue;
            }
            let mut extents = Vec::new();
            let mut foff = 0u64;
            let mut j = i;
            let mut head: Option<Rec> = None;
            let mut complete = true;
            loop {
                let r = parse_rec(&buf[j..], base + j as u64)?;
                if extents.len() >= MAX_EXTENTS {
                    return Err(Error::TooBig("too many extents in one file"));
                }
                extents.push(Extent { lba: r.lba, len: r.len, foff });
                foff += r.len as u64;
                j += r.rl;
                let more = r.flags & 0x80 != 0;
                if head.is_none() {
                    head = Some(r);
                }
                if !more {
                    break;
                }
                // the next extent's record follows (skipping block padding)
                while j < buf.len() && buf[j] == 0 {
                    j = (j / self.bsize as usize + 1) * self.bsize as usize;
                }
                if j >= buf.len() {
                    complete = false;
                    break;
                }
            }
            i = j;
            let Some(name_rec) = head else { break };
            if !complete {
                skipped += 1;
                continue;
            }
            if name_rec.name == [0] || name_rec.name == [1] {
                continue;
            }
            match self.make_entry(&name_rec, extents) {
                Ok(Some((name, node))) => {
                    if !f(&name, node) {
                        break;
                    }
                }
                Ok(None) => skipped += 1,
                Err(Error::Io) => return Err(Error::Io),
                Err(Error::NoMem) => return Err(Error::NoMem),
                Err(_) => skipped += 1,
            }
        }
        Ok(skipped)
    }

    fn make_entry(&self, r: &Rec, extents: Vec<Extent>) -> Result<Option<(String, Node)>> {
        let mut node = self.base_node(r, extents)?;
        let mut rr_name: Option<Vec<u8>> = None;
        if self.flavor == Flavor::RockRidge {
            let a = match rr::parse(self, r.su.get(self.su_skip..).unwrap_or(&[])) {
                Ok(a) => a,
                Err(Error::Corrupt(_)) => rr::Attrs::default(),
                Err(e) => return Err(e),
            };
            if a.relocated {
                return Ok(None);
            }
            if let Some(cl) = a.child_link {
                // placeholder for a relocated directory: the data is where CL points
                let mut d = node.clone();
                d.kind = Kind::Dir;
                d.extents = alloc::vec![Extent { lba: cl, len: 0, foff: 0 }];
                d.size = 0;
                if (cl as u64 * self.bsize).saturating_add(34) > self.len {
                    return Err(Error::Corrupt("relocated directory beyond the medium"));
                }
                let mut first = [0u8; 34];
                self.dev_read(cl as u64 * self.bsize, &mut first)?;
                let sz = both32(&first, 10).ok_or(Error::Corrupt("relocated directory"))?;
                d.extents[0].len = sz;
                d.size = sz as u64;
                node = d;
            }
            rr::apply(&mut node, &a, false)?;
            rr_name = a.name;
        }
        let name = match (rr_name, self.flavor) {
            (Some(n), _) if !n.is_empty() => String::from_utf8(n).map_err(|_| Error::Corrupt("name is not UTF-8"))?,
            (_, Flavor::Joliet) => joliet_name(r.name)?,
            _ => iso_name(r.name, node.kind == Kind::Dir)?,
        };
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) || name.len() > 255 {
            return Ok(None);
        }
        Ok(Some((name, node)))
    }

    /// Visit every object below the root, depth first.  `visit(parent, name, node)` returns a handle for the
    /// new object (only used as `parent` of its children).  Directories seen before (loops) are not entered
    /// again and are not reported.
    pub fn walk(&self, root_handle: u64, lim: &WalkLimits, visit: &mut dyn FnMut(u64, &str, &Node) -> Result<u64>) -> Result<WalkStats> {
        let mut st = WalkStats::default();
        let mut seen: BTreeSet<u64> = BTreeSet::new();
        seen.insert(self.root.key());
        let mut stack: Vec<(Node, u64, usize)> = alloc::vec![(self.root.clone(), root_handle, 0)];
        let mut first = true;
        let mut dir_bytes = 0u64;
        while let Some((dir, handle, depth)) = stack.pop() {
            dir_bytes = dir_bytes.saturating_add(dir.size);
            if dir_bytes > lim.max_dir_bytes {
                return Err(Error::TooBig("directory data exceeds the volume size"));
            }
            let mut fail: Option<Error> = None;
            let mut new_dirs: Vec<(Node, u64)> = Vec::new();
            let listed = self.read_dir(&dir, &mut |name, node| {
                if st.entries >= lim.max_entries {
                    fail = Some(Error::TooBig("too many directory entries"));
                    return false;
                }
                if node.kind == Kind::Dir && !seen.insert(node.key()) {
                    st.loops += 1;
                    return true;
                }
                match visit(handle, name, &node) {
                    Ok(h) => {
                        st.entries += 1;
                        if node.kind == Kind::Dir {
                            st.dirs += 1;
                            if depth + 1 > lim.max_depth {
                                st.too_deep += 1;
                            } else {
                                new_dirs.push((node, h));
                            }
                        }
                        true
                    }
                    Err(e) => {
                        fail = Some(e);
                        false
                    }
                }
            });
            if let Some(e) = fail {
                return Err(e);
            }
            match listed {
                Ok(s) => st.skipped += s,
                Err(e) if first => return Err(e),
                Err(_) => st.skipped += 1,
            }
            first = false;
            for (n, h) in new_dirs.into_iter().rev() {
                stack.push((n, h, depth + 1));
            }
        }
        Ok(st)
    }
}

fn both16(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 4)?;
    let (l, m) = (u16::from_le_bytes([s[0], s[1]]), u16::from_be_bytes([s[2], s[3]]));
    (l == m).then_some(l as u32)
}

fn placeholder() -> Node {
    Node { ino: 1, kind: Kind::Dir, size: 0, mode: 0o555, uid: 0, gid: 0, nlink: 2, serial: 0, mtime: 0, atime: 0, ctime: 0, rdev: 0, target: None, extents: Vec::new(), unsupported: None }
}

/// Strip `;version` and a trailing dot; plain names are shown in lower case (as Linux does).
fn iso_name(b: &[u8], dir: bool) -> Result<String> {
    let mut n = b;
    if !dir {
        if let Some(p) = n.iter().rposition(|&c| c == b';') {
            if n[p + 1..].iter().all(|c| c.is_ascii_digit()) {
                n = &n[..p];
            }
        }
        if n.len() > 1 && n.last() == Some(&b'.') {
            n = &n[..n.len() - 1];
        }
    }
    if n.is_empty() || !n.iter().all(|&c| (0x20..0x7f).contains(&c)) {
        return Err(Error::Corrupt("name is not ASCII"));
    }
    Ok(n.iter().map(|&c| c.to_ascii_lowercase() as char).collect())
}

fn joliet_name(b: &[u8]) -> Result<String> {
    if b.len() % 2 != 0 {
        return Err(Error::Corrupt("odd Joliet name length"));
    }
    let units = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
    let mut s = String::new();
    for ch in char::decode_utf16(units) {
        s.push(ch.map_err(|_| Error::Corrupt("unpaired surrogate in name"))?);
    }
    if let Some(p) = s.rfind(';') {
        if s[p + 1..].bytes().all(|c| c.is_ascii_digit()) {
            s.truncate(p);
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests;
