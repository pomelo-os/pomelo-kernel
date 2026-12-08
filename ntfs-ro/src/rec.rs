//! MFT records: fixups, attribute headers, mapping pairs (run lists).

use crate::error::{Error, Result};
use alloc::vec::Vec;

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_VOLUME_NAME: u32 = 0x60;
pub const ATTR_VOLUME_INFORMATION: u32 = 0x70;
pub const ATTR_DATA: u32 = 0x80;
pub const ATTR_INDEX_ROOT: u32 = 0x90;
pub const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
pub const ATTR_REPARSE_POINT: u32 = 0xC0;

/// Fixup stride: always 512 bytes, whatever the sector size.
pub const STRIDE: usize = 512;
/// Largest number of runs kept for one stream.
pub const MAX_RUNS: usize = 1 << 18;

pub fn le16(b: &[u8], o: usize) -> u16 {
    match b.get(o..o + 2) {
        Some(s) => u16::from_le_bytes([s[0], s[1]]),
        None => 0,
    }
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    match b.get(o..o + 4) {
        Some(s) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        None => 0,
    }
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    match b.get(o..o + 8) {
        Some(s) => {
            let mut a = [0u8; 8];
            a.copy_from_slice(s);
            u64::from_le_bytes(a)
        }
        None => 0,
    }
}

/// Undo the update-sequence protection of a multi-sector structure (FILE/INDX/RSTR/RCRD).
/// Every sector's last two bytes must equal the sequence number; they are then restored.
pub fn apply_fixups(buf: &mut [u8]) -> Result<()> {
    if buf.len() < STRIDE || buf.len() % STRIDE != 0 {
        return Err(Error::Corrupt);
    }
    let ofs = le16(buf, 4) as usize;
    let count = le16(buf, 6) as usize;
    if count != buf.len() / STRIDE + 1 || ofs < 8 || ofs % 2 != 0 || ofs + 2 * count > STRIDE - 2 {
        return Err(Error::Corrupt);
    }
    let usn = [buf[ofs], buf[ofs + 1]];
    for i in 1..count {
        let end = i * STRIDE;
        if buf[end - 2] != usn[0] || buf[end - 1] != usn[1] {
            return Err(Error::Corrupt);
        }
        let (a, b) = (buf[ofs + 2 * i], buf[ofs + 2 * i + 1]);
        buf[end - 2] = a;
        buf[end - 1] = b;
    }
    Ok(())
}

/// One attribute inside a record.
#[derive(Clone, Copy)]
pub struct Attr<'a> {
    pub ty: u32,
    /// UTF-16LE bytes of the attribute name (empty: unnamed).
    pub name: &'a [u8],
    pub flags: u16,
    pub nonres: bool,
    pub raw: &'a [u8],
}

impl<'a> Attr<'a> {
    pub fn value(&self) -> &'a [u8] {
        if self.nonres {
            return &[];
        }
        let (len, off) = (le32(self.raw, 16) as usize, le16(self.raw, 20) as usize);
        self.raw.get(off..off.saturating_add(len)).unwrap_or(&[])
    }
    pub fn lowest_vcn(&self) -> u64 {
        le64(self.raw, 16)
    }
    pub fn highest_vcn(&self) -> u64 {
        le64(self.raw, 24)
    }
    pub fn alloc(&self) -> u64 {
        le64(self.raw, 40)
    }
    pub fn size(&self) -> u64 {
        if self.nonres { le64(self.raw, 48) } else { le32(self.raw, 16) as u64 }
    }
    pub fn init(&self) -> u64 {
        if self.nonres { le64(self.raw, 56) } else { le32(self.raw, 16) as u64 }
    }
    pub fn comp_unit(&self) -> u8 {
        self.raw.get(34).copied().unwrap_or(0)
    }
    pub fn mapping(&self) -> &'a [u8] {
        let off = le16(self.raw, 32) as usize;
        self.raw.get(off..).unwrap_or(&[])
    }
}

/// Iterator over the attributes of a (fixup-applied) FILE record.  Yields `Err` once on damage.
pub struct Attrs<'a> {
    rec: &'a [u8],
    off: usize,
    limit: usize,
    n: usize,
    done: bool,
}

pub fn attrs(rec: &[u8]) -> Attrs<'_> {
    let first = le16(rec, 20) as usize;
    let used = le32(rec, 24) as usize;
    let limit = used.min(rec.len());
    Attrs { rec, off: first, limit, n: 0, done: first < 0x18 || first % 8 != 0 || first >= limit }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = Result<Attr<'a>>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        self.n += 1;
        let fail = |s: &mut Self| {
            s.done = true;
            Some(Err(Error::Corrupt))
        };
        if self.n > 4096 || self.off + 8 > self.limit {
            return fail(self);
        }
        let ty = le32(self.rec, self.off);
        if ty == 0xffff_ffff {
            self.done = true;
            return None;
        }
        let len = le32(self.rec, self.off + 4) as usize;
        if len < 16 || len % 8 != 0 || self.off + len > self.limit {
            return fail(self);
        }
        let raw = &self.rec[self.off..self.off + len];
        let nonres = raw[8] != 0;
        if (!nonres && len < 24) || (nonres && len < 64) {
            return fail(self);
        }
        let (name_len, name_off) = (raw[9] as usize, le16(raw, 10) as usize);
        let name = if name_len == 0 {
            &raw[0..0]
        } else {
            match raw.get(name_off..name_off + 2 * name_len) {
                Some(n) => n,
                None => return fail(self),
            }
        };
        if nonres {
            if le16(raw, 32) as usize >= len {
                return fail(self);
            }
        } else {
            let (vl, vo) = (le32(raw, 16) as usize, le16(raw, 20) as usize);
            if vo.checked_add(vl).is_none_or(|e| e > len) {
                return fail(self);
            }
        }
        self.off += len;
        Some(Ok(Attr { ty, name, flags: le16(raw, 12), nonres, raw }))
    }
}

/// A piece of a stream: `len` clusters from virtual cluster `vcn`, at `lcn` or a hole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub vcn: u64,
    pub len: u64,
    pub lcn: Option<u64>,
}

/// Decode a mapping-pairs array, appending to `out`.  Every run must lie inside `total_clusters`.
pub fn decode_runs(map: &[u8], start_vcn: u64, total_clusters: u64, out: &mut Vec<Run>) -> Result<u64> {
    let (mut i, mut vcn, mut lcn) = (0usize, start_vcn, 0i64);
    while i < map.len() {
        let h = map[i];
        if h == 0 {
            break;
        }
        let (ls, os) = ((h & 0xf) as usize, (h >> 4) as usize);
        i += 1;
        if ls == 0 || ls > 8 || os > 8 || i + ls + os > map.len() {
            return Err(Error::Corrupt);
        }
        let mut len = 0u64;
        for k in 0..ls {
            len |= (map[i + k] as u64) << (8 * k);
        }
        i += ls;
        // Holes may exceed the volume (sparse files); real runs may not.
        if len == 0 || (os != 0 && len > total_clusters) || len > (1 << 40) || out.len() >= MAX_RUNS {
            return Err(if out.len() >= MAX_RUNS { Error::TooBig } else { Error::Corrupt });
        }
        let this = if os == 0 {
            None
        } else {
            let mut d = 0i64;
            for k in 0..os {
                d |= (map[i + k] as i64) << (8 * k);
            }
            if map[i + os - 1] & 0x80 != 0 && os < 8 {
                d |= -1i64 << (8 * os); // sign-extend
            }
            i += os;
            lcn = lcn.checked_add(d).ok_or(Error::Corrupt)?;
            if lcn < 0 {
                return Err(Error::Corrupt);
            }
            let l = lcn as u64;
            if l.checked_add(len).is_none_or(|e| e > total_clusters) {
                return Err(Error::Corrupt);
            }
            Some(l)
        };
        out.push(Run { vcn, len, lcn: this });
        vcn = vcn.checked_add(len).ok_or(Error::Corrupt)?;
    }
    Ok(vcn)
}
