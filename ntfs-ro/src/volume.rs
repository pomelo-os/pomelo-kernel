use crate::error::{Error, Result};
use crate::lznt1;
use crate::rec::*;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Device access: byte offsets relative to the start of the NTFS volume.
pub trait ReadAt {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> core::result::Result<(), ()>;
}

const MAX_RECORD: usize = 64 * 1024;
const MAX_ATTR_LIST: u64 = 4 << 20;
const MAX_EXT_RECORDS: usize = 64;
const MAX_INDEX_DEPTH: usize = 40;
const MAX_INDEX_NODES: usize = 1 << 20;
const MAX_UNIT_BYTES: u64 = 1 << 20;
const MAX_BITMAP_SCAN: u64 = 1 << 29;
pub const FIRST_USER_RECORD: u64 = 24;
pub const ROOT_RECORD: u64 = 5;

pub const FLAG_READONLY: u32 = 0x1;
pub const FLAG_HIDDEN: u32 = 0x2;
pub const FLAG_SYSTEM: u32 = 0x4;
pub const FLAG_COMPRESSED: u32 = 0x800;
pub const FLAG_ENCRYPTED: u32 = 0x4000;
pub const FLAG_SPARSE: u32 = 0x200;
pub const FLAG_REPARSE: u32 = 0x400;

const TAG_MOUNT_POINT: u32 = 0xA000_0003;
const TAG_SYMLINK: u32 = 0xA000_000C;
const TAG_LX_SYMLINK: u32 = 0xA000_001D;
const TAG_WOF: u32 = 0x8000_0017;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    /// Symbolic link or junction: `readlink` gives the target.
    Symlink,
    /// Reparse point of a kind we do not interpret (cloud, dedup, app-exec, ...): contents unreadable.
    Opaque(u32),
}

#[derive(Clone, Debug)]
pub struct Stat {
    pub record: u64,
    pub seq: u16,
    pub kind: Kind,
    pub size: u64,
    /// Allocated bytes of the unnamed data stream.
    pub allocated: u64,
    /// DOS attribute bits (FLAG_*): readonly, hidden, system, ...
    pub dos_flags: u32,
    pub nlink: u32,
    /// (seconds since 1970, nanoseconds)
    pub created: (i64, u32),
    pub modified: (i64, u32),
    pub changed: (i64, u32),
    pub accessed: (i64, u32),
    pub compressed: bool,
    pub sparse: bool,
    pub encrypted: bool,
    pub reparse_tag: u32,
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    pub record: u64,
    pub seq: u16,
    /// Directory according to the entry's $FILE_NAME copy (no record read needed).
    pub is_dir: bool,
    pub dos_flags: u32,
    pub size: u64,
    /// Last-modification time in the entry's $FILE_NAME copy (seconds since 1970; may be stale).
    pub mtime: i64,
    /// 0 POSIX, 1 Win32, 2 DOS, 3 Win32+DOS.
    pub namespace: u8,
}

#[derive(Clone, Debug)]
pub struct StreamInfo {
    /// None: the unnamed (main) stream.
    pub name: Option<String>,
    pub size: u64,
}

/// A piece of a data stream in clusters: `lcn` None is a hole (sparse or the zero tail of a compressed unit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub vcn: u64,
    pub len: u64,
    pub lcn: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct StatFs {
    pub cluster_size: u64,
    pub total_clusters: u64,
    pub free_clusters: u64,
    pub mft_records: u64,
}

#[derive(Clone, Debug)]
struct Stream {
    resident: Option<Vec<u8>>,
    runs: Vec<Run>,
    size: u64,
    init: u64,
    alloc: u64,
    flags: u16,
    comp_shift: u8,
}

struct File {
    num: u64,
    seq: u16,
    recs: Vec<Vec<u8>>,
}

pub struct Volume<R: ReadAt> {
    dev: R,
    bps: u32,
    cluster_size: u64,
    total_clusters: u64,
    rec_size: usize,
    index_block: usize,
    serial: u64,
    mft: Stream,
    upcase: Vec<u16>,
    label: String,
    ver: (u8, u8),
    vol_flags: u16,
    log_clean: bool,
}

fn filetime(t: u64) -> (i64, u32) {
    let secs = (t / 10_000_000) as i64 - 11_644_473_600;
    (secs, ((t % 10_000_000) * 100) as u32)
}

fn utf16(bytes: &[u8]) -> Vec<u16> {
    bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
}

/// UTF-16 to a String; None for unpaired surrogates, NUL or '/' (the kernel cannot expose those).
fn to_name(units: &[u16]) -> Option<String> {
    let mut s = String::new();
    for r in char::decode_utf16(units.iter().copied()) {
        let c = r.ok()?;
        if c == '\0' || c == '/' {
            return None;
        }
        s.push(c);
    }
    if s.is_empty() { None } else { Some(s) }
}

struct IndexEntry<'a> {
    mft_ref: u64,
    flags: u16,
    len: usize,
    key: &'a [u8],
    sub: Option<u64>,
}

impl IndexEntry<'_> {
    fn last(&self) -> bool {
        self.flags & 2 != 0
    }
}

/// Parse the entry at `pos` of an index node whose entries end at `end`.
fn index_entry(buf: &[u8], pos: usize, end: usize) -> Result<IndexEntry<'_>> {
    if pos + 16 > end || end > buf.len() {
        return Err(Error::Corrupt);
    }
    let len = le16(buf, pos + 8) as usize;
    let key_len = le16(buf, pos + 10) as usize;
    let flags = le16(buf, pos + 12);
    if len < 16 || len % 8 != 0 || pos + len > end {
        return Err(Error::Corrupt);
    }
    let last = flags & 2 != 0;
    let sub = if flags & 1 != 0 {
        if len < 24 {
            return Err(Error::Corrupt);
        }
        Some(le64(buf, pos + len - 8))
    } else {
        None
    };
    let key = if last {
        &buf[pos..pos]
    } else {
        if 16 + key_len > len || key_len < 66 {
            return Err(Error::Corrupt);
        }
        &buf[pos + 16..pos + 16 + key_len]
    };
    if !last && key.len() < 66 + 2 * key[64] as usize {
        return Err(Error::Corrupt);
    }
    Ok(IndexEntry { mft_ref: le64(buf, pos), flags, len, key, sub })
}

/// (first entry offset, end offset) of an index header located at `hdr` in `buf`.
fn index_bounds(buf: &[u8], hdr: usize) -> Result<(usize, usize)> {
    let first = hdr.checked_add(le32(buf, hdr) as usize).ok_or(Error::Corrupt)?;
    let end = hdr.checked_add(le32(buf, hdr + 4) as usize).ok_or(Error::Corrupt)?;
    if first < hdr + 16 || first > end || end > buf.len() {
        return Err(Error::Corrupt);
    }
    Ok((first, end))
}

impl<R: ReadAt> Volume<R> {
    pub fn open(dev: R, device_len: u64) -> Result<Self> {
        let mut b = [0u8; 512];
        dev.read_at(0, &mut b).map_err(|_| Error::Io)?;
        if &b[3..11] != b"NTFS    " || le16(&b, 510) != 0xaa55 {
            return Err(Error::NotNtfs);
        }
        let bps = le16(&b, 11) as u32;
        if !(512..=4096).contains(&bps) || !bps.is_power_of_two() {
            return Err(Error::NotNtfs);
        }
        let s = b[13];
        let cluster_size: u64 = if s == 0 {
            return Err(Error::NotNtfs);
        } else if s <= 0x80 {
            if !s.is_power_of_two() || s > 128 {
                return Err(Error::NotNtfs);
            }
            s as u64 * bps as u64
        } else {
            let shift = 256 - s as u32; // sectors-per-cluster byte as a negative power of two
            if !(9..=21).contains(&shift) {
                return Err(Error::NotNtfs);
            }
            1u64 << shift
        };
        if cluster_size < bps as u64 || cluster_size > (2 << 20) {
            return Err(Error::NotNtfs);
        }
        let total_sectors = le64(&b, 40);
        let total_bytes = total_sectors.checked_mul(bps as u64).ok_or(Error::NotNtfs)?;
        if total_sectors == 0 || total_bytes > device_len {
            return Err(Error::NotNtfs);
        }
        let total_clusters = total_bytes / cluster_size;
        let (mft_lcn, mirr_lcn) = (le64(&b, 48), le64(&b, 56));
        if mft_lcn >= total_clusters || mirr_lcn >= total_clusters || mft_lcn == 0 {
            return Err(Error::NotNtfs);
        }
        let size_of = |v: i8| -> Option<usize> {
            if v > 0 {
                (v as u64 * cluster_size).try_into().ok()
            } else if (-16..=-9).contains(&v) {
                Some(1usize << (-(v as i32)))
            } else {
                None
            }
        };
        let rec_size = size_of(b[64] as i8).ok_or(Error::NotNtfs)?;
        let index_block = size_of(b[68] as i8).ok_or(Error::NotNtfs)?;
        if !(512..=MAX_RECORD).contains(&rec_size) || !rec_size.is_power_of_two() || !(512..=MAX_RECORD).contains(&index_block) || !index_block.is_power_of_two() {
            return Err(Error::NotNtfs);
        }
        let mut v = Volume {
            dev,
            bps,
            cluster_size,
            total_clusters,
            rec_size,
            index_block,
            serial: le64(&b, 72),
            mft: Stream { resident: None, runs: Vec::new(), size: 0, init: 0, alloc: 0, flags: 0, comp_shift: 0 },
            upcase: Vec::new(),
            label: String::new(),
            ver: (0, 0),
            vol_flags: 0,
            log_clean: false,
        };
        v.load_mft(mft_lcn)?;
        v.load_volume()?;
        v.load_upcase();
        v.log_clean = v.check_log();
        Ok(v)
    }

    // ---- bootstrap -----------------------------------------------------

    fn load_mft(&mut self, mft_lcn: u64) -> Result<()> {
        let mut rec = vec![0u8; self.rec_size];
        self.dev.read_at(mft_lcn * self.cluster_size, &mut rec).map_err(|_| Error::Io)?;
        if &rec[0..4] != b"FILE" {
            return Err(Error::NotNtfs);
        }
        apply_fixups(&mut rec).map_err(|_| Error::NotNtfs)?;
        let mut data: Option<Stream> = None;
        let mut list: Option<Stream> = None;
        let mut runs: Vec<Run> = Vec::new();
        let mut next_vcn = 0u64;
        for a in attrs(&rec) {
            let a = a?;
            if a.ty == ATTR_DATA && a.name.is_empty() {
                if !a.nonres || a.lowest_vcn() != 0 {
                    return Err(Error::NotNtfs);
                }
                let mut s = self.stream_head(&a);
                next_vcn = decode_runs(a.mapping(), 0, self.total_clusters, &mut runs)?;
                s.runs = Vec::new();
                data = Some(s);
            } else if a.ty == ATTR_ATTRIBUTE_LIST {
                list = Some(self.stream_from(&[a])?);
            }
        }
        let mut s = data.ok_or(Error::NotNtfs)?;
        s.runs = runs;
        self.mft = s;
        if self.mft.size < self.rec_size as u64 * 16 {
            return Err(Error::NotNtfs);
        }
        // $MFT's own run list may continue in extension records (listed in an attribute list).
        if let Some(list) = list {
            let raw = self.read_whole(&list, MAX_ATTR_LIST)?;
            let mut done: BTreeSet<u64> = BTreeSet::new();
            let mut progress = true;
            while progress && next_vcn < self.mft.alloc / self.cluster_size {
                progress = false;
                for e in AttrListIter::new(&raw) {
                    let e = e?;
                    let num = e.mft_ref & 0xffff_ffff_ffff;
                    if e.ty != ATTR_DATA || !e.name.is_empty() || num == 0 || e.lowest_vcn != next_vcn || done.contains(&num) {
                        continue;
                    }
                    done.insert(num);
                    let ext = self.read_record(num)?;
                    for a in attrs(&ext) {
                        let a = a?;
                        if a.ty == ATTR_DATA && a.name.is_empty() && a.nonres && a.lowest_vcn() == next_vcn {
                            let mut more = Vec::new();
                            let end = decode_runs(a.mapping(), next_vcn, self.total_clusters, &mut more)?;
                            self.mft.runs.extend(more);
                            next_vcn = end;
                            progress = true;
                        }
                    }
                    if progress {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn load_volume(&mut self) -> Result<()> {
        let f = self.load_file(3)?;
        for a in f.attributes() {
            let a = a?;
            if a.ty == ATTR_VOLUME_NAME && !a.nonres {
                let u = utf16(a.value());
                self.label = char::decode_utf16(u.iter().copied()).map(|r| r.unwrap_or('\u{fffd}')).collect();
            } else if a.ty == ATTR_VOLUME_INFORMATION && !a.nonres && a.value().len() >= 12 {
                let v = a.value();
                self.ver = (v[8], v[9]);
                self.vol_flags = le16(v, 10);
            }
        }
        Ok(())
    }

    fn load_upcase(&mut self) {
        let table = (|| -> Result<Vec<u16>> {
            let f = self.load_file(10)?;
            let s = self.find_stream(&f, ATTR_DATA, &[])?;
            if s.size != 131_072 {
                return Err(Error::Corrupt);
            }
            let raw = self.read_whole(&s, 131_072)?;
            Ok(utf16(&raw))
        })();
        self.upcase = table.unwrap_or_default();
    }

    /// $LogFile: clean when never used (all 0xFF) or when the restart area says the volume was unmounted cleanly.
    fn check_log(&self) -> bool {
        let r = (|| -> Result<bool> {
            let f = self.load_file(2)?;
            let s = self.find_stream(&f, ATTR_DATA, &[])?;
            let mut best: Option<(u64, bool)> = None;
            let mut empty = true;
            for page in 0..2u64 {
                let mut p = vec![0u8; 4096];
                if self.read_stream(&s, page * 4096, &mut p)? < 4096 {
                    continue;
                }
                if p.iter().any(|&b| b != 0xff) {
                    empty = false;
                }
                if &p[0..4] != b"RSTR" || apply_fixups(&mut p).is_err() {
                    continue;
                }
                let ra = le16(&p, 24) as usize;
                if ra < 30 || ra + 24 > p.len() {
                    continue;
                }
                let lsn = le64(&p, ra);
                let in_use = le16(&p, ra + 12);
                let flags = le16(&p, ra + 14);
                let clean = flags & 2 != 0 || in_use == 0xffff;
                if best.is_none_or(|(l, _)| lsn >= l) {
                    best = Some((lsn, clean));
                }
            }
            Ok(match best {
                Some((_, c)) => c,
                None => empty,
            })
        })();
        r.unwrap_or(false)
    }

    // ---- accessors -----------------------------------------------------

    pub fn root(&self) -> u64 {
        ROOT_RECORD
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    /// NTFS version (major, minor), e.g. (3, 1).
    pub fn version(&self) -> (u8, u8) {
        self.ver
    }
    pub fn serial(&self) -> u64 {
        self.serial
    }
    pub fn cluster_size(&self) -> u64 {
        self.cluster_size
    }
    pub fn sector_size(&self) -> u32 {
        self.bps
    }
    pub fn total_clusters(&self) -> u64 {
        self.total_clusters
    }
    pub fn mft_record_size(&self) -> usize {
        self.rec_size
    }
    pub fn volume_flags(&self) -> u16 {
        self.vol_flags
    }
    /// $Volume DIRTY flag: Windows did not unmount cleanly (or chkdsk is pending).
    pub fn is_dirty(&self) -> bool {
        self.vol_flags & 0x0001 != 0
    }
    pub fn needs_chkdsk(&self) -> bool {
        self.vol_flags & 0x0080 != 0
    }
    /// True if the $LogFile shows a clean shutdown and the dirty flags are clear.  A later
    /// read-write mode must refuse volumes for which this is false.
    pub fn is_clean(&self) -> bool {
        self.log_clean && self.vol_flags & 0x8081 == 0 && self.vol_flags & 0x0001 == 0
    }
    pub fn log_clean(&self) -> bool {
        self.log_clean
    }

    pub fn statfs(&self) -> Result<StatFs> {
        let f = self.load_file(6)?;
        let s = self.find_stream(&f, ATTR_DATA, &[])?;
        let need = self.total_clusters.div_ceil(8);
        if need > MAX_BITMAP_SCAN || s.size < need {
            return Err(Error::TooBig);
        }
        let mut free = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        let mut done = 0u64;
        while done < need {
            let n = ((need - done) as usize).min(buf.len());
            if self.read_stream(&s, done, &mut buf[..n])? < n {
                return Err(Error::Corrupt);
            }
            for (i, &byte) in buf[..n].iter().enumerate() {
                let first = (done + i as u64) * 8;
                let valid = (self.total_clusters - first).min(8) as u32;
                let mask = if valid >= 8 { 0xffu8 } else { (1u8 << valid) - 1 };
                free += (!byte & mask).count_ones() as u64;
            }
            done += n as u64;
        }
        Ok(StatFs { cluster_size: self.cluster_size, total_clusters: self.total_clusters, free_clusters: free, mft_records: self.mft.size / self.rec_size as u64 })
    }

    // ---- name collation ------------------------------------------------

    fn up(&self, c: u16) -> u16 {
        match self.upcase.get(c as usize) {
            Some(&u) => u,
            None if self.upcase.is_empty() && (0x61..=0x7a).contains(&c) => c - 32,
            None => c,
        }
    }

    fn collate(&self, a: &[u16], b: &[u16]) -> Ordering {
        for (&x, &y) in a.iter().zip(b) {
            let (ux, uy) = (self.up(x), self.up(y));
            if ux != uy {
                return ux.cmp(&uy);
            }
        }
        a.len().cmp(&b.len())
    }

    // ---- records and files ---------------------------------------------

    fn read_record(&self, num: u64) -> Result<Vec<u8>> {
        let off = num.checked_mul(self.rec_size as u64).ok_or(Error::NotFound)?;
        if off.checked_add(self.rec_size as u64).is_none_or(|e| e > self.mft.size) {
            return Err(Error::NotFound);
        }
        let mut rec = vec![0u8; self.rec_size];
        if self.read_stream(&self.mft, off, &mut rec)? < self.rec_size {
            return Err(Error::Corrupt);
        }
        if &rec[0..4] != b"FILE" {
            return Err(Error::Corrupt);
        }
        apply_fixups(&mut rec)?;
        let used = le32(&rec, 24) as usize;
        if used > rec.len() || used < 0x18 {
            return Err(Error::Corrupt);
        }
        Ok(rec)
    }

    fn load_file(&self, num: u64) -> Result<File> {
        let base = self.read_record(num)?;
        if le16(&base, 22) & 1 == 0 {
            return Err(Error::NotFound); // record not in use
        }
        if le64(&base, 32) & 0xffff_ffff_ffff != 0 {
            return Err(Error::Corrupt); // an extension record, not a file
        }
        let seq = le16(&base, 16);
        let mut list: Option<Stream> = None;
        for a in attrs(&base) {
            let a = a?;
            if a.ty == ATTR_ATTRIBUTE_LIST {
                list = Some(self.stream_from(&[a])?);
            }
        }
        let mut recs = vec![base];
        if let Some(list) = list {
            let raw = self.read_whole(&list, MAX_ATTR_LIST)?;
            let mut seen: BTreeSet<u64> = BTreeSet::new();
            for e in AttrListIter::new(&raw) {
                let e = e?;
                let n = e.mft_ref & 0xffff_ffff_ffff;
                if n == num || !seen.insert(n) {
                    continue;
                }
                if seen.len() > MAX_EXT_RECORDS {
                    return Err(Error::TooBig);
                }
                let ext = self.read_record(n)?;
                if le64(&ext, 32) & 0xffff_ffff_ffff != num || le16(&ext, 22) & 1 == 0 {
                    return Err(Error::Corrupt);
                }
                recs.push(ext);
            }
        }
        Ok(File { num, seq, recs })
    }

    fn stream_head(&self, a: &Attr) -> Stream {
        Stream {
            resident: None,
            runs: Vec::new(),
            size: a.size(),
            init: a.init(),
            alloc: a.alloc(),
            flags: a.flags,
            comp_shift: if a.flags & 1 != 0 { a.comp_unit() } else { 0 },
        }
    }

    /// Build a stream from the attribute instances of one (type, name): all extents, in VCN order.
    fn stream_from(&self, inst: &[Attr]) -> Result<Stream> {
        let first = inst.first().ok_or(Error::NotFound)?;
        if !first.nonres {
            if first.value().len() > MAX_RECORD {
                return Err(Error::Corrupt);
            }
            return Ok(Stream { resident: Some(first.value().to_vec()), runs: Vec::new(), size: first.size(), init: first.size(), alloc: first.size(), flags: first.flags, comp_shift: 0 });
        }
        let mut sorted: Vec<&Attr> = inst.iter().filter(|a| a.nonres).collect();
        sorted.sort_by_key(|a| a.lowest_vcn());
        let head = sorted.first().ok_or(Error::Corrupt)?;
        if head.lowest_vcn() != 0 {
            return Err(Error::Corrupt);
        }
        let mut s = self.stream_head(head);
        if s.comp_shift > 0 && (s.comp_shift > 16 || (1u64 << s.comp_shift) * self.cluster_size > MAX_UNIT_BYTES) {
            return Err(Error::Unsupported);
        }
        let mut next = 0u64;
        for a in sorted {
            if a.lowest_vcn() != next {
                return Err(Error::Corrupt);
            }
            next = decode_runs(a.mapping(), next, self.total_clusters, &mut s.runs)?;
        }
        if s.init > s.size && s.size != 0 {
            s.init = s.size;
        }
        Ok(s)
    }

    fn find_stream(&self, f: &File, ty: u32, name: &[u16]) -> Result<Stream> {
        let mut inst: Vec<Attr> = Vec::new();
        for r in &f.recs {
            for a in attrs(r) {
                let a = a?;
                if a.ty == ty && self.collate(&utf16(a.name), name) == Ordering::Equal && utf16(a.name).len() == name.len() {
                    inst.push(a);
                }
            }
        }
        if inst.is_empty() {
            return Err(Error::NotFound);
        }
        self.stream_from(&inst)
    }

    // ---- stream reading ------------------------------------------------

    fn read_whole(&self, s: &Stream, cap: u64) -> Result<Vec<u8>> {
        if s.size > cap {
            return Err(Error::TooBig);
        }
        let mut v = vec![0u8; s.size as usize];
        if self.read_stream(s, 0, &mut v)? < v.len() {
            return Err(Error::Corrupt);
        }
        Ok(v)
    }

    /// Read from a stream; returns the number of bytes (short only at the end of the data).
    fn read_stream(&self, s: &Stream, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= s.size || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(s.size - offset) as usize;
        let buf = &mut buf[..n];
        if let Some(r) = &s.resident {
            let o = offset as usize;
            let avail = r.len().saturating_sub(o).min(n);
            buf[..avail].copy_from_slice(&r[o.min(r.len())..o.min(r.len()) + avail]);
            buf[avail..].fill(0);
            return Ok(n);
        }
        // Bytes beyond the initialized size read as zero.
        let valid = if offset >= s.init { 0 } else { ((s.init - offset) as usize).min(n) };
        buf[valid..].fill(0);
        let buf = &mut buf[..valid];
        if s.comp_shift > 0 {
            self.read_compressed(s, offset, buf)?;
        } else {
            self.read_runs(s, offset, buf)?;
        }
        Ok(n)
    }

    /// Run covering `vcn`, by binary search.
    fn run_at<'a>(&self, s: &'a Stream, vcn: u64) -> Option<&'a Run> {
        let i = s.runs.partition_point(|r| r.vcn + r.len <= vcn);
        s.runs.get(i).filter(|r| r.vcn <= vcn)
    }

    fn read_runs(&self, s: &Stream, offset: u64, buf: &mut [u8]) -> Result<()> {
        let cs = self.cluster_size;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let vcn = pos / cs;
            let within = pos % cs;
            let Some(run) = self.run_at(s, vcn) else {
                buf[done..].fill(0); // beyond the allocated clusters
                return Ok(());
            };
            let run_left = (run.vcn + run.len - vcn) * cs - within;
            let n = (run_left.min((buf.len() - done) as u64)) as usize;
            match run.lcn {
                None => buf[done..done + n].fill(0),
                Some(lcn) => {
                    let dev = (lcn + (vcn - run.vcn)) * cs + within;
                    self.dev.read_at(dev, &mut buf[done..done + n]).map_err(|_| Error::Io)?;
                }
            }
            done += n;
        }
        Ok(())
    }

    fn read_compressed(&self, s: &Stream, offset: u64, buf: &mut [u8]) -> Result<()> {
        let cs = self.cluster_size;
        let unit_clusters = 1u64 << s.comp_shift;
        let unit_bytes = unit_clusters * cs;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let unit = pos / unit_bytes;
            let within = (pos % unit_bytes) as usize;
            let n = (unit_bytes as usize - within).min(buf.len() - done);
            let first_vcn = unit * unit_clusters;
            // clusters of the unit that are on disk (compressed data is stored first, then a hole)
            let mut real: Vec<(u64, u64)> = Vec::new(); // (lcn, count)
            let mut vcn = first_vcn;
            let hole = false;
            let mut stored = 0u64;
            while vcn < first_vcn + unit_clusters {
                match self.run_at(s, vcn) {
                    None => break,
                    Some(r) => {
                        let take = (r.vcn + r.len).min(first_vcn + unit_clusters) - vcn;
                        match r.lcn {
                            Some(l) => {
                                if hole {
                                    return Err(Error::Corrupt);
                                }
                                real.push((l + (vcn - r.vcn), take));
                                stored += take;
                            }
                            None => break,
                        }
                        vcn += take;
                    }
                }
            }
            let dst = &mut buf[done..done + n];
            if stored == 0 {
                dst.fill(0);
            } else if stored == unit_clusters {
                self.read_runs(s, pos, dst)?; // stored uncompressed
            } else {
                let mut raw = vec![0u8; (stored * cs) as usize];
                let mut at = 0usize;
                for (l, c) in real {
                    let len = (c * cs) as usize;
                    self.dev.read_at(l * cs, &mut raw[at..at + len]).map_err(|_| Error::Io)?;
                    at += len;
                }
                let mut out = lznt1::decompress(&raw, unit_bytes as usize)?;
                out.resize(unit_bytes as usize, 0);
                dst.copy_from_slice(&out[within..within + n]);
            }
            done += n;
        }
        Ok(())
    }

    // ---- public file access --------------------------------------------

    pub fn stat(&self, record: u64) -> Result<Stat> {
        let f = self.load_file(record)?;
        self.stat_of(&f)
    }

    /// `stat` after checking that the record's sequence number matches a directory entry's.
    pub fn stat_checked(&self, record: u64, seq: u16) -> Result<Stat> {
        let st = self.stat(record)?;
        if st.seq != seq && seq != 0 {
            return Err(Error::NotFound);
        }
        Ok(st)
    }

    fn reparse_tag(&self, f: &File) -> Result<Option<u32>> {
        for r in &f.recs {
            for a in attrs(r) {
                let a = a?;
                if a.ty == ATTR_REPARSE_POINT && !a.nonres && a.value().len() >= 8 {
                    return Ok(Some(le32(a.value(), 0)));
                }
            }
        }
        Ok(None)
    }

    fn stat_of(&self, f: &File) -> Result<Stat> {
        let base = &f.recs[0];
        let mut st = Stat {
            record: f.num,
            seq: f.seq,
            kind: if le16(base, 22) & 2 != 0 { Kind::Dir } else { Kind::File },
            size: 0,
            allocated: 0,
            dos_flags: 0,
            nlink: le16(base, 18).max(1) as u32,
            created: (0, 0),
            modified: (0, 0),
            changed: (0, 0),
            accessed: (0, 0),
            compressed: false,
            sparse: false,
            encrypted: false,
            reparse_tag: 0,
        };
        let mut have_si = false;
        for a in attrs(base) {
            let a = a?;
            if a.ty == ATTR_STANDARD_INFORMATION && !a.nonres && a.value().len() >= 36 {
                let v = a.value();
                st.created = filetime(le64(v, 0));
                st.modified = filetime(le64(v, 8));
                st.changed = filetime(le64(v, 16));
                st.accessed = filetime(le64(v, 24));
                st.dos_flags = le32(v, 32);
                have_si = true;
            }
        }
        if !have_si {
            return Err(Error::Corrupt);
        }
        st.encrypted = st.dos_flags & FLAG_ENCRYPTED != 0;
        if let Some(tag) = self.reparse_tag(f)? {
            st.reparse_tag = tag;
            st.kind = match tag {
                TAG_SYMLINK | TAG_MOUNT_POINT | TAG_LX_SYMLINK => Kind::Symlink,
                TAG_WOF => st.kind,
                t => Kind::Opaque(t),
            };
        }
        if st.kind != Kind::Dir {
            if let Ok(s) = self.find_stream(f, ATTR_DATA, &[]) {
                st.size = s.size;
                st.allocated = if s.resident.is_some() { s.size } else { s.alloc };
                st.compressed = s.flags & 1 != 0;
                st.sparse = s.flags & 0x8000 != 0;
                st.encrypted |= s.flags & 0x4000 != 0;
            }
        }
        if st.kind == Kind::Symlink {
            st.size = self.readlink_of(f).map(|s| s.len() as u64).unwrap_or(0);
        }
        Ok(st)
    }

    /// Named data streams of a file (plus the unnamed one if present).
    pub fn streams(&self, record: u64) -> Result<Vec<StreamInfo>> {
        let f = self.load_file(record)?;
        let mut out = Vec::new();
        let mut seen: Vec<Vec<u16>> = Vec::new();
        for r in &f.recs {
            for a in attrs(r) {
                let a = a?;
                if a.ty != ATTR_DATA {
                    continue;
                }
                let n = utf16(a.name);
                if seen.contains(&n) || (a.nonres && a.lowest_vcn() != 0) {
                    continue;
                }
                seen.push(n.clone());
                out.push(StreamInfo { name: if n.is_empty() { None } else { Some(char::decode_utf16(n.iter().copied()).map(|r| r.unwrap_or('\u{fffd}')).collect()) }, size: a.size() });
            }
        }
        Ok(out)
    }

    /// Cluster map of the unnamed (`None`) or a named data stream (empty for resident data).
    pub fn extents(&self, record: u64, stream: Option<&str>) -> Result<Vec<Extent>> {
        let f = self.load_file(record)?;
        let name: Vec<u16> = stream.map(|s| s.encode_utf16().collect()).unwrap_or_default();
        let s = self.find_stream(&f, ATTR_DATA, &name)?;
        Ok(s.runs.iter().map(|r| Extent { vcn: r.vcn, len: r.len, lcn: r.lcn }).collect())
    }

    /// Read `buf.len()` bytes at `offset` from the unnamed (`None`) or a named data stream.
    /// Returns the bytes read (short only at end of file).
    pub fn read_file(&self, record: u64, stream: Option<&str>, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let f = self.load_file(record)?;
        self.read_loaded(&f, stream, offset, buf)
    }

    fn read_loaded(&self, f: &File, stream: Option<&str>, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let st = self.stat_of(f)?;
        match st.kind {
            Kind::Dir => return Err(Error::IsDir),
            Kind::Opaque(_) => return Err(Error::Unsupported),
            _ => {}
        }
        if st.reparse_tag == TAG_WOF {
            return Err(Error::WofUnsupported);
        }
        if st.encrypted {
            return Err(Error::Encrypted);
        }
        let name: Vec<u16> = stream.map(|s| s.encode_utf16().collect()).unwrap_or_default();
        let s = self.find_stream(f, ATTR_DATA, &name)?;
        if s.flags & 0x4000 != 0 {
            return Err(Error::Encrypted);
        }
        self.read_stream(&s, offset, buf)
    }

    // ---- symbolic links ------------------------------------------------

    /// Target of a symlink / junction as a Unix-style path (best effort): `\??\` and drive
    /// letters are dropped (`C:\dir\x` becomes `/dir/x`), backslashes become slashes, relative
    /// symlinks stay relative.  WSL (LX) symlinks return their stored UTF-8 target.
    pub fn readlink(&self, record: u64) -> Result<String> {
        let f = self.load_file(record)?;
        self.readlink_of(&f)
    }

    fn readlink_of(&self, f: &File) -> Result<String> {
        let mut data: Option<Vec<u8>> = None;
        for r in &f.recs {
            for a in attrs(r) {
                let a = a?;
                if a.ty == ATTR_REPARSE_POINT && !a.nonres {
                    data = Some(a.value().to_vec());
                }
            }
        }
        let d = data.ok_or(Error::NotFound)?;
        if d.len() < 8 || d.len() > 17000 {
            return Err(Error::Corrupt);
        }
        let tag = le32(&d, 0);
        let body = &d[8..];
        match tag {
            TAG_LX_SYMLINK => {
                if body.len() < 4 || le32(body, 0) != 2 {
                    return Err(Error::Unsupported);
                }
                String::from_utf8(body[4..].to_vec()).map_err(|_| Error::Corrupt)
            }
            TAG_SYMLINK | TAG_MOUNT_POINT => {
                let hdr = if tag == TAG_SYMLINK { 12 } else { 8 };
                if body.len() < hdr {
                    return Err(Error::Corrupt);
                }
                let (so, sl, po, pl) = (le16(body, 0) as usize, le16(body, 2) as usize, le16(body, 4) as usize, le16(body, 6) as usize);
                let relative = tag == TAG_SYMLINK && le32(body, 8) & 1 != 0;
                let path = &body[hdr..];
                let get = |o: usize, l: usize| path.get(o..o.checked_add(l)?).map(utf16);
                let units = match get(so, sl).filter(|u| !u.is_empty()) {
                    Some(u) => u,
                    None => get(po, pl).ok_or(Error::Corrupt)?,
                };
                let text: String = char::decode_utf16(units.iter().copied()).map(|r| r.unwrap_or('\u{fffd}')).collect();
                Ok(convert_path(&text, relative))
            }
            _ => Err(Error::Unsupported),
        }
    }

    // ---- directories ---------------------------------------------------

    fn dir_index(&self, f: &File) -> Result<(Vec<u8>, Option<Stream>, usize)> {
        let mut root: Option<Vec<u8>> = None;
        let mut inst: Vec<Attr> = Vec::new();
        let i30: Vec<u16> = "$I30".encode_utf16().collect();
        for r in &f.recs {
            for a in attrs(r) {
                let a = a?;
                if a.name.len() != 8 || utf16(a.name) != i30 {
                    continue;
                }
                if a.ty == ATTR_INDEX_ROOT && !a.nonres {
                    root = Some(a.value().to_vec());
                } else if a.ty == ATTR_INDEX_ALLOCATION {
                    inst.push(a);
                }
            }
        }
        let root = root.ok_or(Error::NotDir)?;
        if root.len() < 32 || le32(&root, 0) != 0x30 || le32(&root, 4) != 1 {
            return Err(Error::Corrupt); // only filename-collated indexes are directories
        }
        let bs = le32(&root, 8) as usize;
        if bs != self.index_block && !(512..=MAX_RECORD).contains(&bs) {
            return Err(Error::Corrupt);
        }
        let alloc = if inst.is_empty() { None } else { Some(self.stream_from(&inst)?) };
        Ok((root, alloc, bs))
    }

    fn index_block_at(&self, alloc: &Stream, vcn: u64, bs: usize) -> Result<Vec<u8>> {
        let unit = if bs as u64 >= self.cluster_size { self.cluster_size } else { 512 };
        let off = vcn.checked_mul(unit).ok_or(Error::Corrupt)?;
        if off.checked_add(bs as u64).is_none_or(|e| e > alloc.size) {
            return Err(Error::Corrupt);
        }
        let mut b = vec![0u8; bs];
        if self.read_stream(alloc, off, &mut b)? < bs || &b[0..4] != b"INDX" {
            return Err(Error::Corrupt);
        }
        apply_fixups(&mut b)?;
        if le64(&b, 16) != vcn {
            return Err(Error::Corrupt);
        }
        Ok(b)
    }

    fn make_entry(&self, e: &IndexEntry) -> Option<DirEntry> {
        let k = e.key;
        let ns = k[65];
        let name = to_name(&utf16(&k[66..66 + 2 * k[64] as usize]))?;
        let flags = le32(k, 56);
        Some(DirEntry {
            name,
            record: e.mft_ref & 0xffff_ffff_ffff,
            seq: (e.mft_ref >> 48) as u16,
            is_dir: flags & 0x1000_0000 != 0,
            dos_flags: flags & 0xffff,
            size: le64(k, 48),
            mtime: filetime(le64(k, 16)).0,
            namespace: ns,
        })
    }

    /// Visit the entries of directory `dir` in collation order.  The callback returns false to stop.
    /// Metafiles (records below 24), DOS-only short names and names the kernel cannot represent are skipped.
    pub fn read_dir(&self, dir: u64, visit: &mut dyn FnMut(&DirEntry) -> bool) -> Result<()> {
        let f = self.load_file(dir)?;
        let (root, alloc, bs) = self.dir_index(&f)?;
        struct Frame {
            buf: Vec<u8>,
            pos: usize,
            end: usize,
            descended: bool,
        }
        let (first, end) = index_bounds(&root, 16)?;
        let mut stack = vec![Frame { buf: root, pos: first, end, descended: false }];
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut entries = 0usize;
        while let Some(top) = stack.last_mut() {
            let e = index_entry(&top.buf, top.pos, top.end)?;
            if let (Some(vcn), false) = (e.sub, top.descended) {
                top.descended = true;
                let alloc = alloc.as_ref().ok_or(Error::Corrupt)?;
                if stack.len() >= MAX_INDEX_DEPTH || visited.len() >= MAX_INDEX_NODES || !visited.insert(vcn) {
                    return Err(Error::Corrupt);
                }
                let b = self.index_block_at(alloc, vcn, bs)?;
                let (first, end) = index_bounds(&b, 24)?;
                stack.push(Frame { buf: b, pos: first, end, descended: false });
                continue;
            }
            top.descended = false;
            if e.last() {
                stack.pop();
                continue;
            }
            entries += 1;
            if entries > (1 << 24) {
                return Err(Error::TooBig);
            }
            let (len, rec) = (e.len, e.mft_ref & 0xffff_ffff_ffff);
            if rec >= FIRST_USER_RECORD {
                if let Some(d) = self.make_entry(&e) {
                    if d.namespace != 2 && !visit(&d) {
                        return Ok(());
                    }
                }
            }
            top.pos += len;
        }
        Ok(())
    }

    /// Find `name` (case-insensitive through $UpCase) in directory `dir`.
    pub fn lookup(&self, dir: u64, name: &str) -> Result<DirEntry> {
        let f = self.load_file(dir)?;
        let (root, alloc, bs) = self.dir_index(&f)?;
        let target: Vec<u16> = name.encode_utf16().collect();
        if target.is_empty() || target.len() > 255 {
            return Err(Error::NotFound);
        }
        let (mut buf, mut hdr) = (root, 16usize);
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut candidate: Option<DirEntry> = None;
        'node: for _ in 0..MAX_INDEX_DEPTH {
            let (mut pos, end) = index_bounds(&buf, hdr)?;
            loop {
                let e = index_entry(&buf, pos, end)?;
                let mut descend: Option<u64> = None;
                if e.last() {
                    descend = e.sub;
                } else {
                    let k = e.key;
                    let units = utf16(&k[66..66 + 2 * k[64] as usize]);
                    match self.collate(&target, &units) {
                        Ordering::Equal => {
                            if let Some(d) = self.make_entry(&e) {
                                if units == target {
                                    return self.found(d);
                                }
                                candidate.get_or_insert(d);
                            }
                        }
                        Ordering::Less => descend = e.sub.or(Some(u64::MAX)),
                        Ordering::Greater => {}
                    }
                }
                match descend {
                    Some(u64::MAX) => break 'node,
                    Some(vcn) => {
                        let alloc = alloc.as_ref().ok_or(Error::Corrupt)?;
                        if !visited.insert(vcn) {
                            return Err(Error::Corrupt);
                        }
                        buf = self.index_block_at(alloc, vcn, bs)?;
                        hdr = 24;
                        continue 'node;
                    }
                    None => {
                        if e.last() {
                            break 'node;
                        }
                        pos += e.len;
                    }
                }
            }
        }
        match candidate {
            Some(d) => self.found(d),
            None => Err(Error::NotFound),
        }
    }

    fn found(&self, d: DirEntry) -> Result<DirEntry> {
        if d.record < FIRST_USER_RECORD {
            return Err(Error::NotFound);
        }
        Ok(d)
    }
}

/// `\??\C:\a\b` -> `/a/b`; `a\b` -> `a/b`.
fn convert_path(text: &str, relative: bool) -> String {
    let mut t = text;
    for p in ["\\??\\", "\\\\?\\"] {
        if let Some(r) = t.strip_prefix(p) {
            t = r;
        }
    }
    let b = t.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        t = &t[2..];
    }
    let s: String = t.chars().map(|c| if c == '\\' { '/' } else { c }).collect();
    if !relative && !s.starts_with('/') { alloc::format!("/{}", s) } else { s }
}

impl File {
    fn attributes(&self) -> impl Iterator<Item = Result<Attr<'_>>> {
        self.recs.iter().flat_map(|r| attrs(r))
    }
}

struct AttrListEntry<'a> {
    ty: u32,
    name: &'a [u8],
    lowest_vcn: u64,
    mft_ref: u64,
}

struct AttrListIter<'a> {
    raw: &'a [u8],
    pos: usize,
    n: usize,
}

impl<'a> AttrListIter<'a> {
    fn new(raw: &'a [u8]) -> Self {
        AttrListIter { raw, pos: 0, n: 0 }
    }
}

impl<'a> Iterator for AttrListIter<'a> {
    type Item = Result<AttrListEntry<'a>>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.raw.len() {
            return None;
        }
        self.n += 1;
        let bad = |s: &mut Self| {
            s.pos = s.raw.len();
            Some(Err(Error::Corrupt))
        };
        if self.n > (1 << 16) || self.pos + 26 > self.raw.len() {
            return bad(self);
        }
        let len = le16(self.raw, self.pos + 4) as usize;
        if len < 26 || len % 8 != 0 || self.pos + len > self.raw.len() {
            return bad(self);
        }
        let e = &self.raw[self.pos..self.pos + len];
        let (nl, no) = (e[6] as usize, e[7] as usize);
        let name = if nl == 0 { &e[0..0] } else { match e.get(no..no + 2 * nl) { Some(n) => n, None => return bad(self) } };
        self.pos += len;
        Some(Ok(AttrListEntry { ty: le32(e, 0), name, lowest_vcn: le64(e, 8), mft_ref: le64(e, 16) }))
    }
}

#[cfg(test)]
pub(crate) mod volume_tests {
    pub fn convert(t: &str, relative: bool) -> alloc::string::String {
        super::convert_path(t, relative)
    }
}
