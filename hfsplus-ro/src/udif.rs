//! UDIF (`.dmg`) disk images: the 512-byte `koly` trailer, the XML property list with the `blkx` block tables
//! and the chunk types raw / zero / ignore / zlib / bzip2 / ADC.  LZFSE chunks decode `bvx1`/`bvxn` blocks (`bvx2` is `Unsupported`), LZMA chunks are xz/LZMA2 or LZMA-alone.  Written from the public description of the format.
//!
//! [`Udif`] implements [`ReadAt`] over the decoded disk: one decompressed chunk (<= 16 MiB) is cached.
use crate::{adc, bzip2, inflate, lzfse, lzma, Error, ReadAt, Result};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

pub const SECTOR: u64 = 512;
const MAX_PLIST: u64 = 16 << 20;
const MAX_CHUNKS: usize = 1 << 21;
/// Largest decompressed chunk we are willing to buffer.
pub const MAX_CHUNK_SECTORS: u64 = 32768;

pub const CHUNK_ZERO: u32 = 0;
pub const CHUNK_RAW: u32 = 1;
pub const CHUNK_IGNORE: u32 = 2;
pub const CHUNK_ADC: u32 = 0x8000_0004;
pub const CHUNK_ZLIB: u32 = 0x8000_0005;
pub const CHUNK_BZIP2: u32 = 0x8000_0006;
pub const CHUNK_LZFSE: u32 = 0x8000_0007;
pub const CHUNK_LZMA: u32 = 0x8000_0008;

#[derive(Debug, Clone, Copy)]
pub struct Chunk {
    pub kind: u32,
    /// First sector in the decoded disk.
    pub sector: u64,
    pub sectors: u64,
    /// Offset and length of the stored data in the image file.
    pub off: u64,
    pub len: u64,
}

#[derive(Debug, Clone)]
pub struct Blkx {
    pub name: String,
    pub first_sector: u64,
    pub sectors: u64,
    pub chunks: usize,
}

pub struct Udif<R: ReadAt> {
    dev: R,
    file_len: u64,
    pub sector_count: u64,
    pub blkx: Vec<Blkx>,
    chunks: Vec<Chunk>,
    cache: RefCell<Option<(usize, Vec<u8>)>>,
}

fn be32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn be64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn b64(s: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve(s.len() / 4 * 3 + 3).map_err(|_| Error::TooBig)?;
    let (mut acc, mut n) = (0u32, 0u32);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return Err(Error::Corrupt),
        };
        acc = (acc << 6) | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
            acc &= (1 << n) - 1;
        }
    }
    Ok(out)
}

fn find(h: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || h.len() < needle.len() || from > h.len() - needle.len() {
        return None;
    }
    (from..=h.len() - needle.len()).find(|&i| &h[i..i + needle.len()] == needle)
}

/// Text of `<key>name</key><string>value</string>` inside `h`, if present.
fn dict_string(h: &[u8], name: &str) -> Option<String> {
    let k = alloc::format!("<key>{}</key>", name);
    let i = find(h, k.as_bytes(), 0)? + k.len();
    let s = find(h, b"<string>", i)? + 8;
    let e = find(h, b"</string>", s)?;
    Some(String::from_utf8_lossy(&h[s..e]).chars().take(200).collect())
}

impl<R: ReadAt> Udif<R> {
    /// Open an image of `file_len` bytes.  Checks the trailer, parses and validates every block table.
    pub fn open(dev: R, file_len: u64) -> Result<Self> {
        if file_len < 512 {
            return Err(Error::NotUdif);
        }
        let mut k = [0u8; 512];
        dev.read_at(file_len - 512, &mut k).map_err(|_| Error::Io)?;
        if &k[0..4] != b"koly" {
            return Err(Error::NotUdif);
        }
        if be32(&k, 4) != 4 || be32(&k, 8) != 512 {
            return Err(Error::Unsupported("unknown UDIF version"));
        }
        if be32(&k, 0x3c) > 1 {
            return Err(Error::Unsupported("segmented (multi-file) UDIF image"));
        }
        let (xo, xl) = (be64(&k, 0xd8), be64(&k, 0xe0));
        let sector_count = be64(&k, 0x1ec);
        if xl == 0 || xl > MAX_PLIST || xo.checked_add(xl).is_none_or(|e| e > file_len - 512) {
            return Err(Error::Corrupt);
        }
        if sector_count == 0 || sector_count > (1u64 << 52) {
            return Err(Error::Corrupt);
        }
        let mut xml = Vec::new();
        xml.try_reserve_exact(xl as usize).map_err(|_| Error::TooBig)?;
        xml.resize(xl as usize, 0);
        dev.read_at(xo, &mut xml).map_err(|_| Error::Io)?;
        let mut u = Udif { dev, file_len, sector_count, blkx: Vec::new(), chunks: Vec::new(), cache: RefCell::new(None) };
        u.parse_plist(&xml)?;
        u.chunks.sort_by_key(|c| c.sector);
        let mut end = 0u64;
        for c in &u.chunks {
            if c.sector < end {
                return Err(Error::Corrupt); // overlapping chunks
            }
            end = c.sector.checked_add(c.sectors).ok_or(Error::Corrupt)?;
            if end > sector_count {
                return Err(Error::Corrupt);
            }
        }
        Ok(u)
    }

    fn parse_plist(&mut self, xml: &[u8]) -> Result<()> {
        let key = find(xml, b"<key>blkx</key>", 0).ok_or(Error::Corrupt)?;
        let arr_start = find(xml, b"<array>", key).ok_or(Error::Corrupt)?;
        let arr_end = find(xml, b"</array>", arr_start).ok_or(Error::Corrupt)?;
        let mut pos = arr_start;
        while let Some(d) = find(xml, b"<data>", pos) {
            if d > arr_end {
                break;
            }
            let e = find(xml, b"</data>", d).ok_or(Error::Corrupt)?;
            // the dict of this entry (Name, ID ...) surrounds the <data>
            let dict_start = xml[..d].windows(6).rposition(|w| w == b"<dict>").unwrap_or(arr_start);
            let dict_end = find(xml, b"</dict>", e).unwrap_or(e);
            let name = dict_string(&xml[dict_start..dict_end], "Name").unwrap_or_default();
            let blob = b64(&xml[d + 6..e])?;
            self.parse_mish(&blob, name)?;
            pos = e;
        }
        if self.blkx.is_empty() {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    fn parse_mish(&mut self, m: &[u8], name: String) -> Result<()> {
        if m.len() < 204 || &m[0..4] != b"mish" || be32(m, 4) != 1 {
            return Err(Error::Corrupt);
        }
        let first = be64(m, 8);
        let sectors = be64(m, 16);
        let data_off = be64(m, 24);
        let n = be32(m, 200) as usize;
        if n > MAX_CHUNKS || m.len() < 204 + n * 40 || self.chunks.len() + n > MAX_CHUNKS {
            return Err(Error::Corrupt);
        }
        self.chunks.try_reserve(n).map_err(|_| Error::TooBig)?;
        let before = self.chunks.len();
        for i in 0..n {
            let e = &m[204 + i * 40..204 + i * 40 + 40];
            let kind = be32(e, 0);
            match kind {
                0x7fff_fffe => continue, // comment
                0xffff_ffff => break,    // terminator
                _ => {}
            }
            let c = Chunk {
                kind,
                sector: first.checked_add(be64(e, 8)).ok_or(Error::Corrupt)?,
                sectors: be64(e, 16),
                off: data_off.checked_add(be64(e, 24)).ok_or(Error::Corrupt)?,
                len: be64(e, 32),
            };
            if c.sectors == 0 {
                continue;
            }
            match kind {
                CHUNK_ZERO | CHUNK_IGNORE => {}
                CHUNK_RAW => {
                    if c.len < c.sectors.checked_mul(SECTOR).ok_or(Error::Corrupt)? {
                        return Err(Error::Corrupt);
                    }
                }
                CHUNK_ADC | CHUNK_ZLIB | CHUNK_BZIP2 | CHUNK_LZFSE | CHUNK_LZMA => {
                    if c.sectors > MAX_CHUNK_SECTORS {
                        return Err(Error::TooBig);
                    }
                    // a compressed chunk cannot be much larger than what it decodes to: bounds the buffer we allocate for it
                    if c.len > c.sectors * SECTOR * 2 + 4096 {
                        return Err(Error::Corrupt);
                    }
                }
                _ => return Err(Error::Unsupported("unknown UDIF chunk type")),
            }
            if kind != CHUNK_ZERO && kind != CHUNK_IGNORE && c.off.checked_add(c.len).is_none_or(|e| e > self.file_len - 512) {
                return Err(Error::Corrupt);
            }
            self.chunks.push(c);
        }
        self.blkx.push(Blkx { name, first_sector: first, sectors, chunks: self.chunks.len() - before });
        Ok(())
    }

    pub fn total_bytes(&self) -> u64 {
        self.sector_count * SECTOR
    }

    /// Chunk types present, as a bit set over the `CHUNK_*` kinds (for reporting what an image needs).
    pub fn kinds(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.chunks.iter().map(|c| c.kind).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    fn load(&self, idx: usize) -> Result<()> {
        if self.cache.borrow().as_ref().is_some_and(|(i, _)| *i == idx) {
            return Ok(());
        }
        let c = self.chunks[idx];
        let size = (c.sectors * SECTOR) as usize;
        let mut comp = Vec::new();
        comp.try_reserve_exact(c.len as usize).map_err(|_| Error::TooBig)?;
        comp.resize(c.len as usize, 0);
        self.dev.read_at(c.off, &mut comp).map_err(|_| Error::Io)?;
        let mut out = Vec::new();
        out.try_reserve_exact(size).map_err(|_| Error::TooBig)?;
        out.resize(size, 0);
        let n = match c.kind {
            CHUNK_ZLIB => inflate::zlib_decompress(&comp, &mut out)?,
            CHUNK_BZIP2 => bzip2::decompress(&comp, &mut out)?,
            CHUNK_ADC => adc::decompress(&comp, &mut out)?,
            CHUNK_LZFSE => lzfse::decompress(&comp, &mut out)?,
            CHUNK_LZMA => lzma::decompress(&comp, &mut out)?,
            _ => return Err(Error::Corrupt),
        };
        if n != size {
            return Err(Error::Corrupt);
        }
        *self.cache.borrow_mut() = Some((idx, out));
        Ok(())
    }
}

impl<R: ReadAt> ReadAt for Udif<R> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()> {
        let end = off.checked_add(buf.len() as u64).ok_or(())?;
        if end > self.total_bytes() {
            return Err(());
        }
        let mut pos = off;
        let mut done = 0usize;
        let mut idx = self.chunks.partition_point(|c| (c.sector + c.sectors) * SECTOR <= pos);
        while done < buf.len() {
            let want = buf.len() - done;
            let Some(c) = self.chunks.get(idx).copied() else {
                buf[done..].fill(0); // after the last chunk: unmapped, reads as zeros
                return Ok(());
            };
            let cstart = c.sector * SECTOR;
            if pos < cstart {
                let gap = ((cstart - pos) as usize).min(want);
                buf[done..done + gap].fill(0);
                done += gap;
                pos += gap as u64;
                continue;
            }
            let inside = pos - cstart;
            let n = ((c.sectors * SECTOR - inside) as usize).min(want);
            let dst = &mut buf[done..done + n];
            match c.kind {
                CHUNK_ZERO | CHUNK_IGNORE => dst.fill(0),
                CHUNK_RAW => self.dev.read_at(c.off + inside, dst)?,
                _ => {
                    self.load(idx).map_err(|_| ())?;
                    let cache = self.cache.borrow();
                    let (_, data) = cache.as_ref().ok_or(())?;
                    dst.copy_from_slice(data.get(inside as usize..inside as usize + n).ok_or(())?);
                }
            }
            done += n;
            pos += n as u64;
            idx += 1;
        }
        Ok(())
    }
}

/// A byte window onto a device (a partition inside a decoded image).
pub struct Window<'a, R: ReadAt> {
    pub dev: &'a R,
    pub start: u64,
    pub len: u64,
}

impl<R: ReadAt> ReadAt for Window<'_, R> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()> {
        let end = off.checked_add(buf.len() as u64).ok_or(())?;
        if end > self.len {
            return Err(());
        }
        self.dev.read_at(self.start + off, buf)
    }
}

/// What a decoded disk (or partition) holds, judged by the first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolKind {
    HfsPlus,
    Apfs,
}

/// Find volumes inside a decoded image: the start of every block table (partition) that begins with an HFS+/HFSX
/// volume header (at +1024) or an APFS container superblock (`NXSB` at +32).  Returns (byte offset, byte length, kind, name).
pub fn find_volumes<R: ReadAt>(u: &Udif<R>) -> Vec<(u64, u64, VolKind, String)> {
    let mut v = Vec::new();
    for b in &u.blkx {
        let (start, len) = (b.first_sector * SECTOR, b.sectors * SECTOR);
        if len < 4096 || start.checked_add(len).is_none_or(|e| e > u.total_bytes()) {
            continue;
        }
        let mut head = [0u8; 4096];
        if u.read_at(start, &mut head).is_err() {
            continue;
        }
        if &head[1024..1026] == b"H+" || &head[1024..1026] == b"HX" {
            v.push((start, len, VolKind::HfsPlus, b.name.clone()));
        } else if &head[32..36] == b"NXSB" {
            v.push((start, len, VolKind::Apfs, b.name.clone()));
        }
    }
    v
}
