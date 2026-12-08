//! decmpfs: Apple's transparent file compression, shared by HFS+ and APFS.  Supported: type 3 (zlib stream in the
//! `com.apple.decmpfs` attribute), type 4 (zlib blocks of 64 KiB in the resource fork), types 7 / 8 (LZVN in the
//! attribute / in 64 KiB blocks of the resource fork behind a table of u32 offsets) and 11 / 12 (the same with LZFSE
//! streams; only the LZFSE block kinds that [`crate::lzfse`] decodes).  Written from the public description of the
//! attribute layout (a 16-byte header: magic `fpmc`, little-endian type and uncompressed size).
use crate::{inflate, lzfse, lzvn, Error, Result};
use alloc::vec::Vec;

pub const BLOCK: usize = 65536;
const MAX_INLINE: u64 = 1 << 20;
pub const XATTR_NAME: &str = "com.apple.decmpfs";

fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Reader of the resource fork: (offset, buffer) -> bytes read.
pub type ForkReader<'a> = &'a dyn Fn(u64, &mut [u8]) -> Result<usize>;

#[derive(Clone, Copy, PartialEq)]
enum Algo {
    Zlib,
    Lzvn,
    Lzfse,
}

enum Body {
    Inline(Vec<u8>, Algo),
    /// `base`: where block offsets are relative to in the resource fork (0x104 for zlib, 0 for LZVN/LZFSE).
    Rsrc { blocks: Vec<(u32, u32)>, base: u64, algo: Algo },
}

pub struct Decmpfs {
    size: u64,
    body: Body,
}

/// Whether the attribute announces compression kept in the resource fork (type 4): the caller must then supply a
/// reader of that fork to [`Decmpfs::open`].
pub fn needs_resource_fork(xattr: &[u8]) -> bool {
    matches!(le32(xattr, 4), 4 | 8 | 12)
}

/// Uncompressed size announced by the attribute header (valid even for types we cannot decode).
pub fn header_size(x: &[u8]) -> Option<u64> {
    if x.len() >= 16 && &x[0..4] == b"fpmc" {
        Some(le64(x, 8))
    } else {
        None
    }
}

impl Decmpfs {
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Parse the attribute; for type 4 read the block table of the resource fork (`rsrc_size` bytes long, `rsrc` reads it).
    pub fn open(x: &[u8], rsrc_size: u64, rsrc: ForkReader) -> Result<Decmpfs> {
        if x.len() < 16 || le32(x, 0) != 0x636d_7066 {
            return Err(Error::Corrupt);
        }
        let ctype = le32(x, 4);
        let size = le64(x, 8);
        match ctype {
            3 | 7 | 11 => {
                if size > MAX_INLINE {
                    return Err(Error::Unsupported("inline-compressed file larger than 1 MiB"));
                }
                let algo = match ctype {
                    3 => Algo::Zlib,
                    7 => Algo::Lzvn,
                    _ => Algo::Lzfse,
                };
                Ok(Decmpfs { size, body: Body::Inline(Vec::from(&x[16..]), algo) })
            }
            8 | 12 => {
                let nb = size.div_ceil(BLOCK as u64);
                if size > (1u64 << 44) || nb > (1 << 22) {
                    return Err(Error::TooBig);
                }
                let nb = nb as usize;
                let tlen = (nb as u64 + 1) * 4;
                if tlen > rsrc_size {
                    return Err(Error::Corrupt);
                }
                let mut tab = Vec::new();
                tab.try_reserve_exact(tlen as usize).map_err(|_| Error::TooBig)?;
                tab.resize(tlen as usize, 0);
                if rsrc(0, &mut tab)? < tab.len() {
                    return Err(Error::Corrupt);
                }
                let mut blocks = Vec::new();
                blocks.try_reserve_exact(nb).map_err(|_| Error::TooBig)?;
                for i in 0..nb {
                    let (a, b) = (le32(&tab, i * 4) as u64, le32(&tab, i * 4 + 4) as u64);
                    if b < a || a < tlen || b > rsrc_size || b - a > BLOCK as u64 + 1024 {
                        return Err(Error::Corrupt);
                    }
                    blocks.push((a as u32, (b - a) as u32));
                }
                let algo = if ctype == 8 { Algo::Lzvn } else { Algo::Lzfse };
                Ok(Decmpfs { size, body: Body::Rsrc { blocks, base: 0, algo } })
            }
            4 => {
                let nb_expect = size.div_ceil(BLOCK as u64);
                if size > (1u64 << 44) || nb_expect > (1 << 22) {
                    return Err(Error::TooBig);
                }
                let mut hdr = [0u8; 8];
                if rsrc(0x100, &mut hdr)? < 8 {
                    return Err(Error::Corrupt);
                }
                let nb = le32(&hdr, 4) as u64;
                if nb != nb_expect || 0x108 + nb * 8 > rsrc_size {
                    return Err(Error::Corrupt);
                }
                let mut tab = Vec::new();
                tab.try_reserve_exact(nb as usize * 8).map_err(|_| Error::TooBig)?;
                tab.resize(nb as usize * 8, 0);
                if rsrc(0x108, &mut tab)? < tab.len() {
                    return Err(Error::Corrupt);
                }
                let blocks: Vec<(u32, u32)> = tab.chunks_exact(8).map(|c| (le32(c, 0), le32(c, 4))).collect();
                for &(o, l) in &blocks {
                    if l as usize > BLOCK + 1024 || 0x104u64 + o as u64 + l as u64 > rsrc_size {
                        return Err(Error::Corrupt);
                    }
                }
                Ok(Decmpfs { size, body: Body::Rsrc { blocks, base: 0x104, algo: Algo::Zlib } })
            }
            _ => Err(Error::Unsupported("unknown decmpfs compression type")),
        }
    }

    /// Read uncompressed bytes; a short count means end of file.
    pub fn read(&self, off: u64, buf: &mut [u8], rsrc: ForkReader) -> Result<usize> {
        if off >= self.size {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.size - off) as usize;
        match &self.body {
            Body::Inline(p, algo) => {
                let mut full = Vec::new();
                full.try_reserve_exact(self.size as usize).map_err(|_| Error::TooBig)?;
                full.resize(self.size as usize, 0);
                decode_block(p, &mut full, *algo)?;
                buf[..n].copy_from_slice(&full[off as usize..off as usize + n]);
            }
            Body::Rsrc { blocks, base, algo } => {
                let mut done = 0usize;
                let mut tmp = Vec::new();
                tmp.try_reserve_exact(BLOCK + 1024).map_err(|_| Error::TooBig)?;
                let mut plain = Vec::new();
                plain.try_reserve_exact(BLOCK).map_err(|_| Error::TooBig)?;
                while done < n {
                    let pos = off + done as u64;
                    let bi = (pos / BLOCK as u64) as usize;
                    let inside = (pos % BLOCK as u64) as usize;
                    let (bo, bl) = *blocks.get(bi).ok_or(Error::Corrupt)?;
                    let want = ((self.size - bi as u64 * BLOCK as u64).min(BLOCK as u64)) as usize;
                    tmp.clear();
                    tmp.resize(bl as usize, 0);
                    if rsrc(*base + bo as u64, &mut tmp)? < tmp.len() {
                        return Err(Error::Corrupt);
                    }
                    plain.clear();
                    plain.resize(want, 0);
                    decode_block(&tmp, &mut plain, *algo)?;
                    let take = (want - inside).min(n - done);
                    buf[done..done + take].copy_from_slice(&plain[inside..inside + take]);
                    done += take;
                }
            }
        }
        Ok(n)
    }
}

/// One block: a compressed stream, or raw data behind a marker byte (`0xff`, or low nibble `0xf` for zlib; `0x06`
/// for LZVN/LZFSE, which no valid stream starts with).
fn decode_block(src: &[u8], out: &mut [u8], algo: Algo) -> Result<()> {
    let first = *src.first().ok_or(Error::Corrupt)?;
    let raw_marker = match algo {
        Algo::Zlib => first == 0xff || first & 0x0f == 0x0f,
        _ => first == 0xff || first == 0x06,
    };
    if raw_marker {
        let raw = &src[1..];
        if raw.len() < out.len() {
            return Err(Error::Corrupt);
        }
        out.copy_from_slice(&raw[..out.len()]);
        return Ok(());
    }
    let n = match algo {
        Algo::Zlib => inflate::zlib_decompress(src, out)?,
        Algo::Lzvn => lzvn::decompress(src, out)?,
        Algo::Lzfse => lzfse::decompress(src, out)?,
    };
    if n != out.len() {
        return Err(Error::Corrupt);
    }
    Ok(())
}
