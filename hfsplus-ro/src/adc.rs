//! Apple Data Compression (ADC), the chunk type 0x80000004 of old UDIF images.
use crate::{Error, Result};

/// Decompress `src` into `out` (which must be filled exactly, or the input must end first); returns bytes written.
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let (mut i, mut o) = (0usize, 0usize);
    while i < src.len() && o < out.len() {
        let b = src[i];
        i += 1;
        if b & 0x80 != 0 {
            let n = (b & 0x7f) as usize + 1;
            let lit = src.get(i..i + n).ok_or(Error::Corrupt)?;
            out.get_mut(o..o + n).ok_or(Error::TooBig)?.copy_from_slice(lit);
            i += n;
            o += n;
        } else {
            let (n, dist) = if b & 0x40 != 0 {
                let d = src.get(i..i + 2).ok_or(Error::Corrupt)?;
                i += 2;
                ((b & 0x3f) as usize + 4, ((d[0] as usize) << 8 | d[1] as usize) + 1)
            } else {
                let d = *src.get(i).ok_or(Error::Corrupt)?;
                i += 1;
                (((b & 0x3f) >> 2) as usize + 3, (((b & 3) as usize) << 8 | d as usize) + 1)
            };
            if dist > o {
                return Err(Error::Corrupt);
            }
            if o + n > out.len() {
                return Err(Error::TooBig);
            }
            for _ in 0..n {
                out[o] = out[o - dist];
                o += 1;
            }
        }
    }
    Ok(o)
}
