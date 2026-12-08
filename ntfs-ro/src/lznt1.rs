//! LZNT1 decompression (the NTFS compression format), written from the public format description.

use crate::error::{Error, Result};
use alloc::vec::Vec;

/// Decompress `src` into at most `max_out` bytes.  The stream is a series of chunks, each with a
/// 16-bit header; a zero header ends it.  Output never exceeds `max_out` (error otherwise).
pub fn decompress(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i + 2 <= src.len() {
        let h = u16::from_le_bytes([src[i], src[i + 1]]) as usize;
        if h == 0 {
            break;
        }
        let data_len = (h & 0x0fff) + 1;
        let end = i + 2 + data_len;
        if end > src.len() {
            return Err(Error::Corrupt);
        }
        let chunk = &src[i + 2..end];
        i = end;
        if h & 0x8000 == 0 {
            // stored chunk
            if out.len() + chunk.len() > max_out {
                return Err(Error::TooBig);
            }
            out.extend_from_slice(chunk);
            continue;
        }
        let base = out.len();
        let mut p = 0usize;
        while p < chunk.len() {
            let flags = chunk[p];
            p += 1;
            for bit in 0..8 {
                if p >= chunk.len() {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    if out.len() - base >= 4096 || out.len() >= max_out {
                        return Err(Error::Corrupt);
                    }
                    out.push(chunk[p]);
                    p += 1;
                } else {
                    if p + 2 > chunk.len() {
                        return Err(Error::Corrupt);
                    }
                    let tok = u16::from_le_bytes([chunk[p], chunk[p + 1]]) as usize;
                    p += 2;
                    let pos = out.len() - base;
                    // number of offset bits grows with the position inside the chunk (min 4)
                    let mut off_bits = 4;
                    while (1usize << off_bits) < pos {
                        off_bits += 1;
                    }
                    let len_bits = 16 - off_bits;
                    let length = (tok & ((1 << len_bits) - 1)) + 3;
                    let offset = (tok >> len_bits) + 1;
                    if offset > pos || pos + length > 4096 || out.len() + length > max_out {
                        return Err(Error::Corrupt);
                    }
                    for _ in 0..length {
                        let b = out[out.len() - offset];
                        out.push(b);
                    }
                }
            }
        }
    }
    Ok(out)
}
