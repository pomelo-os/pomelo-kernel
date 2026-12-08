//! LZVN decompressor (decompression only), used by decmpfs types 7/8 and by the `bvxn` blocks of LZFSE streams.
//! Written from the public description of the opcode layout (one-byte opcode selects literal length, match length
//! and how the match distance is coded: small / medium / large / "same as previous" distance, plus long literal,
//! long match, no-op and end-of-stream opcodes).  No code of another implementation was used.
//!
//! Safety: input and output are slices; every read and every copy is bounds checked, a distance must be >= 1 and
//! <= the bytes already produced, every loop iteration consumes at least one input byte.
use crate::{Error, Result};

/// Decompress `src` into `out`; returns the bytes written.  Stops at the end-of-stream opcode (0x06) or when the
/// input is used up; output overrun is an error (`TooBig`), a malformed stream is `Corrupt`.
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let mut ip = 0usize;
    let mut op = 0usize;
    let mut dist = 0usize; // distance of the previous match (0 = none yet)
    while ip < src.len() {
        let c = src[ip];
        let (lit, mlen, d, adv): (usize, usize, usize, usize);
        match c {
            0x06 => return Ok(op), // end of stream
            0x0e | 0x16 => {
                ip += 1; // no-op
                continue;
            }
            0xe0 => {
                // large literal: 11100000 LLLLLLLL (length + 16), no match
                let l = *src.get(ip + 1).ok_or(Error::Corrupt)? as usize + 16;
                ip += 2;
                copy_lit(src, &mut ip, out, &mut op, l)?;
                continue;
            }
            0xe1..=0xef => {
                ip += 1;
                copy_lit(src, &mut ip, out, &mut op, (c & 15) as usize)?;
                continue;
            }
            0xf0 | 0xf1..=0xff => {
                // match with the previous distance, no literals
                if c == 0xf0 {
                    mlen = *src.get(ip + 1).ok_or(Error::Corrupt)? as usize + 16;
                    adv = 2;
                } else {
                    mlen = (c & 15) as usize;
                    adv = 1;
                }
                lit = 0;
                d = dist;
            }
            0xa0..=0xbf => {
                // medium distance: 101LLMMM DDDDDDMM DDDDDDDD
                let b = src.get(ip + 1..ip + 3).ok_or(Error::Corrupt)?;
                lit = ((c >> 3) & 3) as usize;
                mlen = ((((c & 7) as usize) << 2) | (b[0] & 3) as usize) + 3;
                d = (b[0] >> 2) as usize | (b[1] as usize) << 6;
                adv = 3;
            }
            _ => match c & 7 {
                7 => {
                    // large distance: LLMMM111 DDDDDDDD DDDDDDDD (little endian)
                    let b = src.get(ip + 1..ip + 3).ok_or(Error::Corrupt)?;
                    lit = (c >> 6) as usize;
                    mlen = (((c >> 3) & 7) as usize) + 3;
                    d = b[0] as usize | (b[1] as usize) << 8;
                    adv = 3;
                }
                6 => {
                    // previous distance: LLMMM110; with no literals it is not a valid encoding (0x1e..0x3e)
                    lit = (c >> 6) as usize;
                    if lit == 0 {
                        return Err(Error::Corrupt);
                    }
                    mlen = (((c >> 3) & 7) as usize) + 3;
                    d = dist;
                    adv = 1;
                }
                _ => {
                    // small distance: LLMMMDDD DDDDDDDD
                    let b = *src.get(ip + 1).ok_or(Error::Corrupt)? as usize;
                    lit = (c >> 6) as usize;
                    mlen = (((c >> 3) & 7) as usize) + 3;
                    d = ((c & 7) as usize) << 8 | b;
                    adv = 2;
                }
            },
        }
        ip += adv;
        copy_lit(src, &mut ip, out, &mut op, lit)?;
        if d == 0 || d > op {
            return Err(Error::Corrupt);
        }
        dist = d;
        if mlen > out.len() - op {
            return Err(Error::TooBig);
        }
        for _ in 0..mlen {
            out[op] = out[op - d];
            op += 1;
        }
    }
    Ok(op)
}

fn copy_lit(src: &[u8], ip: &mut usize, out: &mut [u8], op: &mut usize, n: usize) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    let s = src.get(*ip..(*ip).saturating_add(n)).ok_or(Error::Corrupt)?;
    out.get_mut(*op..(*op).saturating_add(n)).ok_or(Error::TooBig)?.copy_from_slice(s);
    *ip += n;
    *op += n;
    Ok(())
}
