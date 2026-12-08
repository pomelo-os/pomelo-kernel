//! CAVLC residual block parsing (clause 9.2).

use crate::bits::Reader;
use crate::tables::*;
use crate::Error;

/// Which coeff_token table to use for a given nC.  `None` for chroma DC (nC == -1).
#[inline]
fn coeff_token(r: &mut Reader, nc: i32) -> Result<(u32, u32), Error> {
    let p = r.peek16();
    if nc < 0 {
        for i in 0..20 {
            let l = CDC_CT_LEN[i] as u32;
            if l != 0 && (p >> (16 - l)) == CDC_CT_BITS[i] as u32 {
                r.skip(l);
                return Ok(((i >> 2) as u32, (i & 3) as u32));
            }
        }
        return Err(Error::Invalid);
    }
    if nc >= 8 {
        let v = r.bits(6);
        if v == 3 {
            return Ok((0, 0));
        }
        let (tc, t1) = ((v >> 2) + 1, v & 3);
        if t1 > tc.min(3) {
            return Err(Error::Invalid);
        }
        return Ok((tc, t1));
    }
    let t = if nc < 2 { 0 } else if nc < 4 { 1 } else { 2 };
    let lz = (p as u16).leading_zeros();
    if lz >= 16 {
        return Err(Error::Invalid);
    }
    let sfx = (((p << (lz + 1)) & 0xFFFF) >> 12) as usize;
    let e = CT_LUT[t][lz as usize][sfx];
    if e == 0 {
        return Err(Error::Invalid);
    }
    r.skip((e >> 8) as u32);
    Ok((((e & 0xFF) >> 2) as u32, (e & 3) as u32))
}

fn vlc(r: &mut Reader, lens: &[u8], bits: &[u8]) -> Result<usize, Error> {
    let p = r.peek16();
    for i in 0..lens.len() {
        let l = lens[i] as u32;
        if l != 0 && (p >> (16 - l)) == bits[i] as u32 {
            r.skip(l);
            return Ok(i);
        }
    }
    Err(Error::Invalid)
}

/// Parse one residual block.  `max_coeff` is 4, 15 or 16.  Levels are written to `out[start + scan_pos]` (scan position
/// within the block; for 15-coefficient blocks pass `start = 1`... i.e. `out` indexed by 0..16 scan position with the
/// first coefficient at position `start`).  `out` must be zeroed by the caller.  Returns total_coeff.
pub fn residual_block(r: &mut Reader, nc: i32, max_coeff: usize, start: usize, out: &mut [i32; 16]) -> Result<u8, Error> {
    let (tc, t1) = coeff_token(r, nc)?;
    let tc = tc as usize;
    if tc == 0 {
        return Ok(0);
    }
    if tc > max_coeff {
        return Err(Error::Invalid);
    }
    let mut levels = [0i32; 16];
    let mut suffix_len: u32 = if tc > 10 && t1 < 3 { 1 } else { 0 };
    for i in 0..tc {
        if i < t1 as usize {
            levels[i] = if r.bit() { -1 } else { 1 };
            continue;
        }
        // level_prefix
        let mut prefix = 0u32;
        loop {
            if r.bit() {
                break;
            }
            prefix += 1;
            if prefix > 15 {
                return Err(Error::Invalid);
            }
        }
        let mut code: u32 = prefix.min(15) << suffix_len;
        let size = if prefix == 14 && suffix_len == 0 {
            4
        } else if prefix >= 15 {
            prefix - 3
        } else {
            suffix_len
        };
        if size > 0 {
            code += r.bits(size);
        }
        if prefix >= 15 && suffix_len == 0 {
            code += 15;
        }
        if i == t1 as usize && t1 < 3 {
            code += 2;
        }
        let level = if code & 1 == 0 { ((code + 2) >> 1) as i32 } else { -(((code + 1) >> 1) as i32) };
        levels[i] = level;
        if suffix_len == 0 {
            suffix_len = 1;
        }
        if level.unsigned_abs() > (3u32 << (suffix_len - 1)) && suffix_len < 6 {
            suffix_len += 1;
        }
        r.check()?;
    }
    let mut zeros_left = if tc < max_coeff {
        let tz = if max_coeff == 4 {
            let t = tc - 1;
            vlc(r, &CDC_TZ_LEN[t], &CDC_TZ_BITS[t])?
        } else {
            vlc(r, &TZ_LEN[tc - 1], &TZ_BITS[tc - 1])?
        };
        // total_zeros range check
        if tc + tz > max_coeff {
            return Err(Error::Invalid);
        }
        tz
    } else {
        0
    };
    // place coefficients, highest frequency first
    let mut pos = tc + zeros_left - 1; // < max_coeff <= 16
    for i in 0..tc {
        out[start + pos] = levels[i];
        if i + 1 < tc {
            let run = if zeros_left > 0 {
                let t = zeros_left.min(7) - 1;
                let v = vlc(r, &RUN_LEN[t], &RUN_BITS[t])?;
                if v > zeros_left {
                    return Err(Error::Invalid);
                }
                v
            } else {
                0
            };
            zeros_left -= run;
            if pos < 1 + run {
                return Err(Error::Invalid);
            }
            pos -= 1 + run;
        }
    }
    r.check()?;
    Ok(tc as u8)
}
