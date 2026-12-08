//! Intra prediction (clause 8.3): Intra4x4 (9 modes), Intra16x16 (4), chroma (4).  Planes are read from and written to in place.
//! Each function returns `Err(Invalid)` if the mode needs neighbours that are not available (a non-conforming stream).

use crate::Error;

#[inline]
fn clip(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// Intra 4x4 prediction of the block at pixel (x, y).  `tr` = top-right samples are available.
pub fn pred4x4(p: &mut [u8], stride: usize, x: usize, y: usize, mode: u8, left: bool, top: bool, topleft: bool, tr: bool) -> Result<(), Error> {
    let mut t = [0i32; 8];
    let mut l = [0i32; 4];
    let mut tl = 0i32;
    if top {
        let o = (y - 1) * stride + x;
        for i in 0..4 {
            t[i] = p[o + i] as i32;
        }
        if tr {
            for i in 4..8 {
                t[i] = p[o + i] as i32;
            }
        } else {
            for i in 4..8 {
                t[i] = t[3];
            }
        }
    }
    if left {
        for i in 0..4 {
            l[i] = p[(y + i) * stride + x - 1] as i32;
        }
    }
    if topleft {
        tl = p[(y - 1) * stride + x - 1] as i32;
    }
    // edge accessor P(x,y) for x or y == -1 (spec notation p[x,y])
    let e = |xx: i32, yy: i32| -> i32 {
        if yy < 0 {
            if xx < 0 { tl } else { t[xx as usize] }
        } else {
            l[yy as usize]
        }
    };
    let mut out = [0u8; 16];
    match mode {
        0 => {
            if !top {
                return Err(Error::Invalid);
            }
            for yy in 0..4 {
                for xx in 0..4 {
                    out[yy * 4 + xx] = t[xx] as u8;
                }
            }
        }
        1 => {
            if !left {
                return Err(Error::Invalid);
            }
            for yy in 0..4 {
                for xx in 0..4 {
                    out[yy * 4 + xx] = l[yy] as u8;
                }
            }
        }
        2 => {
            let dc = match (left, top) {
                (true, true) => (t[0] + t[1] + t[2] + t[3] + l[0] + l[1] + l[2] + l[3] + 4) >> 3,
                (true, false) => (l[0] + l[1] + l[2] + l[3] + 2) >> 2,
                (false, true) => (t[0] + t[1] + t[2] + t[3] + 2) >> 2,
                _ => 128,
            };
            out = [dc as u8; 16];
        }
        3 => {
            if !top {
                return Err(Error::Invalid);
            }
            for yy in 0..4i32 {
                for xx in 0..4i32 {
                    let v = if xx == 3 && yy == 3 {
                        (t[6] + 3 * t[7] + 2) >> 2
                    } else {
                        let i = (xx + yy) as usize;
                        (t[i] + 2 * t[i + 1] + t[i + 2] + 2) >> 2
                    };
                    out[(yy * 4 + xx) as usize] = v as u8;
                }
            }
        }
        4 => {
            if !(top && left && topleft) {
                return Err(Error::Invalid);
            }
            for yy in 0..4i32 {
                for xx in 0..4i32 {
                    let v = if xx > yy {
                        (e(xx - yy - 2, -1) + 2 * e(xx - yy - 1, -1) + e(xx - yy, -1) + 2) >> 2
                    } else if xx < yy {
                        (e(-1, yy - xx - 2) + 2 * e(-1, yy - xx - 1) + e(-1, yy - xx) + 2) >> 2
                    } else {
                        (e(0, -1) + 2 * e(-1, -1) + e(-1, 0) + 2) >> 2
                    };
                    out[(yy * 4 + xx) as usize] = v as u8;
                }
            }
        }
        5 => {
            if !(top && left && topleft) {
                return Err(Error::Invalid);
            }
            for yy in 0..4i32 {
                for xx in 0..4i32 {
                    let z = 2 * xx - yy;
                    let v = if z >= 0 && z & 1 == 0 {
                        (e(xx - (yy >> 1) - 1, -1) + e(xx - (yy >> 1), -1) + 1) >> 1
                    } else if z >= 0 {
                        (e(xx - (yy >> 1) - 2, -1) + 2 * e(xx - (yy >> 1) - 1, -1) + e(xx - (yy >> 1), -1) + 2) >> 2
                    } else if z == -1 {
                        (e(-1, 0) + 2 * e(-1, -1) + e(0, -1) + 2) >> 2
                    } else {
                        (e(-1, yy - 1) + 2 * e(-1, yy - 2) + e(-1, yy - 3) + 2) >> 2
                    };
                    out[(yy * 4 + xx) as usize] = v as u8;
                }
            }
        }
        6 => {
            if !(top && left && topleft) {
                return Err(Error::Invalid);
            }
            for yy in 0..4i32 {
                for xx in 0..4i32 {
                    let z = 2 * yy - xx;
                    let v = if z >= 0 && z & 1 == 0 {
                        (e(-1, yy - (xx >> 1) - 1) + e(-1, yy - (xx >> 1)) + 1) >> 1
                    } else if z >= 0 {
                        (e(-1, yy - (xx >> 1) - 2) + 2 * e(-1, yy - (xx >> 1) - 1) + e(-1, yy - (xx >> 1)) + 2) >> 2
                    } else if z == -1 {
                        (e(-1, 0) + 2 * e(-1, -1) + e(0, -1) + 2) >> 2
                    } else {
                        (e(xx - 1, -1) + 2 * e(xx - 2, -1) + e(xx - 3, -1) + 2) >> 2
                    };
                    out[(yy * 4 + xx) as usize] = v as u8;
                }
            }
        }
        7 => {
            if !top {
                return Err(Error::Invalid);
            }
            for yy in 0..4i32 {
                for xx in 0..4i32 {
                    let i = (xx + (yy >> 1)) as usize;
                    let v = if yy & 1 == 0 { (t[i] + t[i + 1] + 1) >> 1 } else { (t[i] + 2 * t[i + 1] + t[i + 2] + 2) >> 2 };
                    out[(yy * 4 + xx) as usize] = v as u8;
                }
            }
        }
        8 => {
            if !left {
                return Err(Error::Invalid);
            }
            for yy in 0..4i32 {
                for xx in 0..4i32 {
                    let z = xx + 2 * yy;
                    let i = yy + (xx >> 1);
                    let v = if z > 5 {
                        l[3]
                    } else if z == 5 {
                        (l[2] + 3 * l[3] + 2) >> 2
                    } else if z & 1 == 0 {
                        (l[i as usize] + l[i as usize + 1] + 1) >> 1
                    } else {
                        (l[i as usize] + 2 * l[i as usize + 1] + l[i as usize + 2] + 2) >> 2
                    };
                    out[(yy * 4 + xx) as usize] = v as u8;
                }
            }
        }
        _ => return Err(Error::Invalid),
    }
    for yy in 0..4 {
        let o = (y + yy) * stride + x;
        p[o..o + 4].copy_from_slice(&out[yy * 4..yy * 4 + 4]);
    }
    Ok(())
}

/// Generic NxN (16 luma / 8 chroma) V/H/DC/plane prediction.  `n` = 16 or 8; mode numbering is the *luma 16x16* one
/// (0 V, 1 H, 2 DC, 3 plane); chroma callers map their mode first.
pub fn pred_block(p: &mut [u8], stride: usize, x: usize, y: usize, n: usize, mode: u8, left: bool, top: bool, topleft: bool) -> Result<(), Error> {
    match mode {
        0 => {
            if !top {
                return Err(Error::Invalid);
            }
            let o = (y - 1) * stride + x;
            let mut row = [0u8; 16];
            row[..n].copy_from_slice(&p[o..o + n]);
            for j in 0..n {
                let d = (y + j) * stride + x;
                p[d..d + n].copy_from_slice(&row[..n]);
            }
        }
        1 => {
            if !left {
                return Err(Error::Invalid);
            }
            for j in 0..n {
                let v = p[(y + j) * stride + x - 1];
                let d = (y + j) * stride + x;
                p[d..d + n].fill(v);
            }
        }
        2 => {
            // 16x16 luma DC (chroma has its own function)
            let mut st = 0i32;
            let mut sl = 0i32;
            if top {
                for i in 0..n {
                    st += p[(y - 1) * stride + x + i] as i32;
                }
            }
            if left {
                for j in 0..n {
                    sl += p[(y + j) * stride + x - 1] as i32;
                }
            }
            let sh = if n == 16 { 4 } else { 3 };
            let dc = match (left, top) {
                (true, true) => (st + sl + n as i32) >> (sh + 1),
                (true, false) => (sl + (n as i32 >> 1)) >> sh,
                (false, true) => (st + (n as i32 >> 1)) >> sh,
                _ => 128,
            } as u8;
            for j in 0..n {
                let d = (y + j) * stride + x;
                p[d..d + n].fill(dc);
            }
        }
        3 => {
            if !(left && top && topleft) {
                return Err(Error::Invalid);
            }
            let half = n / 2;
            let at = |p: &[u8], xx: i32, yy: i32| -> i32 { p[((y as i32 + yy) as usize) * stride + (x as i32 + xx) as usize] as i32 };
            let (mut hh, mut vv) = (0i32, 0i32);
            for k in 0..half as i32 {
                hh += (k + 1) * (at(p, half as i32 + k, -1) - at(p, half as i32 - 2 - k, -1));
                vv += (k + 1) * (at(p, -1, half as i32 + k) - at(p, -1, half as i32 - 2 - k));
            }
            let a = 16 * (at(p, -1, n as i32 - 1) + at(p, n as i32 - 1, -1));
            let (b, c) = if n == 16 { ((5 * hh + 32) >> 6, (5 * vv + 32) >> 6) } else { ((34 * hh + 32) >> 6, (34 * vv + 32) >> 6) };
            let hc = half as i32 - 1;
            for j in 0..n as i32 {
                for i in 0..n as i32 {
                    let v = clip((a + b * (i - hc) + c * (j - hc) + 16) >> 5);
                    p[(y + j as usize) * stride + x + i as usize] = v;
                }
            }
        }
        _ => return Err(Error::Invalid),
    }
    Ok(())
}

/// Chroma DC prediction (8x8 as four 4x4 blocks, clause 8.3.4.1-3).
pub fn pred_chroma_dc(p: &mut [u8], stride: usize, x: usize, y: usize, left: bool, top: bool) {
    for by in 0..2usize {
        for bx in 0..2usize {
            let (bx0, by0) = (x + bx * 4, y + by * 4);
            let mut st = 0i32;
            let mut sl = 0i32;
            if top {
                for i in 0..4 {
                    st += p[(y - 1) * stride + bx0 + i] as i32;
                }
            }
            if left {
                for j in 0..4 {
                    sl += p[(by0 + j) * stride + x - 1] as i32;
                }
            }
            let dc = if (bx, by) == (0, 0) || (bx, by) == (1, 1) {
                match (left, top) {
                    (true, true) => (st + sl + 4) >> 3,
                    (true, false) => (sl + 2) >> 2,
                    (false, true) => (st + 2) >> 2,
                    _ => 128,
                }
            } else if (bx, by) == (1, 0) {
                if top {
                    (st + 2) >> 2
                } else if left {
                    (sl + 2) >> 2
                } else {
                    128
                }
            } else if left {
                (sl + 2) >> 2
            } else if top {
                (st + 2) >> 2
            } else {
                128
            } as u8;
            for j in 0..4 {
                let d = (by0 + j) * stride + bx0;
                p[d..d + 4].fill(dc);
            }
        }
    }
}
