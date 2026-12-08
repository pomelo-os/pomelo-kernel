//! Inverse transforms and scaling (clause 8.5).  All arithmetic wraps so hostile coefficient values cannot panic.

use crate::tables::NORM_ADJUST;

/// Dequantise a 4x4 residual block in place (raster order, flat scaling matrix).  `skip_dc`: coefficient 0 is handled elsewhere.
#[inline]
pub fn dequant4x4(c: &mut [i32; 16], qp: u32, skip_dc: bool) {
    let (qm, qd) = ((qp % 6) as usize, qp / 6);
    let na = &NORM_ADJUST[qm];
    for i in (skip_dc as usize)..16 {
        if c[i] == 0 {
            continue;
        }
        let (x, y) = (i & 3, i >> 2);
        let ls = 16 * if x & 1 == 0 && y & 1 == 0 { na[0] } else if x & 1 == 1 && y & 1 == 1 { na[1] } else { na[2] };
        let v = c[i].wrapping_mul(ls);
        c[i] = if qd >= 4 { v.wrapping_shl(qd - 4) } else { v.wrapping_add(1 << (3 - qd)) >> (4 - qd) };
    }
}

/// Inverse 4x4 transform of `c` (raster, already scaled); returns residual samples ((x + 32) >> 6).
#[inline]
pub fn idct4x4(c: &[i32; 16]) -> [i32; 16] {
    let mut t = [0i32; 16];
    for i in 0..4 {
        let (d0, d1, d2, d3) = (c[i * 4], c[i * 4 + 1], c[i * 4 + 2], c[i * 4 + 3]);
        let e0 = d0.wrapping_add(d2);
        let e1 = d0.wrapping_sub(d2);
        let e2 = (d1 >> 1).wrapping_sub(d3);
        let e3 = d1.wrapping_add(d3 >> 1);
        t[i * 4] = e0.wrapping_add(e3);
        t[i * 4 + 1] = e1.wrapping_add(e2);
        t[i * 4 + 2] = e1.wrapping_sub(e2);
        t[i * 4 + 3] = e0.wrapping_sub(e3);
    }
    let mut o = [0i32; 16];
    for j in 0..4 {
        let (d0, d1, d2, d3) = (t[j], t[4 + j], t[8 + j], t[12 + j]);
        let e0 = d0.wrapping_add(d2);
        let e1 = d0.wrapping_sub(d2);
        let e2 = (d1 >> 1).wrapping_sub(d3);
        let e3 = d1.wrapping_add(d3 >> 1);
        o[j] = e0.wrapping_add(e3).wrapping_add(32) >> 6;
        o[4 + j] = e1.wrapping_add(e2).wrapping_add(32) >> 6;
        o[8 + j] = e1.wrapping_sub(e2).wrapping_add(32) >> 6;
        o[12 + j] = e0.wrapping_sub(e3).wrapping_add(32) >> 6;
    }
    o
}

/// Add a residual block to the picture with clipping.
#[inline]
pub fn add_residual(p: &mut [u8], stride: usize, x: usize, y: usize, r: &[i32; 16]) {
    for j in 0..4 {
        let o = (y + j) * stride + x;
        for i in 0..4 {
            p[o + i] = (p[o + i] as i32).wrapping_add(r[j * 4 + i]).clamp(0, 255) as u8;
        }
    }
}

/// Intra16x16 luma DC: inverse 4x4 Hadamard + scaling. `c` raster 4x4 of levels; result dequantised DC per block (raster).
pub fn luma_dc(c: &[i32; 16], qp: u32) -> [i32; 16] {
    let mut t = [0i32; 16];
    for i in 0..4 {
        let (a, b, cc, d) = (c[i * 4], c[i * 4 + 1], c[i * 4 + 2], c[i * 4 + 3]);
        t[i * 4] = a.wrapping_add(b).wrapping_add(cc).wrapping_add(d);
        t[i * 4 + 1] = a.wrapping_add(b).wrapping_sub(cc).wrapping_sub(d);
        t[i * 4 + 2] = a.wrapping_sub(b).wrapping_sub(cc).wrapping_add(d);
        t[i * 4 + 3] = a.wrapping_sub(b).wrapping_add(cc).wrapping_sub(d);
    }
    let mut o = [0i32; 16];
    let ls = 16 * NORM_ADJUST[(qp % 6) as usize][0];
    let qd = qp / 6;
    for j in 0..4 {
        let (a, b, cc, d) = (t[j], t[4 + j], t[8 + j], t[12 + j]);
        let f = [
            a.wrapping_add(b).wrapping_add(cc).wrapping_add(d),
            a.wrapping_add(b).wrapping_sub(cc).wrapping_sub(d),
            a.wrapping_sub(b).wrapping_sub(cc).wrapping_add(d),
            a.wrapping_sub(b).wrapping_add(cc).wrapping_sub(d),
        ];
        for k in 0..4 {
            let v = f[k].wrapping_mul(ls);
            o[k * 4 + j] = if qd >= 6 { v.wrapping_shl(qd - 6) } else { v.wrapping_add(1 << (5 - qd)) >> (6 - qd) };
        }
    }
    o
}

/// Chroma DC 2x2: `c` = [c0, c1, c2, c3] raster; returns dequantised DC per chroma block (raster).
pub fn chroma_dc(c: &[i32; 4], qpc: u32) -> [i32; 4] {
    let f = [
        c[0].wrapping_add(c[1]).wrapping_add(c[2]).wrapping_add(c[3]),
        c[0].wrapping_sub(c[1]).wrapping_add(c[2]).wrapping_sub(c[3]),
        c[0].wrapping_add(c[1]).wrapping_sub(c[2]).wrapping_sub(c[3]),
        c[0].wrapping_sub(c[1]).wrapping_sub(c[2]).wrapping_add(c[3]),
    ];
    let ls = 16 * NORM_ADJUST[(qpc % 6) as usize][0];
    let qd = qpc / 6;
    let mut o = [0i32; 4];
    for k in 0..4 {
        o[k] = f[k].wrapping_mul(ls).wrapping_shl(qd) >> 5;
    }
    o
}
