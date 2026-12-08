//! Inter prediction sample interpolation (clause 8.4.2.2): luma quarter-pel 6-tap, chroma eighth-pel bilinear.
//! Reference sample coordinates are clamped to the picture (unrestricted motion vectors).

const WS: usize = 21; // window stride (16 + 5)

#[inline]
fn clip(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// Copy a `ww x wh` window whose top-left is (x0, y0) from the plane with edge clamping.
fn fetch(plane: &[u8], pw: usize, ph: usize, x0: i32, y0: i32, ww: usize, wh: usize, win: &mut [u8; WS * WS]) {
    let inside = x0 >= 0 && y0 >= 0 && (x0 as usize + ww) <= pw && (y0 as usize + wh) <= ph;
    if inside {
        for j in 0..wh {
            let s = (y0 as usize + j) * pw + x0 as usize;
            win[j * WS..j * WS + ww].copy_from_slice(&plane[s..s + ww]);
        }
    } else {
        let (mx, my) = (pw as i32 - 1, ph as i32 - 1);
        for j in 0..wh {
            let yy = (y0 + j as i32).clamp(0, my) as usize;
            for i in 0..ww {
                let xx = (x0 + i as i32).clamp(0, mx) as usize;
                win[j * WS + i] = plane[yy * pw + xx];
            }
        }
    }
}

/// Scratch memory for interpolation, owned by the slice decoder so it is not re-initialised for every block.
pub struct Scratch {
    win: [u8; WS * WS],
    tmp: [i32; 21 * 16],
}

impl Scratch {
    pub const fn new() -> Scratch {
        Scratch { win: [0; WS * WS], tmp: [0; 21 * 16] }
    }
}

#[inline(always)]
fn tap(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) -> i32 {
    a - 5 * b + 20 * c + 20 * d - 5 * e + f
}

/// Predict a `bw x bh` luma block.  (ix, iy) = integer sample position of the block in the reference (mv >> 2 applied),
/// (fx, fy) = quarter-pel fractions.  Output rows are `dst_stride` apart starting at `dst[0]`.
pub fn luma(sc: &mut Scratch, plane: &[u8], pw: usize, ph: usize, ix: i32, iy: i32, fx: u8, fy: u8, bw: usize, bh: usize, dst: &mut [u8], dst_stride: usize) {
    let win = &mut sc.win;
    if fx == 0 && fy == 0 {
        fetch(plane, pw, ph, ix, iy, bw, bh, win);
        for j in 0..bh {
            dst[j * dst_stride..j * dst_stride + bw].copy_from_slice(&win[j * WS..j * WS + bw]);
        }
        return;
    }
    fetch(plane, pw, ph, ix - 2, iy - 2, bw + 5, bh + 5, win);
    let win = &sc.win;
    match (fx, fy) {
        (_, 0) => {
            // a, b, c
            let off = if fx == 3 { 3 } else { 2 };
            for j in 0..bh {
                let row = &win[(j + 2) * WS..(j + 2) * WS + bw + 5];
                let d = &mut dst[j * dst_stride..j * dst_stride + bw];
                for i in 0..bw {
                    let b = clip((tap(row[i] as i32, row[i + 1] as i32, row[i + 2] as i32, row[i + 3] as i32, row[i + 4] as i32, row[i + 5] as i32) + 16) >> 5) as i32;
                    d[i] = if fx == 2 { b as u8 } else { ((row[i + off] as i32 + b + 1) >> 1) as u8 };
                }
            }
        }
        (0, _) => {
            // d, h, n
            let off = if fy == 3 { 3 } else { 2 };
            for j in 0..bh {
                let r: [&[u8]; 6] = core::array::from_fn(|k| &win[(j + k) * WS + 2..(j + k) * WS + 2 + bw]);
                let d = &mut dst[j * dst_stride..j * dst_stride + bw];
                for i in 0..bw {
                    let h = clip((tap(r[0][i] as i32, r[1][i] as i32, r[2][i] as i32, r[3][i] as i32, r[4][i] as i32, r[5][i] as i32) + 16) >> 5) as i32;
                    d[i] = if fy == 2 { h as u8 } else { ((r[off][i] as i32 + h + 1) >> 1) as u8 };
                }
            }
        }
        (1 | 3, 1 | 3) => {
            // e, g, p, r: average of a horizontal half (row j or j+1) and a vertical half (column i or i+1)
            let (dj, di) = ((fy == 3) as usize, (fx == 3) as usize);
            for j in 0..bh {
                let brow = &win[(j + 2 + dj) * WS..(j + 2 + dj) * WS + bw + 5];
                let r: [&[u8]; 6] = core::array::from_fn(|k| &win[(j + k) * WS + 2 + di..(j + k) * WS + 2 + di + bw]);
                let d = &mut dst[j * dst_stride..j * dst_stride + bw];
                for i in 0..bw {
                    let b = clip((tap(brow[i] as i32, brow[i + 1] as i32, brow[i + 2] as i32, brow[i + 3] as i32, brow[i + 4] as i32, brow[i + 5] as i32) + 16) >> 5) as i32;
                    let h = clip((tap(r[0][i] as i32, r[1][i] as i32, r[2][i] as i32, r[3][i] as i32, r[4][i] as i32, r[5][i] as i32) + 16) >> 5) as i32;
                    d[i] = ((b + h + 1) >> 1) as u8;
                }
            }
        }
        _ => {
            // needs the centre sample j: horizontal intermediates b1 for rows -2..bh+3, then a vertical tap
            let tmp = &mut sc.tmp;
            for r in 0..bh + 5 {
                let row = &win[r * WS..r * WS + bw + 5];
                for i in 0..bw {
                    tmp[r * 16 + i] = tap(row[i] as i32, row[i + 1] as i32, row[i + 2] as i32, row[i + 3] as i32, row[i + 4] as i32, row[i + 5] as i32);
                }
            }
            for j in 0..bh {
                let d = &mut dst[j * dst_stride..j * dst_stride + bw];
                for i in 0..bw {
                    let j1 = tap(tmp[j * 16 + i], tmp[(j + 1) * 16 + i], tmp[(j + 2) * 16 + i], tmp[(j + 3) * 16 + i], tmp[(j + 4) * 16 + i], tmp[(j + 5) * 16 + i]);
                    let jv = ((j1 + 512) >> 10).clamp(0, 255);
                    d[i] = match (fx, fy) {
                        (2, 2) => jv as u8,
                        (2, _) => {
                            // f (fy=1): b at row j; q (fy=3): b at row j+1
                            let rr = j + 2 + (fy == 3) as usize;
                            let b = clip((tmp[rr * 16 + i] + 16) >> 5) as i32;
                            ((b + jv + 1) >> 1) as u8
                        }
                        _ => {
                            // i (fx=1): h at column i; k (fx=3): h at column i+1
                            let c = 2 + i + (fx == 3) as usize;
                            let col = |k: usize| win[(j + k) * WS + c] as i32;
                            let h = clip((tap(col(0), col(1), col(2), col(3), col(4), col(5)) + 16) >> 5) as i32;
                            ((h + jv + 1) >> 1) as u8
                        }
                    };
                }
            }
        }
    }
}

/// Chroma bilinear prediction of a `bw x bh` block; (ix, iy) integer chroma position, (fx, fy) eighth-pel fractions 0..=7.
pub fn chroma(sc: &mut Scratch, plane: &[u8], pw: usize, ph: usize, ix: i32, iy: i32, fx: i32, fy: i32, bw: usize, bh: usize, dst: &mut [u8], dst_stride: usize) {
    let win = &mut sc.win;
    fetch(plane, pw, ph, ix, iy, bw + 1, bh + 1, win);
    for j in 0..bh {
        for i in 0..bw {
            let a = win[j * WS + i] as i32;
            let b = win[j * WS + i + 1] as i32;
            let c = win[(j + 1) * WS + i] as i32;
            let d = win[(j + 1) * WS + i + 1] as i32;
            let v = ((8 - fx) * (8 - fy) * a + fx * (8 - fy) * b + (8 - fx) * fy * c + fx * fy * d + 32) >> 6;
            dst[j * dst_stride + i] = v as u8;
        }
    }
}
