// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Raw panel coordinates -> output coordinates: swap x/y, invert, scale to a target range, optional 3-point affine calibration.
//! Order: clamp to the raw range, swap, invert (within the raw range), scale to the output range, calibration, clamp.
use alloc::vec::Vec;

/// X = (a x + b y + c) / div, Y = (d x + e y + f) / div (integers: no floating point in the kernel).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Affine {
    pub a: i64,
    pub b: i64,
    pub c: i64,
    pub d: i64,
    pub e: i64,
    pub f: i64,
    pub div: i64,
}

impl Affine {
    pub const IDENTITY: Affine = Affine { a: 1, b: 0, c: 0, d: 0, e: 1, f: 0, div: 1 };

    /// The affine map taking the three `raw` points to the three `target` points (the tslib algorithm); None if the raw
    /// points are collinear (or equal).
    pub fn from_3points(raw: [(i64, i64); 3], target: [(i64, i64); 3]) -> Option<Affine> {
        // i128 intermediates: with i64 the products overflow (panic with overflow checks) for coordinates beyond ~2^31;
        // a result that does not fit i64 is refused (None) instead.
        let w = |p: (i64, i64)| (p.0 as i128, p.1 as i128);
        let [(x0, y0), (x1, y1), (x2, y2)] = [w(raw[0]), w(raw[1]), w(raw[2])];
        let det = (x0 - x2) * (y1 - y2) - (x1 - x2) * (y0 - y2);
        if det == 0 {
            return None;
        }
        let solve = |t0: i64, t1: i64, t2: i64| -> Option<(i64, i64, i64)> {
            let (t0, t1, t2) = (t0 as i128, t1 as i128, t2 as i128);
            let a = (t0 - t2) * (y1 - y2) - (t1 - t2) * (y0 - y2);
            let b = (x0 - x2) * (t1 - t2) - (t0 - t2) * (x1 - x2);
            let c = t0 * (x1 * y2 - x2 * y1) - t1 * (x0 * y2 - x2 * y0) + t2 * (x0 * y1 - x1 * y0);
            Some((i64::try_from(a).ok()?, i64::try_from(b).ok()?, i64::try_from(c).ok()?))
        };
        let (a, b, c) = solve(target[0].0, target[1].0, target[2].0)?;
        let (d, e, f) = solve(target[0].1, target[1].1, target[2].1)?;
        Some(Affine { a, b, c, d, e, f, div: i64::try_from(det).ok()? })
    }

    pub fn apply(&self, x: i64, y: i64) -> (i64, i64) {
        let div = if self.div == 0 { 1 } else { self.div };
        // saturating: a*x + b*y + c can reach 2^127 for extreme coefficients, and 2*n below doubles it
        let lin = |p: i64, q: i64, k: i64| (p as i128 * x as i128).saturating_add(q as i128 * y as i128).saturating_add(k as i128);
        let (nx, ny) = (lin(self.a, self.b, self.c), lin(self.d, self.e, self.f));
        // round to nearest (ties up)
        let r = |n: i128| -> i64 {
            let (n, d) = if div < 0 { (n.saturating_neg(), -(div as i128)) } else { (n, div as i128) };
            (n.saturating_mul(2).saturating_add(d)).div_euclid(2 * d).clamp(i64::MIN as i128, i64::MAX as i128) as i64
        };
        (r(nx), r(ny))
    }

    /// Parse "a:b:c:d:e:f:div".
    pub fn parse(s: &str) -> Option<Affine> {
        let v: Vec<i64> = s.split(':').map(|p| p.trim().parse::<i64>().ok()).collect::<Option<Vec<_>>>()?;
        if v.len() != 7 || v[6] == 0 {
            return None;
        }
        Some(Affine { a: v[0], b: v[1], c: v[2], d: v[3], e: v[4], f: v[5], div: v[6] })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transform {
    pub swap_xy: bool,
    pub invert_x: bool,
    pub invert_y: bool,
    /// Raw range: largest x / y the controller reports.
    pub raw_x_max: u32,
    pub raw_y_max: u32,
    /// Output size (axes run 0..w-1 / 0..h-1); 0 = same as the (swapped) raw range.
    pub out_w: u32,
    pub out_h: u32,
    pub cal: Option<Affine>,
}

impl Transform {
    pub fn new(raw_x_max: u32, raw_y_max: u32) -> Self {
        Transform { swap_xy: false, invert_x: false, invert_y: false, raw_x_max, raw_y_max, out_w: 0, out_h: 0, cal: None }
    }

    /// Raw range after the swap.
    fn swapped(&self) -> (u32, u32) {
        if self.swap_xy { (self.raw_y_max, self.raw_x_max) } else { (self.raw_x_max, self.raw_y_max) }
    }

    /// Largest output coordinates (the ABS_MT_POSITION_X/Y maxima).
    pub fn out_max(&self) -> (i32, i32) {
        let (sx, sy) = self.swapped();
        let mx = if self.out_w > 0 { self.out_w - 1 } else { sx };
        let my = if self.out_h > 0 { self.out_h - 1 } else { sy };
        (mx.min(i32::MAX as u32) as i32, my.min(i32::MAX as u32) as i32)
    }

    pub fn apply(&self, x: u16, y: u16) -> (i32, i32) {
        let (sx, sy) = self.swapped();
        let (mut x, mut y) = (x as i64, y as i64);
        x = x.min(self.raw_x_max as i64);
        y = y.min(self.raw_y_max as i64);
        if self.swap_xy {
            core::mem::swap(&mut x, &mut y);
        }
        if self.invert_x {
            x = sx as i64 - x;
        }
        if self.invert_y {
            y = sy as i64 - y;
        }
        let (mx, my) = self.out_max();
        let scale = |v: i64, from: u32, to: i32| -> i64 { if from == 0 { 0 } else { (v * to as i64 + from as i64 / 2) / from as i64 } };
        x = scale(x, sx, mx);
        y = scale(y, sy, my);
        if let Some(c) = &self.cal {
            (x, y) = c.apply(x, y);
        }
        (x.clamp(0, mx as i64) as i32, y.clamp(0, my as i64) as i32)
    }
}
