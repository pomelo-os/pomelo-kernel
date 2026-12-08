//! Test-only H.264 encoder.  It produces random-but-valid Baseline streams (I_PCM, Intra16x16, Intra4x4 with all modes, P_Skip,
//! all P partition shapes with quarter-pel MVs, multiple refs, list reordering, multiple slices, mb_qp_delta, deblocking) and
//! computes the expected reconstruction with its OWN straightforward implementation of the standard (spec-literal per-sample
//! interpolation, x264-style explicit intra formulas, independent mv prediction, per-sample deblocking).
//! This is NOT conformance testing: encoder and decoder were written by the same author from the same understanding of the
//! standard, and the CAVLC tables are shared (crate::tables).
#![allow(dead_code)]
use h264_dec::tables::*;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn range(&mut self, lo: i32, hi: i32) -> i32 {
        lo + self.below((hi - lo + 1) as usize) as i32
    }
    pub fn chance(&mut self, pct: usize) -> bool {
        self.below(100) < pct
    }
}

#[derive(Clone)]
pub struct Frame {
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

pub struct BitW {
    pub b: Vec<u8>,
    acc: u32,
    n: u32,
}
impl BitW {
    pub fn new() -> Self {
        BitW { b: vec![], acc: 0, n: 0 }
    }
    pub fn put(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            self.acc = (self.acc << 1) | ((v >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.b.push(self.acc as u8);
                self.acc = 0;
                self.n = 0;
            }
        }
    }
    pub fn ue(&mut self, v: u32) {
        let x = v as u64 + 1;
        let l = 64 - x.leading_zeros();
        self.put(0, l - 1);
        for i in (0..l).rev() {
            self.put(((x >> i) & 1) as u32, 1);
        }
    }
    pub fn se(&mut self, v: i32) {
        self.ue(if v > 0 { (2 * v - 1) as u32 } else { (-2 * v) as u32 });
    }
    pub fn aligned(&self) -> bool {
        self.n == 0
    }
    pub fn trailing(&mut self) {
        self.put(1, 1);
        while self.n != 0 {
            self.put(0, 1);
        }
    }
}

pub fn nal(ref_idc: u8, ty: u8, rbsp: &[u8]) -> Vec<u8> {
    let mut o = vec![ref_idc << 5 | ty];
    let mut z = 0;
    for &b in rbsp {
        if z >= 2 && b <= 3 {
            o.push(3);
            z = 0;
        }
        o.push(b);
        z = if b == 0 { z + 1 } else { 0 };
    }
    o
}
pub fn annexb(nals: &[Vec<u8>]) -> Vec<u8> {
    let mut o = vec![];
    for n in nals {
        o.extend_from_slice(&[0, 0, 0, 1]);
        o.extend_from_slice(n);
    }
    o
}

#[derive(Clone)]
pub struct Cfg {
    pub mbw: usize,
    pub mbh: usize,
    pub refs: usize,
    pub constrained_intra: bool,
    pub deblock: bool,
    pub chroma_qp_off: i32,
    pub slices: bool,
    pub crop: [usize; 4],
    pub log2_fn: u32,
    pub reorder: bool,
    pub pcm_pct: usize,
    pub skip_pct: usize,
    pub big_levels: bool,
    /// residual density in percent (100 = dense random levels)
    pub resid: usize,
}
impl Default for Cfg {
    fn default() -> Self {
        Cfg { mbw: 4, mbh: 3, refs: 3, constrained_intra: false, deblock: false, chroma_qp_off: 0, slices: false, crop: [0; 4], log2_fn: 4, reorder: false, pcm_pct: 5, skip_pct: 25, big_levels: false, resid: 100 }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum K {
    None,
    I4,
    I16,
    Pcm,
    Inter,
}

pub struct Enc {
    pub cfg: Cfg,
    pub rng: Rng,
    refs: Vec<(Frame, u32)>, // oldest first
    frame_num: u32,
    idr_id: u32,
    pub nals_out: Vec<Vec<u8>>,
    pub log: Vec<String>,
    // per-picture state
    cur: Frame,
    kind: Vec<K>,
    mbslice: Vec<i32>,
    mbqp: Vec<i32>,
    mbdbf: Vec<(u8, i32, i32)>,
    nz: Vec<u8>,     // luma 4x4, raster over picture
    nzc: [Vec<u8>; 2], // chroma 4x4 over picture (w/2/4 x h/2/4)
    ipm: Vec<u8>,
    mvx: Vec<i32>,
    mvy: Vec<i32>,
    refi: Vec<i32>, // -2 undecoded, -1 intra
    refpic: Vec<i32>,
}

fn clip(v: i32) -> i32 {
    v.clamp(0, 255)
}

impl Enc {
    pub fn new(cfg: Cfg, seed: u64) -> Enc {
        let (w, h) = (cfg.mbw * 16, cfg.mbh * 16);
        let f = Frame { y: vec![0; w * h], u: vec![0; w * h / 4], v: vec![0; w * h / 4] };
        let n4 = cfg.mbw * cfg.mbh * 16;
        let nmb = cfg.mbw * cfg.mbh;
        Enc {
            rng: Rng(seed),
            refs: vec![],
            frame_num: 0,
            idr_id: 0,
            nals_out: vec![],
            log: vec![],
            cur: f,
            kind: vec![K::None; nmb],
            mbslice: vec![-1; nmb],
            mbqp: vec![0; nmb],
            mbdbf: vec![(0, 0, 0); nmb],
            nz: vec![0; n4],
            nzc: [vec![0; nmb * 4], vec![0; nmb * 4]],
            ipm: vec![2; n4],
            mvx: vec![0; n4],
            mvy: vec![0; n4],
            refi: vec![-2; n4],
            refpic: vec![-1; n4],
            cfg,
        }
    }

    pub fn sps(&self) -> Vec<u8> {
        let c = &self.cfg;
        let mut w = BitW::new();
        w.put(66, 8);
        w.put(0xC0, 8);
        w.put(30, 8);
        w.ue(0);
        w.ue(c.log2_fn - 4);
        w.ue(2); // poc type 2
        w.ue(c.refs as u32);
        w.put(0, 1);
        w.ue(c.mbw as u32 - 1);
        w.ue(c.mbh as u32 - 1);
        w.put(1, 1);
        w.put(1, 1);
        if c.crop != [0; 4] {
            w.put(1, 1);
            for v in c.crop {
                w.ue(v as u32);
            }
        } else {
            w.put(0, 1);
        }
        w.put(0, 1);
        w.trailing();
        nal(3, 7, &w.b)
    }
    pub fn pps(&self) -> Vec<u8> {
        let c = &self.cfg;
        let mut w = BitW::new();
        w.ue(0);
        w.ue(0);
        w.put(0, 1); // cavlc
        w.put(0, 1);
        w.ue(0);
        w.ue(0); // num_ref_idx_l0_default_minus1 = 0
        w.ue(0);
        w.put(0, 1);
        w.put(0, 2);
        w.se(0); // pic_init_qp 26
        w.se(0);
        w.se(c.chroma_qp_off);
        w.put(1, 1); // deblocking control present
        w.put(c.constrained_intra as u32, 1);
        w.put(0, 1);
        w.trailing();
        nal(3, 8, &w.b)
    }

    pub fn recon(&self) -> &Frame {
        &self.cur
    }

    fn w(&self) -> usize {
        self.cfg.mbw * 16
    }
    fn h(&self) -> usize {
        self.cfg.mbh * 16
    }

    // ------------------------------------------------------------------ availability helpers
    fn mb_avail(&self, mx: i32, my: i32, slice: i32) -> bool {
        if mx < 0 || my < 0 || mx >= self.cfg.mbw as i32 || my >= self.cfg.mbh as i32 {
            return false;
        }
        let i = my as usize * self.cfg.mbw + mx as usize;
        self.kind[i] != K::None && self.mbslice[i] == slice
    }
    fn intra_avail(&self, mx: i32, my: i32, slice: i32) -> bool {
        if !self.mb_avail(mx, my, slice) {
            return false;
        }
        !self.cfg.constrained_intra || self.kind[my as usize * self.cfg.mbw + mx as usize] != K::Inter
    }

    // ------------------------------------------------------------------ transforms (independent re-implementation)
    fn dequant_idct(levels_raster: &[i32; 16], qp: i32, dc_override: Option<i32>) -> [i32; 16] {
        let v = [[10, 16, 13], [11, 18, 14], [13, 20, 16], [14, 23, 18], [16, 25, 20], [18, 29, 23]];
        let mut d = [0i32; 16];
        for i in 0..4 {
            for j in 0..4 {
                let m = if i % 2 == 0 && j % 2 == 0 { v[(qp % 6) as usize][0] } else if i % 2 == 1 && j % 2 == 1 { v[(qp % 6) as usize][1] } else { v[(qp % 6) as usize][2] };
                let c = levels_raster[i * 4 + j];
                d[i * 4 + j] = if qp >= 24 { (c * m * 16) << (qp / 6 - 4) } else { (c * m * 16 + (1 << (3 - qp / 6))) >> (4 - qp / 6) };
            }
        }
        if let Some(dc) = dc_override {
            d[0] = dc;
        }
        let mut f = [0i32; 16];
        for i in 0..4 {
            let (a, b, c, e) = (d[i * 4], d[i * 4 + 1], d[i * 4 + 2], d[i * 4 + 3]);
            let (e0, e1, e2, e3) = (a + c, a - c, (b >> 1) - e, b + (e >> 1));
            f[i * 4] = e0 + e3;
            f[i * 4 + 1] = e1 + e2;
            f[i * 4 + 2] = e1 - e2;
            f[i * 4 + 3] = e0 - e3;
        }
        let mut r = [0i32; 16];
        for j in 0..4 {
            let (a, b, c, e) = (f[j], f[4 + j], f[8 + j], f[12 + j]);
            let (g0, g1, g2, g3) = (a + c, a - c, (b >> 1) - e, b + (e >> 1));
            r[j] = (g0 + g3 + 32) >> 6;
            r[4 + j] = (g1 + g2 + 32) >> 6;
            r[8 + j] = (g1 - g2 + 32) >> 6;
            r[12 + j] = (g0 - g3 + 32) >> 6;
        }
        r
    }

    fn add_block(plane: &mut [u8], stride: usize, x: usize, y: usize, r: &[i32; 16]) {
        for j in 0..4 {
            for i in 0..4 {
                let p = &mut plane[(y + j) * stride + x + i];
                *p = clip(*p as i32 + r[j * 4 + i]) as u8;
            }
        }
    }

    // ------------------------------------------------------------------ CAVLC writer
    fn write_block(&self, w: &mut BitW, nc: i32, levels: &[i32], max: usize) {
        // levels: scan-ordered coefficients, length max (15 or 16 or 4)
        let nzpos: Vec<usize> = (0..max).filter(|&i| levels[i] != 0).collect();
        let tc = nzpos.len();
        let desc: Vec<i32> = nzpos.iter().rev().map(|&i| levels[i]).collect();
        let mut t1 = 0;
        for &l in &desc {
            if l.abs() == 1 && t1 < 3 { t1 += 1 } else { break }
        }
        let idx = tc * 4 + t1;
        if nc < 0 {
            w.put(CDC_CT_BITS[idx] as u32, CDC_CT_LEN[idx] as u32);
        } else if nc >= 8 {
            w.put(if tc == 0 { 3 } else { (((tc - 1) << 2) | t1) as u32 }, 6);
        } else {
            let t = if nc < 2 { 0 } else if nc < 4 { 1 } else { 2 };
            assert!(CT_LEN[t][idx] != 0);
            w.put(CT_BITS[t][idx] as u32, CT_LEN[t][idx] as u32);
        }
        if tc == 0 {
            return;
        }
        let mut sl: u32 = if tc > 10 && t1 < 3 { 1 } else { 0 };
        for (i, &l) in desc.iter().enumerate() {
            if i < t1 {
                w.put((l < 0) as u32, 1);
                continue;
            }
            let mut code: i32 = if l > 0 { 2 * l - 2 } else { -2 * l - 1 };
            if i == t1 && t1 < 3 {
                code -= 2;
            }
            if sl == 0 {
                if code < 14 {
                    w.put(1, code as u32 + 1);
                } else if code < 30 {
                    w.put(1, 15);
                    w.put((code - 14) as u32, 4);
                } else {
                    w.put(1, 16);
                    assert!(code - 30 < 4096);
                    w.put((code - 30) as u32, 12);
                }
            } else if code < (15 << sl) {
                w.put(1, (code >> sl) as u32 + 1);
                w.put(code as u32 & ((1 << sl) - 1), sl);
            } else {
                w.put(1, 16);
                assert!(code - (15 << sl) < 4096);
                w.put((code - (15 << sl)) as u32, 12);
            }
            if sl == 0 {
                sl = 1;
            }
            if l.abs() > (3 << (sl - 1)) && sl < 6 {
                sl += 1;
            }
        }
        let last = *nzpos.last().unwrap();
        let tz = last + 1 - tc;
        if tc < max {
            if max == 4 {
                w.put(CDC_TZ_BITS[tc - 1][tz] as u32, CDC_TZ_LEN[tc - 1][tz] as u32);
            } else {
                w.put(TZ_BITS[tc - 1][tz] as u32, TZ_LEN[tc - 1][tz] as u32);
            }
        }
        let mut zl = tz;
        for i in 0..tc - 1 {
            if zl == 0 {
                break;
            }
            let run = nzpos[tc - 1 - i] - nzpos[tc - 2 - i] - 1;
            let t = zl.min(7) - 1;
            w.put(RUN_BITS[t][run] as u32, RUN_LEN[t][run] as u32);
            zl -= run;
        }
    }

    fn rand_levels(&mut self, n: usize, density: usize) -> Vec<i32> {
        let mut v = vec![0i32; n];
        if self.rng.chance(15 + (100 - self.cfg.resid) * 80 / 100) {
            return v;
        }
        let density = (density * self.cfg.resid / 100).max(1);
        for i in 0..n {
            if self.rng.chance(density) {
                let mag = if self.cfg.big_levels && self.rng.chance(8) {
                    self.rng.range(1, 2000)
                } else if self.rng.chance(30) {
                    self.rng.range(2, 12)
                } else {
                    1
                };
                v[i] = if self.rng.chance(50) { mag } else { -mag };
            }
        }
        v
    }

    // nC from picture-wide arrays
    fn nc_luma(&self, bx: usize, by: usize, slice: i32) -> i32 {
        let w4 = self.cfg.mbw * 4;
        let mbw = self.cfg.mbw;
        let av = |x: i32, y: i32| -> Option<i32> {
            if x < 0 || y < 0 {
                return None;
            }
            let (mx, my) = (x as usize / 4, y as usize / 4);
            let m = my * mbw + mx;
            if self.kind[m] == K::None || self.mbslice[m] != slice {
                return None;
            }
            Some(self.nz[y as usize * w4 + x as usize] as i32)
        };
        match (av(bx as i32 - 1, by as i32), av(bx as i32, by as i32 - 1)) {
            (Some(a), Some(b)) => (a + b + 1) >> 1,
            (Some(a), None) => a,
            (None, Some(b)) => b,
            _ => 0,
        }
    }
    fn nc_chroma(&self, c: usize, bx: usize, by: usize, slice: i32) -> i32 {
        let wc = self.cfg.mbw * 2;
        let av = |x: i32, y: i32| -> Option<i32> {
            if x < 0 || y < 0 {
                return None;
            }
            let (mx, my) = (x as usize / 2, y as usize / 2);
            let m = my * self.cfg.mbw + mx;
            if self.kind[m] == K::None || self.mbslice[m] != slice {
                return None;
            }
            Some(self.nzc[c][y as usize * wc + x as usize] as i32)
        };
        match (av(bx as i32 - 1, by as i32), av(bx as i32, by as i32 - 1)) {
            (Some(a), Some(b)) => (a + b + 1) >> 1,
            (Some(a), None) => a,
            (None, Some(b)) => b,
            _ => 0,
        }
    }

    // ------------------------------------------------------------------ intra prediction (x264-style explicit formulas)
    fn pred4x4(&mut self, x: usize, y: usize, mode: u8, left: bool, top: bool, tl: bool, tr: bool) -> [[i32; 4]; 4] {
        let w = self.w();
        let p = &self.cur.y;
        let g = |xx: usize, yy: usize| p[yy * w + xx] as i32;
        let mut t = [0i32; 8];
        let mut l = [0i32; 4];
        let mut tlv = 0;
        if top {
            for i in 0..4 {
                t[i] = g(x + i, y - 1);
            }
            for i in 4..8 {
                t[i] = if tr { g(x + i, y - 1) } else { t[3] };
            }
        }
        if left {
            for i in 0..4 {
                l[i] = g(x - 1, y + i);
            }
        }
        if tl {
            tlv = g(x - 1, y - 1);
        }
        let f3 = |a: i32, b: i32, c: i32| (a + 2 * b + c + 2) >> 2;
        let f2 = |a: i32, b: i32| (a + b + 1) >> 1;
        let mut r = [[0i32; 4]; 4]; // r[y][x]
        match mode {
            0 => {
                for yy in 0..4 {
                    for xx in 0..4 {
                        r[yy][xx] = t[xx];
                    }
                }
            }
            1 => {
                for yy in 0..4 {
                    for xx in 0..4 {
                        r[yy][xx] = l[yy];
                    }
                }
            }
            2 => {
                let v = match (left, top) {
                    (true, true) => (t[..4].iter().sum::<i32>() + l.iter().sum::<i32>() + 4) >> 3,
                    (true, false) => (l.iter().sum::<i32>() + 2) >> 2,
                    (false, true) => (t[..4].iter().sum::<i32>() + 2) >> 2,
                    _ => 128,
                };
                r = [[v; 4]; 4];
            }
            3 => {
                for yy in 0..4 {
                    for xx in 0..4 {
                        let k = xx + yy;
                        r[yy][xx] = if k == 6 { f3(t[6], t[7], t[7]) } else { f3(t[k], t[k + 1], t[k + 2]) };
                    }
                }
            }
            4 => {
                r[3][0] = f3(l[3], l[2], l[1]);
                r[3][1] = f3(l[2], l[1], l[0]);
                r[2][0] = r[3][1];
                r[3][2] = f3(l[1], l[0], tlv);
                r[2][1] = r[3][2];
                r[1][0] = r[3][2];
                let d = f3(l[0], tlv, t[0]);
                r[3][3] = d;
                r[2][2] = d;
                r[1][1] = d;
                r[0][0] = d;
                let e = f3(tlv, t[0], t[1]);
                r[2][3] = e;
                r[1][2] = e;
                r[0][1] = e;
                let f = f3(t[0], t[1], t[2]);
                r[1][3] = f;
                r[0][2] = f;
                r[0][3] = f3(t[1], t[2], t[3]);
            }
            5 => {
                r[0][0] = f2(tlv, t[0]);
                r[2][1] = r[0][0];
                r[0][1] = f2(t[0], t[1]);
                r[2][2] = r[0][1];
                r[0][2] = f2(t[1], t[2]);
                r[2][3] = r[0][2];
                r[0][3] = f2(t[2], t[3]);
                r[1][0] = f3(l[0], tlv, t[0]);
                r[3][1] = r[1][0];
                r[1][1] = f3(tlv, t[0], t[1]);
                r[3][2] = r[1][1];
                r[1][2] = f3(t[0], t[1], t[2]);
                r[3][3] = r[1][2];
                r[1][3] = f3(t[1], t[2], t[3]);
                r[2][0] = f3(tlv, l[0], l[1]);
                r[3][0] = f3(l[0], l[1], l[2]);
            }
            6 => {
                r[0][0] = f2(tlv, l[0]);
                r[1][2] = r[0][0];
                r[0][1] = f3(l[0], tlv, t[0]);
                r[1][3] = r[0][1];
                r[0][2] = f3(tlv, t[0], t[1]);
                r[0][3] = f3(t[0], t[1], t[2]);
                r[1][0] = f2(l[0], l[1]);
                r[2][2] = r[1][0];
                r[1][1] = f3(tlv, l[0], l[1]);
                r[2][3] = r[1][1];
                r[2][0] = f2(l[1], l[2]);
                r[3][2] = r[2][0];
                r[2][1] = f3(l[0], l[1], l[2]);
                r[3][3] = r[2][1];
                r[3][0] = f2(l[2], l[3]);
                r[3][1] = f3(l[1], l[2], l[3]);
            }
            7 => {
                r[0][0] = f2(t[0], t[1]);
                r[1][0] = f3(t[0], t[1], t[2]);
                r[2][0] = f2(t[1], t[2]);
                r[0][1] = r[2][0];
                r[1][1] = f3(t[1], t[2], t[3]);
                r[3][0] = r[1][1];
                r[2][1] = f2(t[2], t[3]);
                r[0][2] = r[2][1];
                r[3][1] = f3(t[2], t[3], t[4]);
                r[1][2] = r[3][1];
                r[2][2] = f2(t[3], t[4]);
                r[0][3] = r[2][2];
                r[3][2] = f3(t[3], t[4], t[5]);
                r[1][3] = r[3][2];
                r[2][3] = f2(t[4], t[5]);
                r[3][3] = f3(t[4], t[5], t[6]);
            }
            _ => {
                r[0][0] = f2(l[0], l[1]);
                r[0][1] = f3(l[0], l[1], l[2]);
                r[0][2] = f2(l[1], l[2]);
                r[1][0] = r[0][2];
                r[0][3] = f3(l[1], l[2], l[3]);
                r[1][1] = r[0][3];
                r[1][2] = f2(l[2], l[3]);
                r[2][0] = r[1][2];
                r[1][3] = f3(l[2], l[3], l[3]);
                r[2][1] = r[1][3];
                r[2][2] = l[3];
                r[2][3] = l[3];
                r[3] = [l[3]; 4];
            }
        }
        r
    }

    /// 16x16 / 8x8 chroma V,H,DC,plane. `chroma_dc` selects the chroma DC rule.
    fn pred_big(&mut self, plane: u8, x: usize, y: usize, n: usize, mode: u8, left: bool, top: bool, tl: bool, chroma: bool) {
        let (stride, buf) = match plane {
            0 => (self.w(), &mut self.cur.y),
            1 => (self.w() / 2, &mut self.cur.u),
            _ => (self.w() / 2, &mut self.cur.v),
        };
        let g = |b: &Vec<u8>, xx: i32, yy: i32| b[(yy) as usize * stride + xx as usize] as i32;
        let (xi, yi) = (x as i32, y as i32);
        let mut out = vec![0i32; n * n];
        match mode {
            0 => {
                for j in 0..n {
                    for i in 0..n {
                        out[j * n + i] = g(buf, xi + i as i32, yi - 1);
                    }
                }
            }
            1 => {
                for j in 0..n {
                    for i in 0..n {
                        out[j * n + i] = g(buf, xi - 1, yi + j as i32);
                    }
                }
            }
            2 => {
                let st = |b: &Vec<u8>, x0: usize, cnt: usize| (0..cnt).map(|i| g(b, (x0 + i) as i32, yi - 1)).sum::<i32>();
                let sl = |b: &Vec<u8>, y0: usize, cnt: usize| (0..cnt).map(|j| g(b, xi - 1, (y0 + j) as i32)).sum::<i32>();
                if !chroma {
                    let v = match (left, top) {
                        (true, true) => (st(buf, x, 16) + sl(buf, y, 16) + 16) >> 5,
                        (true, false) => (sl(buf, y, 16) + 8) >> 4,
                        (false, true) => (st(buf, x, 16) + 8) >> 4,
                        _ => 128,
                    };
                    out.fill(v);
                } else {
                    for by in 0..2 {
                        for bx in 0..2 {
                            let (t, l) = (if top { st(buf, x + bx * 4, 4) } else { 0 }, if left { sl(buf, y + by * 4, 4) } else { 0 });
                            let v = if (bx, by) == (0, 0) || (bx, by) == (1, 1) {
                                match (left, top) {
                                    (true, true) => (t + l + 4) >> 3,
                                    (true, false) => (l + 2) >> 2,
                                    (false, true) => (t + 2) >> 2,
                                    _ => 128,
                                }
                            } else if (bx, by) == (1, 0) {
                                if top { (t + 2) >> 2 } else if left { (l + 2) >> 2 } else { 128 }
                            } else if left {
                                (l + 2) >> 2
                            } else if top {
                                (t + 2) >> 2
                            } else {
                                128
                            };
                            for j in 0..4 {
                                for i in 0..4 {
                                    out[(by * 4 + j) * n + bx * 4 + i] = v;
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                let half = n as i32 / 2;
                let _ = tl;
                let (mut hh, mut vv) = (0, 0);
                for k in 0..half {
                    hh += (k + 1) * (g(buf, xi + half + k, yi - 1) - if half - 2 - k < 0 { g(buf, xi - 1, yi - 1) } else { g(buf, xi + half - 2 - k, yi - 1) });
                    vv += (k + 1) * (g(buf, xi - 1, yi + half + k) - if half - 2 - k < 0 { g(buf, xi - 1, yi - 1) } else { g(buf, xi - 1, yi + half - 2 - k) });
                }
                let a = 16 * (g(buf, xi - 1, yi + n as i32 - 1) + g(buf, xi + n as i32 - 1, yi - 1));
                let (b, c) = if n == 16 { ((5 * hh + 32) >> 6, (5 * vv + 32) >> 6) } else { ((34 * hh + 32) >> 6, (34 * vv + 32) >> 6) };
                for j in 0..n as i32 {
                    for i in 0..n as i32 {
                        out[j as usize * n + i as usize] = clip((a + b * (i - (half - 1)) + c * (j - (half - 1)) + 16) >> 5);
                    }
                }
            }
        }
        for j in 0..n {
            for i in 0..n {
                buf[(y + j) * stride + x + i] = out[j * n + i] as u8;
            }
        }
    }

    // ------------------------------------------------------------------ inter prediction (spec-literal per sample)
    fn luma_sample(p: &[u8], w: usize, h: usize, xi: i32, yi: i32, fx: i32, fy: i32) -> i32 {
        let g = |dx: i32, dy: i32| -> i32 { p[((yi + dy).clamp(0, h as i32 - 1) as usize) * w + (xi + dx).clamp(0, w as i32 - 1) as usize] as i32 };
        let b1 = |dx: i32, dy: i32| g(dx - 2, dy) - 5 * g(dx - 1, dy) + 20 * g(dx, dy) + 20 * g(dx + 1, dy) - 5 * g(dx + 2, dy) + g(dx + 3, dy);
        let h1 = |dx: i32, dy: i32| g(dx, dy - 2) - 5 * g(dx, dy - 1) + 20 * g(dx, dy) + 20 * g(dx, dy + 1) - 5 * g(dx, dy + 2) + g(dx, dy + 3);
        let b = |dx: i32, dy: i32| clip((b1(dx, dy) + 16) >> 5);
        let hh = |dx: i32, dy: i32| clip((h1(dx, dy) + 16) >> 5);
        let j = |dx: i32, dy: i32| {
            let j1 = b1(dx, dy - 2) - 5 * b1(dx, dy - 1) + 20 * b1(dx, dy) + 20 * b1(dx, dy + 1) - 5 * b1(dx, dy + 2) + b1(dx, dy + 3);
            clip((j1 + 512) >> 10)
        };
        let (gg, bb, h_, jj) = (g(0, 0), b(0, 0), hh(0, 0), j(0, 0));
        let (s, m) = (b(0, 1), hh(1, 0));
        match (fx, fy) {
            (0, 0) => gg,
            (0, 1) => (gg + h_ + 1) >> 1,
            (0, 2) => h_,
            (0, 3) => (g(0, 1) + h_ + 1) >> 1,
            (1, 0) => (gg + bb + 1) >> 1,
            (1, 1) => (bb + h_ + 1) >> 1,
            (1, 2) => (h_ + jj + 1) >> 1,
            (1, 3) => (h_ + s + 1) >> 1,
            (2, 0) => bb,
            (2, 1) => (bb + jj + 1) >> 1,
            (2, 2) => jj,
            (2, 3) => (jj + s + 1) >> 1,
            (3, 0) => (g(1, 0) + bb + 1) >> 1,
            (3, 1) => (bb + m + 1) >> 1,
            (3, 2) => (jj + m + 1) >> 1,
            _ => (s + m + 1) >> 1,
        }
    }

    fn mc_part(&mut self, rf: &Frame, bx: usize, by: usize, bw: usize, bh: usize, mx: i32, my: i32) {
        let (w, h) = (self.w(), self.h());
        // bx,by,bw,bh in luma pixels (absolute)
        for j in 0..bh {
            for i in 0..bw {
                let (x, y) = (bx + i, by + j);
                let v = Self::luma_sample(&rf.y, w, h, x as i32 + (mx >> 2), y as i32 + (my >> 2), mx & 3, my & 3);
                self.cur.y[y * w + x] = v as u8;
            }
        }
        let (cw, ch) = (w / 2, h / 2);
        for j in 0..bh / 2 {
            for i in 0..bw / 2 {
                let (x, y) = (bx / 2 + i, by / 2 + j);
                let (xi, yi, fx, fy) = (x as i32 + (mx >> 3), y as i32 + (my >> 3), mx & 7, my & 7);
                for (src, dst) in [(&rf.u, &mut self.cur.u), (&rf.v, &mut self.cur.v)] {
                    let s = |dx: i32, dy: i32| src[((yi + dy).clamp(0, ch as i32 - 1) as usize) * cw + (xi + dx).clamp(0, cw as i32 - 1) as usize] as i32;
                    let v = ((8 - fx) * (8 - fy) * s(0, 0) + fx * (8 - fy) * s(1, 0) + (8 - fx) * fy * s(0, 1) + fx * fy * s(1, 1) + 32) >> 6;
                    dst[y * cw + x] = v as u8;
                }
            }
        }
    }

    // ------------------------------------------------------------------ motion vector prediction (picture-wide arrays)
    /// neighbour info at 4x4 coordinates (x, y): (ref, mvx, mvy); ref -2 = unavailable
    fn nbr(&self, x: i32, y: i32, slice: i32) -> (i32, i32, i32) {
        let w4 = (self.cfg.mbw * 4) as i32;
        let h4 = (self.cfg.mbh * 4) as i32;
        if x < 0 || y < 0 || x >= w4 || y >= h4 {
            return (-2, 0, 0);
        }
        let i = (y * w4 + x) as usize;
        let m = (y as usize / 4) * self.cfg.mbw + x as usize / 4;
        if self.refi[i] == -2 || self.mbslice[m] != slice {
            return (-2, 0, 0);
        }
        (self.refi[i], self.mvx[i], self.mvy[i])
    }
    fn mvp(&self, x: i32, y: i32, w: i32, refidx: i32, slice: i32, shape: u8) -> (i32, i32) {
        let a = self.nbr(x - 1, y, slice);
        let b = self.nbr(x, y - 1, slice);
        let mut c = self.nbr(x + w, y - 1, slice);
        if c.0 == -2 {
            c = self.nbr(x - 1, y - 1, slice);
        }
        match shape {
            1 if b.0 == refidx => return (b.1, b.2),
            2 if a.0 == refidx => return (a.1, a.2),
            3 if a.0 == refidx => return (a.1, a.2),
            4 if c.0 == refidx => return (c.1, c.2),
            _ => {}
        }
        let (mut a, mut b, mut c) = (a, b, c);
        if b.0 == -2 && c.0 == -2 && a.0 != -2 {
            b = a;
            c = a;
        }
        let n = [a.0, b.0, c.0].iter().filter(|&&r| r == refidx).count();
        if n == 1 {
            let s = [a, b, c].into_iter().find(|t| t.0 == refidx).unwrap();
            return (s.1, s.2);
        }
        let med = |p: i32, q: i32, r: i32| p + q + r - p.min(q).min(r) - p.max(q).max(r);
        (med(a.1, b.1, c.1), med(a.2, b.2, c.2))
    }
    fn set_mv(&mut self, x: usize, y: usize, w: usize, h: usize, r: i32, mv: (i32, i32), rp: i32) {
        let w4 = self.cfg.mbw * 4;
        for j in y..y + h {
            for i in x..x + w {
                self.refi[j * w4 + i] = r;
                self.mvx[j * w4 + i] = mv.0;
                self.mvy[j * w4 + i] = mv.1;
                self.refpic[j * w4 + i] = rp;
            }
        }
    }

    // ------------------------------------------------------------------ picture encoding
    /// Encode one picture.  `idr`: IDR; `p`: P slices (else I).  Returns the NAL units.
    pub fn picture(&mut self, idr: bool, p: bool, ref_idc: u8) -> Vec<Vec<u8>> {
        let nmb = self.cfg.mbw * self.cfg.mbh;
        if idr {
            self.refs.clear();
            self.frame_num = 0;
        }
        self.kind.fill(K::None);
        self.mbslice.fill(-1);
        self.refi.fill(-2);
        self.nz.fill(0);
        self.nzc[0].fill(0);
        self.nzc[1].fill(0);
        self.ipm.fill(2);
        let mut nals = vec![];
        // slice boundaries
        let mut starts = vec![0usize];
        if self.cfg.slices {
            let mut m = 0;
            loop {
                m += 1 + self.rng.below(nmb / 2 + 1);
                if m >= nmb {
                    break;
                }
                starts.push(m);
            }
        }
        // reference list (newest first)
        let n_avail = self.refs.len();
        let active = if p { 1 + self.rng.below(n_avail.max(1).min(self.cfg.refs.max(1))) } else { 0 };
        let mut order: Vec<usize> = (0..n_avail).rev().collect(); // indices into self.refs
        let mut reorder_target = None;
        if p && self.cfg.reorder && n_avail > 1 && self.rng.chance(60) {
            let k = 1 + self.rng.below(n_avail - 1);
            reorder_target = Some(order[k]);
            let t = order.remove(k);
            order.insert(0, t);
        }
        if p {
            assert!(n_avail > 0);
        }
        let max_fn = 1u32 << self.cfg.log2_fn;
        for (si, &s0) in starts.iter().enumerate() {
            let s1 = if si + 1 < starts.len() { starts[si + 1] } else { nmb };
            let mut w = BitW::new();
            w.ue(s0 as u32);
            w.ue(if p { 0 } else { 2 });
            w.ue(0);
            w.put(self.frame_num, self.cfg.log2_fn);
            if idr {
                w.ue(self.idr_id);
            }
            // poc type 2: nothing
            if p {
                w.put(1, 1); // override
                w.ue(active as u32 - 1);
                if let Some(t) = reorder_target {
                    w.put(1, 1);
                    let pic_num = self.refs[t].1 as i64; // FrameNumWrap (no wrap beyond cur in our usage)
                    let cur = self.frame_num as i64;
                    let wrapped = if pic_num > cur { pic_num - max_fn as i64 } else { pic_num };
                    let diff = cur - wrapped; // > 0
                    w.ue(0);
                    w.ue(diff as u32 - 1);
                    w.ue(3);
                } else {
                    w.put(0, 1);
                }
            }
            if ref_idc != 0 {
                if idr {
                    w.put(0, 1);
                    w.put(0, 1);
                } else {
                    w.put(0, 1);
                }
            }
            let slice_qp = self.rng.range(14, 44);
            w.se(slice_qp - 26);
            let (idc, oa, ob) = if self.cfg.deblock {
                let idc = [0u8, 0, 2][self.rng.below(3)];
                (idc, self.rng.range(-6, 6), self.rng.range(-6, 6))
            } else {
                (1, 0, 0)
            };
            w.ue(idc as u32);
            if idc != 1 {
                w.se(oa);
                w.se(ob);
            }
            let mut qp = slice_qp;
            let mut skip_run = 0u32;
            let list: Vec<usize> = order.iter().take(active.max(1)).cloned().collect();
            for mb in s0..s1 {
                let (mx, my) = ((mb % self.cfg.mbw) as i32, (mb / self.cfg.mbw) as i32);
                self.mbslice[mb] = si as i32;
                self.mbdbf[mb] = (idc, oa * 2, ob * 2);
                if p && self.rng.chance(self.cfg.skip_pct) {
                    // P_Skip
                    let a = self.nbr(mx * 4 - 1, my * 4, si as i32);
                    let b = self.nbr(mx * 4, my * 4 - 1, si as i32);
                    let mv = if a.0 == -2 || b.0 == -2 || (a.0 == 0 && a.1 == 0 && a.2 == 0) || (b.0 == 0 && b.1 == 0 && b.2 == 0) {
                        (0, 0)
                    } else {
                        self.mvp(mx * 4, my * 4, 4, 0, si as i32, 0)
                    };
                    self.kind[mb] = K::Inter;
                    self.mbqp[mb] = qp;
                    self.set_mv(mx as usize * 4, my as usize * 4, 4, 4, 0, mv, list[0] as i32);
                    let rf = self.refs[list[0]].0.clone();
                    self.mc_part(&rf, mx as usize * 16, my as usize * 16, 16, 16, mv.0, mv.1);
                    skip_run += 1;
                    continue;
                }
                if p {
                    w.ue(skip_run);
                    skip_run = 0;
                }
                let inter = p && !self.rng.chance(12);
                if inter {
                    qp = self.inter_mb(&mut w, mb, si as i32, qp, &list, active);
                } else {
                    qp = self.intra_mb(&mut w, mb, si as i32, qp, p);
                }
            }
            if skip_run > 0 {
                w.ue(skip_run);
            }
            w.trailing();
            nals.push(nal(ref_idc, if idr { 5 } else { 1 }, &w.b));
        }
        // deblocking (own implementation)
        self.deblock_all();
        let f = self.cur.clone();
        if ref_idc != 0 {
            if idr {
                self.refs.clear();
            }
            if self.refs.len() >= self.cfg.refs {
                self.refs.remove(0);
            }
            if self.cfg.refs > 0 {
                self.refs.push((f, self.frame_num));
            }
        }
        if idr {
            self.idr_id += 1;
        }
        if ref_idc != 0 {
            self.frame_num = (self.frame_num + 1) % max_fn;
        }
        self.nals_out.extend(nals.iter().cloned());
        nals
    }

    fn rand_qp_delta(&mut self, qp: i32) -> i32 {
        let d = if self.rng.chance(60) { 0 } else { self.rng.range(-8, 8) };
        let n = (qp + d).clamp(10, 45);
        n - qp
    }

    fn intra_mb(&mut self, w: &mut BitW, mb: usize, slice: i32, qp: i32, p: bool) -> i32 {
        let (mbw, w4, wp) = (self.cfg.mbw, self.cfg.mbw * 4, self.w());
        let (mx, my) = ((mb % mbw) as i32, (mb / mbw) as i32);
        let off = if p { 5 } else { 0 };
        let ia = |s: &Self, dx: i32, dy: i32| s.intra_avail(mx + dx, my + dy, slice);
        let (left, top, tr, tl) = (ia(self, -1, 0), ia(self, 0, -1), ia(self, 1, -1), ia(self, -1, -1));
        let (x0, y0) = (mx as usize * 16, my as usize * 16);
        // refs for later: mark as intra
        self.set_mv(mx as usize * 4, my as usize * 4, 4, 4, -1, (0, 0), -1);
        if self.rng.chance(self.cfg.pcm_pct) {
            self.log.push(format!("mb{mb} PCM"));
            w.ue(25 + off);
            while !w.aligned() {
                w.put(0, 1);
            }
            for j in 0..16 {
                for i in 0..16 {
                    let v = self.rng.below(256) as u32;
                    w.put(v, 8);
                    self.cur.y[(y0 + j) * wp + x0 + i] = v as u8;
                }
            }
            for pl in 0..2 {
                for j in 0..8 {
                    for i in 0..8 {
                        let v = self.rng.below(256) as u32;
                        w.put(v, 8);
                        let b = if pl == 0 { &mut self.cur.u } else { &mut self.cur.v };
                        b[(my as usize * 8 + j) * (wp / 2) + mx as usize * 8 + i] = v as u8;
                    }
                }
            }
            self.kind[mb] = K::Pcm;
            self.mbqp[mb] = 0;
            for j in 0..4 {
                for i in 0..4 {
                    self.nz[(my as usize * 4 + j) * w4 + mx as usize * 4 + i] = 16;
                }
            }
            for c in 0..2 {
                for j in 0..2 {
                    for i in 0..2 {
                        self.nzc[c][(my as usize * 2 + j) * (mbw * 2) + mx as usize * 2 + i] = 16;
                    }
                }
            }
            return qp;
        }
        let i16 = self.rng.chance(45);
        let cmodes: Vec<u8> = (0..4u8).filter(|&m| match m {
            0 => true,
            1 => left,
            2 => top,
            _ => left && top && tl,
        }).collect();
        let cmode = cmodes[self.rng.below(cmodes.len())];
        let cchroma = self.rng.below(3) as u8;
        let mut cdc = [[0i32; 4]; 2];
        let mut cac = [[[0i32; 15]; 4]; 2];
        if cchroma > 0 {
            for c in 0..2 {
                cdc[c] = self.rand_levels(4, 50).try_into().unwrap();
                if cchroma == 2 {
                    for b in 0..4 {
                        cac[c][b] = self.rand_levels(15, 12).try_into().unwrap();
                    }
                }
            }
        }
        let dqp = |s: &mut Self| s.rand_qp_delta(qp);
        if i16 {
            let modes: Vec<u8> = (0..4u8).filter(|&m| match m {
                0 => top,
                1 => left,
                2 => true,
                _ => left && top && tl,
            }).collect();
            let m = modes[self.rng.below(modes.len())];
            let cl = if self.rng.chance(50) { 15 } else { 0 };
            let mut dcl: [i32; 16] = self.rand_levels(16, 25).try_into().unwrap();
            if self.rng.chance(20) {
                dcl = [0; 16];
            }
            let mut acl = [[0i32; 15]; 16];
            if cl == 15 {
                for b in 0..16 {
                    acl[b] = self.rand_levels(15, 10).try_into().unwrap();
                }
            }
            let d = dqp(self);
            self.log.push(format!("mb{mb} I16 mode{m} cl{cl} cchroma{cchroma} cmode{cmode} dqp{d} qp{qp} l{left} t{top}"));
            let t = 1 + m as u32 + 4 * cchroma as u32 + if cl == 15 { 12 } else { 0 };
            w.ue(t + off);
            w.ue(cmode_to_syntax(cmode));
            w.se(d);
            let nqp = qp + d;
            self.kind[mb] = K::I16;
            self.mbqp[mb] = nqp;
            // residual syntax
            let nc0 = self.nc_luma(mx as usize * 4, my as usize * 4, slice);
            self.write_block(w, nc0, &dcl, 16);
            for blk in 0..16 {
                let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
                if cl == 15 {
                    let nc = self.nc_luma(mx as usize * 4 + bx, my as usize * 4 + by, slice);
                    self.write_block(w, nc, &acl[blk], 15);
                    self.nz[(my as usize * 4 + by) * w4 + mx as usize * 4 + bx] = acl[blk].iter().filter(|&&v| v != 0).count() as u8;
                }
            }
            self.write_chroma(w, mx as usize, my as usize, slice, cchroma, &cdc, &cac);
            // recon
            self.pred_big(0, x0, y0, 16, m, left, top, tl, false);
            let mut dcm = [0i32; 16];
            for i in 0..16 {
                dcm[ZIGZAG4[i] as usize] = dcl[i];
            }
            let dcs = luma_dc_scaled(&dcm, nqp);
            for blk in 0..16 {
                let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
                let mut lv = [0i32; 16];
                for i in 0..15 {
                    lv[ZIGZAG4[i + 1] as usize] = acl[blk][i];
                }
                let r = Self::dequant_idct_ac(&lv, nqp, dcs[by * 4 + bx]);
                Self::add_block(&mut self.cur.y, wp, x0 + bx * 4, y0 + by * 4, &r);
            }
            for i in 0..16 {
                self.ipm[(my as usize * 4 + i / 4) * w4 + mx as usize * 4 + i % 4] = 2;
            }
            self.chroma_recon(mx as usize, my as usize, cmode, left, top, tl, cchroma, &cdc, &cac, nqp);
            return nqp;
        }
        // Intra 4x4
        let cbp_l = self.rng.below(16) as u32;
        let cbp = cbp_l | ((cchroma as u32) << 4);
        let mut modes = [2u8; 16]; // raster
        let mut lev = [[0i32; 16]; 16];
        for blk in 0..16 {
            if cbp_l & (1 << (blk / 4)) != 0 {
                lev[blk] = self.rand_levels(16, 15).try_into().unwrap();
            }
        }
        w.ue(off);
        // choose modes sequentially (availability per block), write after
        let mut syn: Vec<(bool, u32)> = vec![];
        self.kind[mb] = K::I4;
        for blk in 0..16 {
            let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
            let l = bx > 0 || left;
            let t = by > 0 || top;
            let tlv = if bx > 0 && by > 0 { true } else if bx > 0 { top } else if by > 0 { left } else { tl };
            let trv = if by == 0 { if bx < 3 { top } else { tr } } else if bx == 3 { false } else { BLK_IDX[(by - 1) * 4 + bx + 1] < blk as u8 };
            let ok: Vec<u8> = (0..9u8).filter(|&m| match m {
                0 | 3 | 7 => t,
                1 | 8 => l,
                2 => true,
                _ => l && t && tlv,
            }).collect();
            let mode = ok[self.rng.below(ok.len())];
            // predicted mode
            let nb = |s: &Self, dx: i32, dy: i32| -> Option<u8> {
                let (gx, gy) = (mx * 4 + bx as i32 + dx, my * 4 + by as i32 + dy);
                if gx < 0 || gy < 0 {
                    return None;
                }
                let m = (gy as usize / 4) * mbw + gx as usize / 4;
                if m == mb {
                    return Some(modes[gy as usize % 4 * 4 + gx as usize % 4]);
                }
                if !s.intra_avail(gx / 4, gy / 4, slice) {
                    return None;
                }
                Some(s.ipm[gy as usize * w4 + gx as usize])
            };
            let pred = match (nb(self, -1, 0), nb(self, 0, -1)) {
                (Some(a), Some(b)) => a.min(b),
                _ => 2,
            };
            if mode == pred {
                syn.push((true, 0));
            } else {
                syn.push((false, if mode < pred { mode as u32 } else { mode as u32 - 1 }));
            }
            modes[by * 4 + bx] = mode;
            // store for later neighbours (needed by nb for later blocks)
            self.ipm[(my as usize * 4 + by) * w4 + mx as usize * 4 + bx] = mode;
        }
        for (f, r) in &syn {
            w.put(*f as u32, 1);
            if !*f {
                w.put(*r, 3);
            }
        }
        w.ue(cmode_to_syntax(cmode));
        w.ue(CBP_INTRA.iter().position(|&c| c as u32 == cbp).unwrap() as u32);
        let d = if cbp > 0 { dqp(self) } else { 0 };
        if cbp > 0 {
            w.se(d);
        }
        let nqp = qp + d;
        self.log.push(format!("mb{mb} I4 modes{:?} cbp{cbp} dqp{d} qp{qp} cmode{cmode}", modes));
        self.mbqp[mb] = nqp;
        for blk in 0..16 {
            let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
            if cbp_l & (1 << (blk / 4)) != 0 {
                let nc = self.nc_luma(mx as usize * 4 + bx, my as usize * 4 + by, slice);
                self.write_block(w, nc, &lev[blk], 16);
                self.nz[(my as usize * 4 + by) * w4 + mx as usize * 4 + bx] = lev[blk].iter().filter(|&&v| v != 0).count() as u8;
            }
        }
        self.write_chroma(w, mx as usize, my as usize, slice, cchroma, &cdc, &cac);
        // recon
        for blk in 0..16 {
            let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
            let l = bx > 0 || left;
            let t = by > 0 || top;
            let tlv = if bx > 0 && by > 0 { true } else if bx > 0 { top } else if by > 0 { left } else { tl };
            let trv = if by == 0 { if bx < 3 { top } else { tr } } else if bx == 3 { false } else { BLK_IDX[(by - 1) * 4 + bx + 1] < blk as u8 };
            let (px, py) = (x0 + bx * 4, y0 + by * 4);
            let pr = self.pred4x4(px, py, modes[by * 4 + bx], l, t, tlv, trv);
            for j in 0..4 {
                for i in 0..4 {
                    self.cur.y[(py + j) * wp + px + i] = pr[j][i] as u8;
                }
            }
            let mut lv = [0i32; 16];
            for i in 0..16 {
                lv[ZIGZAG4[i] as usize] = lev[blk][i];
            }
            let r = Self::dequant_idct(&lv, nqp, None);
            Self::add_block(&mut self.cur.y, wp, px, py, &r);
        }
        self.chroma_recon(mx as usize, my as usize, cmode, left, top, tl, cchroma, &cdc, &cac, nqp);
        nqp
    }

    fn dequant_idct_ac(lv: &[i32; 16], qp: i32, dc: i32) -> [i32; 16] {
        Self::dequant_idct(lv, qp, Some(dc))
    }

    fn write_chroma(&mut self, w: &mut BitW, mx: usize, my: usize, slice: i32, cchroma: u8, cdc: &[[i32; 4]; 2], cac: &[[[i32; 15]; 4]; 2]) {
        if cchroma == 0 {
            return;
        }
        for c in 0..2 {
            self.write_block(w, -1, &cdc[c], 4);
        }
        if cchroma == 2 {
            let wc = self.cfg.mbw * 2;
            for c in 0..2 {
                for b in 0..4 {
                    let (bx, by) = (mx * 2 + (b & 1), my * 2 + (b >> 1));
                    let nc = self.nc_chroma(c, bx, by, slice);
                    self.write_block(w, nc, &cac[c][b], 15);
                    self.nzc[c][by * wc + bx] = cac[c][b].iter().filter(|&&v| v != 0).count() as u8;
                }
            }
        }
    }

    fn chroma_recon(&mut self, mx: usize, my: usize, cmode: u8, left: bool, top: bool, tl: bool, cchroma: u8, cdc: &[[i32; 4]; 2], cac: &[[[i32; 15]; 4]; 2], qp: i32) {
        let cw = self.w() / 2;
        // chroma_mode: 0 DC, 1 H, 2 V, 3 plane -> pred_big modes: 2 DC, 1 H, 0 V, 3 plane
        let pm = [2u8, 1, 0, 3][cmode as usize];
        for c in 0..2 {
            self.pred_big(1 + c as u8, mx * 8, my * 8, 8, pm, left, top, tl, true);
        }
        self.chroma_residual(mx, my, cchroma, cdc, cac, qp, cw);
    }

    fn chroma_residual(&mut self, mx: usize, my: usize, cchroma: u8, cdc: &[[i32; 4]; 2], cac: &[[[i32; 15]; 4]; 2], qp: i32, cw: usize) {
        if cchroma == 0 {
            return;
        }
        let qpc = QPC[(qp + self.cfg.chroma_qp_off).clamp(0, 51) as usize] as i32;
        let v = [10, 11, 13, 14, 16, 18];
        for c in 0..2 {
            // 2x2 DC
            let d = cdc[c];
            let f = [d[0] + d[1] + d[2] + d[3], d[0] - d[1] + d[2] - d[3], d[0] + d[1] - d[2] - d[3], d[0] - d[1] - d[2] + d[3]];
            let dcs: Vec<i32> = f.iter().map(|&x| ((x * v[(qpc % 6) as usize] * 16) << (qpc / 6)) >> 5).collect();
            for b in 0..4 {
                let mut lv = [0i32; 16];
                if cchroma == 2 {
                    for i in 0..15 {
                        lv[ZIGZAG4[i + 1] as usize] = cac[c][b][i];
                    }
                }
                let r = Self::dequant_idct(&lv, qpc, Some(dcs[b]));
                let buf = if c == 0 { &mut self.cur.u } else { &mut self.cur.v };
                Self::add_block(buf, cw, mx * 8 + (b & 1) * 4, my * 8 + (b >> 1) * 4, &r);
            }
        }
    }

    fn inter_mb(&mut self, w: &mut BitW, mb: usize, slice: i32, qp: i32, list: &[usize], active: usize) -> i32 {
        let (mbw, w4, wp) = (self.cfg.mbw, self.cfg.mbw * 4, self.w());
        let (mx, my) = (mb % mbw, mb / mbw);
        let (x0, y0) = (mx * 16, my * 16);
        self.kind[mb] = K::Inter;
        let t = self.rng.below(5); // 0: 16x16, 1: 16x8, 2: 8x16, 3: 8x8, 4: 8x8 ref0
        let t = if t == 4 && active == 1 { 3 } else { t };
        w.ue(t as u32);
        let te = |w: &mut BitW, r: usize| {
            if active == 2 {
                w.put(!(r as u32) & 1, 1);
            } else if active > 2 {
                w.ue(r as u32);
            }
        };
        let mut rnd_mv = |s: &mut Self| -> (i32, i32) {
            if s.rng.chance(5) {
                (s.rng.range(-400, 400), s.rng.range(-400, 400))
            } else if s.rng.chance(30) {
                (s.rng.range(-3, 3), s.rng.range(-3, 3))
            } else {
                (s.rng.range(-40, 40), s.rng.range(-40, 40))
            }
        };
        // partitions: (x4,y4,w4,h4, refidx, shape)
        struct P {
            x: usize,
            y: usize,
            w: usize,
            h: usize,
            r: usize,
            shape: u8,
            mv: (i32, i32),
        }
        let mut parts: Vec<P> = vec![];
        let mut sub = [0usize; 4];
        let rr = |s: &mut Self| s.rng.below(active);
        match t {
            0 => parts.push(P { x: 0, y: 0, w: 4, h: 4, r: rr(self), shape: 0, mv: (0, 0) }),
            1 => {
                for k in 0..2 {
                    parts.push(P { x: 0, y: k * 2, w: 4, h: 2, r: rr(self), shape: 1 + k as u8, mv: (0, 0) });
                }
            }
            2 => {
                for k in 0..2 {
                    parts.push(P { x: k * 2, y: 0, w: 2, h: 4, r: rr(self), shape: 3 + k as u8, mv: (0, 0) });
                }
            }
            _ => {
                let refs: Vec<usize> = (0..4).map(|_| if t == 4 { 0 } else { rr(self) }).collect();
                for q in 0..4 {
                    sub[q] = self.rng.below(4);
                    let (qx, qy) = ((q & 1) * 2, (q >> 1) * 2);
                    let shapes: Vec<(usize, usize, usize, usize)> = match sub[q] {
                        0 => vec![(0, 0, 2, 2)],
                        1 => vec![(0, 0, 2, 1), (0, 1, 2, 1)],
                        2 => vec![(0, 0, 1, 2), (1, 0, 1, 2)],
                        _ => vec![(0, 0, 1, 1), (1, 0, 1, 1), (0, 1, 1, 1), (1, 1, 1, 1)],
                    };
                    for (ox, oy, sw, sh) in shapes {
                        parts.push(P { x: qx + ox, y: qy + oy, w: sw, h: sh, r: refs[q], shape: 0, mv: (0, 0) });
                    }
                }
            }
        }
        // choose mvs, compute mvds sequentially (mv prediction depends on earlier partitions)
        let mut mvds = vec![];
        for pi in 0..parts.len() {
            let mv = rnd_mv(self);
            let (x, y, pw, ph, r, shape) = (parts[pi].x, parts[pi].y, parts[pi].w, parts[pi].h, parts[pi].r, parts[pi].shape);
            let pr = self.mvp((mx * 4 + x) as i32, (my * 4 + y) as i32, pw as i32, r as i32, slice, shape);
            mvds.push((mv.0 - pr.0, mv.1 - pr.1));
            parts[pi].mv = mv;
            let rp = list[r] as i32;
            self.set_mv(mx * 4 + x, my * 4 + y, pw, ph, r as i32, mv, rp);
        }
        self.log.push(format!("mb{mb} INTER t{t} parts {:?}", parts.iter().map(|p| (p.x,p.y,p.w,p.h,p.r,p.mv)).collect::<Vec<_>>()));
        // syntax
        if t == 3 || t == 4 {
            for q in 0..4 {
                w.ue(sub[q] as u32);
            }
        }
        match t {
            0 => te(w, parts[0].r),
            1 | 2 => {
                te(w, parts[0].r);
                te(w, parts[1].r);
            }
            3 => {
                let mut seen = 0;
                for p in &parts {
                    // one ref per 8x8 quadrant: write at the first partition of each quadrant
                    let q = (p.y / 2) * 2 + p.x / 2;
                    if seen & (1 << q) == 0 {
                        seen |= 1 << q;
                        te(w, p.r);
                    }
                }
            }
            _ => {}
        }
        for m in &mvds {
            w.se(m.0);
            w.se(m.1);
        }
        // recon prediction
        for p in &parts {
            let rf = self.refs[list[p.r]].0.clone();
            self.mc_part(&rf, x0 + p.x * 4, y0 + p.y * 4, p.w * 4, p.h * 4, p.mv.0, p.mv.1);
        }
        // residual
        let cchroma = self.rng.below(3) as u32;
        let cbp_l = if self.rng.chance(30 + (100 - self.cfg.resid) / 2) { 0 } else { self.rng.below(16) as u32 };
        let cbp = cbp_l | (cchroma << 4);
        w.ue(CBP_INTER.iter().position(|&c| c as u32 == cbp).unwrap() as u32);
        let d = if cbp > 0 { self.rand_qp_delta(qp) } else { 0 };
        if cbp > 0 {
            w.se(d);
        }
        let nqp = qp + d;
        self.mbqp[mb] = nqp;
        let mut lev = [[0i32; 16]; 16];
        for blk in 0..16 {
            if cbp_l & (1 << (blk / 4)) != 0 {
                lev[blk] = self.rand_levels(16, 15).try_into().unwrap();
            }
        }
        for blk in 0..16 {
            let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
            if cbp_l & (1 << (blk / 4)) != 0 {
                let nc = self.nc_luma(mx * 4 + bx, my * 4 + by, slice);
                self.write_block(w, nc, &lev[blk], 16);
                self.nz[(my * 4 + by) * w4 + mx * 4 + bx] = lev[blk].iter().filter(|&&v| v != 0).count() as u8;
                let mut lv = [0i32; 16];
                for i in 0..16 {
                    lv[ZIGZAG4[i] as usize] = lev[blk][i];
                }
                let r = Self::dequant_idct(&lv, nqp, None);
                Self::add_block(&mut self.cur.y, wp, x0 + bx * 4, y0 + by * 4, &r);
            }
        }
        let mut cdc = [[0i32; 4]; 2];
        let mut cac = [[[0i32; 15]; 4]; 2];
        if cchroma > 0 {
            for c in 0..2 {
                cdc[c] = self.rand_levels(4, 50).try_into().unwrap();
                if cchroma == 2 {
                    for b in 0..4 {
                        cac[c][b] = self.rand_levels(15, 12).try_into().unwrap();
                    }
                }
            }
        }
        self.write_chroma(w, mx, my, slice, cchroma as u8, &cdc, &cac);
        self.chroma_residual(mx, my, cchroma as u8, &cdc, &cac, nqp, wp / 2);
        nqp
    }

    // ------------------------------------------------------------------ deblocking (per-sample, spec-literal)
    fn bs(&self, px: usize, py: usize, qx: usize, qy: usize, mb_edge: bool) -> i32 {
        // sample coordinates in luma
        let (mbw, w4) = (self.cfg.mbw, self.cfg.mbw * 4);
        let (mp, mq) = ((py / 16) * mbw + px / 16, (qy / 16) * mbw + qx / 16);
        let intra = |k: K| matches!(k, K::I4 | K::I16 | K::Pcm);
        if intra(self.kind[mp]) || intra(self.kind[mq]) {
            return if mb_edge { 4 } else { 3 };
        }
        let (bp, bq) = ((py / 4) * w4 + px / 4, (qy / 4) * w4 + qx / 4);
        if self.nz[bp] != 0 || self.nz[bq] != 0 {
            return 2;
        }
        if self.refpic[bp] != self.refpic[bq] || (self.mvx[bp] - self.mvx[bq]).abs() >= 4 || (self.mvy[bp] - self.mvy[bq]).abs() >= 4 {
            return 1;
        }
        0
    }

    fn filter_samples(pl: &mut [u8], idx: &[usize; 8], bs: i32, qpav: i32, oa: i32, ob: i32, luma: bool) {
        // idx = positions of p3 p2 p1 p0 q0 q1 q2 q3
        let ia = (qpav + oa).clamp(0, 51) as usize;
        let ib = (qpav + ob).clamp(0, 51) as usize;
        let (alpha, beta) = (ALPHA[ia] as i32, BETA[ib] as i32);
        let s = |k: usize| pl[idx[k]] as i32;
        let (p0, p1, p2, p3, q0, q1, q2, q3) = (s(3), s(2), s(1), s(0), s(4), s(5), s(6), s(7));
        if !(bs > 0 && (p0 - q0).abs() < alpha && (p1 - p0).abs() < beta && (q1 - q0).abs() < beta) {
            return;
        }
        let (ap, aq) = ((p2 - p0).abs(), (q2 - q0).abs());
        if bs < 4 {
            let tc0 = TC0[ia][bs as usize - 1] as i32;
            let tc = if luma { tc0 + (ap < beta) as i32 + (aq < beta) as i32 } else { tc0 + 1 };
            let delta = (((q0 - p0) * 4 + (p1 - q1) + 4) >> 3).clamp(-tc, tc);
            pl[idx[3]] = clip(p0 + delta) as u8;
            pl[idx[4]] = clip(q0 - delta) as u8;
            if luma && ap < beta {
                pl[idx[2]] = (p1 + ((p2 + ((p0 + q0 + 1) >> 1) - 2 * p1) >> 1).clamp(-tc0, tc0)) as u8;
            }
            if luma && aq < beta {
                pl[idx[5]] = (q1 + ((q2 + ((p0 + q0 + 1) >> 1) - 2 * q1) >> 1).clamp(-tc0, tc0)) as u8;
            }
        } else {
            if luma && ap < beta && (p0 - q0).abs() < (alpha >> 2) + 2 {
                pl[idx[3]] = ((p2 + 2 * p1 + 2 * p0 + 2 * q0 + q1 + 4) >> 3) as u8;
                pl[idx[2]] = ((p2 + p1 + p0 + q0 + 2) >> 2) as u8;
                pl[idx[1]] = ((2 * p3 + 3 * p2 + p1 + p0 + q0 + 4) >> 3) as u8;
            } else {
                pl[idx[3]] = ((2 * p1 + p0 + q1 + 2) >> 2) as u8;
            }
            if luma && aq < beta && (p0 - q0).abs() < (alpha >> 2) + 2 {
                pl[idx[4]] = ((p1 + 2 * p0 + 2 * q0 + 2 * q1 + q2 + 4) >> 3) as u8;
                pl[idx[5]] = ((p0 + q0 + q1 + q2 + 2) >> 2) as u8;
                pl[idx[6]] = ((2 * q3 + 3 * q2 + q1 + q0 + p0 + 4) >> 3) as u8;
            } else {
                pl[idx[4]] = ((2 * q1 + q0 + p1 + 2) >> 2) as u8;
            }
        }
    }

    fn deblock_all(&mut self) {
        let (mbw, mbh) = (self.cfg.mbw, self.cfg.mbh);
        let (w, cw) = (self.w(), self.w() / 2);
        let cqo = self.cfg.chroma_qp_off;
        for mb in 0..mbw * mbh {
            let (mx, my) = (mb % mbw, mb / mbw);
            let (idc, oa, ob) = self.mbdbf[mb];
            if idc == 1 {
                continue;
            }
            for dir in 0..2 {
                for e in 0..4usize {
                    let mb_edge = e == 0;
                    if mb_edge {
                        if (dir == 0 && mx == 0) || (dir == 1 && my == 0) {
                            continue;
                        }
                        let nb = if dir == 0 { mb - 1 } else { mb - mbw };
                        if idc == 2 && self.mbslice[nb] != self.mbslice[mb] {
                            continue;
                        }
                    }
                    let mp = if mb_edge { if dir == 0 { mb - 1 } else { mb - mbw } } else { mb };
                    let qpav = (self.mbqp[mp] + self.mbqp[mb] + 1) >> 1;
                    // luma lines
                    for k in 0..16usize {
                        let (qx, qy) = if dir == 0 { (mx * 16 + e * 4, my * 16 + k) } else { (mx * 16 + k, my * 16 + e * 4) };
                        let (px, py) = if dir == 0 { (qx - 1, qy) } else { (qx, qy - 1) };
                        let bs = self.bs(px, py, qx, qy, mb_edge);
                        let mut idx = [0usize; 8];
                        for t in 0..8 {
                            let d = t as i32 - 4; // -4..3 relative to q0
                            idx[t] = if dir == 0 { qy * w + (qx as i32 + d) as usize } else { ((qy as i32 + d) as usize) * w + qx };
                        }
                        if bs > 0 {
                            // p3/q3 might be outside the picture for internal-only reads; guard
                            Self::filter_samples_guard(&mut self.cur.y, &idx, bs, qpav, oa, ob, true);
                        }
                    }
                    if e % 2 == 0 {
                        let ce = e / 2;
                        let qc = |q: i32| QPC[(q + cqo).clamp(0, 51) as usize] as i32;
                        let qpavc = (qc(self.mbqp[mp]) + qc(self.mbqp[mb]) + 1) >> 1;
                        for k in 0..8usize {
                            let (qx, qy) = if dir == 0 { (mx * 8 + ce * 4, my * 8 + k) } else { (mx * 8 + k, my * 8 + ce * 4) };
                            // corresponding luma samples for bS
                            let (lqx, lqy) = (qx * 2, qy * 2);
                            let (lqx, lqy) = if dir == 0 { (mx * 16 + e * 4, lqy) } else { (lqx, my * 16 + e * 4) };
                            let (lpx, lpy) = if dir == 0 { (lqx - 1, lqy) } else { (lqx, lqy - 1) };
                            let bs = self.bs(lpx, lpy, lqx, lqy, mb_edge);
                            let mut idx = [0usize; 8];
                            for t in 0..8 {
                                let d = t as i32 - 4;
                                idx[t] = if dir == 0 { qy * cw + (qx as i32 + d).max(0) as usize } else { ((qy as i32 + d).max(0) as usize) * cw + qx };
                            }
                            if bs > 0 {
                                Self::filter_samples_guard(&mut self.cur.u, &idx, bs, qpavc, oa, ob, false);
                                Self::filter_samples_guard(&mut self.cur.v, &idx, bs, qpavc, oa, ob, false);
                            }
                        }
                    }
                }
            }
        }
    }

    fn filter_samples_guard(pl: &mut [u8], idx: &[usize; 8], bs: i32, qpav: i32, oa: i32, ob: i32, luma: bool) {
        // out-of-picture or clamped taps (chroma uses only p1..q1; luma p3/q3 only exist for luma where they are inside)
        let mut ix = *idx;
        for v in ix.iter_mut() {
            if *v >= pl.len() {
                *v = pl.len() - 1;
            }
        }
        Self::filter_samples(pl, &ix, bs, qpav, oa, ob, luma);
    }
}

fn cmode_to_syntax(m: u8) -> u32 {
    m as u32
}

pub fn luma_dc_scaled(c: &[i32; 16], qp: i32) -> [i32; 16] {
    // c raster 4x4 levels; f = A c A (A = hadamard rows [1 1 1 1; 1 1 -1 -1; 1 -1 -1 1; 1 -1 1 -1])
    let a = [[1, 1, 1, 1], [1, 1, -1, -1], [1, -1, -1, 1], [1, -1, 1, -1]];
    let mut t = [[0i32; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            t[i][j] = (0..4).map(|k| a[i][k] * c[k * 4 + j]).sum();
        }
    }
    let mut f = [0i32; 16];
    for i in 0..4 {
        for j in 0..4 {
            f[i * 4 + j] = (0..4).map(|k| t[i][k] * a[k][j]).sum();
        }
    }
    let v = [10, 11, 13, 14, 16, 18][(qp % 6) as usize] * 16;
    let mut o = [0i32; 16];
    for i in 0..16 {
        o[i] = if qp >= 36 { (f[i] * v) << (qp / 6 - 6) } else { (f[i] * v + (1 << (5 - qp / 6))) >> (6 - qp / 6) };
    }
    o
}
