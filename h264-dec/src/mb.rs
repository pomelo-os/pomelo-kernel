//! Slice data / macroblock layer decoding and reconstruction (Baseline: CAVLC, I and P).

use crate::bits::Reader;
use crate::cavlc::residual_block;
use crate::intra::{pred4x4, pred_block, pred_chroma_dc};
use crate::tables::*;
use crate::transform::*;
use crate::{inter, Error, Kind, Meta};

pub(crate) const MAX_REFS: usize = 16;

pub(crate) struct Slice<'a, 'b, 'm> {
    pub r: Reader<'a>,
    pub y: &'b mut [u8],
    pub u: &'b mut [u8],
    pub v: &'b mut [u8],
    /// reference frames by ref_idx (whole frame buffers: Y, then U, then V); empty slice = missing
    pub refs: [&'b [u8]; MAX_REFS],
    pub ref_slot: [u8; MAX_REFS],
    pub m: &'b mut Meta<'m>,
    pub mbw: usize,
    pub mbh: usize,
    pub is_p: bool,
    pub num_ref: usize,
    pub constrained_intra: bool,
    pub chroma_qp_off: i32,
    pub qp: i32,
    pub slice_id: u16,
    pub dbf: (u8, i8, i8),
    pub scratch: inter::Scratch,
}

#[derive(Clone, Copy)]
struct Nb {
    /// -2 unavailable, -1 intra, >= 0 ref idx
    r: i32,
    mv: (i32, i32),
}

struct Coefs {
    luma: [[i32; 16]; 16], // by decode-order block index, raster within block
    dc_y: [i32; 16],
    chroma: [[i32; 16]; 8], // cb 0..4, cr 4..8 (raster 2x2 block order)
    cdc: [[i32; 4]; 2],
    has: [bool; 16],
    chas: [bool; 8],
}

fn mid(a: i32, b: i32, c: i32) -> i32 {
    a.max(b).min(a.min(b).max(c))
}

impl<'a, 'b, 'm> Slice<'a, 'b, 'm> {
    #[inline]
    fn avail(&self, mb: usize) -> bool {
        self.m.kind(mb).decoded() && self.m.slice(mb) == self.slice_id
    }

    /// availability of neighbour MBs A, B, C, D of macroblock (mx, my)
    fn nbs(&self, mx: usize, my: usize) -> [bool; 4] {
        let mb = my * self.mbw + mx;
        let a = mx > 0 && self.avail(mb - 1);
        let b = my > 0 && self.avail(mb - self.mbw);
        let c = my > 0 && mx + 1 < self.mbw && self.avail(mb - self.mbw + 1);
        let d = my > 0 && mx > 0 && self.avail(mb - self.mbw - 1);
        [a, b, c, d]
    }

    fn nc_luma(&self, mb: usize, mx: usize, my: usize, bx: usize, by: usize, av: &[bool; 4]) -> i32 {
        let na = if bx > 0 {
            Some(self.m.nz(mb, by * 4 + bx - 1))
        } else if av[0] {
            Some(self.m.nz(mb - 1, by * 4 + 3))
        } else {
            None
        };
        let nb = if by > 0 {
            Some(self.m.nz(mb, (by - 1) * 4 + bx))
        } else if av[1] {
            Some(self.m.nz(mb - self.mbw, 12 + bx))
        } else {
            None
        };
        let _ = (mx, my);
        match (na, nb) {
            (Some(a), Some(b)) => (a as i32 + b as i32 + 1) >> 1,
            (Some(a), None) => a as i32,
            (None, Some(b)) => b as i32,
            _ => 0,
        }
    }

    fn nc_chroma(&self, mb: usize, comp: usize, cx: usize, cy: usize, av: &[bool; 4]) -> i32 {
        let base = 16 + comp * 4;
        let na = if cx > 0 {
            Some(self.m.nz(mb, base + cy * 2 + cx - 1))
        } else if av[0] {
            Some(self.m.nz(mb - 1, base + cy * 2 + 1))
        } else {
            None
        };
        let nb = if cy > 0 {
            Some(self.m.nz(mb, base + (cy - 1) * 2 + cx))
        } else if av[1] {
            Some(self.m.nz(mb - self.mbw, base + 2 + cx))
        } else {
            None
        };
        match (na, nb) {
            (Some(a), Some(b)) => (a as i32 + b as i32 + 1) >> 1,
            (Some(a), None) => a as i32,
            (None, Some(b)) => b as i32,
            _ => 0,
        }
    }

    /// Decode slice data starting at `first_mb`; returns the number of macroblocks (incl. skipped) covered.
    pub fn decode(&mut self, first_mb: usize) -> Result<usize, Error> {
        let total = self.mbw * self.mbh;
        let mut mb = first_mb;
        if mb >= total {
            return Err(Error::Invalid);
        }
        loop {
            if self.is_p {
                let run = self.r.ue()? as usize;
                if run > total - mb {
                    return Err(Error::Invalid);
                }
                for _ in 0..run {
                    self.skip_mb(mb)?;
                    mb += 1;
                }
                if run > 0 && !self.r.more_rbsp_data() {
                    break;
                }
            }
            if mb >= total {
                return Err(Error::Invalid);
            }
            self.macroblock(mb)?;
            mb += 1;
            self.r.check()?;
            if !self.r.more_rbsp_data() {
                break;
            }
        }
        if !self.r.has_stop_bit() {
            return Err(Error::Invalid);
        }
        Ok(mb - first_mb)
    }

    fn begin_mb(&mut self, mb: usize, kind: Kind) {
        self.m.begin(mb, kind, self.slice_id, self.dbf);
    }

    // ---------------------------------------------------------------- motion vectors

    fn nb_info(&self, mb: usize, mx: usize, my: usize, bx: i32, by: i32, done: u16) -> Nb {
        const UNAV: Nb = Nb { r: -2, mv: (0, 0) };
        let (dx, dy) = (if bx < 0 { -1 } else if bx > 3 { 1 } else { 0 }, if by < 0 { -1 } else { 0 });
        let nbmb;
        if dx == 0 && dy == 0 {
            let idx = (by * 4 + bx) as usize;
            if done & (1 << idx) == 0 {
                return UNAV;
            }
            nbmb = mb;
        } else {
            let (nx, ny) = (mx as i32 + dx, my as i32 + dy);
            if nx < 0 || ny < 0 || nx >= self.mbw as i32 || dy == 0 && dx == 1 {
                return UNAV;
            }
            nbmb = ny as usize * self.mbw + nx as usize;
            if !self.avail(nbmb) {
                return UNAV;
            }
        }
        let (lx, ly) = (((bx + 4) & 3) as usize, ((by + 4) & 3) as usize);
        if self.m.kind(nbmb).is_intra() {
            return Nb { r: -1, mv: (0, 0) };
        }
        let r = self.m.refidx(nbmb, (ly >> 1) * 2 + (lx >> 1));
        let mv = self.m.mv(nbmb, ly * 4 + lx);
        Nb { r: r as i32, mv: (mv.0 as i32, mv.1 as i32) }
    }

    /// Motion vector prediction for the partition at 4x4 position (bx, by) with width bw (4x4 units).  `shape`: 0 generic,
    /// 1 = 16x8 upper, 2 = 16x8 lower, 3 = 8x16 left, 4 = 8x16 right.
    fn mvp(&self, mb: usize, mx: usize, my: usize, bx: i32, by: i32, bw: i32, refidx: i32, shape: u8, done: u16) -> (i32, i32) {
        let a = self.nb_info(mb, mx, my, bx - 1, by, done);
        let b = self.nb_info(mb, mx, my, bx, by - 1, done);
        let mut c = self.nb_info(mb, mx, my, bx + bw, by - 1, done);
        if c.r == -2 {
            c = self.nb_info(mb, mx, my, bx - 1, by - 1, done);
        }
        match shape {
            1 if b.r == refidx => return b.mv,
            2 if a.r == refidx => return a.mv,
            3 if a.r == refidx => return a.mv,
            4 if c.r == refidx => return c.mv,
            _ => {}
        }
        if b.r == -2 && c.r == -2 && a.r != -2 {
            return a.mv;
        }
        let (ma, mb_, mc) = (a.r == refidx, b.r == refidx, c.r == refidx);
        let cnt = ma as u8 + mb_ as u8 + mc as u8;
        if cnt == 1 {
            return if ma { a.mv } else if mb_ { b.mv } else { c.mv };
        }
        (mid(a.mv.0, b.mv.0, c.mv.0), mid(a.mv.1, b.mv.1, c.mv.1))
    }

    fn set_part(&mut self, mb: usize, bx: usize, by: usize, bw: usize, bh: usize, refidx: u8, mv: (i32, i32), done: &mut u16) {
        let mv = (mv.0 as i16, mv.1 as i16);
        for j in by..by + bh {
            for i in bx..bx + bw {
                self.m.set_mv(mb, j * 4 + i, mv);
                *done |= 1 << (j * 4 + i);
            }
        }
        for j in (by >> 1)..((by + bh + 1) >> 1) {
            for i in (bx >> 1)..((bx + bw + 1) >> 1) {
                self.m.set_ref(mb, j * 2 + i, refidx, self.ref_slot[refidx as usize & 15]);
            }
        }
    }

    fn skip_mb(&mut self, mb: usize) -> Result<(), Error> {
        let (mx, my) = (mb % self.mbw, mb / self.mbw);
        if self.num_ref == 0 || self.refs[0].is_empty() {
            return Err(Error::MissingReference);
        }
        self.begin_mb(mb, Kind::INTER);
        let a = self.nb_info(mb, mx, my, -1, 0, 0);
        let b = self.nb_info(mb, mx, my, 0, -1, 0);
        let mv = if a.r == -2 || b.r == -2 || (a.r == 0 && a.mv == (0, 0)) || (b.r == 0 && b.mv == (0, 0)) {
            (0, 0)
        } else {
            self.mvp(mb, mx, my, 0, 0, 4, 0, 0, 0)
        };
        let mut done = 0u16;
        self.set_part(mb, 0, 0, 4, 4, 0, mv, &mut done);
        self.m.set_qp(mb, self.qp as u8);
        self.predict_inter(mb, mx, my, 0, 0, 4, 4)?;
        Ok(())
    }

    /// Motion-compensate the partition at 4x4 position (bx, by) of size (bw, bh) in 4x4 units, using the stored mv/ref.
    fn predict_inter(&mut self, mb: usize, mx: usize, my: usize, bx: usize, by: usize, bw: usize, bh: usize) -> Result<(), Error> {
        let ri = self.m.refidx(mb, (by >> 1) * 2 + (bx >> 1)) as usize;
        let mv = self.m.mv(mb, by * 4 + bx);
        let rf = *self.refs.get(ri).ok_or(Error::MissingReference)?;
        if rf.is_empty() {
            return Err(Error::MissingReference);
        }
        let (w, h) = (self.mbw * 16, self.mbh * 16);
        let (ys, cs) = (w * h, (w / 2) * (h / 2));
        let (ry, ru, rv) = (&rf[..ys], &rf[ys..ys + cs], &rf[ys + cs..ys + 2 * cs]);
        let (px, py) = ((mx * 16 + bx * 4) as i32, (my * 16 + by * 4) as i32);
        let (mvx, mvy) = (mv.0 as i32, mv.1 as i32);
        let o = py as usize * w + px as usize;
        inter::luma(&mut self.scratch, ry, w, h, px + (mvx >> 2), py + (mvy >> 2), (mvx & 3) as u8, (mvy & 3) as u8, bw * 4, bh * 4, &mut self.y[o..], w);
        let (cw, ch) = (w / 2, h / 2);
        let (cx, cy) = (px / 2, py / 2);
        let oc = cy as usize * cw + cx as usize;
        let (fx, fy) = (mvx & 7, mvy & 7);
        inter::chroma(&mut self.scratch, ru, cw, ch, cx + (mvx >> 3), cy + (mvy >> 3), fx, fy, bw * 2, bh * 2, &mut self.u[oc..], cw);
        inter::chroma(&mut self.scratch, rv, cw, ch, cx + (mvx >> 3), cy + (mvy >> 3), fx, fy, bw * 2, bh * 2, &mut self.v[oc..], cw);
        Ok(())
    }

    // ---------------------------------------------------------------- macroblock layer

    fn macroblock(&mut self, mb: usize) -> Result<(), Error> {
        let (mx, my) = (mb % self.mbw, mb / self.mbw);
        let mut t = self.r.ue()?;
        if self.is_p {
            if t < 5 {
                return self.inter_mb(mb, mx, my, t);
            }
            t -= 5;
        }
        if t > 25 {
            return Err(Error::Invalid);
        }
        let av = self.nbs(mx, my);
        if t == 25 {
            return self.pcm_mb(mb, mx, my);
        }
        let i16 = t != 0;
        self.begin_mb(mb, if i16 { Kind::I16 } else { Kind::I4 });
        let mut modes = [2u8; 16]; // by raster position
        let (mut pred16, mut cbp) = (0u8, 0u8);
        if i16 {
            let k = t - 1;
            pred16 = (k & 3) as u8;
            cbp = (if k >= 12 { 15 } else { 0 }) | ((((k >> 2) % 3) as u8) << 4);
        } else {
            self.parse_i4_modes(mb, mx, my, &av, &mut modes)?;
        }
        let chroma_mode = self.r.ue()?;
        if chroma_mode > 3 {
            return Err(Error::Invalid);
        }
        if !i16 {
            let c = self.r.ue()? as usize;
            if c >= 48 {
                return Err(Error::Invalid);
            }
            cbp = CBP_INTRA[c];
        }
        self.finish_mb(mb, mx, my, &av, i16, cbp, Some((pred16, chroma_mode as u8, modes)))
    }

    fn parse_i4_modes(&mut self, mb: usize, mx: usize, my: usize, av: &[bool; 4], modes: &mut [u8; 16]) -> Result<(), Error> {
        let _ = (mx, my);
        let ok_a = self.intra_ok_nb(mb, av[0], mb.wrapping_sub(1));
        let ok_b = self.intra_ok_nb(mb, av[1], mb.wrapping_sub(self.mbw));
        for blk in 0..16usize {
            let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
            let (ma, mbm) = (
                if bx > 0 { Some(modes[by * 4 + bx - 1]) } else if ok_a { Some(self.m.ipm(mb - 1, by * 4 + 3)) } else { None },
                if by > 0 { Some(modes[(by - 1) * 4 + bx]) } else if ok_b { Some(self.m.ipm(mb - self.mbw, 12 + bx)) } else { None },
            );
            // dcPredModePredictedFlag: neighbour MB unavailable (or inter with constrained intra)
            let pred = match (ma, mbm) {
                (Some(a), Some(b)) => a.min(b),
                _ => 2,
            };
            let mode = if self.r.bit() {
                pred
            } else {
                let rem = self.r.bits(3) as u8;
                if rem < pred { rem } else { rem + 1 }
            };
            modes[by * 4 + bx] = mode;
        }
        self.r.check()
    }

    fn intra_ok_nb(&self, _mb: usize, avail: bool, nb: usize) -> bool {
        avail && (!self.constrained_intra || self.m.kind(nb).is_intra())
    }

    fn pcm_mb(&mut self, mb: usize, mx: usize, my: usize) -> Result<(), Error> {
        self.begin_mb(mb, Kind::PCM);
        self.r.align();
        let w = self.mbw * 16;
        for j in 0..16 {
            for i in 0..16 {
                self.y[(my * 16 + j) * w + mx * 16 + i] = self.r.bits(8) as u8;
            }
        }
        let cw = w / 2;
        for j in 0..8 {
            for i in 0..8 {
                self.u[(my * 8 + j) * cw + mx * 8 + i] = self.r.bits(8) as u8;
            }
        }
        for j in 0..8 {
            for i in 0..8 {
                self.v[(my * 8 + j) * cw + mx * 8 + i] = self.r.bits(8) as u8;
            }
        }
        self.r.check()?;
        self.m.set_nz_all(mb, 16);
        self.m.set_qp(mb, 0); // deblocking treats I_PCM as qp 0; the running QP is unchanged
        Ok(())
    }

    fn inter_mb(&mut self, mb: usize, mx: usize, my: usize, t: u32) -> Result<(), Error> {
        if self.num_ref == 0 {
            return Err(Error::MissingReference);
        }
        self.begin_mb(mb, Kind::INTER);
        let av = self.nbs(mx, my);
        let mut done = 0u16;
        let te = |s: &mut Self| -> Result<u8, Error> {
            if s.num_ref == 1 {
                Ok(0)
            } else if s.num_ref == 2 {
                Ok(!s.r.bit() as u8)
            } else {
                let v = s.r.ue()?;
                if v as usize >= s.num_ref { Err(Error::Invalid) } else { Ok(v as u8) }
            }
        };
        match t {
            0 => {
                let rf = te(self)?;
                let (dx, dy) = (self.r.se()?, self.r.se()?);
                let p = self.mvp(mb, mx, my, 0, 0, 4, rf as i32, 0, done);
                self.set_part(mb, 0, 0, 4, 4, rf, (p.0.wrapping_add(dx), p.1.wrapping_add(dy)), &mut done);
                self.predict_inter(mb, mx, my, 0, 0, 4, 4)?;
            }
            1 | 2 => {
                let r0 = te(self)?;
                let r1 = te(self)?;
                for p in 0..2usize {
                    let rf = if p == 0 { r0 } else { r1 };
                    let (dx, dy) = (self.r.se()?, self.r.se()?);
                    let (bx, by, bw, bh, shape) = if t == 1 { (0, p * 2, 4, 2, 1 + p as u8) } else { (p * 2, 0, 2, 4, 3 + p as u8) };
                    let pr = self.mvp(mb, mx, my, bx as i32, by as i32, bw as i32, rf as i32, shape, done);
                    self.set_part(mb, bx, by, bw, bh, rf, (pr.0.wrapping_add(dx), pr.1.wrapping_add(dy)), &mut done);
                    self.predict_inter(mb, mx, my, bx, by, bw, bh)?;
                }
            }
            3 | 4 => {
                let mut sub = [0u32; 4];
                for s in sub.iter_mut() {
                    *s = self.r.ue()?;
                    if *s > 3 {
                        return Err(Error::Invalid);
                    }
                }
                let mut refs = [0u8; 4];
                if t == 3 {
                    for r in refs.iter_mut() {
                        *r = te(self)?;
                    }
                }
                for q in 0..4usize {
                    let (qx, qy) = ((q & 1) * 2, (q >> 1) * 2);
                    let (n, sw, sh) = match sub[q] {
                        0 => (1, 2, 2),
                        1 => (2, 2, 1),
                        2 => (2, 1, 2),
                        _ => (4, 1, 1),
                    };
                    for s in 0..n {
                        let (bx, by) = match sub[q] {
                            0 => (qx, qy),
                            1 => (qx, qy + s),
                            2 => (qx + s, qy),
                            _ => (qx + (s & 1), qy + (s >> 1)),
                        };
                        let (dx, dy) = (self.r.se()?, self.r.se()?);
                        let pr = self.mvp(mb, mx, my, bx as i32, by as i32, sw as i32, refs[q] as i32, 0, done);
                        self.set_part(mb, bx, by, sw, sh, refs[q], (pr.0.wrapping_add(dx), pr.1.wrapping_add(dy)), &mut done);
                        self.predict_inter(mb, mx, my, bx, by, sw, sh)?;
                    }
                }
            }
            _ => return Err(Error::Invalid),
        }
        self.r.check()?;
        let c = self.r.ue()? as usize;
        if c >= 48 {
            return Err(Error::Invalid);
        }
        let cbp = CBP_INTER[c];
        self.finish_mb(mb, mx, my, &av, false, cbp, None)
    }

    /// mb_qp_delta, residual parse, reconstruction (prediction of inter MBs already done).
    fn finish_mb(&mut self, mb: usize, mx: usize, my: usize, av: &[bool; 4], i16: bool, cbp: u8, intra: Option<(u8, u8, [u8; 16])>) -> Result<(), Error> {
        if cbp > 0 || i16 {
            let d = self.r.se()?;
            if !(-26..=25).contains(&d) {
                return Err(Error::Invalid);
            }
            self.qp = (self.qp + d + 52) % 52;
        }
        self.m.set_qp(mb, self.qp as u8);
        let qp = self.qp as u32;
        let qpc = QPC[(self.qp + self.chroma_qp_off).clamp(0, 51) as usize] as u32;
        let mut co = Coefs { luma: [[0; 16]; 16], dc_y: [0; 16], chroma: [[0; 16]; 8], cdc: [[0; 4]; 2], has: [false; 16], chas: [false; 8] };
        let mut lev;
        // ---- luma
        if i16 {
            let nc = self.nc_luma(mb, mx, my, 0, 0, av);
            lev = [0; 16];
            residual_block(&mut self.r, nc, 16, 0, &mut lev)?;
            for i in 0..16 {
                co.dc_y[ZIGZAG4[i] as usize] = lev[i];
            }
        }
        for q in 0..4usize {
            for s in 0..4usize {
                let blk = q * 4 + s;
                let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
                if cbp & (1 << q) == 0 {
                    continue;
                }
                let nc = self.nc_luma(mb, mx, my, bx, by, av);
                lev = [0; 16];
                let n = if i16 { residual_block(&mut self.r, nc, 15, 1, &mut lev)? } else { residual_block(&mut self.r, nc, 16, 0, &mut lev)? };
                self.m.set_nz(mb, by * 4 + bx, n);
                if n > 0 {
                    co.has[blk] = true;
                    for i in 0..16 {
                        co.luma[blk][ZIGZAG4[i] as usize] = lev[i];
                    }
                    dequant4x4(&mut co.luma[blk], qp, i16);
                }
            }
        }
        // ---- chroma
        if cbp >> 4 > 0 {
            for c in 0..2usize {
                lev = [0; 16];
                residual_block(&mut self.r, -1, 4, 0, &mut lev)?;
                co.cdc[c] = [lev[0], lev[1], lev[2], lev[3]];
            }
            if cbp >> 4 == 2 {
                for c in 0..2usize {
                    for b in 0..4usize {
                        let (cx, cy) = (b & 1, b >> 1);
                        let nc = self.nc_chroma(mb, c, cx, cy, av);
                        lev = [0; 16];
                        let n = residual_block(&mut self.r, nc, 15, 1, &mut lev)?;
                        self.m.set_nz(mb, 16 + c * 4 + b, n);
                        if n > 0 {
                            co.chas[c * 4 + b] = true;
                            for i in 0..16 {
                                co.chroma[c * 4 + b][ZIGZAG4[i] as usize] = lev[i];
                            }
                            dequant4x4(&mut co.chroma[c * 4 + b], qpc, true);
                        }
                    }
                }
            }
        }
        self.r.check()?;
        self.reconstruct(mb, mx, my, av, i16, cbp, qp, qpc, intra, &mut co)
    }

    fn reconstruct(&mut self, mb: usize, mx: usize, my: usize, av: &[bool; 4], i16: bool, cbp: u8, qp: u32, qpc: u32, intra: Option<(u8, u8, [u8; 16])>, co: &mut Coefs) -> Result<(), Error> {
        let w = self.mbw * 16;
        let cw = w / 2;
        let (x0, y0) = (mx * 16, my * 16);
        let ok = [
            self.intra_ok_nb(mb, av[0], mb.wrapping_sub(1)),
            self.intra_ok_nb(mb, av[1], mb.wrapping_sub(self.mbw)),
            self.intra_ok_nb(mb, av[2], mb.wrapping_sub(self.mbw).wrapping_add(1)),
            self.intra_ok_nb(mb, av[3], mb.wrapping_sub(self.mbw).wrapping_sub(1)),
        ];
        let (cok, ctok) = (ok[0], ok[1]);
        if let Some((pred16, cmode, modes)) = intra {
            if i16 {
                pred_block(self.y, w, x0, y0, 16, pred16, ok[0], ok[1], ok[3])?;
                let dc = luma_dc(&co.dc_y, qp);
                for blk in 0..16usize {
                    let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
                    co.luma[blk][0] = dc[by * 4 + bx];
                    if co.luma[blk][0] != 0 {
                        co.has[blk] = true;
                    }
                    if co.has[blk] {
                        let r = idct4x4(&co.luma[blk]);
                        add_residual(self.y, w, x0 + bx * 4, y0 + by * 4, &r);
                    }
                }
            } else {
                for blk in 0..16usize {
                    let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
                    let left = bx > 0 || ok[0];
                    let top = by > 0 || ok[1];
                    let tl = if bx > 0 && by > 0 { true } else if bx > 0 { ok[1] } else if by > 0 { ok[0] } else { ok[3] };
                    let tr = if by == 0 {
                        if bx < 3 { ok[1] } else { ok[2] }
                    } else if bx == 3 {
                        false
                    } else {
                        BLK_IDX[(by - 1) * 4 + bx + 1] < blk as u8
                    };
                    pred4x4(self.y, w, x0 + bx * 4, y0 + by * 4, modes[by * 4 + bx], left, top, tl, tr)?;
                    if co.has[blk] {
                        let r = idct4x4(&co.luma[blk]);
                        add_residual(self.y, w, x0 + bx * 4, y0 + by * 4, &r);
                    }
                }
            }
            for k in 0..16 {
                self.m.set_ipm(mb, k, if i16 { 2 } else { modes[k] });
            }
            // chroma prediction
            for (pl, off) in [(0usize, 0usize), (1, 0)] {
                let _ = off;
                let p: &mut [u8] = if pl == 0 { self.u } else { self.v };
                let (cx0, cy0) = (mx * 8, my * 8);
                match cmode {
                    0 => pred_chroma_dc(p, cw, cx0, cy0, cok, ctok),
                    1 => pred_block(p, cw, cx0, cy0, 8, 1, cok, ctok, ok[3])?,
                    2 => pred_block(p, cw, cx0, cy0, 8, 0, cok, ctok, ok[3])?,
                    _ => pred_block(p, cw, cx0, cy0, 8, 3, cok, ctok, ok[3])?,
                }
            }
        } else {
            for k in 0..16 {
                self.m.set_ipm(mb, k, 2);
            }
            // inter luma residual
            for blk in 0..16usize {
                if co.has[blk] {
                    let (bx, by) = (BLK_X[blk] as usize, BLK_Y[blk] as usize);
                    let r = idct4x4(&co.luma[blk]);
                    add_residual(self.y, w, x0 + bx * 4, y0 + by * 4, &r);
                }
            }
        }
        let _ = cbp;
        // chroma residual (DC + AC)
        if cbp >> 4 > 0 || co.chas.iter().any(|&x| x) {
            for c in 0..2usize {
                let dc = chroma_dc(&co.cdc[c], qpc);
                let p: &mut [u8] = if c == 0 { self.u } else { self.v };
                for b in 0..4usize {
                    co.chroma[c * 4 + b][0] = dc[b];
                    if dc[b] != 0 || co.chas[c * 4 + b] {
                        let r = idct4x4(&co.chroma[c * 4 + b]);
                        add_residual(p, cw, mx * 8 + (b & 1) * 4, my * 8 + (b >> 1) * 4, &r);
                    }
                }
            }
        }
        Ok(())
    }
}
