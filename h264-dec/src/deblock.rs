//! Loop filter (clause 8.7) for frame pictures, 4:2:0.  Runs over the whole picture after all slices are decoded.

use crate::tables::{ALPHA, BETA, QPC, TC0};
use crate::Meta;

#[inline]
fn clip1(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// Filter one line across an edge.  `p`: plane, `o`: offset of q0, `s`: step across the edge (1 for vertical edges,
/// stride for horizontal ones).
#[inline]
fn filter_line(pl: &mut [u8], o: usize, s: usize, bs: u8, alpha: i32, beta: i32, tc0: i32, luma: bool) {
    let p0 = pl[o - s] as i32;
    let q0 = pl[o] as i32;
    let p1 = pl[o - 2 * s] as i32;
    let q1 = pl[o + s] as i32;
    if (p0 - q0).abs() >= alpha || (p1 - p0).abs() >= beta || (q1 - q0).abs() >= beta {
        return;
    }
    if bs < 4 {
        if luma {
            let p2 = pl[o - 3 * s] as i32;
            let q2 = pl[o + 2 * s] as i32;
            let ap = (p2 - p0).abs();
            let aq = (q2 - q0).abs();
            let tc = tc0 + (ap < beta) as i32 + (aq < beta) as i32;
            let delta = ((((q0 - p0) << 2) + (p1 - q1) + 4) >> 3).clamp(-tc, tc);
            pl[o - s] = clip1(p0 + delta);
            pl[o] = clip1(q0 - delta);
            if ap < beta {
                pl[o - 2 * s] = (p1 + ((p2 + ((p0 + q0 + 1) >> 1) - (p1 << 1)) >> 1).clamp(-tc0, tc0)) as u8;
            }
            if aq < beta {
                pl[o + s] = (q1 + ((q2 + ((p0 + q0 + 1) >> 1) - (q1 << 1)) >> 1).clamp(-tc0, tc0)) as u8;
            }
        } else {
            let tc = tc0 + 1;
            let delta = ((((q0 - p0) << 2) + (p1 - q1) + 4) >> 3).clamp(-tc, tc);
            pl[o - s] = clip1(p0 + delta);
            pl[o] = clip1(q0 - delta);
        }
    } else if luma {
        let p2 = pl[o - 3 * s] as i32;
        let q2 = pl[o + 2 * s] as i32;
        let ap = (p2 - p0).abs();
        let aq = (q2 - q0).abs();
        let small = (p0 - q0).abs() < ((alpha >> 2) + 2);
        if ap < beta && small {
            let p3 = pl[o - 4 * s] as i32;
            pl[o - s] = ((p2 + 2 * p1 + 2 * p0 + 2 * q0 + q1 + 4) >> 3) as u8;
            pl[o - 2 * s] = ((p2 + p1 + p0 + q0 + 2) >> 2) as u8;
            pl[o - 3 * s] = ((2 * p3 + 3 * p2 + p1 + p0 + q0 + 4) >> 3) as u8;
        } else {
            pl[o - s] = ((2 * p1 + p0 + q1 + 2) >> 2) as u8;
        }
        if aq < beta && small {
            let q3 = pl[o + 3 * s] as i32;
            pl[o] = ((p1 + 2 * p0 + 2 * q0 + 2 * q1 + q2 + 4) >> 3) as u8;
            pl[o + s] = ((p0 + q0 + q1 + q2 + 2) >> 2) as u8;
            pl[o + 2 * s] = ((2 * q3 + 3 * q2 + q1 + q0 + p0 + 4) >> 3) as u8;
        } else {
            pl[o] = ((2 * q1 + q0 + p1 + 2) >> 2) as u8;
        }
    } else {
        pl[o - s] = ((2 * p1 + p0 + q1 + 2) >> 2) as u8;
        pl[o] = ((2 * q1 + q0 + p1 + 2) >> 2) as u8;
    }
}

/// Boundary strength between 4x4 luma block `bp` of MB `mp` and block `bq` of MB `mq` (raster 4x4 indices).
fn strength(m: &Meta, mp: usize, bp: usize, mq: usize, bq: usize, mb_edge: bool) -> u8 {
    let (kp, kq) = (m.kind(mp), m.kind(mq));
    if kp.is_intra() || kq.is_intra() {
        return if mb_edge { 4 } else { 3 };
    }
    if m.nz(mp, bp) != 0 || m.nz(mq, bq) != 0 {
        return 2;
    }
    let (rp, rq) = (m.refpic(mp, (bp >> 3) * 2 + ((bp & 3) >> 1)), m.refpic(mq, (bq >> 3) * 2 + ((bq & 3) >> 1)));
    if rp != rq {
        return 1;
    }
    let (a, b) = (m.mv(mp, bp), m.mv(mq, bq));
    ((a.0 as i32 - b.0 as i32).abs() >= 4 || (a.1 as i32 - b.1 as i32).abs() >= 4) as u8
}

pub fn deblock_picture(y: &mut [u8], u: &mut [u8], v: &mut [u8], mbw: usize, mbh: usize, chroma_qp_off: i32, m: &Meta) {
    let (sy, sc) = (mbw * 16, mbw * 8);
    for my in 0..mbh {
        for mx in 0..mbw {
            let mb = my * mbw + mx;
            if !m.kind(mb).decoded() {
                continue;
            }
            let (idc, offa, offb) = m.dbf(mb);
            if idc == 1 {
                continue;
            }
            let qp_q = m.qp(mb) as i32;
            for dir in 0..2 {
                // dir 0: vertical edges (filter across x), dir 1: horizontal edges
                for e in 0..4usize {
                    let mb_edge = e == 0;
                    let (nb, nbx) = if dir == 0 { (mb.wrapping_sub(1), mx > 0) } else { (mb.wrapping_sub(mbw), my > 0) };
                    if mb_edge {
                        if !nbx || !m.kind(nb).decoded() {
                            continue;
                        }
                        if idc == 2 && m.slice(nb) != m.slice(mb) {
                            continue;
                        }
                    }
                    let mp = if mb_edge { nb } else { mb };
                    let qp_p = m.qp(mp) as i32;
                    let mut bsv = [0u8; 4];
                    let mut any = false;
                    for k in 0..4usize {
                        let (bq, bp) = if dir == 0 {
                            (k * 4 + e, if mb_edge { k * 4 + 3 } else { k * 4 + e - 1 })
                        } else {
                            (e * 4 + k, if mb_edge { 12 + k } else { (e - 1) * 4 + k })
                        };
                        bsv[k] = strength(m, mp, bp, mb, bq, mb_edge);
                        any |= bsv[k] != 0;
                    }
                    if !any {
                        continue;
                    }
                    // luma
                    let qpav = (qp_p + qp_q + 1) >> 1;
                    let ia = (qpav + offa).clamp(0, 51) as usize;
                    let ib = (qpav + offb).clamp(0, 51) as usize;
                    let (alpha, beta) = (ALPHA[ia] as i32, BETA[ib] as i32);
                    if alpha != 0 && beta != 0 {
                        for k in 0..4usize {
                            let bs = bsv[k];
                            if bs == 0 {
                                continue;
                            }
                            let tc0 = if bs < 4 { TC0[ia][bs as usize - 1] as i32 } else { 0 };
                            for i in 0..4usize {
                                let (o, s) = if dir == 0 {
                                    ((my * 16 + k * 4 + i) * sy + mx * 16 + e * 4, 1)
                                } else {
                                    ((my * 16 + e * 4) * sy + mx * 16 + k * 4 + i, sy)
                                };
                                filter_line(y, o, s, bs, alpha, beta, tc0, true);
                            }
                        }
                    }
                    // chroma: luma edges 0 and 2 map to chroma edges 0 and 1 (4 chroma samples apart)
                    if e & 1 == 0 {
                        let ce = e / 2;
                        let qc = |q: i32| QPC[(q + chroma_qp_off).clamp(0, 51) as usize] as i32;
                        let qpavc = (qc(qp_p) + qc(qp_q) + 1) >> 1;
                        let ia = (qpavc + offa).clamp(0, 51) as usize;
                        let ib = (qpavc + offb).clamp(0, 51) as usize;
                        let (alpha, beta) = (ALPHA[ia] as i32, BETA[ib] as i32);
                        if alpha == 0 || beta == 0 {
                            continue;
                        }
                        for k in 0..4usize {
                            let bs = bsv[k];
                            if bs == 0 {
                                continue;
                            }
                            let tc0 = if bs < 4 { TC0[ia][bs as usize - 1] as i32 } else { 0 };
                            for i in 0..2usize {
                                let (o, s) = if dir == 0 {
                                    ((my * 8 + k * 2 + i) * sc + mx * 8 + ce * 4, 1)
                                } else {
                                    ((my * 8 + ce * 4) * sc + mx * 8 + k * 2 + i, sc)
                                };
                                filter_line(u, o, s, bs, alpha, beta, tc0, false);
                                filter_line(v, o, s, bs, alpha, beta, tc0, false);
                            }
                        }
                    }
                }
            }
        }
    }
}
