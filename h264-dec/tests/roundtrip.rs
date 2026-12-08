mod common;
use common::*;
use h264_dec::{workspace_size, Decoder};

/// Encode `n` pictures with the test encoder, decode each picture's NAL units and compare to the encoder's reconstruction.
fn run(cfg: Cfg, seed: u64, n: usize) -> usize {
    let mut e = Enc::new(cfg.clone(), seed);
    let mut ws = vec![0u8; workspace_size(cfg.mbw, cfg.mbh, cfg.refs)];
    let mut d = Decoder::new(&mut ws);
    let mut got: Vec<Frame> = vec![];
    let mut cb = |_f: &h264_dec::Frame| {};
    d.decode_nal(&e.sps(), &mut cb).unwrap();
    d.decode_nal(&e.pps(), &mut cb).unwrap();
    let mut frames = 0;
    for i in 0..n {
        let idr = i == 0 || (i % 9 == 0);
        let p = !idr && e.rng.chance(85);
        let ref_idc = if idr || e.rng.chance(75) { 2 } else { 0 };
        let nals = e.picture(idr, p, ref_idc);
        for nl in &nals {
            let before = got.len();
            let r = { let mut c2 = |f: &h264_dec::Frame| got.push(Frame { y: f.y.to_vec(), u: f.u.to_vec(), v: f.v.to_vec() }); d.decode_nal(nl, &mut c2) };
            r.unwrap_or_else(|er| panic!("seed {seed} pic {i}: decode error {er}"));
            let _ = before;
        }
        let want = e.recon();
        let f = got.last().unwrap_or_else(|| panic!("seed {seed} pic {i}: no frame"));
        assert_eq!(got.len(), i + 1);
        for (name, a, b) in [("Y", &f.y, &want.y), ("U", &f.u, &want.u), ("V", &f.v, &want.v)] {
            if a != b {
                let pos = a.iter().zip(b.iter()).position(|(x, y)| x != y).unwrap();
                let w = if name == "Y" { cfg.mbw * 16 } else { cfg.mbw * 8 };
                let mbn = (pos / w / (if name=="Y" {16} else {8})) * cfg.mbw + (pos % w) / (if name=="Y" {16} else {8});
                let lg: Vec<_> = e.log.iter().filter(|l| l.starts_with(&format!("mb{mbn} "))).collect();
                panic!("MB {mbn} log {:?}\nseed {seed} pic {i} (idr={idr} p={p}): plane {name} differs at ({}, {}): dec {} enc {}", lg, pos % w, pos / w, a[pos], b[pos]);
            }
        }
        frames += 1;
    }
    STATS.with(|st| { let mut st = st.borrow_mut(); for l in &e.log { let k = l.split(' ').nth(1).unwrap().to_string(); *st.entry(if k == "INTER" { format!("INTER {}", l.split(' ').nth(2).unwrap()) } else { k }).or_insert(0) += 1; } });
    frames
}

thread_local!(static STATS: std::cell::RefCell<std::collections::BTreeMap<String, usize>> = Default::default());
fn stats() { STATS.with(|s| println!("MB stats: {:?}", s.borrow())); }

#[test]
fn intra_only_no_deblock() {
    let mut n = 0;
    for seed in 0..30 {
        n += run(Cfg { pcm_pct: 5, ..Default::default() }, seed, 1);
    }
    println!("intra frames ok: {n}");
}

#[test]
fn inter_no_deblock() {
    let mut n = 0;
    for seed in 0..40 {
        n += run(Cfg::default(), 100 + seed, 12);
    }
    println!("frames ok: {n}");
}

fn cfgs() -> Vec<(&'static str, Cfg)> {
    let d = Cfg::default();
    vec![
        ("plain", d.clone()),
        ("slices", Cfg { slices: true, ..d.clone() }),
        ("constrained", Cfg { constrained_intra: true, slices: true, ..d.clone() }),
        ("deblock", Cfg { deblock: true, ..d.clone() }),
        ("deblock+slices", Cfg { deblock: true, slices: true, ..d.clone() }),
        ("reorder+wrap", Cfg { reorder: true, log2_fn: 4, refs: 4, ..d.clone() }),
        ("chroma_qp_off", Cfg { chroma_qp_off: -7, deblock: true, ..d.clone() }),
        ("chroma_qp_off+", Cfg { chroma_qp_off: 9, deblock: true, ..d.clone() }),
        ("big_levels", Cfg { big_levels: true, ..d.clone() }),
        ("one_ref", Cfg { refs: 1, ..d.clone() }),
        ("no_skip", Cfg { skip_pct: 0, ..d.clone() }),
        ("many_skip", Cfg { skip_pct: 80, deblock: true, ..d.clone() }),
        ("wide", Cfg { mbw: 9, mbh: 2, deblock: true, slices: true, ..d.clone() }),
        ("1x1", Cfg { mbw: 1, mbh: 1, deblock: true, ..d.clone() }),
        ("tall", Cfg { mbw: 2, mbh: 7, deblock: true, constrained_intra: true, ..d.clone() }),
        ("all", Cfg { mbw: 6, mbh: 5, refs: 5, deblock: true, slices: true, reorder: true, constrained_intra: true, big_levels: true, chroma_qp_off: 4, ..d.clone() }),
    ]
}

#[test]
fn feature_matrix() {
    let mut frames = 0;
    let mut streams = 0;
    for (name, cfg) in cfgs() {
        for seed in 0..60u64 {
            frames += run(cfg.clone(), 1000 + seed, 20);
            streams += 1;
        }
        let _ = name;
    }
    stats();
    println!("feature matrix: {streams} streams, {frames} frames bit-exact against the test encoder reconstruction");
}
