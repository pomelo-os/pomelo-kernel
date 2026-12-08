//! Host throughput on synthetic streams from the test encoder (NOT camera content).  Prints frames/s.  Set BENCH_OUT=dir to
//! also write the Annex B streams (used by the rv32 instruction-count harness).
mod common;
use common::*;
use h264_dec::{workspace_size, Decoder};
use std::time::Instant;

fn make(mbw: usize, mbh: usize, sparse: bool, n: usize) -> Vec<u8> {
    let cfg = Cfg { mbw, mbh, refs: 2, deblock: true, pcm_pct: 0, skip_pct: if sparse { 55 } else { 10 }, resid: if sparse { 35 } else { 100 }, ..Default::default() };
    let mut e = Enc::new(cfg, 4242);
    let mut nals = vec![e.sps(), e.pps()];
    for i in 0..n {
        nals.extend(e.picture(i == 0, i != 0, 2));
    }
    annexb(&nals)
}

#[test]
fn host_speed() {
    for (w, h) in [(320usize, 240usize), (640, 480)] {
        for sparse in [true, false] {
            let n = 30;
            let s = make(w / 16, h / 16, sparse, n);
            let mut ws = vec![0u8; workspace_size(w / 16, h / 16, 2)];
            let reps = if w == 320 { 20 } else { 6 };
            let t = Instant::now();
            let mut frames = 0;
            for _ in 0..reps {
                let mut d = Decoder::new(&mut ws);
                d.decode_annexb(&s, &mut |_| frames += 1).unwrap();
            }
            let dt = t.elapsed().as_secs_f64();
            println!(
                "H264 host {w}x{h} {}: {:.0} frames/s, {:.2} us/MB, stream {} bytes/frame",
                if sparse { "sparse" } else { "dense " },
                frames as f64 / dt,
                dt * 1e6 / (frames * (w / 16) * (h / 16)) as f64,
                s.len() / n
            );
            if let Ok(dir) = std::env::var("BENCH_OUT") {
                std::fs::write(format!("{dir}/h264_{w}x{h}_{}.264", if sparse { "sparse" } else { "dense" }), &s).unwrap();
            }
        }
    }
}
