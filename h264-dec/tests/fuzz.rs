//! Fuzz-style robustness test for h264-dec: random, structured-random, mutated, truncated and bit-flipped streams.
//! Asserts: no panic, no hang (per-case time bound + loops bounded by construction), zero heap allocation inside the decoder.
mod common;
use common::*;
use h264_dec::{AnnexB, Decoder};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
thread_local!(static ARMED: Cell<bool> = const { Cell::new(false) });
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ARMED.try_with(|a| a.get()).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Counting = Counting;

#[derive(Default)]
struct St {
    cases: u64,
    frames: u64,
    errs: u64,
    max: Duration,
    sps_ok: u64,
}

const WS: usize = 256 * 1024;

fn run_case(ws: &mut [u8], data: &[u8], st: &mut St, mode: usize) {
    let t0 = Instant::now();
    ARMED.with(|a| a.set(true));
    st.cases += 1;
    let mut sink = 0u64;
    {
        let mut d = Decoder::new(ws);
        let mut cb = |f: &h264_dec::Frame| {
            sink = sink.wrapping_add(f.y[0] as u64 + f.u[f.u.len() - 1] as u64 + f.v[f.v.len() / 2] as u64);
            st.frames += 1;
        };
        let r = match mode % 3 {
            0 => d.decode_annexb(data, &mut cb),
            1 => {
                // each NAL separately, ignore errors and carry on (error resilience: state must stay sane)
                let mut last = Ok(());
                for n in AnnexB::new(data) {
                    if let Err(e) = d.decode_nal(n, &mut cb) {
                        last = Err(e);
                    }
                }
                last
            }
            _ => {
                let _ = d.decode_avcc_config(data, &mut cb);
                d.decode_avcc_sample(data, 1 + data.len() % 4, &mut cb)
            }
        };
        if r.is_err() {
            st.errs += 1;
        }
        if d.info().is_some() {
            st.sps_ok += 1;
        }
        d.flush();
    }
    ARMED.with(|a| a.set(false));
    st.max = st.max.max(t0.elapsed());
    std::hint::black_box(sink);
}

#[test]
fn fuzz() {
    let scale: u64 = std::env::var("FUZZ_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut rng = Rng(0xFEED_FACE);
    // corpus
    let mut corpus: Vec<Vec<u8>> = vec![];
    let mut sps_pps: Vec<(Vec<u8>, Vec<u8>)> = vec![];
    let cfgs = [
        Cfg { mbw: 3, mbh: 2, ..Default::default() },
        Cfg { mbw: 2, mbh: 2, deblock: true, slices: true, ..Default::default() },
        Cfg { mbw: 4, mbh: 2, deblock: true, constrained_intra: true, reorder: true, refs: 4, big_levels: true, ..Default::default() },
        Cfg { mbw: 1, mbh: 3, deblock: true, crop: [0, 1, 0, 2], ..Default::default() },
    ];
    for (k, c) in cfgs.iter().enumerate() {
        let mut e = Enc::new(c.clone(), 77 + k as u64);
        let mut nals = vec![e.sps(), e.pps()];
        sps_pps.push((e.sps(), e.pps()));
        for i in 0..6 {
            nals.extend(e.picture(i == 0, i != 0, 2));
        }
        corpus.push(annexb(&nals));
    }
    println!("corpus: {} streams, {} bytes", corpus.len(), corpus.iter().map(|c| c.len()).sum::<usize>());
    let mut ws = vec![0u8; WS];
    let mut st = St::default();
    ALLOCS.store(0, Ordering::Relaxed);
    let (mut prefixes, mut flips) = (0u64, 0u64);
    // 0. sanity: the unmodified corpus decodes
    for c in &corpus {
        let before = st.frames;
        run_case(&mut ws, c, &mut st, 0);
        assert_eq!(st.frames - before, 6, "unmodified stream must decode 6 frames");
    }
    // 1. every prefix; every bit flip of the smaller streams
    for (ci, c) in corpus.iter().enumerate() {
        for n in 0..=c.len() {
            run_case(&mut ws, &c[..n], &mut st, n);
            prefixes += 1;
        }
        let lim = if ci < 2 { c.len() } else { 700 };
        let mut m = c.clone();
        for bit in 0..lim * 8 {
            m[bit / 8] ^= 1 << (bit % 8);
            run_case(&mut ws, &m, &mut st, bit);
            m[bit / 8] ^= 1 << (bit % 8);
            flips += 1;
        }
    }
    // 2. pure random bytes, with start codes sprinkled in
    let n_rand = 600_000 * scale;
    for i in 0..n_rand {
        let len = rng.below(400);
        let mut v: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        for _ in 0..rng.below(4) {
            if len > 8 {
                let p = rng.below(len - 4);
                v[p..p + 3].copy_from_slice(&[0, 0, 1]);
                v[p + 3] = [0x67, 0x68, 0x65, 0x41, 0x61, 0x01][rng.below(6)];
            }
        }
        run_case(&mut ws, &v, &mut st, i as usize);
    }
    // 3. valid SPS/PPS followed by random slice NALs (random header + random payload)
    let n_sl = 600_000 * scale;
    for i in 0..n_sl {
        let (s, p) = &sps_pps[rng.below(sps_pps.len())];
        let mut v = annexb(&[s.clone(), p.clone()]);
        for _ in 0..1 + rng.below(3) {
            v.extend_from_slice(&[0, 0, 1, [0x65, 0x41, 0x25, 0x21][rng.below(4)]]);
            // first_mb ue(0) = 1, slice_type, ... then random bytes
            let n = rng.below(120);
            if rng.chance(70) {
                v.push(0b1000_0000 | (rng.next() as u8 & 0x7F));
            }
            for _ in 0..n {
                let b = rng.next() as u8;
                v.push(if b == 0 && rng.chance(80) { 0x55 } else { b });
            }
        }
        run_case(&mut ws, &v, &mut st, i as usize);
    }
    // 4. mutation of valid streams
    let n_mut = 900_000 * scale;
    for i in 0..n_mut {
        let mut v = corpus[rng.below(corpus.len())].clone();
        for _ in 0..1 + rng.below(6) {
            if v.is_empty() {
                break;
            }
            let p = rng.below(v.len());
            match rng.below(6) {
                0 => v[p] = rng.next() as u8,
                1 => v[p] ^= 1 << rng.below(8),
                2 => v.insert(p, rng.next() as u8),
                3 => {
                    v.remove(p);
                }
                4 => {
                    let o = &corpus[rng.below(corpus.len())];
                    let q = rng.below(o.len());
                    let l = rng.below(30).min(o.len() - q);
                    v.splice(p..(p + l).min(v.len()), o[q..q + l].iter().copied());
                }
                _ => v.truncate(p),
            }
        }
        run_case(&mut ws, &v, &mut st, i as usize);
    }
    println!(
        "FUZZ h264-dec: total cases {} (prefixes {prefixes}, bit flips {flips}, random {n_rand}, sps/pps+random slices {n_sl}, mutated {n_mut}); frames decoded {}, cases ending in error {}, cases with active SPS {}; max case time {:?}; heap allocations inside decoder: {}",
        st.cases, st.frames, st.errs, st.sps_ok, st.max, ALLOCS.load(Ordering::Relaxed)
    );
    assert_eq!(ALLOCS.load(Ordering::Relaxed), 0);
    assert!(st.max < Duration::from_secs(2));
}
