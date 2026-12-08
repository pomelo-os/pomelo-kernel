//! Fuzz-style robustness test: seeded PRNG random / mutated / truncated / bit-flipped streams.
//! Asserts: no panic, no heap allocation inside the decoder (memory is bounded by construction), bounded work per case.
mod common;
use common::*;
use jpeg_dec::*;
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

struct Stats {
    cases: u64,
    hdr_ok: u64,
    full_ok: u64,
    rows_ok: u64,
    max: Duration,
}

fn run_case(data: &[u8], buf: &mut [u8], st: &mut Stats) {
    let t0 = Instant::now();
    ARMED.with(|a| a.set(true));
    st.cases += 1;
    if let Ok(mut d) = Decoder::new(data) {
        st.hdr_ok += 1;
        let fmt = [PixelFormat::Rgb888, PixelFormat::Rgb565, PixelFormat::Gray8][(data.len() + st.cases as usize) % 3];
        let info = d.info();
        assert!(info.width >= 1 && info.width <= MAX_DIM && info.height >= 1 && info.height <= MAX_DIM);
        let need = d.row_buffer_len(fmt);
        assert!(need <= buf.len());
        let max_calls = info.height / 8 + 2; // termination bound
        let mut ok = true;
        let mut total = 0usize;
        for _ in 0..max_calls {
            match d.next_rows(fmt, &mut buf[..need]) {
                Ok(0) => break,
                Ok(n) => {
                    assert!(n <= d.mcu_rows_height());
                    total += n;
                    st.rows_ok += 1;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            assert_eq!(total, info.height);
            st.full_ok += 1;
        }
        // too-small buffer must be an error, never a panic
        if let Ok(mut d2) = Decoder::new(data) {
            let _ = d2.next_rows(fmt, &mut buf[..need / 2]);
        }
    }
    ARMED.with(|a| a.set(false));
    st.max = st.max.max(t0.elapsed());
}

#[test]
fn fuzz() {
    let scale: u64 = std::env::var("FUZZ_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut rng = Rng(0xC0FFEE);
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    for (k, &(w, h)) in [(16usize, 16usize), (33, 17), (48, 40), (9, 70)].iter().enumerate() {
        let rgb = synth(w, h, k as u64);
        for (sub, gray, restart, huff) in [((2, 2), false, 0, 0), ((2, 1), false, 2, 1), ((1, 1), false, 1, 2), ((1, 2), false, 3, 0), ((1, 1), true, 0, 1)] {
            corpus.push(encode(&rgb, w, h, &Opts { sub, gray, q: 2 + k, restart, huff, junk: k % 2 == 0 }).jpeg);
        }
    }
    println!("corpus streams: {}", corpus.len());
    // largest possible row buffer: 16384 wide, 16 rows, 3 bpp
    let mut buf = vec![0u8; MAX_DIM * 16 * 3];
    let mut st = Stats { cases: 0, hdr_ok: 0, full_ok: 0, rows_ok: 0, max: Duration::ZERO };
    ALLOCS.store(0, Ordering::Relaxed);

    // 1. every prefix and every single-bit flip of every corpus stream (exhaustive)
    let (mut prefixes, mut flips) = (0u64, 0u64);
    for s in &corpus {
        for n in 0..=s.len() {
            run_case(&s[..n], &mut buf, &mut st);
            prefixes += 1;
        }
        if s.len() < 2500 {
            let mut m = s.clone();
            for bit in 0..s.len() * 8 {
                m[bit / 8] ^= 1 << (bit % 8);
                run_case(&m, &mut buf, &mut st);
                m[bit / 8] ^= 1 << (bit % 8);
                flips += 1;
            }
        }
    }
    // 2. pure random bytes
    let n_rand = 1_000_000 * scale;
    for _ in 0..n_rand {
        let len = rng.below(300);
        let mut v: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if rng.below(2) == 0 && len > 2 {
            v[0] = 0xFF;
            v[1] = 0xD8; // get past the SOI check
            for i in 2..len {
                if rng.below(4) == 0 {
                    v[i] = 0xFF;
                }
            }
        }
        run_case(&v, &mut buf, &mut st);
    }
    // 3. valid headers (incl. dimension fields randomised) + random entropy data
    let n_hdr = 1_000_000 * scale;
    for _ in 0..n_hdr {
        let s = &corpus[rng.below(corpus.len())];
        let sos = (0..s.len() - 1).rev().find(|&i| s[i] == 0xFF && s[i + 1] == 0xDA).unwrap();
        let hdr_end = sos + 2 + ((s[sos + 2] as usize) << 8 | s[sos + 3] as usize);
        let mut v = s[..hdr_end].to_vec();
        if rng.below(3) == 0 {
            let sof = (0..v.len() - 1).find(|&i| v[i] == 0xFF && v[i + 1] == 0xC0).unwrap();
            for k in 5..9 {
                v[sof + k] = rng.next() as u8; // random (possibly huge) dimensions
            }
        }
        let n = rng.below(1500);
        for _ in 0..n {
            let b = rng.next() as u8;
            v.push(b);
            if b == 0xFF && rng.below(2) == 0 {
                v.push(0);
            }
        }
        run_case(&v, &mut buf, &mut st);
    }
    // 4. mutation of valid streams: byte replace, bit flips, insert, delete, splice, truncate
    let n_mut = 1_500_000 * scale;
    for _ in 0..n_mut {
        let mut v = corpus[rng.below(corpus.len())].clone();
        for _ in 0..1 + rng.below(6) {
            if v.is_empty() {
                break;
            }
            let p = rng.below(v.len());
            match rng.below(7) {
                0 => v[p] = rng.next() as u8,
                1 => v[p] ^= 1 << rng.below(8),
                2 => v.insert(p, rng.next() as u8),
                3 => {
                    v.remove(p);
                }
                4 => {
                    let o = &corpus[rng.below(corpus.len())];
                    let q = rng.below(o.len());
                    let l = rng.below(40).min(o.len() - q);
                    v.splice(p..(p + l).min(v.len()), o[q..q + l].iter().copied());
                }
                5 => v.truncate(p),
                _ => v[p] = [0x00, 0xFF, 0xD0, 0xC0, 0xC4, 0xDA, 0xDD][rng.below(7)],
            }
        }
        run_case(&v, &mut buf, &mut st);
    }
    println!(
        "FUZZ jpeg-dec: total cases {} (prefixes {prefixes}, bit flips {flips}, random {n_rand}, header+random {n_hdr}, mutated {n_mut}); header ok {}, full decodes ok {}, ok MCU rows {}; max case time {:?}; heap allocations inside decoder: {}",
        st.cases, st.hdr_ok, st.full_ok, st.rows_ok, st.max, ALLOCS.load(Ordering::Relaxed)
    );
    assert_eq!(ALLOCS.load(Ordering::Relaxed), 0);
    assert!(st.max < Duration::from_secs(2));
    assert!(st.full_ok > 1000, "mutations should still decode sometimes");
}
