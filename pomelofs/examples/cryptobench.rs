// SPDX-License-Identifier: GPL-2.0-only
//! Throughput of the block sealing primitives on 4 KiB blocks (host, one core).
use pomelofs::crypto::{aead, chacha20, fasthash, poly1305::Poly1305, sha256::Sha256};
use std::time::Instant;
fn main() {
    if std::env::args().nth(1).as_deref() == Some("simd") { pomelofs::crypto::simd::install_unguarded(); }
    let mut buf = vec![0x5au8; 4096];
    let key = [7u8; 32];
    let nonce = [1u8; 12];
    let n = 100_000;
    let mb = |t: std::time::Duration| (n * 4096) as f64 / 1048576.0 / t.as_secs_f64();
    let t = Instant::now();
    for i in 0..n { buf[0] = i as u8; chacha20::apply(&key, 1, &nonce, &mut buf); }
    println!("chacha20 apply   {:8.0} MiB/s", mb(t.elapsed()));
    let t = Instant::now();
    for i in 0..n { buf[0] = i as u8; let mut p = Poly1305::new(&[3u8; 32]); p.update(&buf); std::hint::black_box(p.finish()); }
    println!("poly1305         {:8.0} MiB/s", mb(t.elapsed()));
    let t = Instant::now();
    for i in 0..n { buf[0] = i as u8; let mut h = Sha256::new(); h.update(&buf); std::hint::black_box(h.finish()); }
    println!("sha256           {:8.0} MiB/s", mb(t.elapsed()));
    let t = Instant::now();
    for i in 0..n { buf[0] = i as u8; let _ = std::hint::black_box(aead::seal(&key, &nonce, b"aad", &mut buf)); }
    println!("aead seal        {:8.0} MiB/s", mb(t.elapsed()));
    let t = Instant::now();
    for i in 0..n { std::hint::black_box(fasthash::hash128(i as u64, &buf)); }
    println!("fasthash128      {:8.0} MiB/s", mb(t.elapsed()));
}
