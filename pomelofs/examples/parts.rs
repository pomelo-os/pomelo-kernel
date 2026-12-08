// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
use pomelofs::crypto::{fasthash, sha256};
use pomelofs::block;
use pomelofs::disk::BS;
use std::time::Instant;

fn main() {
    let n = 16384usize; // 64 MiB of blocks
    let mut data = vec![0u8; n * BS];
    for (i, b) in data.iter_mut().enumerate() { *b = (i * 31) as u8; }
    let t = Instant::now();
    let mut acc = 0u8;
    for i in 0..n { acc ^= fasthash::hash128(i as u64, &data[i * BS..(i + 1) * BS])[0]; }
    println!("fasthash   : {:6.1} ms  ({:.1} GB/s)  [{acc}]", t.elapsed().as_secs_f64() * 1e3, 64.0 / 1024.0 / t.elapsed().as_secs_f64());
    let t = Instant::now();
    for i in 0..n { acc ^= sha256::hash(&data[i * BS..(i + 1) * BS])[0]; }
    println!("sha256     : {:6.1} ms  ({:.2} GB/s)  [{acc}]", t.elapsed().as_secs_f64() * 1e3, 64.0 / 1024.0 / t.elapsed().as_secs_f64());
    let key = [7u8; 32];
    let t = Instant::now();
    let mut buf = [0u8; BS];
    for i in 0..n { buf.copy_from_slice(&data[i * BS..(i + 1) * BS]); acc ^= block::seal(Some(&key), block::Plain::Fast, i as u64, &[0; 12], &mut buf)[0]; }
    println!("chacha+poly: {:6.1} ms  ({:.2} GB/s)  [{acc}]", t.elapsed().as_secs_f64() * 1e3, 64.0 / 1024.0 / t.elapsed().as_secs_f64());
    let t = Instant::now();
    let mut out: Vec<u8> = Vec::with_capacity(n * BS);
    for i in 0..n { out.extend_from_slice(&data[i * BS..(i + 1) * BS]); }
    println!("memcpy 64M : {:6.1} ms  [{}]", t.elapsed().as_secs_f64() * 1e3, out[12345]);
    let t = Instant::now();
    let mut set = std::collections::BTreeSet::new();
    for i in 0..n as u64 { set.insert(1000 + i); }
    println!("BTreeSet x16384 insert: {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
}
