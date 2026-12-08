// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Decoder throughput on the host (run with `cargo test --release --test speed -- --ignored --nocapture`).
mod common;
use common::*;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;

fn pipe(cmd: &str, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut c = Command::new(cmd).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut si = c.stdin.take().unwrap();
    let inp = input.to_vec();
    let t = std::thread::spawn(move || si.write_all(&inp).unwrap());
    let o = c.wait_with_output().unwrap();
    t.join().unwrap();
    o.stdout
}

#[test]
#[ignore]
fn decoder_speed() {
    let mut r = Rng(1);
    let words: Vec<Vec<u8>> = (0..4000).map(|_| (0..3 + r.below(9)).map(|_| r.next() as u8).collect()).collect();
    let mut data = Vec::new();
    while data.len() < 128 * 1024 * 32 {
        data.extend_from_slice(&words[r.below(4000) as usize]);
        data.push(b' ');
    }
    let blocks: Vec<&[u8]> = data.chunks(128 * 1024).collect();
    for (name, enc) in [("zstd", 0), ("gzip", 1), ("xz", 2)] {
        let comp: Vec<Vec<u8>> = blocks
            .iter()
            .map(|b| match enc {
                0 => pipe("zstd", &["-c", "-19"], b),
                1 => pipe("python3", &["-c", "import zlib,sys;sys.stdout.buffer.write(zlib.compress(sys.stdin.buffer.read(),9))"], b),
                _ => pipe("xz", &["-c", "-6"], b),
            })
            .collect();
        let csize: usize = comp.iter().map(|c| c.len()).sum();
        let t = Instant::now();
        let mut total = 0;
        for _ in 0..5 {
            for (c, b) in comp.iter().zip(&blocks) {
                let mut out = Vec::with_capacity(b.len());
                match enc {
                    0 => squashfs_ro::zstd::decompress(c, b.len(), &mut out).unwrap(),
                    1 => squashfs_ro::inflate::zlib_decompress(c, b.len(), &mut out).unwrap(),
                    _ => squashfs_ro::xz::decompress(c, b.len(), &mut out).unwrap(),
                }
                assert_eq!(out.len(), b.len());
                total += out.len();
            }
        }
        let s = t.elapsed().as_secs_f64();
        println!("SPEED {} ratio {:.2} : {:.0} MB/s decoded", name, data.len() as f64 / csize as f64, total as f64 / 1e6 / s);
    }
}
