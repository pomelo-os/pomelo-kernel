// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The decompressors against streams made by the host's zstd / gzip / xz / lz4 command line tools.
mod common;
use common::*;
use std::io::Write;
use std::process::{Command, Stdio};

fn pipe(cmd: &str, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut c = Command::new(cmd).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut si = c.stdin.take().unwrap();
    let inp = input.to_vec();
    let t = std::thread::spawn(move || {
        let _ = si.write_all(&inp);
    });
    let out = c.wait_with_output().ok()?;
    t.join().unwrap();
    out.status.success().then_some(out.stdout)
}

fn samples() -> Vec<Vec<u8>> {
    let mut v = vec![vec![], vec![7], b"hello hello hello hello hello".to_vec()];
    for (i, n) in [100usize, 1000, 4096, 33_000, 131_072, 131_073, 500_000, 1_048_576].iter().enumerate() {
        for k in 0..3u8 {
            v.push(content(i as u64 * 7 + k as u64 + 1, *n, k));
        }
    }
    // text with a skewed alphabet (Huffman literals with few distinct symbols, long matches)
    let mut r = Rng(99);
    let mut t = Vec::new();
    while t.len() < 300_000 {
        t.push(b"etaoin shrdlu"[r.below(13) as usize]);
        if r.below(50) == 0 {
            let s = t.len().saturating_sub(1 + r.below(2000) as usize);
            let e = (s + r.below(400) as usize).min(t.len());
            let c = t[s..e].to_vec();
            t.extend(c);
        }
    }
    v.push(t);
    v
}

#[test]
fn zstd_streams() {
    let mut n = 0;
    for data in samples() {
        for lvl in ["-1", "-3", "-9", "-19", "--fast=5"] {
            for extra in [&[][..], &["--no-check"][..], &["--single-thread", "--no-content-size"][..]] {
                let mut args = vec!["-c", lvl];
                args.extend_from_slice(extra);
                let Some(z) = pipe("zstd", &args, &data) else { continue };
                let mut out = Vec::with_capacity(data.len());
                squashfs_ro::zstd::decompress(&z, data.len(), &mut out).unwrap_or_else(|e| panic!("zstd {:?} len {}: {:?}", args, data.len(), e));
                assert!(out == data, "zstd {:?} len {}", args, data.len());
                // one byte too small a limit must be refused, not truncated
                if !data.is_empty() {
                    let mut o2 = Vec::new();
                    assert!(squashfs_ro::zstd::decompress(&z, data.len() - 1, &mut o2).is_err());
                }
                n += 1;
            }
        }
    }
    assert!(n > 100, "{}", n);
}

#[test]
fn gzip_streams() {
    let mut n = 0;
    for data in samples() {
        for lvl in ["-1", "-6", "-9"] {
            // zlib wrapper from python (the gzip tool writes a gzip header, not zlib)
            let py = format!("import zlib,sys;d=sys.stdin.buffer.read();sys.stdout.buffer.write(zlib.compress(d,{}))", &lvl[1..]);
            let Some(z) = pipe("python3", &["-c", &py], &data) else { continue };
            let mut out = Vec::with_capacity(data.len());
            squashfs_ro::inflate::zlib_decompress(&z, data.len(), &mut out).unwrap();
            assert!(out == data);
            n += 1;
        }
    }
    assert!(n > 40);
}

#[test]
fn lz4_blocks() {
    // python has no lz4 module here: build blocks by hand-written encoder cases
    let mut out = Vec::new();
    // literal run of 20 then match offset 5 len 10, then literals only
    let mut b = vec![0xF6u8, 5];
    b.extend_from_slice(b"abcdefghijklmnopqrst");
    b.extend_from_slice(&[5, 0]);
    b.extend_from_slice(&[0x30, b'X', b'Y', b'Z']);
    squashfs_ro::lz4::decompress(&b, 100, &mut out).unwrap();
    assert_eq!(&out[..20], b"abcdefghijklmnopqrst");
    assert_eq!(out.len(), 20 + 10 + 3);
    assert_eq!(&out[20..30], b"pqrstpqrst");
    assert_eq!(&out[30..], b"XYZ");
    let mut o = Vec::new();
    assert!(squashfs_ro::lz4::decompress(&b, 10, &mut o).is_err());
    assert!(squashfs_ro::lz4::decompress(&[0x10, b'a', 9, 0], 100, &mut Vec::new()).is_err()); // offset beyond output
    assert!(squashfs_ro::lz4::decompress(&[0x10, b'a', 0, 0], 100, &mut Vec::new()).is_err()); // offset 0
}

#[test]
fn xz_streams() {
    let mut n = 0;
    for data in samples() {
        for lvl in ["-0", "-6", "-9e"] {
            for extra in [&[][..], &["--check=none"][..], &["--lzma2=dict=64KiB,lc=0,lp=2,pb=0"][..], &["--lzma2=dict=1MiB,lc=4,lp=0,pb=4"][..]] {
                let mut args = vec!["-c", "-z", lvl];
                args.extend_from_slice(extra);
                let Some(z) = pipe("xz", &args, &data) else { continue };
                let mut out = Vec::with_capacity(data.len());
                squashfs_ro::xz::decompress(&z, data.len(), &mut out).unwrap_or_else(|e| panic!("xz {:?} len {}: {:?}", args, data.len(), e));
                assert!(out == data, "xz {:?} len {}", args, data.len());
                n += 1;
            }
        }
    }
    assert!(n > 100, "{}", n);
}
