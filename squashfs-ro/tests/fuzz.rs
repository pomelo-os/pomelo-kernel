// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Bounded-mutation fuzzing: truncated and corrupted images and compressed streams must never panic, hang or allocate
//! without bound (a panic fails the test, a hang trips the watchdog).
mod common;
use common::*;
use std::fs;
use std::sync::mpsc;
use std::time::Duration;

fn watchdog<F: FnOnce() + Send + 'static>(secs: u64, f: F) {
    let (tx, rx) = mpsc::channel();
    let h = std::thread::spawn(move || {
        f();
        let _ = tx.send(());
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(()) => h.join().unwrap(),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            h.join().unwrap(); // a panic inside surfaces here
        }
        Err(_) => panic!("fuzz run did not finish in {} s: hang?", secs),
    }
}

fn small_image(name: &str, args: &[&str]) -> Vec<u8> {
    let dir = scratch(name);
    let tree = dir.join("t");
    fs::create_dir_all(tree.join("sub/deeper")).unwrap();
    for i in 0..60 {
        fs::write(tree.join(format!("small{:02}", i)), content(i, (i as usize * 97) % 700 + 1, (i % 3) as u8)).unwrap();
    }
    for i in 0..300 {
        fs::write(tree.join(format!("sub/n{:04}", i)), content(500 + i, 20, 1)).unwrap();
    }
    fs::write(tree.join("sub/deeper/big"), content(9, 90_000, 2)).unwrap();
    fs::write(tree.join("text"), content(10, 40_000, 1)).unwrap();
    std::os::unix::fs::symlink("sub/deeper/big", tree.join("lnk")).unwrap();
    let img = dir.join("i");
    assert!(mksquashfs(&tree, &img, args));
    let d = load(&img);
    let _ = fs::remove_dir_all(&dir);
    d
}

fn fuzz_image(name: &'static str, args: &'static [&'static str], rounds: u64) {
    let base = small_image(name, args);
    assert!(torture_walk(base.clone()) > 40, "pristine image must walk fully");
    watchdog(280, move || {
        let mut r = Rng(0xC0FFEE ^ base.len() as u64);
        let mut total = 0usize;
        for round in 0..rounds {
            let mut img = base.clone();
            match round % 5 {
                0 => {
                    let n = r.below(img.len() as u64) as usize;
                    img.truncate(n);
                }
                1 => {
                    for _ in 0..1 + r.below(8) {
                        let p = r.below(img.len() as u64) as usize;
                        img[p] ^= 1 << r.below(8);
                    }
                }
                2 => {
                    // corrupt the superblock and the area right behind it
                    for _ in 0..1 + r.below(4) {
                        let p = r.below(120.min(img.len() as u64)) as usize;
                        img[p] = r.next() as u8;
                    }
                }
                3 => {
                    // corrupt the tail (metadata tables sit at the end of the image)
                    for _ in 0..1 + r.below(6) {
                        let back = 1 + r.below(2000.min(img.len() as u64 - 1)) as usize;
                        let p = img.len() - back;
                        img[p] = r.next() as u8;
                    }
                }
                _ => {
                    // overwrite a run with 0xFF or 0x00
                    let p = r.below(img.len() as u64) as usize;
                    let n = (1 + r.below(64) as usize).min(img.len() - p);
                    let b = if r.below(2) == 0 { 0xFF } else { 0 };
                    img[p..p + n].fill(b);
                }
            }
            total += torture_walk(img);
        }
        assert!(total > 0);
    });
}

#[test]
fn fuzz_gzip() {
    fuzz_image("fz-gzip", &["-comp", "gzip", "-b", "4096"], 15000);
}
#[test]
fn fuzz_zstd() {
    fuzz_image("fz-zstd", &["-comp", "zstd", "-b", "4096"], 15000);
}
#[test]
fn fuzz_xz() {
    fuzz_image("fz-xz", &["-comp", "xz", "-b", "8192"], 10000);
}
#[test]
fn fuzz_lz4() {
    fuzz_image("fz-lz4", &["-comp", "lz4", "-b", "4096"], 15000);
}
#[test]
fn fuzz_uncompressed() {
    fuzz_image("fz-raw", &["-comp", "gzip", "-b", "4096", "-noI", "-noD", "-noF"], 20000);
}

/// Mutating the metadata of an *uncompressed* image reaches the structure parsers directly.
#[test]
fn fuzz_structures_targeted() {
    let base = small_image("fz-struct", &["-comp", "gzip", "-b", "4096", "-noI", "-noD", "-noF", "-no-fragments"]);
    watchdog(280, move || {
        let mut r = Rng(31337);
        let sb_len = base.len() as u64;
        let tail = (sb_len / 3).max(1);
        for _ in 0..30000 {
            let mut img = base.clone();
            for _ in 0..1 + r.below(4) {
                // bias towards the metadata region (everything after the first quarter holds tables)
                let p = (sb_len - 1 - r.below(tail)) as usize;
                img[p] = match r.below(4) {
                    0 => 0xFF,
                    1 => 0,
                    2 => img[p].wrapping_add(1),
                    _ => r.next() as u8,
                };
            }
            torture_walk(img);
        }
    });
}

#[test]
fn fuzz_decompressors_garbage_and_mutated() {
    watchdog(250, || {
        let mut r = Rng(4242);
        let seed = content(3, 20_000, 2);
        let mut streams: Vec<(u8, Vec<u8>)> = Vec::new();
        for (cmd, args, id) in [("zstd", vec!["-c", "-3"], 1u8), ("xz", vec!["-c", "-6"], 2)] {
            use std::io::Write;
            use std::process::{Command, Stdio};
            let mut c = Command::new(cmd).args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
            let mut si = c.stdin.take().unwrap();
            let d2 = seed.clone();
            let t = std::thread::spawn(move || si.write_all(&d2).unwrap());
            let o = c.wait_with_output().unwrap();
            t.join().unwrap();
            streams.push((id, o.stdout));
        }
        for _ in 0..8000 {
            for (id, s) in &streams {
                let mut m = s.clone();
                for _ in 0..1 + r.below(4) {
                    let p = r.below(m.len() as u64) as usize;
                    m[p] = r.next() as u8;
                }
                if r.below(4) == 0 {
                    let n = r.below(m.len() as u64) as usize;
                    m.truncate(n);
                }
                let mut out = Vec::with_capacity(1 << 16);
                let _ = if *id == 1 { squashfs_ro::zstd::decompress(&m, 1 << 16, &mut out) } else { squashfs_ro::xz::decompress(&m, 1 << 16, &mut out) };
                assert!(out.len() <= 1 << 16);
            }
            // pure garbage with plausible headers
            let mut g: Vec<u8> = (0..r.below(300)).map(|_| r.next() as u8).collect();
            let mut out = Vec::new();
            let _ = squashfs_ro::lz4::decompress(&g, 4096, &mut out);
            out.clear();
            let _ = squashfs_ro::inflate::zlib_decompress(&[&[0x78u8, 0x9c][..], &g].concat(), 4096, &mut out);
            out.clear();
            let mut z = vec![0x28u8, 0xB5, 0x2F, 0xFD, 0x20, 100];
            z.append(&mut g);
            let _ = squashfs_ro::zstd::decompress(&z, 4096, &mut out);
        }
    });
}
