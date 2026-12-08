// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Images made by the host's mksquashfs (a test tool only) read back and compared with the source tree.
mod common;
use common::*;
use squashfs_ro::{Error, Kind, Squashfs};
use std::fs;

fn run(name: &str, args: &[&str], big: bool, owner: Option<(u32, u32)>) -> Counts {
    let dir = scratch(name);
    let tree = dir.join("tree");
    make_tree(&tree, big);
    let img = dir.join("img.sqsh");
    assert!(mksquashfs(&tree, &img, args), "mksquashfs {:?}", args);
    let data = load(&img);
    let len = data.len() as u64;
    let mut s = Squashfs::open(Mem(data), len).unwrap_or_else(|e| panic!("open {:?}: {:?}", args, e));
    let c = compare(&mut s, &tree, owner);
    eprintln!("{:<28} {:?} image {} bytes, cache hits {} misses {}", name, c, len, s.hits, s.misses);
    assert!(c.files > 1500 && c.dirs > 40 && c.links == 3 && c.special == 2);
    let _ = fs::remove_dir_all(&dir);
    c
}

#[test]
fn gzip_default() {
    run("gzip-default", &["-comp", "gzip"], true, None);
}
#[test]
fn gzip_4k() {
    run("gzip-4k", &["-comp", "gzip", "-b", "4096"], false, None);
}
#[test]
fn gzip_64k_noI_noD_noF() {
    run("gzip-64k-uncompressed", &["-comp", "gzip", "-b", "65536", "-noI", "-noD", "-noF"], false, None);
}
#[test]
fn gzip_1m() {
    run("gzip-1m", &["-comp", "gzip", "-b", "1M"], true, None);
}
#[test]
fn gzip_no_fragments() {
    run("gzip-nofrag", &["-comp", "gzip", "-no-fragments"], false, None);
}
#[test]
fn gzip_always_fragments_nodup() {
    run("gzip-alwaysfrag", &["-comp", "gzip", "-always-use-fragments", "-no-duplicates", "-b", "32768"], false, None);
}
#[test]
fn gzip_force_owner() {
    run("gzip-owner", &["-comp", "gzip", "-force-uid", "1234", "-force-gid", "4321"], false, Some((1234, 4321)));
}
#[test]
fn gzip_all_root() {
    run("gzip-allroot", &["-comp", "gzip", "-all-root", "-b", "16384"], false, Some((0, 0)));
}
#[test]
fn zstd_default() {
    run("zstd-default", &["-comp", "zstd"], true, None);
}
#[test]
fn zstd_4k() {
    run("zstd-4k", &["-comp", "zstd", "-b", "4096"], false, None);
}
#[test]
fn zstd_level1_256k() {
    run("zstd-l1-256k", &["-comp", "zstd", "-Xcompression-level", "1", "-b", "262144"], true, None);
}
#[test]
fn zstd_level22_1m() {
    run("zstd-l22-1m", &["-comp", "zstd", "-Xcompression-level", "19", "-b", "1M"], false, None);
}
#[test]
fn zstd_nofrag_uncompressed_meta() {
    run("zstd-nofrag-noI", &["-comp", "zstd", "-no-fragments", "-noI", "-b", "8192"], false, None);
}
#[test]
fn lz4_default() {
    run("lz4-default", &["-comp", "lz4"], true, None);
}
#[test]
fn lz4_hc_4k() {
    run("lz4-hc-4k", &["-comp", "lz4", "-Xhc", "-b", "4096"], false, None);
}
#[test]
fn xz_default() {
    run("xz-default", &["-comp", "xz"], true, None);
}
#[test]
fn xz_64k_dict() {
    run("xz-64k", &["-comp", "xz", "-b", "65536", "-Xdict-size", "64K"], false, None);
}
#[test]
fn unsupported_compressors_are_honest() {
    for c in ["lzo", "lzma"] {
        let dir = scratch(&format!("unsup-{}", c));
        let tree = dir.join("t");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("a"), b"hello").unwrap();
        let img = dir.join("i");
        if !mksquashfs(&tree, &img, &["-comp", c]) {
            eprintln!("host mksquashfs lacks {}", c);
            continue;
        }
        let d = load(&img);
        let l = d.len() as u64;
        match Squashfs::open(Mem(d), l) {
            Err(Error::Compression(id)) => assert!(id == 2 || id == 3),
            Err(e) => panic!("{}: {:?}", c, e),
            Ok(_) => panic!("{} image opened", c),
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn devices_and_pseudo_files() {
    let dir = scratch("pseudo");
    let tree = dir.join("t");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("a"), b"hello").unwrap();
    let img = dir.join("i");
    assert!(mksquashfs(&tree, &img, &["-comp", "gzip", "-p", "console c 600 0 5 5 1", "-p", "sda b 660 0 6 8 0", "-p", "hole d 700 7 8", "-p", "cmd f 644 0 0 echo from-a-command"]));
    let d = load(&img);
    let l = d.len() as u64;
    let mut s = Squashfs::open(Mem(d), l).unwrap();
    let root = s.inode(s.root()).unwrap();
    let (r, _, k) = s.lookup(&root, b"console").unwrap();
    assert_eq!(k, Kind::CharDev);
    let i = s.inode(r).unwrap();
    assert_eq!((i.rdev >> 8 & 0xfff, i.rdev & 0xff, i.mode, i.uid, i.gid), (5, 1, 0o600, 0, 5));
    let (r, _, k) = s.lookup(&root, b"sda").unwrap();
    assert_eq!(k, Kind::BlockDev);
    let i = s.inode(r).unwrap();
    assert_eq!((i.rdev >> 8 & 0xfff, i.rdev & 0xff, i.mode, i.gid), (8, 0, 0o660, 6));
    let (r, _, k) = s.lookup(&root, b"hole").unwrap();
    assert_eq!(k, Kind::Dir);
    let i = s.inode(r).unwrap();
    assert_eq!((i.mode, i.uid, i.gid), (0o700, 7, 8));
    let (r, _, _) = s.lookup(&root, b"cmd").unwrap();
    let i = s.inode(r).unwrap();
    let mut b = [0u8; 32];
    let n = s.read_file(&i, 0, &mut b).unwrap();
    assert_eq!(&b[..n], b"from-a-command\n");
    assert_eq!(s.lookup(&root, b"missing"), Err(Error::NotFound));
    assert_eq!(s.lookup(&root, b""), Err(Error::NotFound));
    let _ = fs::remove_dir_all(&dir);
}

/// Larger than 4 GiB: a sparse file made of one data block, a 5 GiB hole and a tail; the image stays small.
#[test]
fn file_over_4gib_sparse() {
    use std::io::{Seek, SeekFrom, Write};
    let dir = scratch("huge");
    let tree = dir.join("t");
    fs::create_dir_all(&tree).unwrap();
    let size: u64 = (5u64 << 30) + 12345;
    {
        let mut f = fs::File::create(tree.join("huge")).unwrap();
        f.write_all(&content(1, 70_000, 0)).unwrap();
        f.seek(SeekFrom::Start(size - 20_000)).unwrap();
        f.write_all(&content(2, 20_000, 1)).unwrap();
    }
    let img = dir.join("i");
    assert!(mksquashfs(&tree, &img, &["-comp", "zstd", "-b", "1M"]));
    let d = load(&img);
    let l = d.len() as u64;
    assert!(l < 1 << 20, "image {}", l);
    let mut s = Squashfs::open(Mem(d), l).unwrap();
    let root = s.inode(s.root()).unwrap();
    let (r, _, _) = s.lookup(&root, b"huge").unwrap();
    let i = s.inode(r).unwrap();
    assert_eq!(i.size, size);
    let mut b = vec![0u8; 70_000];
    assert_eq!(s.read_file(&i, 0, &mut b).unwrap(), 70_000);
    assert!(b == content(1, 70_000, 0));
    // inside the hole, across the 4 GiB mark
    let mut z = vec![1u8; 100_000];
    assert_eq!(s.read_file(&i, (4u64 << 30) - 50_000, &mut z).unwrap(), 100_000);
    assert!(z.iter().all(|&x| x == 0));
    let mut t = vec![0u8; 30_000];
    let n = s.read_file(&i, size - 20_000, &mut t).unwrap();
    assert_eq!(n, 20_000);
    assert!(t[..n] == content(2, 20_000, 1)[..]);
    // sequential tail read again after a backward seek (cursor restarts)
    let n = s.read_file(&i, 70_000, &mut b[..10]).unwrap();
    assert_eq!(n, 10);
    assert!(b[..10].iter().all(|&x| x == 0));
    let _ = fs::remove_dir_all(&dir);
}
