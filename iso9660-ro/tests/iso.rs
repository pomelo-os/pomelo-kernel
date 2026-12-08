//! Images made by xorriso (the independent producer) and by a hand-written builder (for what xorriso
//! will not or cannot make: files above 4 GiB without the disk space, interleave, loops, odd block sizes).
mod common;
use common::*;
use iso9660_ro::{Error, Flavor, Kind, Volume};
use std::path::Path;

fn make_source(dir: &Path, joliet: bool) {
    let _ = std::fs::remove_dir_all(dir);
    let mut r = Rng(7);
    let w = |p: &str, d: Vec<u8>| {
        let p = dir.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, d).unwrap();
    };
    w("hello.txt", b"hello world\n".to_vec());
    w("empty", vec![]);
    w("exact2048", r.bytes(2048));
    w("one-block-plus", r.bytes(2049));
    w("sub/dir/data.bin", r.bytes(100_000));
    w("sub/UPPER.TXT", b"upper\n".to_vec());
    let (long, deep) = if joliet { (90, 12) } else { (255, 40) };
    w(if joliet { "with space/and-utf8-\u{4f60}\u{597d}.txt" } else { "with space/and-utf8-\u{4f60}\u{597d}-\u{1f34a}.txt" }, b"utf8\n".to_vec());
    w(&"n".repeat(long), b"long name\n".to_vec());
    w(&format!("{}/{}", "l".repeat(long - 50), "m".repeat(long - 50)), b"long path\n".to_vec());
    w("big.bin", r.bytes(12 << 20));
    for i in 0..1500 {
        w(&format!("many/file-with-a-fairly-long-name-{:05}.txt", i), format!("{}\n", i).into_bytes());
    }
    let mut p = String::new();
    for i in 0..deep {
        p.push_str(&format!("deep{}/", i));
    }
    w(&format!("{}leaf.txt", p), b"deep\n".to_vec());
    use std::os::unix::fs::symlink;
    if joliet {
        return;
    }
    symlink("hello.txt", dir.join("link-rel")).unwrap();
    symlink("/etc/absolute/target", dir.join("link-abs")).unwrap();
    symlink("../../hello.txt", dir.join("sub/dir/link-up")).unwrap();
    symlink(format!("{}/{}", "x".repeat(120), "y".repeat(180)), dir.join("link-long")).unwrap();
    symlink("sub/dir/../dir/./data.bin", dir.join("link-dots")).unwrap();
    std::fs::hard_link(dir.join("hello.txt"), dir.join("hard1")).unwrap();
    std::fs::hard_link(dir.join("hello.txt"), dir.join("sub/hard2")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.join("hello.txt"), std::fs::Permissions::from_mode(0o751)).unwrap();
    std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o750)).unwrap();
}

fn check_against_host<D: iso9660_ro::ReadAt>(v: &Volume<D>, src: &Path, rr: bool, lower: bool) {
    let host = host_tree(src);
    let got = tree(v);
    let norm = |s: &str| if lower { s.to_ascii_lowercase() } else { s.to_string() };
    let host: std::collections::BTreeMap<_, _> = host.into_iter().map(|(k, v)| (norm(&k), v)).collect();
    let missing: Vec<_> = host.keys().filter(|k| !got.contains_key(*k)).take(5).collect();
    let extra: Vec<_> = got.keys().filter(|k| !host.contains_key(*k) && !k.contains("rr_moved")).take(5).collect();
    assert!(missing.is_empty() && extra.is_empty(), "missing {:?} extra {:?}", missing, extra);
    let mut files = 0;
    for (p, (kind, target, data, mode)) in &host {
        let n = &got[p];
        if !rr && *kind == Kind::Symlink {
            continue;
        }
        assert_eq!(n.kind, *kind, "{p}");
        match kind {
            Kind::File => {
                assert_eq!(n.size, data.len() as u64, "{p}");
                assert!(read_all(v, n) == *data, "content of {p}");
                files += 1;
            }
            Kind::Symlink => assert_eq!(n.target.as_deref(), target.as_deref(), "{p}"),
            _ => {}
        }
        if rr {
            assert_eq!(n.mode & 0o777, mode & 0o777, "mode of {p}");
        }
    }
    assert!(files > 1500, "{files}");
}

#[test]
fn rock_ridge_and_joliet() {
    let w = work();
    let src = w.join("src-rr");
    make_source(&src, false);
    let img = w.join("rr.iso");
    xorriso(&["-as", "mkisofs", "-R", "-J", "-iso-level", "3", "-V", "RRTEST", "-o", img.to_str().unwrap(), src.to_str().unwrap()]);
    let f = std::fs::File::open(&img).unwrap();
    let len = f.metadata().unwrap().len();
    let v = Volume::open(FileDev(f), 0, len).unwrap();
    assert_eq!(v.flavor(), Flavor::RockRidge);
    assert_eq!(v.label(), "RRTEST");
    check_against_host(&v, &src, true, false);
    let t = tree(&v);
    // hard links: same serial/nlink when xorriso recorded them, in any case identical data
    assert_eq!(read_all(&v, &t["/hard1"]), b"hello world\n");
    assert_eq!(read_all(&v, &t["/sub/hard2"]), b"hello world\n");
    assert_eq!(t["/link-long"].kind, Kind::Symlink);
    // inode numbers are distinct per record and stable between two opens
    let v2 = Volume::open(FileDev(std::fs::File::open(&img).unwrap()), 0, len).unwrap();
    let t2 = tree(&v2);
    for (p, n) in &t {
        assert_eq!(n.ino, t2[p].ino);
    }
    let mut inos: Vec<_> = t.values().filter(|n| n.nlink == 1).map(|n| n.ino).collect();
    inos.sort();
    inos.dedup();
    assert!(inos.len() as f64 > t.len() as f64 * 0.99);
    // Joliet is not preferred when Rock Ridge exists, but a Joliet-only reading of the same disc works too (next test)
    std::fs::remove_file(&img).unwrap();
    std::fs::remove_dir_all(&src).unwrap();
}

#[test]
fn joliet_only_plain_and_offsets() {
    let w = work();
    let src = w.join("src-j");
    make_source(&src, true);
    let img = w.join("j.iso");
    xorriso(&["-rockridge", "off", "-joliet", "on", "-compliance", "joliet_long_names:iso_9660_level=3", "-outdev", img.to_str().unwrap(), "-map", src.to_str().unwrap(), "/"]);
    let f = std::fs::File::open(&img).unwrap();
    let len = f.metadata().unwrap().len();
    let v = Volume::open(FileDev(f), 0, len).unwrap();
    assert_eq!(v.flavor(), Flavor::Joliet);
    check_against_host(&v, &src, false, false);

    // the same image 1 MiB + 512 into a file (a partition inside a disk image)
    let mut disk = vec![0u8; (1 << 20) + 512];
    disk.extend(std::fs::read(&img).unwrap());
    let v = Volume::open(MemDev(disk.clone()), (1 << 20) + 512, len).unwrap();
    assert_eq!(v.flavor(), Flavor::Joliet);
    assert_eq!(tree(&v).len(), host_tree(&src).len());
    // wrong start offset or too-short length: refused, not panicking
    assert!(Volume::open(MemDev(disk.clone()), 1 << 20, len).is_err());
    // a medium cut short: either refused at open or walking reports Io, never a panic
    if let Ok(v) = Volume::open(MemDev(disk), (1 << 20) + 512, 40000) {
        assert!(v.walk(0, &limits(), &mut |_, _, _| Ok(0)).is_err());
    }
    std::fs::remove_file(&img).unwrap();
    std::fs::remove_dir_all(&src).unwrap();
}

#[test]
fn plain_levels_1_and_3() {
    let w = work();
    let src = w.join("src-p");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(src.join("DIR1/SUB")).unwrap();
    std::fs::write(src.join("README.TXT"), b"readme\n").unwrap();
    std::fs::write(src.join("DIR1/DATA.BIN"), vec![9u8; 5000]).unwrap();
    std::fs::write(src.join("DIR1/SUB/NOEXT"), b"x").unwrap();
    for lvl in ["1", "3"] {
        let img = w.join(format!("p{lvl}.iso"));
        xorriso(&["-rockridge", "off", "-compliance", &format!("iso_9660_level={lvl}"), "-outdev", img.to_str().unwrap(), "-map", src.to_str().unwrap(), "/"]);
        let f = std::fs::File::open(&img).unwrap();
        let len = f.metadata().unwrap().len();
        let v = Volume::open(FileDev(f), 0, len).unwrap();
        assert_eq!(v.flavor(), Flavor::Plain);
        let t = tree(&v);
        let names: Vec<_> = t.keys().cloned().collect();
        assert_eq!(names, ["/dir1", "/dir1/data.bin", "/dir1/sub", "/dir1/sub/noext", "/readme.txt"], "level {lvl}");
        assert_eq!(read_all(&v, &t["/dir1/data.bin"]), vec![9u8; 5000]);
        assert_eq!(t["/readme.txt"].mode, 0o555);
        std::fs::remove_file(&img).unwrap();
    }
    std::fs::remove_dir_all(&src).unwrap();
}

#[test]
fn not_iso_and_tiny() {
    assert_eq!(Volume::open(MemDev(vec![0; 100_000]), 0, 100_000).err(), Some(Error::NotIso));
    assert!(Volume::open(MemDev(vec![0; 10]), 0, 10).is_err());
    assert!(Volume::open(MemDev(vec![]), 0, 0).is_err());
}

