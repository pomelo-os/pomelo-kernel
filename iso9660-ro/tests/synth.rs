mod common;
use common::builder::*;
use common::*;
use iso9660_ro::{Error, Flavor, Kind, Volume, WalkLimits};

const S: u64 = 2048;

fn fixed(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[test]
fn multi_extent_and_interleave() {
    // root at sector 20; files' data at sectors 30..
    let (a, b, c) = (fixed(5000, 1), fixed(3000, 2), fixed(100, 3));
    let recs = vec![
        R { flags: 0x80, ..R::file("MULTI.BIN;1", 30, 5000) },
        R { flags: 0x80, ..R::file("MULTI.BIN;1", 40, 3000) },
        R::file("MULTI.BIN;1", 50, 100),
        R { unit: 2, gap: 1, ..R::file("INTERLV.DAT;1", 60, 4096) },
        R::file("PLAIN.TXT;1", 70, 100),
    ];
    let root = dir_data(20, 2048, 20, 2048, &[], &recs);
    let img = image(
        pvd(&R::dir("", 20, 2048), 100, 2048, "SYNTH"),
        &[(20 * S, root), (30 * S, a.clone()), (40 * S, b.clone()), (50 * S, c.clone()), (60 * S, vec![7; 4096]), (70 * S, fixed(100, 9))],
    );
    let len = img.len() as u64;
    let v = Volume::open(MemDev(img), 0, len).unwrap();
    let t = tree(&v);
    assert_eq!(t.len(), 3, "{:?}", t.keys());
    let m = &t["/multi.bin"];
    assert_eq!(m.size, 8100);
    let mut want = a;
    want.extend(&b);
    want.extend(&c);
    assert_eq!(read_all(&v, m), want);
    // reads straddling extents, at every small offset
    for off in [0u64, 4999, 5000, 5001, 7999, 8000, 8099, 8100, 9999] {
        let mut buf = [0u8; 37];
        let n = v.read(m, off, &mut buf).unwrap();
        let exp = want.len().saturating_sub(off as usize).min(37);
        assert_eq!(n, exp);
        assert_eq!(&buf[..n], &want[(off as usize).min(want.len())..(off as usize).min(want.len()) + n]);
    }
    let il = &t["/interlv.dat"];
    match v.read(il, 0, &mut [0u8; 16]) {
        Err(Error::Unsupported(m)) => assert!(m.contains("interleave")),
        o => panic!("{:?}", o),
    }
    assert_eq!(read_all(&v, &t["/plain.txt"]), fixed(100, 9));
}

#[test]
fn file_above_4gib() {
    let e = 0x7fff_f800u32; // just under 2 GiB, multiple of 2048
    let l1 = 0x100u32;
    let l2 = l1 + e / 2048;
    let l3 = l2 + e / 2048;
    let recs = vec![
        R { flags: 0x80, ..R::file("HUGE.BIN;1", l1, e) },
        R { flags: 0x80, ..R::file("HUGE.BIN;1", l2, e) },
        R::file("HUGE.BIN;1", l3, e),
    ];
    let root = dir_data(20, 2048, 20, 2048, &[], &recs);
    let total = (l3 as u64) * S + e as u64;
    let img = image(pvd(&R::dir("", 20, 2048), (total / S) as u32, 2048, "HUGE"), &[(20 * S, root)]);
    let v = Volume::open(VirtDev { head: img, len: total }, 0, total).unwrap();
    let t = tree(&v);
    let h = &t["/huge.bin"];
    assert_eq!(h.size, 3 * e as u64);
    assert!(h.size > 4 << 30);
    let base = l1 as u64 * S;
    for off in [0u64, 1, e as u64 - 1, e as u64, 2 * e as u64 - 3, (4u64 << 30) - 5, 4 << 30, (4 << 30) + 12345, 3 * e as u64 - 100] {
        let mut buf = [0u8; 100];
        let n = v.read(h, off, &mut buf).unwrap();
        assert_eq!(n as u64, (h.size - off).min(100));
        // the file is the three extents back to back; extent k starts at lba l1 + k*e/2048
        for (i, b) in buf[..n].iter().enumerate() {
            let fo = off + i as u64;
            let k = fo / e as u64;
            let dev = base + k * e as u64 + (fo % e as u64);
            assert_eq!(*b, pattern(dev), "offset {fo}");
        }
    }
    // a device that is too short for the data fails with Io, not a panic
    let short = (l2 as u64) * S + 4096;
    let v = Volume::open(VirtDev { head: image(pvd(&R::dir("", 20, 2048), 1000, 2048, "HUGE"), &[(20 * S, dir_data(20, 2048, 20, 2048, &[], &recs))]), len: short }, 0, short).unwrap();
    let t = tree(&v);
    assert_eq!(v.read(&t["/huge.bin"], e as u64 + 5000, &mut [0u8; 10]), Err(Error::Io));
}

#[test]
fn loops_depth_and_relocation() {
    // root(20) -> a(21) -> [back -> root, self -> a, b(22)]; b -> [c(23) ...] chain of 600 dirs
    let n = 600u32;
    let mut blobs = vec![];
    blobs.push((20 * S, dir_data(20, 2048, 20, 2048, &[], &[R::dir("A", 21, 2048), R::file("F.TXT;1", 5000, 3)])));
    blobs.push((21 * S, dir_data(21, 2048, 20, 2048, &[], &[R::dir("BACK", 20, 2048), R::dir("SELF", 21, 2048), R::dir("D0", 100, 2048)])));
    for i in 0..n {
        let me = 100 + i;
        let kids = if i + 1 < n { vec![R::dir(&format!("D{}", i + 1), me + 1, 2048)] } else { vec![] };
        blobs.push((me as u64 * S, dir_data(me, 2048, me - 1, 2048, &[], &kids)));
    }
    blobs.push((5000 * S, vec![1, 2, 3]));
    let img = image(pvd(&R::dir("", 20, 2048), 6000, 2048, "LOOP"), &blobs);
    let len = img.len() as u64;
    let v = Volume::open(MemDev(img), 0, len).unwrap();
    let mut count = 0;
    let st = v.walk(0, &WalkLimits { max_entries: 10_000, max_depth: 100, max_dir_bytes: len }, &mut |_, _, _| {
        count += 1;
        Ok(count)
    })
    .unwrap();
    assert_eq!(st.loops, 2, "{st:?}");
    assert!(st.too_deep >= 1, "{st:?}");
    assert!(st.entries < 120 + 3, "{st:?}");
    // entry limit
    let r = v.walk(0, &WalkLimits { max_entries: 10, max_depth: 1000, max_dir_bytes: len }, &mut |_, _, _| Ok(0));
    assert!(matches!(r, Err(Error::TooBig(_))));
    // directory byte budget
    let r = v.walk(0, &WalkLimits { max_entries: 10000, max_depth: 1000, max_dir_bytes: 3 * 2048 }, &mut |_, _, _| Ok(0));
    assert!(matches!(r, Err(Error::TooBig(_))));
    // without limits that bite, everything below depth 600 is seen
    let st = v.walk(0, &WalkLimits { max_entries: 10_000, max_depth: 1000, max_dir_bytes: len }, &mut |_, _, _| Ok(0)).unwrap();
    assert_eq!(st.entries, 2 + 600); // A, F.TXT, D0..D599 (BACK and SELF are loops)
    assert_eq!(st.loops, 2);
}

#[test]
fn rock_ridge_relocation_continuation_and_symlinks() {
    // root(20): SP; "deepdir" is a CL placeholder for the relocated directory at 22; ".rr_moved"(21) holds it with RE.
    let root_su = [sp(), px(0o40755, 3, 0, 0)].concat();
    let mut ce_area = nm("a-name-that-continues-in-the-CE-area", 0);
    ce_area.resize(300, 0);
    let recs = vec![
        R::dir("RR_MOVED", 21, 2048).su([nm(".rr_moved", 0), px(0o40700, 2, 0, 0)].concat()),
        R::file("DEEPDIR", 0, 0).su([nm("deepdir", 0), cl(22), px(0o40755, 2, 0, 0)].concat()),
        R::file("LINK;1", 0, 0).su([nm("lnk", 0), px(0o120777, 1, 5, 6), sl(1, &[(8, ""), (0, "usr"), (1, "lo"), (0, "cal"), (4, ""), (2, ""), (0, "bin")]), sl(0, &[(0, "last")])].concat()),
        R::file("F.TXT;1", 5000, 3).su([ce(25, 0, ce_area.len() as u32)].concat()),
        R::file("DEV;1", 0, 0).su([nm("tty0", 0), px(0o20620, 1, 0, 0), { let mut p = vec![b'P', b'N', 20, 1]; p.extend(both32(4)); p.extend(both32(0)); p }].concat()),
    ];
    let mut blobs = vec![(20 * S, dir_data(20, 2048, 20, 2048, &root_su, &recs))];
    blobs.push((21 * S, dir_data(21, 2048, 20, 2048, &[], &[R::dir("DEEPDIR", 22, 2048).su([nm("deepdir", 0), re()].concat())])));
    blobs.push((22 * S, dir_data(22, 2048, 21, 2048, &[], &[R::file("INNER.TXT;1", 5000, 3).su(nm("inner.txt", 0))])));
    blobs.push((25 * S, ce_area));
    blobs.push((5000 * S, b"abc".to_vec()));
    let img = image(pvd(&R::dir("", 20, 2048), 6000, 2048, "RRSYN"), &blobs);
    let len = img.len() as u64;
    let v = Volume::open(MemDev(img), 0, len).unwrap();
    assert_eq!(v.flavor(), Flavor::RockRidge);
    assert_eq!(v.root().mode, 0o755);
    let t = tree(&v);
    let keys: Vec<_> = t.keys().cloned().collect();
    assert_eq!(keys, ["/.rr_moved", "/a-name-that-continues-in-the-CE-area", "/deepdir", "/deepdir/inner.txt", "/lnk", "/tty0"], "{keys:?}");
    assert_eq!(t["/lnk"].kind, Kind::Symlink);
    assert_eq!(t["/lnk"].target.as_deref(), Some("/usr/local/.././bin/last"));
    assert_eq!(t["/lnk"].size, 24);
    assert_eq!((t["/lnk"].uid, t["/lnk"].gid), (5, 6));
    assert_eq!(t["/deepdir"].kind, Kind::Dir);
    assert_eq!(read_all(&v, &t["/deepdir/inner.txt"]), b"abc");
    assert_eq!(t["/tty0"].kind, Kind::CharDev);
    assert_eq!(t["/tty0"].rdev, 4 << 32);
    assert_eq!(t["/.rr_moved"].mode, 0o700);
    assert_eq!(t["/lnk"].mtime, 961072245); // 2000-06-15 12:30:45
}

fn small_tree(bs: u16) -> Vec<u8> {
    let per = 2048 / bs as u32; // blocks per 2048 bytes
    let lba = |sector: u32| sector * per;
    let root = dir_data(lba(20), 2048, lba(20), 2048, &[], &[R::dir("SUB", lba(21), 2048), R::file("A.TXT;1", lba(30), 11)]);
    let sub = dir_data(lba(21), 2048, lba(20), 2048, &[], &[R::file("B.TXT;1", lba(31), 5)]);
    image(
        pvd(&R::dir("", lba(20), 2048), lba(40), bs, "BS"),
        &[(20 * S, root), (21 * S, sub), (30 * S, b"hello world".to_vec()), (31 * S, b"bbbbb".to_vec())],
    )
}

#[test]
fn logical_block_sizes() {
    for bs in [512u16, 1024, 2048] {
        let img = small_tree(bs);
        let len = img.len() as u64;
        let v = Volume::open(MemDev(img), 0, len).unwrap();
        assert_eq!(v.block_size(), bs as u64);
        let t = tree(&v);
        assert_eq!(read_all(&v, &t["/a.txt"]), b"hello world", "bs {bs}");
        assert_eq!(read_all(&v, &t["/sub/b.txt"]), b"bbbbb", "bs {bs}");
    }
    for bs in [0u16, 256, 4096, 3000] {
        let mut img = small_tree(2048);
        img[0x8000 + 128..0x8000 + 132].copy_from_slice(&both16(bs));
        let len = img.len() as u64;
        assert!(matches!(Volume::open(MemDev(img), 0, len), Err(Error::Unsupported(_))), "bs {bs}");
    }
    // the two halves of a both-endian field disagree
    let mut img = small_tree(2048);
    img[0x8000 + 131] ^= 1;
    let len = img.len() as u64;
    assert!(matches!(Volume::open(MemDev(img), 0, len), Err(Error::Corrupt(_))));
}

#[test]
fn hostile_records_are_errors_not_panics() {
    // a record length that runs past the directory, a zero name length, a directory larger than the medium
    let mut img = small_tree(2048);
    let o = 20 * 2048 + 68; // third record: after "." and ".."
    for (i, patch) in [(0usize, 0xffu8), (32, 0), (0, 5)].iter().enumerate() {
        let mut m = img.clone();
        m[o + patch.0] = patch.1;
        let len = m.len() as u64;
        let v = Volume::open(MemDev(m), 0, len).unwrap();
        let mut seen = 0;
        let r = v.walk(0, &common::limits(), &mut |_, _, _| {
            seen += 1;
            Ok(0)
        });
        assert!(r.is_err() || seen <= 2, "case {i}");
    }
    // root directory claims 4 GiB
    img[0x8000 + 156 + 10..0x8000 + 156 + 18].copy_from_slice(&both32(0xffff_ffff));
    let len = img.len() as u64;
    assert!(Volume::open(MemDev(img), 0, len).is_err());
}
