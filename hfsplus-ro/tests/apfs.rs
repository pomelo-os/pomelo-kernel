//! APFS: containers from ../pomelo/tools/mkapfs.py (independent Python writer, no host tool can verify them).
use hfsplus_ro::apfs::{fletcher64, Container, Kind, Volume};
use hfsplus_ro::udif::{self, Udif, Window};
use hfsplus_ro::{Error, ReadAt};
use std::path::PathBuf;
use std::sync::Once;

struct Mem(Vec<u8>);
impl ReadAt for Mem {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let o = off as usize;
        let e = o.checked_add(buf.len()).ok_or(())?;
        buf.copy_from_slice(self.0.get(o..e).ok_or(())?);
        Ok(())
    }
}

fn dir() -> PathBuf {
    static GEN: Once = Once::new();
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/fixtures-apfs");
    GEN.call_once(|| {
        let tool = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../pomelo/tools/mkapfs.py");
        let st = std::process::Command::new("python3").arg("-I").arg(&tool).arg(&d).status().expect("python3");
        assert!(st.success(), "generator failed");
    });
    d
}

fn fnv(d: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in d {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

fn walk<R: ReadAt>(v: &Volume<R>, id: u64, rel: &str, out: &mut Vec<String>) {
    let mut ents = Vec::new();
    v.read_dir(id, &mut |e| {
        ents.push(e.clone());
        true
    })
    .unwrap();
    ents.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for e in ents {
        let r = format!("{}/{}", rel, e.name);
        match e.stat.kind {
            Kind::Dir => {
                out.push(format!("MANIFEST D {}", r));
                walk(v, e.stat.id, &r, out);
            }
            Kind::Symlink => out.push(format!("MANIFEST L {} -> {}", r, v.readlink(&e.stat).unwrap())),
            _ => match v.open_file(&e.stat) {
                Err(err) => out.push(format!("WALKERR read {} {}", r, err.errno())),
                Ok(f) => {
                    let mut data = vec![0u8; f.size() as usize];
                    let mut got = 0;
                    let mut res = Ok(());
                    while got < data.len() {
                        let end = (got + 70001).min(data.len());
                        match v.read_file(&f, got as u64, &mut data[got..end]) {
                            Ok(0) => break,
                            Ok(n) => got += n,
                            Err(e) => {
                                res = Err(e);
                                break;
                            }
                        }
                    }
                    match res {
                        Ok(()) => out.push(format!("MANIFEST F {} {:016x} {}", data.len(), fnv(&data), r)),
                        Err(e) => out.push(format!("WALKERR read {} {}", r, e.errno())),
                    }
                }
            },
        }
    }
}

fn manifest<R: ReadAt>(v: &Volume<R>) -> String {
    let mut out = Vec::new();
    walk(v, 2, "", &mut out);
    out.join("\n") + "\n"
}

fn open(name: &str) -> Container<Mem> {
    let img = std::fs::read(dir().join(name)).unwrap();
    let l = img.len() as u64;
    Container::open(Mem(img), l).unwrap()
}

#[test]
fn fletcher_matches_a_naive_implementation_of_the_reference_algorithm() {
    let mut x = 99u32;
    let mut b = vec![0u8; 4096];
    for v in b.iter_mut() {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        *v = (x >> 24) as u8;
    }
    let m = 0xffff_ffffu64;
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in b[8..].chunks_exact(4) {
        s1 = (s1 + u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64) % m;
        s2 = (s2 + s1) % m;
    }
    let c1 = m - (s1 + s2) % m;
    let c2 = m - (s1 + c1) % m;
    assert_eq!(fletcher64(&b), (c2 << 32) | c1);
    // worst case values (all 0xff) must not overflow
    let _ = fletcher64(&vec![0xffu8; 65536]);
}

#[test]
fn three_volumes_default_role_and_manifests() {
    let c = open("apfs.img");
    let vols = c.volumes();
    assert_eq!(vols.len(), 3);
    assert_eq!((vols[0].name.as_str(), vols[0].role), ("System", 1));
    assert_eq!((vols[1].name.as_str(), vols[1].role), ("Data", 0x40));
    assert_eq!(vols[2].role, 4);
    assert!(vols.iter().all(|v| !v.encrypted && !v.sealed));
    assert_eq!(c.default_volume(), Some(1));
    assert_eq!(c.transaction_id(), 5, "the newest valid checkpoint (xid 5), not block 0 (xid 4) nor the damaged xid 6");
    for i in 0..3 {
        let want = std::fs::read_to_string(dir().join(format!("apfs-v{i}.manifest"))).unwrap();
        let v = open("apfs.img").open_volume(i).unwrap();
        assert_eq!(manifest(&v), want, "volume {i}");
    }
    let v = open("apfs.img").open_volume(1).unwrap();
    assert_eq!(v.name(), "Data");
    assert!(v.lookup(2, "STALE.txt").is_err(), "stale checkpoint content must not appear");
    let hl = v.lookup(2, "other").unwrap();
    let h2 = v.lookup(hl.stat.id, "hardlink2").unwrap();
    let orig = v.lookup(2, "link-target.txt").unwrap();
    assert_eq!(h2.stat.id, orig.stat.id);
    assert_eq!(orig.stat.nlink, 2);
}

#[test]
fn deep_tree_and_dmg() {
    let img = std::fs::read(dir().join("apfs-1.img")).unwrap();
    let want = std::fs::read_to_string(dir().join("apfs-1.manifest")).unwrap();
    let l = img.len() as u64;
    let v = Container::open(Mem(img.clone()), l).unwrap().open_volume(0).unwrap();
    assert_eq!(manifest(&v), want);
    let f = std::fs::read(dir().join("apfs.dmg")).unwrap();
    let fl = f.len() as u64;
    let u = Udif::open(Mem(f), fl).unwrap();
    let vols = udif::find_volumes(&u);
    assert_eq!(vols.len(), 1);
    assert_eq!(vols[0].2, udif::VolKind::Apfs);
    let w = Window { dev: &u, start: vols[0].0, len: vols[0].1 };
    let v = Container::open(w, vols[0].1).unwrap().open_volume(0).unwrap();
    assert_eq!(manifest(&v), want);
}

#[test]
fn refusals_are_honest() {
    let get = |n: &str| {
        let img = std::fs::read(dir().join(n)).unwrap();
        let l = img.len() as u64;
        Container::open(Mem(img), l)
    };
    assert!(matches!(get("apfs-fusion.img"), Err(Error::Unsupported(m)) if m.contains("fusion")));
    assert!(matches!(get("apfs-unkcont.img"), Err(Error::Unsupported(m)) if m.contains("unknown incompatible")));
    assert!(matches!(get("apfs-enc.img").unwrap().open_volume(0), Err(Error::Encrypted)));
    assert!(matches!(get("apfs-sealed.img").unwrap().open_volume(0), Err(Error::Unsupported(m)) if m.contains("sealed")));
    assert!(matches!(get("apfs-unkfeat.img").unwrap().open_volume(0), Err(Error::Unsupported(m)) if m.contains("unknown incompatible")));
    // volumes() reports the encryption state without opening anything
    assert!(get("apfs-enc.img").unwrap().volumes()[0].encrypted);
    assert!(matches!(Container::open(Mem(vec![0u8; 8192]), 8192), Err(Error::NotApfs)));
}

fn reseal(b: &mut [u8]) {
    let c = fletcher64(b);
    b[0..8].copy_from_slice(&c.to_le_bytes());
}

fn exercise(img: Vec<u8>) {
    let l = img.len() as u64;
    let Ok(c) = Container::open(Mem(img), l) else { return };
    let n = c.volumes().len();
    let Ok(v) = c.open_volume(if n > 1 { 1 } else { 0 }) else { return };
    let mut stack = vec![(2u64, 0)];
    let mut budget = 3000;
    while let Some((id, depth)) = stack.pop() {
        let mut ents = Vec::new();
        if v.read_dir(id, &mut |e| {
            ents.push(e.clone());
            true
        })
        .is_err()
        {
            continue;
        }
        for e in ents {
            budget -= 1;
            if budget == 0 {
                return;
            }
            match e.stat.kind {
                Kind::Dir if depth < 20 => stack.push((e.stat.id, depth + 1)),
                Kind::Dir => {}
                Kind::Symlink => {
                    let _ = v.readlink(&e.stat);
                }
                _ => {
                    if let Ok(f) = v.open_file(&e.stat) {
                        let mut b = [0u8; 4096];
                        let _ = v.read_file(&f, 0, &mut b);
                        let _ = v.read_file(&f, f.size().saturating_sub(100), &mut b);
                    }
                }
            }
        }
    }
}

#[test]
fn hostile_resealed_corruption_never_panics() {
    let img = std::fs::read(dir().join("apfs.img")).unwrap();
    let nblocks = img.len() / 4096;
    let mut rng = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let iters: usize = std::env::var("FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(400);
    let start = std::time::Instant::now();
    for it in 0..iters {
        let mut m = img.clone();
        for _ in 0..1 + it % 4 {
            // metadata lives in the blocks written first (after the 9 header blocks) and, per volume, interleaved with data
            let blk = if it % 2 == 0 { (next() as usize) % nblocks.min(400) } else { (next() as usize) % nblocks };
            let off = blk * 4096;
            for _ in 0..1 + (next() % 3) {
                let p = off + (next() as usize % 4096);
                m[p] ^= 1 << (next() % 8);
            }
            reseal(&mut m[off..off + 4096]); // keep the checksum valid so the parser must cope with the damage itself
        }
        exercise(m);
    }
    assert!(start.elapsed().as_secs() < 300, "fuzzing took suspiciously long");
    // truncations
    for cut in [0usize, 100, 4096, 8192, img.len() / 2, img.len() - 4096] {
        exercise(img[..cut].to_vec());
    }
}

#[test]
fn cyclic_trees_are_errors() {
    // every interior node of every tree points its children at itself
    let mut img = std::fs::read(dir().join("apfs-1.img")).unwrap();
    let mut changed = 0;
    for blk in 0..img.len() / 4096 {
        let b = &mut img[blk * 4096..(blk + 1) * 4096];
        let ty = u32::from_le_bytes(b[24..28].try_into().unwrap()) & 0xffff;
        let (flags, level) = (u16::from_le_bytes(b[32..34].try_into().unwrap()), u16::from_le_bytes(b[34..36].try_into().unwrap()));
        if !(ty == 2 || ty == 3) || flags & 2 != 0 || level == 0 || u32::from_le_bytes(b[28..32].try_into().unwrap()) != 0xe {
            continue;
        }
        let oid = u64::from_le_bytes(b[8..16].try_into().unwrap());
        let n = u32::from_le_bytes(b[36..40].try_into().unwrap()) as usize;
        let val_end = if flags & 1 != 0 { 4096 - 40 } else { 4096 };
        for i in 0..n {
            let voff = u16::from_le_bytes(b[56 + i * 8 + 4..56 + i * 8 + 6].try_into().unwrap()) as usize;
            b[val_end - voff..val_end - voff + 8].copy_from_slice(&oid.to_le_bytes());
        }
        reseal(b);
        changed += 1;
    }
    assert!(changed >= 2, "no interior fs nodes found: {changed}");
    let l = img.len() as u64;
    let v = Container::open(Mem(img), l).unwrap().open_volume(0).unwrap();
    let r = v.read_dir(2, &mut |_| true);
    assert!(matches!(r, Err(Error::Corrupt)), "{r:?}");
}

#[test]
fn kernel_test_set_has_the_expected_volumes_and_refusals() {
    let c = open("apfs-k.img");
    let vols = c.volumes();
    assert_eq!(vols.len(), 5);
    assert_eq!(c.default_volume(), Some(1));
    assert!(vols[3].encrypted && vols[4].sealed);
    for i in 0..3 {
        let want = std::fs::read_to_string(dir().join(format!("apfs-k-v{i}.manifest"))).unwrap();
        let v = open("apfs-k.img").open_volume(i).unwrap();
        assert_eq!(manifest(&v), want, "volume {i}");
    }
    assert!(matches!(open("apfs-k.img").open_volume(3), Err(Error::Encrypted)));
    assert!(matches!(open("apfs-k.img").open_volume(4), Err(Error::Unsupported(_))));
    assert!(matches!(open("apfs-k.img").open_volume(7), Err(Error::NotFound)));
}
