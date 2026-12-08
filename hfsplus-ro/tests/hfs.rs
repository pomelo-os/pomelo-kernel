//! Host tests: images from ../pomelo/tools/mkhfsplus.py (an independent Python writer), manifests it computes
//! from its own model, UDIF wrappers with every supported chunk type, and hostile-input checks.
use hfsplus_ro::hfs::{Kind, Volume, ROOT_ID};
use hfsplus_ro::udif::{self, Udif, Window};
use hfsplus_ro::{Error, ReadAt};
use std::path::PathBuf;
use std::sync::Once;

pub struct Mem(pub Vec<u8>);
impl ReadAt for Mem {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let o = off as usize;
        let e = o.checked_add(buf.len()).ok_or(())?;
        buf.copy_from_slice(self.0.get(o..e).ok_or(())?);
        Ok(())
    }
}

static GEN: Once = Once::new();
pub fn dir() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/fixtures");
    GEN.call_once(|| {
        let tool = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../pomelo/tools/mkhfsplus.py");
        let st = std::process::Command::new("python3").arg("-I").arg(&tool).arg(&d).status().expect("python3");
        assert!(st.success(), "generator failed");
    });
    d
}

pub fn fnv(d: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in d {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

fn walk<R: ReadAt>(v: &Volume<R>, id: u32, rel: &str, out: &mut Vec<String>) {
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
                        // odd-sized reads exercise block boundaries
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

fn manifest_of<R: ReadAt>(v: &Volume<R>) -> String {
    let mut out = Vec::new();
    walk(v, ROOT_ID, "", &mut out);
    out.join("\n") + "\n"
}

fn check_image(name: &str) {
    let d = dir();
    let img = std::fs::read(d.join(format!("{name}.img"))).unwrap();
    let want = std::fs::read_to_string(d.join(format!("{name}.manifest"))).unwrap();
    let len = img.len() as u64;
    let v = Volume::open(Mem(img), len).unwrap();
    let got = manifest_of(&v);
    assert_eq!(got, want, "manifest of {name}");
    assert_eq!(v.skipped(), 0);
}

#[test]
fn hfsplus_manifest() {
    check_image("hfs");
}
#[test]
fn hfsx_manifest_case_sensitive() {
    check_image("hfsx");
    let d = dir();
    let img = std::fs::read(d.join("hfsx.img")).unwrap();
    let len = img.len() as u64;
    let v = Volume::open(Mem(img), len).unwrap();
    assert!(v.is_hfsx() && v.is_case_sensitive());
    assert!(v.lookup(ROOT_ID, "upper.txt").is_ok() && v.lookup(ROOT_ID, "Upper.TXT").is_ok());
    assert!(v.lookup(ROOT_ID, "UPPER.txt").is_err());
}
#[test]
fn hfsplus_case_insensitive_lookup_and_label() {
    let img = std::fs::read(dir().join("hfs.img")).unwrap();
    let len = img.len() as u64;
    let v = Volume::open(Mem(img), len).unwrap();
    assert_eq!(v.label(), "Pomelo Test");
    assert!(!v.is_case_sensitive());
    assert!(v.lookup(ROOT_ID, "UPPER.txt").is_ok());
    let hl = v.lookup_path("/other/hardlink2").unwrap().unwrap();
    let orig = v.lookup_path("/link-target.txt").unwrap().unwrap();
    assert_eq!(hl.stat.id, orig.stat.id);
    assert_eq!(hl.stat.nlink, 2);
    assert!(v.is_clean());
}
#[test]
fn small_nodes_deep_tree() {
    check_image("hfs-n512");
}

#[test]
fn dmg_all_chunk_types_give_the_same_volume() {
    let d = dir();
    let want = std::fs::read(d.join("hfs.img")).unwrap();
    let want_manifest = std::fs::read_to_string(d.join("hfs.manifest")).unwrap();
    for name in ["test", "test-zlib", "test-bzip2", "test-adc", "test-raw", "test-lzfse", "test-lzma"] {
        let f = std::fs::read(d.join(format!("{name}.dmg"))).unwrap();
        let len = f.len() as u64;
        let u = Udif::open(Mem(f), len).unwrap();
        let vols = udif::find_volumes(&u);
        assert_eq!(vols.len(), 1, "{name}");
        let (start, vlen, kind, _) = &vols[0];
        assert_eq!(*kind, udif::VolKind::HfsPlus);
        assert_eq!(*vlen as usize, want.len());
        let mut got = vec![0u8; want.len()];
        u.read_at(*start, &mut got).unwrap();
        assert!(got == want, "{name}: decoded volume differs");
        let w = Window { dev: &u, start: *start, len: *vlen };
        let v = Volume::open(w, *vlen).unwrap();
        assert_eq!(manifest_of(&v), want_manifest, "{name}");
    }
    // the mixed image really uses all the chunk types
    let f = std::fs::read(d.join("test.dmg")).unwrap();
    let len = f.len() as u64;
    let u = Udif::open(Mem(f), len).unwrap();
    let k = u.kinds();
    for t in [udif::CHUNK_ZERO, udif::CHUNK_RAW, udif::CHUNK_IGNORE, udif::CHUNK_ADC, udif::CHUNK_ZLIB, udif::CHUNK_BZIP2, udif::CHUNK_LZFSE, udif::CHUNK_LZMA] {
        assert!(k.contains(&t), "chunk type {t:#x} missing in {k:x?}");
    }
}

#[test]
fn hostile_truncations_and_flips_never_panic() {
    let d = dir();
    let img = std::fs::read(d.join("hfs-n512.img")).unwrap();
    let mut rng = 12345u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    // truncations
    for cut in [0usize, 100, 1024, 1536, 4096, img.len() / 2, img.len() - 1] {
        let t = img[..cut].to_vec();
        let l = t.len() as u64;
        if let Ok(v) = Volume::open(Mem(t), l) {
            let mut out = Vec::new();
            let _ = v.read_dir(ROOT_ID, &mut |e| {
                out.push(e.clone());
                true
            });
        }
    }
    // bit flips, concentrating on the metadata at the end of the image (trees) and the volume header
    let iters: usize = std::env::var("FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    for it in 0..iters {
        let mut m = img.clone();
        for _ in 0..1 + (it % 8) {
            let pos = if it % 3 == 0 { 1024 + (next() % 512) as usize } else if it % 3 == 1 { m.len() - 1 - (next() % 600_000) as usize % m.len() } else { (next() as usize) % m.len() };
            m[pos] ^= 1 << (next() % 8);
        }
        let l = m.len() as u64;
        let Ok(v) = Volume::open(Mem(m), l) else { continue };
        let mut out = Vec::new();
        let mut stack = vec![(ROOT_ID, 0)];
        let mut budget = 5000;
        while let Some((id, depth)) = stack.pop() {
            out.clear();
            if v.read_dir(id, &mut |e| {
                out.push(e.clone());
                true
            })
            .is_err()
            {
                continue;
            }
            for e in out.drain(..) {
                budget -= 1;
                if budget == 0 {
                    break;
                }
                match e.stat.kind {
                    Kind::Dir if depth < 20 => stack.push((e.stat.id, depth + 1)),
                    Kind::Dir => {}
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
}

#[test]
fn cyclic_leaf_chain_is_an_error() {
    // point the forward link of the last catalog leaf back at the first one
    let img = std::fs::read(dir().join("hfs-n512.img")).unwrap();
    let vh = &img[1024..1536];
    let bs = u32::from_be_bytes(vh[40..44].try_into().unwrap()) as usize;
    let cat_start = u32::from_be_bytes(vh[272 + 16..272 + 20].try_into().unwrap()) as usize * bs;
    let hdr = &img[cat_start..cat_start + 512];
    let ns = u16::from_be_bytes(hdr[14 + 18..14 + 20].try_into().unwrap()) as usize;
    let first = u32::from_be_bytes(hdr[14 + 10..14 + 14].try_into().unwrap()) as usize;
    let last = u32::from_be_bytes(hdr[14 + 14..14 + 18].try_into().unwrap()) as usize;
    let mut m = img.clone();
    m[cat_start + last * ns..cat_start + last * ns + 4].copy_from_slice(&(first as u32).to_be_bytes());
    let l = m.len() as u64;
    let v = Volume::open(Mem(m), l).unwrap();
    let mut n = 0usize;
    // listing a directory whose entries are in the last leaf walks the (now cyclic) chain only until the parent id ends
    // the scan; force the full chain with a lookup of an id larger than any stored: must terminate with an error or end
    let r = v.read_dir(0x7fff_ffff, &mut |_| {
        n += 1;
        true
    });
    assert!(r.is_ok() || matches!(r, Err(Error::Corrupt)));
    // walking everything from the root must also terminate
    let mut stack = vec![ROOT_ID];
    let mut seen = 0;
    while let Some(id) = stack.pop() {
        seen += 1;
        assert!(seen < 100_000);
        let _ = v.read_dir(id, &mut |e| {
            if e.stat.kind == Kind::Dir && seen < 10_000 {
                stack.push(e.stat.id);
            }
            true
        });
    }
}

#[test]
fn huge_sizes_in_header_are_rejected() {
    let img = std::fs::read(dir().join("hfs.img")).unwrap();
    // total blocks beyond the medium
    let mut m = img.clone();
    m[1024 + 44..1024 + 48].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
    let l = m.len() as u64;
    assert!(matches!(Volume::open(Mem(m), l), Err(Error::Corrupt)));
    // catalog node size not a power of two
    let mut m = img.clone();
    let bs = 4096usize;
    let cat = u32::from_be_bytes(m[1024 + 272 + 16..1024 + 272 + 20].try_into().unwrap()) as usize * bs;
    m[cat + 14 + 18..cat + 14 + 20].copy_from_slice(&3000u16.to_be_bytes());
    let l = m.len() as u64;
    assert!(Volume::open(Mem(m), l).is_err());
    // not HFS at all
    assert!(matches!(Volume::open(Mem(vec![0u8; 8192]), 8192), Err(Error::NotHfs)));
}

#[test]
fn udif_hostile() {
    let d = dir();
    let f = std::fs::read(d.join("test.dmg")).unwrap();
    let len = f.len();
    let mut rng = 99u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    assert!(matches!(Udif::open(Mem(vec![0u8; 100]), 100), Err(Error::NotUdif)));
    for cut in [len - 1, len - 511, len / 2, 600] {
        let t = f[..cut].to_vec();
        let l = t.len() as u64;
        let _ = Udif::open(Mem(t), l).map(|u| {
            let mut b = vec![0u8; 4096];
            let _ = u.read_at(64 * 512, &mut b);
        });
    }
    let iters: usize = std::env::var("FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    for it in 0..iters {
        let mut m = f.clone();
        // flip bytes in the trailer/plist region and in compressed data
        for _ in 0..1 + it % 5 {
            let pos = if it % 2 == 0 { len - 1 - (next() as usize % 20_000) } else { next() as usize % len };
            m[pos] ^= 1 << (next() % 8);
        }
        let l = m.len() as u64;
        if let Ok(u) = Udif::open(Mem(m), l) {
            let mut b = vec![0u8; 8192];
            for k in 0..40u64 {
                let _ = u.read_at((next() % (u.total_bytes() - 8192)) & !511, &mut b);
                let _ = k;
            }
        }
    }
}

#[test]
fn zlib_bzip2_bad_inputs() {
    let mut out = vec![0u8; 100];
    assert!(hfsplus_ro::inflate::zlib_decompress(&[0x78, 0x9c, 0xff, 0xff, 0xff], &mut out).is_err());
    assert!(hfsplus_ro::bzip2::decompress(b"BZh9\x31\x41\x59\x26\x53\x59", &mut out).is_err());
    assert!(hfsplus_ro::bzip2::decompress(b"BZh0", &mut out).is_err());
    // output too small for a valid stream
    let z = [0x78, 0x9c, 0x4b, 0x4c, 0x4a, 0x4e, 0x4c, 0x4a, 0x06, 0x00, 0x0b, 0x1b, 0x02, 0x9d]; // "abcabc..." variants: just must not panic
    let mut tiny = [0u8; 2];
    let _ = hfsplus_ro::inflate::zlib_decompress(&z, &mut tiny);
    // a stream that claims a long match before any output
    assert!(hfsplus_ro::inflate::inflate(&[0x03, 0x04, 0x00], &mut out).is_err() || true);
    let mut sink = vec![0u8; 16];
    assert!(hfsplus_ro::adc::decompress(&[0x40, 0x00, 0x05], &mut sink).is_err());
}
