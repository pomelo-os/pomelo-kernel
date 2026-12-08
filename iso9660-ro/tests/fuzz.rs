//! Mutation fuzzing: random byte damage concentrated on metadata, truncation, zeroed sectors.  No panic, no
//! hang, no single allocation above 48 MiB (a counting global allocator watches), whatever the image says.
mod common;
use common::builder::*;
use common::*;
use iso9660_ro::{Kind, Volume, WalkLimits};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct Counting;
static MAX_ALLOC: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        MAX_ALLOC.fetch_max(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        MAX_ALLOC.fetch_max(n, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static A: Counting = Counting;

fn iters() -> usize {
    std::env::var("FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(400)
}

fn xorriso_image(name: &str, extra: &[&str]) -> Vec<u8> {
    let src = work().join(format!("fz-{name}"));
    let _ = std::fs::remove_dir_all(&src);
    let mut r = Rng(5);
    for i in 0..60 {
        let p = src.join(format!("d{}/file-{:03}-with-a-name-that-is-long-{}", i % 5, i, "z".repeat(i * 3)));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, r.bytes((i * 211) % 7000)).unwrap();
    }
    std::os::unix::fs::symlink("d1/x", src.join("lnk")).unwrap();
    std::os::unix::fs::symlink("y".repeat(250), src.join("longlnk")).unwrap();
    let img = work().join(format!("fz-{name}.iso"));
    let mut a: Vec<&str> = vec!["-outdev", img.to_str().unwrap()];
    a.extend(extra);
    a.extend(["-map", src.to_str().unwrap(), "/"]);
    xorriso(&a);
    let d = std::fs::read(&img).unwrap();
    std::fs::remove_file(&img).unwrap();
    std::fs::remove_dir_all(&src).unwrap();
    d
}

fn synth_rr() -> Vec<u8> {
    let root_su = [sp(), px(0o40755, 3, 0, 0)].concat();
    let mut ce_area = nm("a-name-continued-in-the-CE-area", 0);
    ce_area.resize(300, 0);
    let recs = vec![
        R::dir("RR_MOVED", 21, 2048).su([nm(".rr_moved", 0), px(0o40700, 2, 0, 0)].concat()),
        R::file("DEEPDIR", 0, 0).su([nm("deepdir", 0), cl(22), px(0o40755, 2, 0, 0)].concat()),
        R::file("LINK;1", 0, 0).su([nm("lnk", 0), px(0o120777, 1, 5, 6), sl(1, &[(8, ""), (0, "usr"), (1, "lo"), (0, "cal"), (4, "")]), sl(0, &[(0, "last")])].concat()),
        R::file("F.TXT;1", 25, 3).su(ce(25, 0, ce_area.len() as u32)),
        R { flags: 0x80, ..R::file("M.BIN;1", 30, 3000) },
        R::file("M.BIN;1", 31, 3000),
        R { unit: 1, gap: 1, ..R::file("IL.DAT;1", 30, 100) },
    ];
    let mut blobs = vec![(20 * 2048, dir_data(20, 2048, 20, 2048, &root_su, &recs))];
    blobs.push((21 * 2048, dir_data(21, 2048, 20, 2048, &[], &[R::dir("DEEPDIR", 22, 2048).su([nm("deepdir", 0), re()].concat())])));
    blobs.push((22 * 2048, dir_data(22, 2048, 21, 2048, &[], &[R::dir("LOOP", 20, 2048), R::file("INNER.TXT;1", 25, 3).su(nm("inner.txt", 0))])));
    blobs.push((25 * 2048, ce_area));
    blobs.push((30 * 2048, vec![5; 8192]));
    image(pvd(&R::dir("", 20, 2048), 40, 2048, "FUZZ"), &blobs)
}

fn exercise(img: Vec<u8>, start: u64) {
    let t = Instant::now();
    let len = img.len() as u64 - start.min(img.len() as u64);
    let Ok(v) = Volume::open(MemDev(img), start, len) else { return };
    let mut nodes = Vec::new();
    let _ = v.walk(0, &WalkLimits { max_entries: 20_000, max_depth: 64, max_dir_bytes: len }, &mut |_, _, n| {
        if nodes.len() < 2000 {
            nodes.push(n.clone());
        }
        Ok(0)
    });
    for n in &nodes {
        if n.kind == Kind::File {
            let mut b = [0u8; 4096];
            let _ = v.read(n, 0, &mut b);
            let _ = v.read(n, n.size.saturating_sub(100), &mut b);
            let _ = v.read(n, u64::MAX - 10, &mut b);
        }
        if n.kind == Kind::Dir {
            let _ = v.read_dir(n, &mut |_, _| true);
        }
    }
    assert!(t.elapsed().as_secs() < 10, "image took too long");
}

fn mutate(base: &[u8], rng: &mut Rng, meta: usize) -> Vec<u8> {
    let mut m = base.to_vec();
    match rng.next() % 6 {
        0 => {
            for _ in 0..1 + rng.next() % 8 {
                let at = (rng.next() as usize) % meta.min(m.len());
                m[at] = rng.next() as u8;
            }
        }
        1 => {
            let at = (rng.next() as usize) % m.len();
            m.truncate(at);
        }
        2 => {
            let s = ((rng.next() as usize) % (m.len() / 2048)) * 2048;
            m[s..(s + 2048).min(base.len())].fill(0);
        }
        3 => {
            // length bytes of records to 0xff / 0
            for _ in 0..4 {
                let at = (rng.next() as usize) % meta.min(m.len());
                m[at] = if rng.next() % 2 == 0 { 0xff } else { 0 };
            }
        }
        4 => {
            // a directory record's extent or size field to something large
            let at = (rng.next() as usize) % meta.min(m.len() - 8);
            m[at..at + 4].copy_from_slice(&(rng.next() as u32 | 0x8000_0000).to_le_bytes());
        }
        _ => {
            // copy one sector over another (loops, duplicated directories)
            let n = m.len() / 2048;
            let (a, b) = ((rng.next() as usize) % n, (rng.next() as usize) % n);
            let sec: Vec<u8> = base[a * 2048..(a + 1) * 2048].to_vec();
            m[b * 2048..(b + 1) * 2048].copy_from_slice(&sec);
        }
    }
    m
}

#[test]
fn fuzz_images() {
    let bases = vec![
        ("rr+joliet", xorriso_image("rr", &["-rockridge", "on", "-joliet", "on", "-compliance", "iso_9660_level=3"])),
        ("joliet", xorriso_image("jo", &["-rockridge", "off", "-joliet", "on", "-compliance", "iso_9660_level=2"])),
        ("plain", xorriso_image("pl", &["-rockridge", "off", "-compliance", "iso_9660_level=1"])),
        ("synthetic-rr", synth_rr()),
    ];
    let n = iters();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for (name, base) in &bases {
        exercise(base.clone(), 0);
        let meta = if base.len() > 400_000 { 400_000 } else { base.len() };
        for i in 0..n {
            let m = mutate(base, &mut rng, meta);
            // also run through an offset start (a partition inside a disk)
            if i % 7 == 0 {
                let mut d = vec![0u8; 1024];
                d.extend(&m);
                exercise(d, 1024);
            } else {
                exercise(m, 0);
            }
        }
        eprintln!("fuzz {name}: {n} mutated images ok");
    }
    let max = MAX_ALLOC.load(Ordering::Relaxed);
    assert!(max <= 48 << 20, "largest single allocation {max}");
    eprintln!("largest single allocation: {} KiB", max / 1024);
}
