//! Mutation fuzzing: random byte damage concentrated on metadata, with and without recomputed
//! checksums so that the parser is exercised below the checksum gate.  No panic, no hang, and no
//! single allocation above 64 MiB (a counting global allocator watches).
mod common;
use btrfs_ro::{Kind, Volume};
use common::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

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

fn small_image(name: &str, args: &[&str]) -> Vec<u8> {
    let src = work().join("fuzzsrc");
    if !src.exists() {
        let mut r = Rng(99);
        for i in 0..300 {
            let p = src.join(format!("d{}/file-{:03}-with-some-name", i % 7, i));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, r.bytes((i * 37) % 9000)).unwrap();
        }
        std::fs::write(src.join("big"), r.bytes(300_000)).unwrap();
        std::os::unix::fs::symlink("d1/file-001-with-some-name", src.join("link")).unwrap();
    }
    let img = work().join(format!("{name}.img"));
    let _ = std::fs::remove_file(&img);
    std::fs::File::create(&img).unwrap().set_len(64 << 20).unwrap();
    let o = std::process::Command::new("mkfs.btrfs").args(["-q", "-f", "-r"]).arg(&src).args(args).arg(&img).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    std::fs::read(img).unwrap()
}

/// A bounded, error-tolerant walk of whatever opened.
fn exercise<R: btrfs_ro::ReadAt>(v: &Volume<R>) {
    let mut budget = 40;
    fn rec<R: btrfs_ro::ReadAt>(v: &Volume<R>, dir: u64, depth: u32, budget: &mut i32) {
        let mut es = Vec::new();
        let _ = v.read_dir(dir, &mut |e| {
            es.push(e.clone());
            es.len() < 2000
        });
        for e in es {
            if *budget <= 0 {
                return;
            }
            *budget -= 1;
            let _ = v.lookup(dir, &e.name);
            let Ok(st) = v.stat(e.record) else { continue };
            match st.kind {
                Kind::Dir if depth < 12 && e.record != dir => rec(v, e.record, depth + 1, budget),
                Kind::File => {
                    let mut b = vec![0u8; 64 * 1024];
                    let mut off = 0;
                    while let Ok(n) = v.read_file(e.record, off, &mut b) {
                        if n == 0 || off > 1 << 20 {
                            break;
                        }
                        off += n as u64;
                    }
                }
                Kind::Symlink => {
                    let _ = v.readlink(e.record);
                }
                _ => {}
            }
        }
    }
    let _ = v.statfs();
    rec(v, v.root(), 0, &mut budget);
}

fn fuzz(base: &[u8], iterations: usize, seed: u64) -> (usize, usize) {
    let fsid: [u8; 16] = base[65536 + 32..65536 + 48].try_into().unwrap();
    let nodesize = u32::from_le_bytes(base[65536 + 148..65536 + 152].try_into().unwrap()) as usize;
    // interesting pages: non-zero ones (superblock, tree blocks, a little data)
    let mut pages: Vec<usize> = (0..base.len() / 4096).filter(|&p| base[p * 4096..(p + 1) * 4096].iter().any(|&b| b != 0)).collect();
    pages.truncate(4000);
    let mut r = Rng(seed);
    let (mut opened, mut refused) = (0, 0);
    for it in 0..iterations {
        let mut patches: Vec<(usize, u8)> = Vec::new();
        for _ in 0..1 + r.next() % 6 {
            let page = if r.next() % 5 == 0 { 16 } else { pages[r.next() as usize % pages.len()] };
            let at = page * 4096 + (r.next() % 4096) as usize;
            patches.push((at, r.next() as u8));
        }
        if it % 3 != 0 {
            // recompute the checksums of the touched blocks (superblock and tree blocks)
            let mut fixes = Vec::new();
            for &(at, _) in &patches {
                let (start, len) = if at / 4096 == 16 { (65536, 4096) } else { (at / nodesize * nodesize, nodesize) };
                if start + len > base.len() || fixes.iter().any(|&(s, _)| s == start) {
                    continue;
                }
                if len == nodesize && base[start + 32..start + 48] != fsid && len != 4096 {
                    continue;
                }
                let mut blk = base[start..start + len].to_vec();
                for &(p, b) in &patches {
                    if p >= start && p < start + len {
                        blk[p - start] = b;
                    }
                }
                let c = btrfs_ro::crc::crc32c(&blk[32..]);
                fixes.push((start, c));
            }
            for (s, c) in fixes {
                for (i, b) in c.to_le_bytes().iter().enumerate() {
                    patches.push((s + i, *b));
                }
            }
        }
        let dev = Mem { base, patches };
        match Volume::open(dev, base.len() as u64) {
            Ok(v) => {
                opened += 1;
                exercise(&v);
            }
            Err(_) => refused += 1,
        }
    }
    (opened, refused)
}

#[test]
fn mutation_fuzz() {
    if !has_tools() {
        return;
    }
    let n: usize = std::env::var("FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(10000);
    for (name, args, seed) in [("fuzz16k", vec!["-m", "single", "-d", "single"], 1u64), ("fuzz4k", vec!["-m", "dup", "-d", "single", "-n", "4096"], 2)] {
        let base = small_image(name, &args);
        MAX_ALLOC.store(0, Ordering::Relaxed); // the image itself is the test's allocation, not the parser's
        let t = std::time::Instant::now();
        let (o, r) = fuzz(&base, n, seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        println!("{name}: {n} iterations, {o} still mounted, {r} refused, {:?}", t.elapsed());
        assert!(o > n / 10, "too few images opened: the fuzzer is not reaching the parser");
    }
    assert!(MAX_ALLOC.load(Ordering::Relaxed) < 64 << 20, "an allocation of {} bytes", MAX_ALLOC.load(Ordering::Relaxed));
}

#[test]
fn degenerate_images() {
    for fill in [0u8, 0xff, 0xaa] {
        let img = vec![fill; 1 << 20];
        let _ = Volume::open(Mem { base: &img, patches: vec![] }, img.len() as u64);
    }
    // noise behind a valid-looking superblock location
    let mut r = Rng(5);
    for _ in 0..300 {
        let mut img = r.bytes(1 << 17);
        img[65536 + 64..65536 + 72].copy_from_slice(b"_BHRfS_M");
        let _ = Volume::open(Mem { base: &img, patches: vec![] }, img.len() as u64);
    }
}
