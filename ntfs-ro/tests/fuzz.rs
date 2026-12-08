//! Deterministic mutation fuzzing: random byte damage concentrated on structures (boot sector,
//! FILE/INDX/RSTR records, $UpCase, LZNT1 data), then a bounded walk of whatever still mounts.
//! Requirements: no panic, no hang (wall-clock bound per iteration), reads never return more
//! than asked, bounded memory (a counting allocator would be overkill: all buffers are record/block sized).
mod common;
use common::*;
use ntfs_ro::{Kind, Volume};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn find_all(hay: &[u8], needle: &[u8], step: usize) -> Vec<usize> {
    let mut v = Vec::new();
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            v.push(i);
        }
        i += step;
    }
    v
}

/// Bounded exploration of a (possibly damaged) volume.
fn exercise(v: &Volume<Overlay<'_>>) {
    let _ = (v.label().len(), v.is_clean(), v.statfs());
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut todo = vec![(v.root(), 0u32)];
    let mut budget = 4000;
    while let Some((dir, depth)) = todo.pop() {
        if !seen.insert(dir) || depth > 24 {
            continue;
        }
        let mut list = Vec::new();
        let _ = v.read_dir(dir, &mut |e| {
            list.push(e.clone());
            list.len() < 600
        });
        for e in list {
            budget -= 1;
            if budget == 0 {
                return;
            }
            if let Ok(found) = v.lookup(dir, &e.name) {
                let _ = found.record;
            }
            let Ok(st) = v.stat_checked(e.record, e.seq) else { continue };
            match st.kind {
                Kind::Dir => todo.push((e.record, depth + 1)),
                Kind::Symlink => {
                    let _ = v.readlink(e.record);
                }
                Kind::File => {
                    let mut b = vec![0u8; 70_000];
                    let n = v.read_file(e.record, None, 0, &mut b).unwrap_or(0);
                    assert!(n <= b.len());
                    let n = v.read_file(e.record, None, st.size.saturating_sub(100), &mut b[..300]).unwrap_or(0);
                    assert!(n <= 300);
                    let _ = v.streams(e.record);
                    let _ = v.extents(e.record, None);
                    let _ = v.read_file(e.record, Some("alt"), 0, &mut b[..64]);
                }
                Kind::Opaque(_) => {}
            }
        }
    }
}

#[test]
fn mutation_fuzz() {
    if !has_tools() {
        eprintln!("skipped: tools missing");
        return;
    }
    let (img, _) = model("small-4k", &["--small"]);
    let base = std::fs::read(&img).unwrap();
    // only records that are in use: damage to the thousands of empty ones would teach nothing
    let files: Vec<usize> = find_all(&base, b"FILE", 512).into_iter().filter(|&o| base[o + 22] & 1 != 0).collect();
    let indx = find_all(&base, b"INDX", 512);
    let upcase = find_all(&base, &[0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0], 2);
    let lznt = find_all(&base, b"The quick brown fox", 1);
    eprintln!("targets: {} FILE, {} INDX, {} upcase, {} lznt1", files.len(), indx.len(), upcase.len(), lznt.len());
    assert!(!files.is_empty() && !indx.is_empty() && !upcase.is_empty() && !lznt.is_empty());
    let iterations: usize = std::env::var("FUZZ_ITERATIONS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let mut rng = Rng(std::env::var("FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x9e37_79b9_7f4a_7c15));
    let (mut opened, mut slowest) = (0usize, Duration::ZERO);
    let started = Instant::now();
    for it in 0..iterations {
        let mut patches = Vec::new();
        let heavy = it % 50 == 0;
        for _ in 0..if heavy { 300 } else { 1 + rng.below(8) } {
            let at = match rng.below(10) {
                0 => rng.below(512),                                     // boot sector
                1..=4 => files[rng.below(files.len())] + rng.below(1024), // MFT records: headers, attributes, run lists, attr lists, reparse data
                5 | 6 => indx[rng.below(indx.len())] + rng.below(4096),    // index blocks
                7 => upcase[0] + rng.below(131_072),                       // $UpCase
                8 => lznt[rng.below(lznt.len())] + rng.below(400),         // compressed data
                _ => rng.below(base.len()),                                // anywhere
            };
            if at < base.len() {
                let val = match rng.below(4) {
                    0 => 0x00,
                    1 => 0xff,
                    _ => rng.next() as u8,
                };
                patches.push((at, val));
            }
        }
        let t = Instant::now();
        if let Ok(v) = Volume::open(Overlay { base: &base, patches }, base.len() as u64) {
            opened += 1;
            exercise(&v);
        }
        let dt = t.elapsed();
        slowest = slowest.max(dt);
        assert!(dt < Duration::from_secs(5), "iteration {it} took {dt:?}");
    }
    eprintln!("{} iterations, {} still mounted, slowest {:?}, total {:?}", iterations, opened, slowest, started.elapsed());
}

#[test]
fn degenerate_images() {
    let mut rng = Rng(77);
    for fill in [0x00u8, 0xff, 0xaa] {
        let img = vec![fill; 2 << 20];
        assert!(Volume::open(Overlay { base: &img, patches: vec![] }, img.len() as u64).is_err());
    }
    // random noise behind an otherwise plausible boot sector
    if !has_tools() {
        return;
    }
    let (img, _) = model("small-4k", &["--small"]);
    let base = std::fs::read(&img).unwrap();
    for _ in 0..200 {
        let mut noisy = base[..4 << 20].to_vec();
        for b in noisy[512..].iter_mut() {
            *b = rng.next() as u8;
        }
        let r = Volume::open(Overlay { base: &noisy, patches: vec![] }, base.len() as u64);
        if let Ok(v) = r {
            exercise_noise(&v);
        }
    }
}

fn exercise_noise(v: &Volume<Overlay<'_>>) {
    let _ = v.read_dir(v.root(), &mut |_| true);
    let _ = v.stat(5);
}
