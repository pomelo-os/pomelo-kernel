// SPDX-License-Identifier: GPL-2.0-only
//! Fuzz-style robustness tests: random and mutated bytes must never panic any parser.
use crate::elf;
use crate::flash::RamFlash;
use crate::image::*;
use crate::partition::*;
use alloc::vec::Vec;
use esp_regs::Chip;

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
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn mutate(r: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + r.below(6) {
        if v.is_empty() {
            break;
        }
        let i = r.below(v.len());
        match r.below(4) {
            0 => v[i] ^= 1 << r.below(8),
            1 => v[i] = r.next() as u8,
            2 => v[i] = 0xFF,
            _ => {
                let n = r.below(v.len());
                v.truncate(n);
            }
        }
    }
    v
}

#[test]
fn partition_parse_random_bytes() {
    let mut r = Rng(0x1234_5678_9ABC_DEF1);
    for i in 0..20_000 {
        let len = if i % 7 == 0 { r.below(5000) } else { r.below(300) };
        let b = r.bytes(len);
        let t = PartitionTable::parse(&b, ParseOpts::default());
        let t2 = PartitionTable::parse(&b, ParseOpts { require_md5: false });
        for t in [t, t2].into_iter().flatten() {
            let _ = t.validate(1 << 22, 0x8000);
            let _ = t.to_bytes();
            let _ = t.to_csv();
        }
    }
}

#[test]
fn partition_parse_mutated_valid_tables() {
    let good = default_layout(8 << 20, 0x10_0000).unwrap().to_bytes().unwrap();
    let mut r = Rng(0xDEAD_BEEF_0BAD_F00D);
    let mut ok = 0;
    for _ in 0..30_000 {
        let m = mutate(&mut r, &good);
        if let Ok(t) = PartitionTable::parse(&m, ParseOpts::default()) {
            ok += 1;
            let _ = t.validate(8 << 20, 0x8000);
            // anything that parses must re-serialise and parse back identically
            let b = t.to_bytes().unwrap();
            assert_eq!(PartitionTable::parse(&b, ParseOpts::default()).unwrap(), t);
        }
    }
    assert!(ok > 0, "some mutations (e.g. tail-only) should still parse");
}

#[test]
fn csv_random_text() {
    let mut r = Rng(42);
    let alphabet = b"abc ,\n#09xXKkMm:_-+ao pdnvsfreadonly";
    for _ in 0..20_000 {
        let n = r.below(120);
        let s: alloc::string::String = (0..n).map(|_| alphabet[r.below(alphabet.len())] as char).collect();
        if let Ok(t) = PartitionTable::from_csv(&s, 0x8000) {
            let _ = t.validate(1 << 24, 0x8000);
        }
    }
    // numeric edge cases
    for s in ["a,data,nvs,0xFFFFFFFF,0xFFFFFFFF", "a,data,nvs,,4294967295", "a,app,ota_0,,1M\nb,app,ota_1,4294901760,1M", "a, data, nvs, 99999999999999999999, 1", "\u{0}\u{1}, , , , ,", ",,,,,", "é,data,nvs,,1K"] {
        let _ = PartitionTable::from_csv(s, 0xFFFF_F000);
        let _ = PartitionTable::from_csv(s, 0x8000);
    }
}

#[test]
fn image_header_and_verify_random() {
    let mut r = Rng(7);
    for _ in 0..20_000 {
        let len = r.below(200);
        let b = r.bytes(len);
        let _ = ImageHeader::parse(&b);
    }
    // random flash contents with a plausible header prefix
    for i in 0..3_000 {
        let mut f = RamFlash::new(4096);
        let junk = r.bytes(4096);
        f.load(0, &junk);
        if i % 2 == 0 {
            f.data[0] = 0xE9;
            f.data[1] = r.below(17) as u8;
            f.data[23] = (r.below(2)) as u8;
        }
        let base = r.below(5000) as u32;
        let max = r.next() as u32;
        let _ = verify_image(&mut f, base, max, if i % 3 == 0 { Some(Chip::C3) } else { None });
    }
}

#[test]
fn image_mutations_never_verify_unless_identical_or_benign() {
    let segs = [
        BuildSeg { addr: 0x3C00_0020, data: (0..200u8).collect() },
        BuildSeg { addr: 0x4200_0020, data: alloc::vec![0x13; 300] },
        BuildSeg { addr: 0x3FC8_0000, data: alloc::vec![0xA5; 77] },
    ];
    let good = build_image(&segs, &BuildOpts::new(Chip::C3, 0x4200_0020)).unwrap();
    let mut r = Rng(99);
    let mut accepted_changed = 0;
    for _ in 0..20_000 {
        let m = mutate(&mut r, &good);
        let mut f = RamFlash::new(1 << 18);
        f.load(0, &m);
        let res = verify_image(&mut f, 0, 1 << 18, None);
        if let Ok(info) = res {
            let _ = check_for_chip(&info, Chip::C3);
            if m != good {
                // an accepted mutation must lie in bytes the format does not cover: header fields other than the ones
                // the hash includes cannot change, so this can only be trailing bytes after total_len
                if m[..info.total_len as usize] != good[..info.total_len as usize] {
                    accepted_changed += 1;
                }
            }
        }
    }
    assert_eq!(accepted_changed, 0, "SHA-256 + checksum must reject every in-image modification");
}

#[test]
fn elf_random_and_mutated() {
    let good = elf::build_test_elf(0x4200_0020, &[(0x4200_0020, &[1, 2, 3, 4], 4), (0x3FC8_0000, &[9; 16], 64)]);
    let mut r = Rng(5);
    for _ in 0..30_000 {
        let m = mutate(&mut r, &good);
        let _ = elf::parse(&m);
    }
    for _ in 0..5_000 {
        let n = r.below(200);
        let b = r.bytes(n);
        let _ = elf::parse(&b);
    }
}

#[test]
fn build_image_random_segments_never_panics() {
    let mut r = Rng(1234);
    for _ in 0..3_000 {
        let n = r.below(20);
        let segs: Vec<BuildSeg> = (0..n)
            .map(|_| {
                let addr = match r.below(4) {
                    0 => 0x3C00_0000 + (r.below(0x8000) as u32) * 4,
                    1 => 0x4200_0000 + (r.below(0x20000) as u32) * 4,
                    2 => 0x3FC8_0000 + (r.below(0x1000) as u32) * 4,
                    _ => r.next() as u32,
                };
                {
                    let l = r.below(300);
                    BuildSeg { addr, data: r.bytes(l) }
                }
            })
            .collect();
        let chip = [Chip::C3, Chip::C5, Chip::C6, Chip::P4][r.below(4)];
        if let Ok(img) = build_image(&segs, &BuildOpts::new(chip, r.next() as u32)) {
            let mut f = RamFlash::new(img.len().max(16));
            f.load(0, &img);
            let info = verify_image(&mut f, 0, img.len() as u32, None).expect("built images verify");
            assert_eq!(info.total_len as usize, img.len());
        }
    }
}
