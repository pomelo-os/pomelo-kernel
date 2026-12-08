use super::*;
use alloc::vec;
use std::vec::Vec;

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn mbr_entry(s: &mut [u8], slot: usize, boot: u8, t: u8, start: u32, size: u32) {
    let o = 446 + slot * 16;
    s[o] = boot;
    s[o + 4] = t;
    put32(s, o + 8, start);
    put32(s, o + 12, size);
    s[510] = 0x55;
    s[511] = 0xAA;
}

fn run(img: &[u8]) -> Parsed {
    let total = img.len() as u64 / 512;
    let mut rd = |off: u64, buf: &mut [u8]| {
        let o = off as usize;
        if o + buf.len() > img.len() {
            return false;
        }
        buf.copy_from_slice(&img[o..o + buf.len()]);
        true
    };
    scan(&mut rd, total)
}

/// A valid GPT disk with the given (type byte, first, last) entries.
fn gpt_image(total: u64, ents: &[(u8, u64, u64)]) -> Vec<u8> {
    let mut img = vec![0u8; total as usize * 512];
    mbr_entry(&mut img, 0, 0, 0xEE, 1, (total - 1).min(0xFFFF_FFFF) as u32);
    let mut arr = vec![0u8; 128 * 128];
    for (i, (t, a, b)) in ents.iter().enumerate() {
        let e = &mut arr[i * 128..(i + 1) * 128];
        e[0] = *t;
        e[16] = i as u8 + 1;
        put64(e, 32, *a);
        put64(e, 40, *b);
        for (k, c) in "data".encode_utf16().enumerate() {
            e[56 + 2 * k..58 + 2 * k].copy_from_slice(&c.to_le_bytes());
        }
    }
    let acrc = crc32(&arr);
    let mk = |cur: u64, bak: u64, ent: u64| {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        put32(&mut h, 8, 0x10000);
        put32(&mut h, 12, 92);
        put64(&mut h, 24, cur);
        put64(&mut h, 32, bak);
        put64(&mut h, 40, 34);
        put64(&mut h, 48, total - 34);
        h[56] = 0x77;
        put64(&mut h, 72, ent);
        put32(&mut h, 80, 128);
        put32(&mut h, 84, 128);
        put32(&mut h, 88, acrc);
        let c = crc32(&h[..92]);
        put32(&mut h, 16, c);
        h
    };
    img[512..1024].copy_from_slice(&mk(1, total - 1, 2));
    img[1024..1024 + arr.len()].copy_from_slice(&arr);
    let bo = (total - 33) as usize * 512;
    img[bo..bo + arr.len()].copy_from_slice(&arr);
    img[(total as usize - 1) * 512..].copy_from_slice(&mk(total - 1, 1, total - 33));
    img
}

#[test]
fn crc_known() {
    assert_eq!(crc32(b"123456789"), 0xCBF43926);
}

#[test]
fn gpt_basic_and_backup_fallback() {
    let mut img = gpt_image(4096, &[(1, 34, 99), (2, 100, 2000)]);
    let p = run(&img);
    assert_eq!(p.scheme, Scheme::Gpt);
    assert_eq!(p.parts.len(), 2);
    assert_eq!((p.parts[1].start, p.parts[1].sectors), (100, 1901));
    // damage primary header: backup is used
    img[512 + 40] ^= 1;
    let p = run(&img);
    assert_eq!(p.scheme, Scheme::Gpt);
    assert!(p.used_backup_gpt);
    assert_eq!(p.parts.len(), 2);
    // damage array in both places: no table; the protective MBR itself is not exposed as GPT
    img[1024] ^= 1;
    let bo = (4096 - 33) * 512;
    img[bo] ^= 1;
    let p = run(&img);
    assert_eq!(p.scheme, Scheme::Mbr);
}

#[test]
fn gpt_bad_entries_dropped() {
    // overlap, out of usable area, inverted
    let img = gpt_image(4096, &[(1, 34, 200), (1, 100, 300), (1, 5, 50), (1, 900, 800), (1, 3000, 3999)]);
    let p = run(&img);
    assert_eq!(p.parts.iter().map(|p| p.number).collect::<Vec<_>>(), vec![1, 5]);
}

#[test]
fn mbr_extended_chain() {
    let mut img = vec![0u8; 4096 * 512];
    mbr_entry(&mut img, 0, 0x80, 0x83, 63, 100);
    mbr_entry(&mut img, 1, 0, 0x05, 200, 1000);
    // EBR1 at 200: logical at +1 size 50, next link at 300 (relative to 200 => 100)
    mbr_entry(&mut img[200 * 512..], 0, 0, 0x83, 1, 50);
    mbr_entry(&mut img[200 * 512..], 1, 0, 0x05, 100, 100);
    mbr_entry(&mut img[300 * 512..], 0, 0, 0x82, 1, 40);
    let p = run(&img);
    assert_eq!(p.scheme, Scheme::Mbr);
    let nums: Vec<_> = p.parts.iter().map(|p| (p.number, p.start, p.sectors)).collect();
    assert_eq!(nums, vec![(1, 63, 100), (2, 200, 1000), (5, 201, 50), (6, 301, 40)]);
}

#[test]
fn mbr_cycle_terminates() {
    let mut img = vec![0u8; 4096 * 512];
    mbr_entry(&mut img, 0, 0, 0x0f, 100, 2000);
    mbr_entry(&mut img[100 * 512..], 0, 0, 0x83, 1, 10);
    mbr_entry(&mut img[100 * 512..], 1, 0, 0x05, 0, 100); // links to itself
    let p = run(&img);
    assert_eq!(p.parts.len(), 2);
}

#[test]
fn superfloppy_not_a_table() {
    let mut img = vec![0u8; 4096 * 512];
    img[3..11].copy_from_slice(b"NTFS    ");
    mbr_entry(&mut img, 0, 0, 0x83, 1, 10);
    assert_eq!(run(&img).scheme, Scheme::None);
    let mut img = vec![0u8; 4096 * 512];
    mbr_entry(&mut img, 0, 0x55, 0x83, 1, 10); // bad boot flag
    assert_eq!(run(&img).scheme, Scheme::None);
}

#[test]
fn mbr_clamp_and_overlap() {
    let mut img = vec![0u8; 1000 * 512];
    mbr_entry(&mut img, 0, 0, 0x83, 10, 5000); // runs past end: clamped
    mbr_entry(&mut img, 1, 0, 0x83, 500, 10); // overlaps
    mbr_entry(&mut img, 2, 0, 0x83, 5000, 10); // beyond end
    mbr_entry(&mut img, 3, 0, 0x83, u32::MAX, u32::MAX);
    let p = run(&img);
    assert_eq!(p.parts.len(), 1);
    assert_eq!(p.parts[0].sectors, 990);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn check_invariants(p: &Parsed, total: u64) {
    assert!(p.parts.len() <= MAX_PARTS);
    for (i, a) in p.parts.iter().enumerate() {
        assert!(a.sectors > 0 && a.start + a.sectors <= total);
        for b in &p.parts[i + 1..] {
            let ext = matches!(a.kind, Kind::Mbr { extended: true, .. });
            assert!(ext || a.start + a.sectors <= b.start || b.start + b.sectors <= a.start);
        }
    }
}

#[test]
fn fuzz_mutations() {
    let total = 8192u64;
    let mut seeds: Vec<Vec<u8>> = vec![gpt_image(total, &[(1, 34, 99), (2, 100, 2000), (3, 2001, 8000)])];
    let mut m = vec![0u8; total as usize * 512];
    mbr_entry(&mut m, 0, 0, 0x83, 63, 100);
    mbr_entry(&mut m, 1, 0, 0x05, 200, 1000);
    mbr_entry(&mut m[200 * 512..], 0, 0, 0x83, 1, 50);
    mbr_entry(&mut m[200 * 512..], 1, 0, 0x05, 100, 100);
    mbr_entry(&mut m[300 * 512..], 0, 0, 0x82, 1, 40);
    seeds.push(m);
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for iter in 0..20000 {
        let mut img = seeds[iter % 2].clone();
        for _ in 0..1 + rng.next() % 8 {
            // concentrate on the structure-bearing sectors
            let sector = match rng.next() % 4 {
                0 => 0,
                1 => 1,
                2 => 2 + rng.next() % 32,
                _ => [200, 300, total - 1, total - 33][rng.next() as usize % 4],
            };
            let at = sector as usize * 512 + (rng.next() % 512) as usize;
            img[at] = rng.next() as u8;
        }
        let p = run(&img);
        check_invariants(&p, total);
    }
    // pure noise and short devices
    for _ in 0..2000 {
        let mut img = vec![0u8; 64 * 512];
        for b in img.iter_mut() {
            *b = rng.next() as u8;
        }
        img[510] = 0x55;
        img[511] = 0xAA;
        check_invariants(&run(&img), 64);
    }
    for t in 0..4 {
        let img = vec![0u8; t * 512];
        run(&img);
    }
}

#[test]
fn guid_text() {
    let g = [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b];
    assert_eq!(names::guid_string(&g), "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
    assert_eq!(names::parse_guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"), Some(g));
    assert_eq!(names::gpt_type_name(&g), "EFI System");
}
