// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Deterministic mutation fuzzing of the untrusted-reply parsers (`parse_reply`, `parse_attr`, `parse_entry`,
//! `parse_attr_out`, `parse_open`, `parse_init`, `parse_link`, `parse_dirents`): valid replies are damaged byte-wise
//! (flips, interesting 32/64-bit values, truncation, extension, splices) and parsed.  Requirements: never a panic
//! (overflow checks are on in this crate's release profile), the parsed values obey the documented limits, and the
//! dirent walk consumes its input (no endless loop).  Iterations: FUZZ_ITERATIONS (default 300000); FUZZ_SEED.
use fuse_proto::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const INTERESTING: [u64; 18] = [
    0, 1, 2, 7, 8, 0xff, 0x100, 0xffff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xffff_fff0, 1 << 32, 1 << 50, (1 << 50) + 1, u64::MAX, u64::MAX - 7, 0x4_0000_0000,
];

fn attr(mode: u32, size: u64) -> Vec<u8> {
    let mut a = vec![0u8; 88];
    a[0..8].copy_from_slice(&5u64.to_le_bytes());
    a[8..16].copy_from_slice(&size.to_le_bytes());
    a[60..64].copy_from_slice(&mode.to_le_bytes());
    a[64..68].copy_from_slice(&1u32.to_le_bytes());
    a
}

fn entry() -> Vec<u8> {
    let mut e = vec![0u8; 40];
    e[0..8].copy_from_slice(&42u64.to_le_bytes());
    e[16..24].copy_from_slice(&1u64.to_le_bytes());
    e[24..32].copy_from_slice(&1u64.to_le_bytes());
    e.extend(attr(S_IFREG | 0o644, 100));
    e
}

fn dirents() -> Vec<u8> {
    let mut b = Vec::new();
    for (i, n) in ["a", "bb", "ccc", ".", "..", "name with space", "dddddddd", "x"].iter().enumerate() {
        b.extend((100 + i as u64).to_le_bytes());
        b.extend((i as u64 + 1).to_le_bytes());
        b.extend((n.len() as u32).to_le_bytes());
        b.extend(8u32.to_le_bytes());
        b.extend(n.as_bytes());
        while b.len() % 8 != 0 {
            b.push(0);
        }
    }
    b
}

fn reply(err: i32, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend(((16 + payload.len()) as u32).to_le_bytes());
    m.extend((err as u32).to_le_bytes());
    m.extend(7u64.to_le_bytes());
    m.extend(payload);
    m
}

fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + rng.below(6) {
        match rng.below(8) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            2 if v.len() >= 4 => {
                let i = rng.below(v.len() - 3);
                v[i..i + 4].copy_from_slice(&(INTERESTING[rng.below(INTERESTING.len())] as u32).to_le_bytes());
            }
            3 if v.len() >= 8 => {
                let i = rng.below(v.len() - 7);
                v[i..i + 8].copy_from_slice(&INTERESTING[rng.below(INTERESTING.len())].to_le_bytes());
            }
            4 => v.truncate(rng.below(v.len() + 1)),
            5 => {
                for _ in 0..rng.below(64) {
                    v.push(rng.next() as u8);
                }
            }
            6 if v.len() > 8 => {
                let (a, b) = (rng.below(v.len()), rng.below(v.len()));
                let n = rng.below(16).min(v.len() - a.max(b));
                let chunk = v[a..a + n].to_vec();
                v[b..b + n].copy_from_slice(&chunk);
            }
            _ if v.len() >= 4 => {
                // make the header length field consistent with the (mutated) size, to get past the first check
                let n = (v.len() as u32).to_le_bytes();
                v[0..4].copy_from_slice(&n);
            }
            _ => {}
        }
    }
    v
}

#[test]
fn reply_parsers_survive_mutation() {
    let iterations: usize = std::env::var("FUZZ_ITERATIONS").ok().and_then(|s| s.parse().ok()).unwrap_or(300_000);
    let seed: u64 = std::env::var("FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut rng = Rng(seed);
    let seeds: Vec<Vec<u8>> = vec![
        reply(0, &entry()),
        reply(0, &[&[0u8; 16][..], &attr(S_IFDIR | 0o755, 0)].concat()),
        reply(0, &dirents()),
        reply(0, b"target/of/link"),
        reply(0, &[7, 0, 0, 0, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        reply(-2, &[]),
        reply(0, &[0u8; 16]),
        dirents(),
        entry(),
    ];
    let (mut ok_entry, mut ok_dir, mut dirent_names) = (0usize, 0usize, 0usize);
    for it in 0..iterations {
        let base = &seeds[it % seeds.len()];
        let m = mutate(&mut rng, base);
        if let Ok(h) = parse_reply(&m, 1 << 20) {
            assert!(h.payload <= 1 << 20 && h.payload + OUT_HDR == m.len());
            assert!((0..=1133).contains(&h.errno));
            let p = &m[OUT_HDR..];
            let _ = parse_open(p);
            let _ = parse_init(p);
            if let Ok(l) = parse_link(p) {
                assert!(!l.is_empty() && l.len() <= MAX_LINK && !l.contains('\0'));
            }
        }
        // the payload parsers also see arbitrary bytes directly
        let p = if m.len() > OUT_HDR && rng.below(2) == 0 { &m[OUT_HDR..] } else { &m[..] };
        if let Ok(e) = parse_entry(p) {
            ok_entry += 1;
            assert!(e.nodeid != 0 && e.nodeid != ROOT_ID);
            assert!(e.attr.size <= MAX_FILE_SIZE && e.attr.nlink >= 1);
            assert!(e.entry_ttl.0 <= MAX_TTL_SECS && e.entry_ttl.1 < 1_000_000_000 && e.attr_ttl.0 <= MAX_TTL_SECS);
            assert!(matches!(e.attr.mode & S_IFMT, S_IFREG | S_IFDIR | S_IFLNK));
        }
        if let Ok((t, a)) = parse_attr_out(p) {
            assert!(t.0 <= MAX_TTL_SECS && a.size <= MAX_FILE_SIZE);
        }
        let mut out = Vec::new();
        if parse_dirents(p, &mut out).is_ok() {
            ok_dir += 1;
        }
        for d in &out {
            dirent_names += 1;
            assert!(valid_name(d.name) && d.name != b"." && d.name != b"..");
            // every name slice lies inside the input
            let (s, e) = (d.name.as_ptr() as usize, d.name.as_ptr() as usize + d.name.len());
            let base = p.as_ptr() as usize;
            assert!(s >= base && e <= base + p.len());
        }
        let _ = build_request(rng.below(60) as u32, rng.next(), Cred::default(), &[p, &m[..m.len().min(8)]]);
    }
    eprintln!("{iterations} mutants (seed {seed}): {ok_entry} entries, {ok_dir} dirent walks, {dirent_names} names accepted");
    assert!(ok_entry > 0 && ok_dir > 0, "the mutator never produced a valid reply: the test would prove nothing");
}
