// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A fast 128-bit non-cryptographic hash (four parallel xxHash64-style lanes).
//!
//! Used to check unencrypted blocks against accidental damage.  It is several
//! times cheaper than CRC32C or SHA-256 on a CPU without hash instructions and
//! has a 128-bit result, but it is **not** collision resistant against someone
//! who chooses the data: use the SHA-256 mode or encryption for that.

const P1: u64 = 0x9e37_79b1_85eb_ca87;
const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
const P3: u64 = 0x1656_67b1_9e37_79f9;
const P4: u64 = 0x85eb_ca77_c2b2_ae63;

#[inline(always)]
fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
}

fn avalanche(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(P2);
    x ^= x >> 29;
    x = x.wrapping_mul(P3);
    x ^ (x >> 32)
}

pub fn hash128(seed: u64, data: &[u8]) -> [u8; 16] {
    let mut l = [seed.wrapping_add(P1).wrapping_add(P2), seed.wrapping_add(P2), seed, seed.wrapping_sub(P1)];
    let mut chunks = data.chunks_exact(32);
    for c in &mut chunks {
        for (i, lane) in l.iter_mut().enumerate() {
            *lane = round(*lane, u64::from_le_bytes(c[i * 8..i * 8 + 8].try_into().unwrap()));
        }
    }
    // Tail (never present for 4 KiB blocks): fold bytes into lane 0.
    for &b in chunks.remainder() {
        l[0] = (l[0] ^ (b as u64).wrapping_mul(P4)).rotate_left(11).wrapping_mul(P1);
    }
    finish(l, data.len() as u64)
}

/// Copy one 4 KiB block and hash it in the same pass: the data is read once.
/// Equivalent to copying and then calling [`hash128`] on the copy.
pub fn copy_hash128(seed: u64, src: &[u8; 4096], dst: &mut core::mem::MaybeUninit<[u8; 4096]>) -> [u8; 16] {
    let mut l = [seed.wrapping_add(P1).wrapping_add(P2), seed.wrapping_add(P2), seed, seed.wrapping_sub(P1)];
    let out = dst.as_mut_ptr() as *mut u64;
    for (c, chunk) in src.chunks_exact(32).enumerate() {
        for (i, lane) in l.iter_mut().enumerate() {
            let w = u64::from_le_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap());
            // Safety: `c * 4 + i < 512`, inside the 4096 bytes `dst` points to; each word is written once.
            unsafe { out.add(c * 4 + i).write_unaligned(w.to_le()) };
            *lane = round(*lane, w);
        }
    }
    finish(l, 4096)
}

fn finish(l: [u64; 4], len: u64) -> [u8; 16] {
    let x = avalanche(l[0] ^ l[1].rotate_left(17) ^ l[2].rotate_left(33) ^ l[3].rotate_left(49) ^ len);
    let y = avalanche(l[1] ^ l[2].rotate_left(17) ^ l[3].rotate_left(33) ^ l[0].rotate_left(49) ^ len.wrapping_mul(P4));
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&x.to_le_bytes());
    out[8..].copy_from_slice(&y.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_single_bit_flip_in_a_block_is_detected() {
        let mut data = alloc::vec![0u8; 4096];
        let mut x = 12345u64;
        for b in data.iter_mut() {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (x >> 33) as u8;
        }
        let base = hash128(7, &data);
        for i in 0..4096 {
            for bit in 0..8 {
                data[i] ^= 1 << bit;
                assert_ne!(hash128(7, &data), base, "flip at byte {i} bit {bit}");
                data[i] ^= 1 << bit;
            }
        }
        assert_eq!(hash128(7, &data), base);
        assert_ne!(hash128(8, &data), base, "the seed (block number) matters");
    }

    #[test]
    fn copy_and_hash_equals_copy_then_hash() {
        let mut src = [0u8; 4096];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i * 13 + i / 7) as u8;
        }
        for seed in [0u64, 1, 123456789] {
            let mut dst = core::mem::MaybeUninit::<[u8; 4096]>::uninit();
            let h = copy_hash128(seed, &src, &mut dst);
            // Safety: copy_hash128 wrote all 4096 bytes.
            let copy = unsafe { dst.assume_init() };
            assert_eq!(copy, src);
            assert_eq!(h, hash128(seed, &src));
        }
    }

    #[test]
    fn swapped_and_shifted_content_differs() {
        let mut a = alloc::vec![0u8; 4096];
        for (i, b) in a.iter_mut().enumerate() {
            *b = (i * 7 % 251) as u8;
        }
        let mut swapped = a.clone();
        let (x, y) = (100, 2000);
        let t = swapped[x];
        swapped[x] = swapped[y];
        swapped[y] = t;
        assert_ne!(hash128(1, &a), hash128(1, &swapped));
        let mut rolled = a.clone();
        rolled.rotate_left(32);
        assert_ne!(hash128(1, &a), hash128(1, &rolled));
        assert_ne!(hash128(1, &[0u8; 4096]), hash128(1, &[0u8; 4064]));
    }

    #[test]
    fn no_collisions_among_many_random_blocks() {
        let mut seen = alloc::collections::BTreeSet::new();
        let mut x = 99u64;
        for n in 0..20_000u64 {
            let mut block = [0u8; 64];
            for b in block.iter_mut() {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (x >> 33) as u8;
            }
            assert!(seen.insert(hash128(n, &block)));
        }
    }
}
