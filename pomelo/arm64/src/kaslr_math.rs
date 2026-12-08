// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The arithmetic of kernel image KASLR, free of any kernel dependency so that it can be unit tested on the host:
//! `rustc --edition 2024 --test src/kaslr_math.rs && ./kaslr_math` (see also the boot-time test in utest/ktest_kaslr.rs).
//!
//! The image is mapped by boot.S in a 1 GiB slot of the kernel half of the address space, starting at a 2 MiB boundary
//! inside the slot (so that the early tables can use 2 MiB blocks), and the 1 GiB slot after it holds the device tree
//! window.  Slot = (L0 index, L1 index): `L0_FIRST..=L0_LAST` * `L1_SLOTS`; start = 2 MiB steps `0..=512 - blocks`.

pub const KERNEL_VMA: u64 = 0xffff_ffff_8000_0000;
/// First and last L0 entry (512 GiB each) the image may be placed in.  Below: the direct map (at most 64 TiB slid
/// from 0xffff_0000_0000_0000, plus RAM); above: the device registers (L0 510) and the link-time position (L0 511).
pub const L0_FIRST: u64 = 192;
pub const L0_LAST: u64 = 509;
/// L1 indices 0..=510 (the device tree window is the slot after the image's).
pub const L1_SLOTS: u64 = 511;
pub const BLOCK: u64 = 2 << 20;

/// 2 MiB blocks a mapping of `size` bytes needs, with one more for an image not on a 2 MiB boundary (4 KiB pages then).
pub fn blocks_for(size: u64) -> u64 {
    size.div_ceil(BLOCK) + 1
}

/// Number of distinct bases for an image of `blocks` blocks (0 if it does not fit a 1 GiB slot).
pub fn positions(blocks: u64) -> u64 {
    if blocks == 0 || blocks > 512 {
        return 0;
    }
    (L0_LAST - L0_FIRST + 1) * L1_SLOTS * (512 - blocks + 1)
}

/// floor(log2(positions)): the entropy of a uniform choice, in whole bits.
pub fn entropy_bits(blocks: u64) -> u32 {
    let p = positions(blocks);
    if p == 0 { 0 } else { 63 - p.leading_zeros() }
}

/// SplitMix64 style mixing of one 64-bit word into a running hash.
pub fn mix(h: u64, v: u64) -> u64 {
    let mut x = (h ^ v).wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// The virtual base of the image for hash `h`.
pub fn base_from_hash(h: u64, blocks: u64) -> u64 {
    let n = positions(blocks);
    if n == 0 {
        return KERNEL_VMA;
    }
    // 32 bits would bias the 26-bit choice by 2^-6; use all of the hash through a second mix instead of a plain modulo of a short value.
    let mut p = mix(h, 0x4b41_534c_52) % n;
    let n2 = 512 - blocks + 1;
    let k = p % n2;
    p /= n2;
    let i1 = p % L1_SLOTS;
    let i0 = L0_FIRST + p / L1_SLOTS;
    0xffff_0000_0000_0000 | i0 << 39 | i1 << 30 | k << 21
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bases_are_valid_and_aligned() {
        let blocks = blocks_for(0x3d0000 + 0x280000);
        let mut x = 1u64;
        for _ in 0..100_000 {
            x = mix(x, 12345);
            let b = base_from_hash(x, blocks);
            assert_eq!(b & (BLOCK - 1), 0);
            assert!(b >> 48 == 0xffff);
            let i0 = (b >> 39) & 0x1ff;
            assert!((L0_FIRST..=L0_LAST).contains(&i0));
            let i1 = (b >> 30) & 0x1ff;
            assert!(i1 < L1_SLOTS, "the device tree slot i1 + 1 must exist");
            let k = (b >> 21) & 0x1ff;
            assert!(k + blocks <= 512, "image must stay inside its 1 GiB slot");
            // The window stays clear of the direct map (up to 64 TiB slid from 0xffff_0000..) and of the MMIO region.
            assert!(b >= 0xffff_0000_0000_0000 + (192u64 << 39) && b < 0xffff_ff00_0000_0000);
        }
    }

    #[test]
    fn entropy_is_about_26_bits() {
        let blocks = blocks_for(0x3d0000 + 0x280000);
        assert!(entropy_bits(blocks) >= 26, "{}", entropy_bits(blocks));
    }

    #[test]
    fn distinct_and_uniform() {
        let blocks = blocks_for(0x3d0000 + 0x280000);
        let mut seen = std::collections::HashSet::new();
        let mut l0 = [0u32; 512];
        let n = 200_000u64;
        for s in 0..n {
            let b = base_from_hash(mix(s, 7), blocks);
            seen.insert(b);
            l0[((b >> 39) & 0x1ff) as usize] += 1;
        }
        // 200k draws from 83M positions: about n^2 / (2 * 83M) = 240 collisions expected.
        assert!(seen.len() as u64 > n - 600, "{} distinct of {}", seen.len(), n);
        // Uniform over the 318 L0 slots: expect n / 318 = 629 each (sigma 25).
        for i in L0_FIRST..=L0_LAST {
            let c = l0[i as usize];
            assert!(c > 400 && c < 860, "L0 {} got {}", i, c);
        }
    }

    #[test]
    fn related_seeds_do_not_give_related_bases() {
        let blocks = blocks_for(0x650000);
        let a = base_from_hash(mix(1, 0), blocks);
        let b = base_from_hash(mix(2, 0), blocks);
        assert_ne!(a, b);
    }
}
