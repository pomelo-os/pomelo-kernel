// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Random bytes for getrandom(2), /dev/urandom, the auxv AT_RANDOM bytes and the address-space randomisation:
//! a ChaCha20 generator with fast key erasure (every request replaces the key from the first block of its own
//! output, so a later kernel memory disclosure cannot reveal earlier output).
//!
//! Entropy is collected by `add_entropy` (hardening::init feeds it the device tree's `rng-seed` and `kaslr-seed`,
//! RNDR when the CPU has FEAT_RNG, the counter and CPU identity) and every `fill` mixes in the counter again.
//! Honest limit: with none of the first three sources (QEMU without a seed, a board whose firmware gives none) the
//! generator is seeded from the generic counter only, which an attacker who knows the boot time can guess;
//! `SEEDED_FROM` records which sources were present and /proc/hardening shows it.

use crate::sync::Spinlock;
use core::sync::atomic::AtomicU32;

struct Rng {
    key: [u32; 8],
    counter: u64,
}

static STATE: Spinlock<Rng> =
    Spinlock::new(Rng { key: [0x9e37_79b9, 0x7f4a_7c15, 0xbf58_476d, 0x1ce4_e5b9, 0x94d0_49bb, 0x1331_11eb, 0x243f_6a88, 0x85a3_08d3], counter: 0 });

/// Bit set of entropy sources that really contributed: 1 = DTB rng-seed, 2 = DTB kaslr-seed, 4 = RNDR, 8 = counter jitter.
pub static SEEDED_FROM: AtomicU32 = AtomicU32::new(0);

fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

/// One ChaCha20 block for (key, counter).
fn block(key: &[u32; 8], counter: u64) -> [u32; 16] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    init[4..12].copy_from_slice(key);
    init[12] = counter as u32;
    init[13] = (counter >> 32) as u32;
    let mut x = init;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    for i in 0..16 {
        x[i] = x[i].wrapping_add(init[i]);
    }
    x
}

/// The CPU's hardware random number (FEAT_RNG), 0 when there is none.
pub fn hw_random() -> u64 {
    // ID_AA64ISAR0_EL1.RNDR (bits 63:60)
    if crate::sysreg_read!("id_aa64isar0_el1") >> 60 & 0xf != 0 {
        for _ in 0..4 {
            let v: u64;
            let ok: u64;
            // SAFETY: RNDR (S3_3_C2_C4_0) only reads a random number; the feature was checked above.
            unsafe { core::arch::asm!("mrs {v}, s3_3_c2_c4_0", "cset {ok}, ne", v = out(reg) v, ok = out(reg) ok, options(nomem, nostack)) };
            if ok != 0 {
                return v;
            }
        }
    }
    0
}

/// Mix `data` into the key (XOR into the key words, then one block as a one-way mixer: key' = block(key ^ data)).
pub fn add_entropy(data: &[u8]) {
    let mut s = STATE.lock();
    for chunk in data.chunks(32) {
        for (i, w) in chunk.chunks(4).enumerate() {
            let mut b = [0u8; 4];
            b[..w.len()].copy_from_slice(w);
            s.key[i] ^= u32::from_le_bytes(b);
        }
        let blk = block(&s.key, s.counter);
        s.counter = s.counter.wrapping_add(1);
        for i in 0..8 {
            s.key[i] = blk[i] ^ blk[8 + i];
        }
    }
}

pub fn fill(buf: &mut [u8]) {
    let mut s = STATE.lock();
    // Cheap per-call jitter: the counter and the CPU (not a source of entropy on its own, it keeps two calls that
    // happen to meet identical state apart).
    let jitter = crate::timer::now() ^ (crate::cpu::cpu_id() as u64) << 56;
    s.key[0] ^= jitter as u32;
    s.key[1] ^= (jitter >> 32) as u32;
    // Fast key erasure: the first block becomes the next key, the following blocks are the output.
    let first = block(&s.key, s.counter);
    s.counter = s.counter.wrapping_add(1);
    for i in 0..8 {
        s.key[i] = first[i];
    }
    if buf.len() <= 32 {
        // Small requests (ASLR offsets, AT_RANDOM, stack canaries, ...) are served from the other half of that same block: one block
        // per call instead of two (as in Linux's crng: the first 32 bytes are the next key, the following ones are output).
        let mut bytes = [0u8; 32];
        for i in 0..8 {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&first[8 + i].to_le_bytes());
        }
        buf.copy_from_slice(&bytes[..buf.len()]);
        crate::hardening::zeroize(&mut bytes);
        return;
    }
    for chunk in buf.chunks_mut(64) {
        let blk = block(&s.key, s.counter);
        s.counter = s.counter.wrapping_add(1);
        let mut bytes = [0u8; 64];
        for (i, w) in blk.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        chunk.copy_from_slice(&bytes[..chunk.len()]);
        crate::hardening::zeroize(&mut bytes);
    }
}
