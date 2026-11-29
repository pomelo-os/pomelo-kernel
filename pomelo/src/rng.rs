// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel CSPRNG: ChaCha20 keyed from hardware entropy (RDSEED/RDRAND) mixed
//! with timestamp-counter jitter.  Used for ASLR, `AT_RANDOM` and `getrandom(2)`.

use crate::arch::cpu;
use crate::sync::Spinlock;

struct ChaCha {
    key: [u32; 8],
    counter: u64,
    buf: [u8; 64],
    pos: usize,
}

static RNG: Spinlock<ChaCha> = Spinlock::new(ChaCha { key: [0; 8], counter: 0, buf: [0; 64], pos: 64 });

#[inline(always)]
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

impl ChaCha {
    fn block(&mut self) {
        let mut init = [0u32; 16];
        init[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        init[4..12].copy_from_slice(&self.key);
        init[12] = self.counter as u32;
        init[13] = (self.counter >> 32) as u32;
        let mut s = init;
        for _ in 0..10 {
            quarter(&mut s, 0, 4, 8, 12);
            quarter(&mut s, 1, 5, 9, 13);
            quarter(&mut s, 2, 6, 10, 14);
            quarter(&mut s, 3, 7, 11, 15);
            quarter(&mut s, 0, 5, 10, 15);
            quarter(&mut s, 1, 6, 11, 12);
            quarter(&mut s, 2, 7, 8, 13);
            quarter(&mut s, 3, 4, 9, 14);
        }
        for (i, word) in s.iter().enumerate() {
            let v = word.wrapping_add(init[i]);
            self.buf[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }

    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            if self.pos == 64 {
                self.block();
            }
            *b = self.buf[self.pos];
            self.buf[self.pos] = 0; // never keep handed-out bytes around
            self.pos += 1;
        }
    }

    /// Replace the key with fresh output so earlier output cannot be
    /// reconstructed from a later compromise of the state.
    fn rekey(&mut self) {
        let mut k = [0u8; 32];
        self.fill(&mut k);
        for (i, w) in self.key.iter_mut().enumerate() {
            *w ^= u32::from_le_bytes([k[i * 4], k[i * 4 + 1], k[i * 4 + 2], k[i * 4 + 3]]);
        }
        self.pos = 64;
    }
}

/// Seed the generator.  Returns `true` if a hardware entropy source was available.
pub fn init() -> bool {
    let mut rng = RNG.lock();
    let mut hw = true;
    for i in 0..4 {
        let mut word = cpu::rdtsc().rotate_left(17 * i as u32 + 3);
        match cpu::hw_random() {
            Some(v) => word ^= v,
            None => hw = false,
        }
        rng.key[i * 2] ^= word as u32;
        rng.key[i * 2 + 1] ^= (word >> 32) as u32;
    }
    rng.rekey();
    hw
}

pub fn fill(out: &mut [u8]) {
    RNG.lock().fill(out);
}

pub fn next_u64() -> u64 {
    let mut b = [0u8; 8];
    fill(&mut b);
    u64::from_le_bytes(b)
}

/// Mix more entropy (e.g. from a TPM) into the generator's key.
pub fn mix(extra: &[u8]) {
    let mut rng = RNG.lock();
    for (i, chunk) in extra.chunks(4).enumerate() {
        let mut w = [0u8; 4];
        w[..chunk.len()].copy_from_slice(chunk);
        rng.key[i % 8] ^= u32::from_le_bytes(w);
    }
    rng.rekey();
}
