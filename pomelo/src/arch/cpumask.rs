// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Fixed-capacity CPU sets (`MAX_CPUS` bits) used for affinity, TLB shoot-down targets and halted-CPU bookkeeping.

use super::acpi::MAX_CPUS;
use core::sync::atomic::{AtomicU64, Ordering};

pub const WORDS: usize = MAX_CPUS.div_ceil(64);

/// A plain set of logical CPU numbers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CpuMask(pub [u64; WORDS]);

impl CpuMask {
    pub const EMPTY: CpuMask = CpuMask([0; WORDS]);
    pub const ALL: CpuMask = CpuMask([u64::MAX; WORDS]);

    /// CPUs `0..n`.
    pub fn first(n: usize) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for i in 0..n.min(MAX_CPUS) {
            m.set(i);
        }
        m
    }
    pub fn set(&mut self, cpu: usize) {
        if cpu < MAX_CPUS {
            self.0[cpu / 64] |= 1 << (cpu % 64);
        }
    }
    pub fn clear(&mut self, cpu: usize) {
        if cpu < MAX_CPUS {
            self.0[cpu / 64] &= !(1 << (cpu % 64));
        }
    }
    pub fn test(&self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.0[cpu / 64] >> (cpu % 64) & 1 != 0
    }
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|&w| w == 0)
    }
    pub fn count(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }
    pub fn and(&self, o: &CpuMask) -> CpuMask {
        CpuMask(core::array::from_fn(|i| self.0[i] & o.0[i]))
    }
    pub fn and_not(&self, o: &CpuMask) -> CpuMask {
        CpuMask(core::array::from_fn(|i| self.0[i] & !o.0[i]))
    }
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..MAX_CPUS).filter(move |&c| self.test(c))
    }
    /// Bytes in the Linux `cpu_set_t` layout (little-endian words), truncated or zero-padded to `len`.
    pub fn to_bytes(&self, len: usize) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec![0u8; len];
        for (i, b) in v.iter_mut().enumerate() {
            if i / 8 < WORDS {
                *b = (self.0[i / 8] >> (8 * (i % 8))) as u8;
            }
        }
        v
    }
    pub fn from_bytes(b: &[u8]) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for (i, &x) in b.iter().enumerate().take(WORDS * 8) {
            m.0[i / 8] |= (x as u64) << (8 * (i % 8));
        }
        m
    }
}

/// A CpuMask with atomic words (individual word updates; not a snapshot across words).
pub struct AtomicCpuMask([AtomicU64; WORDS]);

impl AtomicCpuMask {
    pub const fn new(all: bool) -> AtomicCpuMask {
        if all { AtomicCpuMask([const { AtomicU64::new(u64::MAX) }; WORDS]) } else { AtomicCpuMask([const { AtomicU64::new(0) }; WORDS]) }
    }
    pub fn load(&self) -> CpuMask {
        CpuMask(core::array::from_fn(|i| self.0[i].load(Ordering::Acquire)))
    }
    pub fn store(&self, m: &CpuMask) {
        for i in 0..WORDS {
            self.0[i].store(m.0[i], Ordering::Release);
        }
    }
    pub fn test(&self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.0[cpu / 64].load(Ordering::Acquire) >> (cpu % 64) & 1 != 0
    }
    pub fn set(&self, cpu: usize) {
        if cpu < MAX_CPUS {
            self.0[cpu / 64].fetch_or(1 << (cpu % 64), Ordering::AcqRel);
        }
    }
    pub fn clear(&self, cpu: usize) {
        if cpu < MAX_CPUS {
            self.0[cpu / 64].fetch_and(!(1 << (cpu % 64)), Ordering::AcqRel);
        }
    }
    /// Clear `cpu`; returns whether it was set.
    pub fn test_and_clear(&self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.0[cpu / 64].fetch_and(!(1 << (cpu % 64)), Ordering::AcqRel) >> (cpu % 64) & 1 != 0
    }
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|w| w.load(Ordering::Acquire) == 0)
    }
}
