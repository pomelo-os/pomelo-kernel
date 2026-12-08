// SPDX-License-Identifier: GPL-2.0-only
//! `RamNor`: a NOR flash model on any byte memory (a `Vec` on the host, a fixed RAM window on QEMU) that does not need the
//! heap for its array.  Semantics as real NOR: program ANDs (bits only go 1 -> 0), erase sets a unit to 0xFF, per-unit erase
//! counters, and power-cut injection: after `cut_at` steps (one step = one programmed byte or 1/16 of an erase) every operation fails
//! with `PowerLoss` until `power_on`; the interrupted step is clean or torn (random subset of bits changed).
//! Not a replacement for `nor_sim::SimNor` (which also speaks the SPI command set); it is what the QEMU kernel tests run on
//! because the 224 KiB kernel heap cannot hold a 1 MiB array.
use alloc::vec::Vec;
use nor_core::{Error, NorFlash, Result, check_range};

pub struct RamNor<M: AsRef<[u8]> + AsMut<[u8]>> {
    mem: M,
    unit: u32,
    counts: Vec<u32>,
    pub steps: u64,
    pub cut_at: Option<u64>,
    pub torn: bool,
    dead: bool,
    rng: u64,
    pub programs: u64,
    pub erases: u64,
}

impl<M: AsRef<[u8]> + AsMut<[u8]>> RamNor<M> {
    /// `mem` is used as is (call [`RamNor::blank`] for a factory-fresh chip).  `unit` = erase size, power of two.
    pub fn new(mem: M, unit: u32) -> Self {
        let n = mem.as_ref().len() / unit as usize;
        RamNor { mem, unit, counts: alloc::vec![0; n], steps: 0, cut_at: None, torn: false, dead: false, rng: 0x9E37_79B9_7F4A_7C15, programs: 0, erases: 0 }
    }
    pub fn blank(&mut self) {
        self.mem.as_mut().fill(0xFF);
    }
    pub fn mem(&self) -> &[u8] {
        self.mem.as_ref()
    }
    pub fn into_mem(self) -> M {
        self.mem
    }
    pub fn erase_counts(&self) -> &[u32] {
        &self.counts
    }
    pub fn power_on(&mut self) {
        self.dead = false;
        self.cut_at = None;
    }
    pub fn is_dead(&self) -> bool {
        self.dead
    }
    fn rnd(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }
    /// Account one step; true when power is cut at this very step.
    fn step(&mut self) -> bool {
        let cut = self.cut_at == Some(self.steps);
        self.steps += 1;
        if cut {
            self.dead = true;
        }
        cut
    }
}

impl<M: AsRef<[u8]> + AsMut<[u8]>> NorFlash for RamNor<M> {
    fn capacity(&self) -> u32 {
        self.mem.as_ref().len() as u32
    }
    fn erase_size(&self) -> u32 {
        self.unit
    }
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()> {
        if self.dead {
            return Err(Error::PowerLoss);
        }
        check_range(addr, buf.len(), self.capacity())?;
        buf.copy_from_slice(&self.mem.as_ref()[addr as usize..addr as usize + buf.len()]);
        Ok(())
    }
    fn program(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        if self.dead {
            return Err(Error::PowerLoss);
        }
        check_range(addr, data.len(), self.capacity())?;
        self.programs += 1;
        for (i, &d) in data.iter().enumerate() {
            let a = addr as usize + i;
            if self.step() {
                if self.torn {
                    // some of the zero bits of this byte took effect
                    let keep = (self.rnd() & 0xFF) as u8;
                    let old = self.mem.as_ref()[a];
                    self.mem.as_mut()[a] = old & (d | keep);
                }
                return Err(Error::PowerLoss);
            }
            self.mem.as_mut()[a] &= d;
        }
        Ok(())
    }
    fn erase(&mut self, addr: u32, len: u32) -> Result<()> {
        if self.dead {
            return Err(Error::PowerLoss);
        }
        if addr % self.unit != 0 || len % self.unit != 0 {
            return Err(Error::Unaligned);
        }
        check_range(addr, len as usize, self.capacity())?;
        let slice = (self.unit / 16) as usize;
        let mut a = addr;
        while a < addr + len {
            self.counts[(a / self.unit) as usize] += 1;
            self.erases += 1;
            for k in 0..16usize {
                let o = a as usize + k * slice;
                if self.step() {
                    if self.torn {
                        // half-erased slice: a random subset of bits went back to 1
                        for j in 0..slice {
                            let r = (self.rnd() & 0xFF) as u8;
                            let old = self.mem.as_ref()[o + j];
                            self.mem.as_mut()[o + j] = old | r;
                        }
                    }
                    return Err(Error::PowerLoss);
                }
                self.mem.as_mut()[o..o + slice].fill(0xFF);
            }
            a += self.unit;
        }
        Ok(())
    }
}

/// Backing memory of a [`RamNor`]: heap (host tests) or a fixed RAM window (QEMU kernel tests).
pub enum Mem {
    Heap(Vec<u8>),
    Raw(&'static mut [u8]),
}
impl AsRef<[u8]> for Mem {
    fn as_ref(&self) -> &[u8] {
        match self {
            Mem::Heap(v) => v,
            Mem::Raw(r) => r,
        }
    }
}
impl AsMut<[u8]> for Mem {
    fn as_mut(&mut self) -> &mut [u8] {
        match self {
            Mem::Heap(v) => v,
            Mem::Raw(r) => r,
        }
    }
}
