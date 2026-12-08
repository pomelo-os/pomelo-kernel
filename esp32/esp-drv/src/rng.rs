// SPDX-License-Identifier: GPL-2.0-only
//! Hardware random number register.
//!
//! IMPORTANT (Espressif documentation, from memory): the RNG register returns TRUE random numbers only while an entropy
//! source is running: the RF subsystem (Wi-Fi/Bluetooth) enabled, or the SAR ADC noise source enabled as the IDF
//! `bootloader_random_enable()` does.  With neither, the output is a pseudo-random sequence derived from internal
//! state and MUST NOT be used for keys, nonces or anything security relevant.  This driver cannot detect which state the
//! chip is in.  The kernel declares it with [`Rng::declare_noise_source`] after it has actually enabled one; until then
//! [`Rng::health`] reports `NoiseNotDeclared` and [`Rng::fill_entropy`] refuses.  Even when declared, this module makes no
//! claim of cryptographic quality: it only applies a repetition check and the caller must feed the output into a proper
//! conditioner/DRBG.  [`Rng::fill_unchecked`] is for non-security uses (hash seeds, backoff jitter).
use crate::{DelayUs, Error, Mmio};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Kernel has not declared a noise source: output is PRNG-grade.
    NoiseNotDeclared,
    /// Noise declared, no repetition failure seen.
    NoiseDeclared,
    /// A repetition check failed since the last `clear_failure`; entropy requests are refused.
    Failed,
}

pub struct Rng<M: Mmio> {
    m: M,
    addr: usize,
    noise: bool,
    failed: bool,
    last: Option<u32>,
    run: u32,
    /// Minimum spacing between register reads in microseconds (hardware produces a new word only every so many cycles;
    /// reading faster returns repeats).  0 = no pacing.
    pub pace_us: u32,
    pub words_read: u64,
}

/// Number of identical consecutive words that counts as a failure (a simplified repetition-count test).
const REPEAT_LIMIT: u32 = 3;

impl<M: Mmio> Rng<M> {
    pub fn new(m: M, addr: usize) -> Self {
        Rng { m, addr, noise: false, failed: false, last: None, run: 0, pace_us: 2, words_read: 0 }
    }
    /// The kernel calls this only after it has enabled the RF subsystem or the ADC noise source.
    pub fn declare_noise_source(&mut self, enabled: bool) {
        self.noise = enabled;
        self.last = None;
        self.run = 0;
    }
    pub fn health(&self) -> Health {
        if self.failed {
            Health::Failed
        } else if self.noise {
            Health::NoiseDeclared
        } else {
            Health::NoiseNotDeclared
        }
    }
    pub fn clear_failure(&mut self) {
        self.failed = false;
        self.last = None;
        self.run = 0;
    }

    fn word<D: DelayUs>(&mut self, d: &mut D) -> u32 {
        if self.pace_us > 0 {
            d.delay_us(self.pace_us);
        }
        let w = self.m.read32(self.addr);
        self.words_read += 1;
        if self.last == Some(w) {
            self.run += 1;
            if self.run + 1 >= REPEAT_LIMIT {
                self.failed = true;
            }
        } else {
            self.run = 0;
        }
        self.last = Some(w);
        w
    }

    /// Fill from the register without any health requirement.  NOT for secrets.
    pub fn fill_unchecked<D: DelayUs>(&mut self, out: &mut [u8], d: &mut D) {
        for ch in out.chunks_mut(4) {
            let w = self.word(d).to_le_bytes();
            ch.copy_from_slice(&w[..ch.len()]);
        }
    }

    /// Fill with raw hardware output provided a noise source was declared and no repetition failure occurred.  The bytes
    /// are raw entropy-source output: condition them (hash/DRBG) before use as key material.
    pub fn fill_entropy<D: DelayUs>(&mut self, out: &mut [u8], d: &mut D) -> Result<(), Error> {
        if self.health() != Health::NoiseDeclared {
            return Err(Error::NotHealthy);
        }
        self.fill_unchecked(out, d);
        if self.failed {
            for b in out.iter_mut() {
                *b = 0; // do not leak a suspect buffer
            }
            return Err(Error::NotHealthy);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp_regs::mock::{MockMmio, Model, Regs};

    struct Seq {
        vals: std::vec::Vec<u32>,
        i: usize,
    }
    impl Model for Seq {
        fn read(&mut self, _r: &mut Regs, _a: usize) -> Option<u32> {
            let v = self.vals[self.i % self.vals.len()];
            self.i += 1;
            Some(v)
        }
    }
    struct NoDelay(u32);
    impl DelayUs for NoDelay {
        fn delay_us(&mut self, us: u32) {
            self.0 += us;
        }
    }
    const A: usize = 0x6002_60B0;

    #[test]
    fn refuses_entropy_until_declared() {
        let m = MockMmio::with_model(Seq { vals: vec![1, 2, 3, 4, 5, 6, 7], i: 0 });
        let mut r = Rng::new(&m, A);
        let mut buf = [0u8; 8];
        let mut d = NoDelay(0);
        assert_eq!(r.health(), Health::NoiseNotDeclared);
        assert_eq!(r.fill_entropy(&mut buf, &mut d), Err(Error::NotHealthy));
        assert_eq!(r.words_read, 0, "refusal must not consume hardware output");
        r.declare_noise_source(true);
        assert_eq!(r.health(), Health::NoiseDeclared);
        r.fill_entropy(&mut buf, &mut d).unwrap();
        assert_eq!(buf, [1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(d.0, 2 * 2, "paced");
    }

    #[test]
    fn unchecked_works_and_handles_odd_lengths() {
        let m = MockMmio::with_model(Seq { vals: vec![0x0403_0201, 0x0807_0605], i: 0 });
        let mut r = Rng::new(&m, A);
        r.pace_us = 0;
        let mut b = [0u8; 6];
        r.fill_unchecked(&mut b, &mut NoDelay(0));
        assert_eq!(b, [1, 2, 3, 4, 5, 6]);
        let mut e: [u8; 0] = [];
        r.fill_unchecked(&mut e, &mut NoDelay(0));
        assert_eq!(r.health(), Health::NoiseNotDeclared);
    }

    #[test]
    fn stuck_source_trips_failure_and_zeroes_output() {
        let m = MockMmio::with_model(Seq { vals: vec![0xAAAA_AAAA], i: 0 });
        let mut r = Rng::new(&m, A);
        r.declare_noise_source(true);
        let mut b = [0xFFu8; 16];
        assert_eq!(r.fill_entropy(&mut b, &mut NoDelay(0)), Err(Error::NotHealthy));
        assert_eq!(b, [0u8; 16]);
        assert_eq!(r.health(), Health::Failed);
        assert_eq!(r.fill_entropy(&mut b, &mut NoDelay(0)), Err(Error::NotHealthy));
        r.clear_failure();
        assert_eq!(r.health(), Health::NoiseDeclared);
    }

    #[test]
    fn failure_also_flagged_on_unchecked_path() {
        let m = MockMmio::with_model(Seq { vals: vec![5], i: 0 });
        let mut r = Rng::new(&m, A);
        r.declare_noise_source(true);
        r.fill_unchecked(&mut [0u8; 12], &mut NoDelay(0));
        assert_eq!(r.health(), Health::Failed);
    }
}
