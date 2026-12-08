// SPDX-License-Identifier: GPL-2.0-only
//! SYSTIMER: 52-bit free-running counter (UNIT0) at 16 MHz plus three one-shot comparators.
//! UNIT0 is the monotonic clock; comparators 0..=2 are the alarms the kernel tick/hrtimer code programs.
use crate::{Error, Mmio};
use esp_regs::regs::systimer as s;

pub const TICKS_PER_US: u64 = 16;
const SPIN: u32 = 10_000;

pub struct SysTimer<M: Mmio> {
    m: M,
    base: usize,
}

pub const fn us_to_ticks(us: u64) -> u64 {
    us.saturating_mul(TICKS_PER_US)
}
pub const fn ticks_to_us(t: u64) -> u64 {
    t / TICKS_PER_US
}

impl<M: Mmio> SysTimer<M> {
    pub fn new(m: M, base: usize) -> Self {
        SysTimer { m, base }
    }
    fn rd(&self, o: u32) -> u32 {
        self.m.read32(self.base + o as usize)
    }
    fn wr(&self, o: u32, v: u32) {
        self.m.write32(self.base + o as usize, v)
    }
    /// Enable the module clock and UNIT0 counting.  The counter is shared with the bootloader and is NOT reset.
    pub fn init(&mut self) {
        let c = self.rd(s::CONF);
        self.wr(s::CONF, c | s::CONF_CLK_EN | s::CONF_UNIT0_WORK_EN);
    }
    /// Latch and read UNIT0 (52 bits).
    pub fn now_ticks(&self) -> Result<u64, Error> {
        self.wr(s::UNIT0_OP, s::OP_UPDATE);
        for _ in 0..SPIN {
            if self.rd(s::UNIT0_OP) & s::OP_VALUE_VALID != 0 {
                let hi = self.rd(s::UNIT0_VALUE_HI) & s::HI_MASK;
                let lo = self.rd(s::UNIT0_VALUE_LO);
                return Ok(((hi as u64) << 32) | lo as u64);
            }
        }
        Err(Error::Timeout)
    }
    pub fn now_us(&self) -> Result<u64, Error> {
        self.now_ticks().map(ticks_to_us)
    }
    fn regs_for(n: u8) -> Result<(u32, u32, u32, u32, u32, u32), Error> {
        match n {
            0 => Ok((s::TARGET0_HI, s::TARGET0_LO, s::TARGET0_CONF, s::COMP0_LOAD, s::CONF_TARGET0_WORK_EN, 1)),
            1 => Ok((s::TARGET1_HI, s::TARGET1_LO, s::TARGET1_CONF, s::COMP1_LOAD, s::CONF_TARGET1_WORK_EN, 2)),
            2 => Ok((s::TARGET2_HI, s::TARGET2_LO, s::TARGET2_CONF, s::COMP2_LOAD, s::CONF_TARGET2_WORK_EN, 4)),
            _ => Err(Error::InvalidArg),
        }
    }
    /// Arm one-shot alarm `n` at absolute tick `at` (UNIT0 time base).  Whether a target already in the past fires
    /// immediately is UNVERIFIED; use [`SysTimer::set_alarm_in`] which keeps a margin.
    pub fn set_alarm(&mut self, n: u8, at: u64) -> Result<(), Error> {
        let (hi, lo, conf, load, work, bit) = Self::regs_for(n)?;
        if at >> 52 != 0 {
            return Err(Error::InvalidArg);
        }
        self.wr(s::INT_CLR, bit);
        self.wr(hi, (at >> 32) as u32 & s::HI_MASK);
        self.wr(lo, at as u32);
        // one-shot (PERIOD_MODE = 0), compare against UNIT0 (TIMER_UNIT_SEL = 0)
        self.wr(conf, 0);
        self.wr(load, 1);
        let c = self.rd(s::CONF);
        self.wr(s::CONF, c | work);
        let e = self.rd(s::INT_ENA);
        self.wr(s::INT_ENA, e | bit);
        Ok(())
    }
    /// Alarm `delta_us` from now, never closer than `MIN_MARGIN_TICKS`.
    pub fn set_alarm_in(&mut self, n: u8, delta_us: u64) -> Result<u64, Error> {
        const MIN_MARGIN_TICKS: u64 = 32;
        let now = self.now_ticks()?;
        let at = now.saturating_add(us_to_ticks(delta_us).max(MIN_MARGIN_TICKS));
        self.set_alarm(n, at)?;
        Ok(at)
    }
    pub fn cancel_alarm(&mut self, n: u8) -> Result<(), Error> {
        let (_, _, _, _, work, bit) = Self::regs_for(n)?;
        let c = self.rd(s::CONF);
        self.wr(s::CONF, c & !work);
        let e = self.rd(s::INT_ENA);
        self.wr(s::INT_ENA, e & !bit);
        self.wr(s::INT_CLR, bit);
        Ok(())
    }
    pub fn alarm_pending(&self, n: u8) -> Result<bool, Error> {
        let (_, _, _, _, _, bit) = Self::regs_for(n)?;
        Ok(self.rd(s::INT_ST) & bit != 0)
    }
    pub fn ack_alarm(&mut self, n: u8) -> Result<(), Error> {
        let (_, _, _, _, _, bit) = Self::regs_for(n)?;
        self.wr(s::INT_CLR, bit);
        Ok(())
    }
}

/// Adapter so [`i2c_core::Env`] (and any other busy-wait) can use the SYSTIMER as time base.
pub struct SysTimerEnv<'a, M: Mmio>(pub &'a SysTimer<M>);
impl<M: Mmio> i2c_core::Env for SysTimerEnv<'_, M> {
    fn now_us(&mut self) -> u64 {
        self.0.now_us().unwrap_or(0)
    }
    fn wait(&mut self, _max_us: u32) {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use esp_regs::mock::MockMmio;
    const B: usize = 0x6002_3000;

    fn setup() -> (MockMmio, SysHandle) {
        let (m, h) = SysModel::new(B);
        (MockMmio::with_model(m), h)
    }

    #[test]
    fn init_sets_enable_bits_without_clobbering() {
        let (m, _h) = setup();
        m.poke(B, 0x0000_00FF);
        let mut t = SysTimer::new(&m, B);
        t.init();
        let c = m.peek(B);
        assert_eq!(c & 0xFF, 0xFF);
        assert_ne!(c & s::CONF_CLK_EN, 0);
        assert_ne!(c & s::CONF_UNIT0_WORK_EN, 0);
    }

    #[test]
    fn reads_52_bit_counter_and_is_monotonic() {
        let (m, h) = setup();
        let t = SysTimer::new(&m, B);
        h.borrow_mut().counter = 0x0005_0000_FFFF_FFF0;
        let a = t.now_ticks().unwrap();
        assert_eq!(a, 0x0005_0000_FFFF_FFF0);
        h.borrow_mut().counter += 0x20; // crosses the 32-bit boundary
        let b = t.now_ticks().unwrap();
        assert_eq!(b, 0x0005_0001_0000_0010);
        assert!(b > a);
        h.borrow_mut().counter = u64::MAX; // top bits beyond 52 are masked
        assert_eq!(t.now_ticks().unwrap(), (1u64 << 52) - 1);
        assert_eq!(t.now_us().unwrap(), ((1u64 << 52) - 1) / 16);
    }

    #[test]
    fn times_out_if_value_never_valid() {
        let (m, h) = setup();
        h.borrow_mut().never_valid = true;
        let t = SysTimer::new(&m, B);
        assert_eq!(t.now_ticks(), Err(Error::Timeout));
    }

    #[test]
    fn alarm_fires_once_ack_clears() {
        let (m, h) = setup();
        let mut t = SysTimer::new(&m, B);
        t.init();
        h.borrow_mut().counter = 1000;
        let at = t.set_alarm_in(1, 100).unwrap();
        assert_eq!(at, 1000 + 1600);
        assert!(!t.alarm_pending(1).unwrap());
        h.borrow_mut().counter = 2599;
        assert!(!t.alarm_pending(1).unwrap());
        h.borrow_mut().counter = 2600;
        assert!(t.alarm_pending(1).unwrap());
        assert!(!t.alarm_pending(0).unwrap());
        t.ack_alarm(1).unwrap();
        assert!(!t.alarm_pending(1).unwrap());
        // comparator target registers hold the 52-bit value split hi/lo
        t.set_alarm(2, 0x0003_0000_0001).unwrap();
        assert_eq!(m.peek(B + s::TARGET2_HI as usize), 0x3);
        assert_eq!(m.peek(B + s::TARGET2_LO as usize), 0x1);
        assert_eq!(t.set_alarm(3, 0), Err(Error::InvalidArg));
        assert_eq!(t.set_alarm(0, 1 << 52), Err(Error::InvalidArg));
    }

    #[test]
    fn minimum_margin_and_cancel() {
        let (m, h) = setup();
        let mut t = SysTimer::new(&m, B);
        t.init();
        h.borrow_mut().counter = 500;
        assert_eq!(t.set_alarm_in(0, 0).unwrap(), 532);
        t.cancel_alarm(0).unwrap();
        h.borrow_mut().counter = 10_000;
        assert!(!t.alarm_pending(0).unwrap());
        assert_eq!(m.peek(B + s::CONF as usize) & s::CONF_TARGET0_WORK_EN, 0);
    }

    #[test]
    fn unit_conversions() {
        assert_eq!(us_to_ticks(1_000_000), 16_000_000);
        assert_eq!(us_to_ticks(u64::MAX), u64::MAX);
        assert_eq!(ticks_to_us(31), 1);
    }
}
