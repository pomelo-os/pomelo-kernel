// SPDX-License-Identifier: GPL-2.0-only
//! ESP32 SYSTIMER backend of `TickTimer` (ESP32-P4).  UNVERIFIED and never executed: register offsets are those of
//! `esp32/esp-regs/src/regs.rs::systimer` (author's memory of the C3 TRM, assumed identical on the P4), the 16 MHz counter rate is
//! from the same memory, the base address is in `chip/p4.rs`.  Unit 0 is the free-running counter, comparator `TARGET0` (one-shot,
//! absolute) is the tick of hart 0 and `TARGET1` the tick of hart 1.  Which CPU interrupt line the alarm is routed to is the job
//! of the interrupt controller (`intc::P4Intc`), also UNVERIFIED.
use super::timer::TickTimer;
use core::ptr::{read_volatile, write_volatile};

pub struct SysTimer {
    pub base: usize,
}
impl SysTimer {
    const CONF: usize = 0x00;
    const UNIT0_OP: usize = 0x04;
    const UNIT0_VALUE_HI: usize = 0x40;
    const UNIT0_VALUE_LO: usize = 0x44;
    const TARGET_HI: usize = 0x1C; // + 8 * comparator
    const TARGET_LO: usize = 0x20;
    const TARGET_CONF: usize = 0x34; // + 4 * comparator
    const COMP_LOAD: usize = 0x50; // + 4 * comparator
    const INT_ENA: usize = 0x64;
    const INT_CLR: usize = 0x6C;
    const CONF_CLK_EN: u32 = 1 << 31;
    const CONF_UNIT0_WORK_EN: u32 = 1 << 30;
    const OP_UPDATE: u32 = 1 << 30;
    const OP_VALUE_VALID: u32 = 1 << 29;

    fn rd(&self, off: usize) -> u32 {
        // SAFETY: MMIO read (UNVERIFIED address).
        unsafe { read_volatile((self.base + off) as *const u32) }
    }
    fn wr(&self, off: usize, v: u32) {
        // SAFETY: MMIO write (UNVERIFIED address).
        unsafe { write_volatile((self.base + off) as *mut u32, v) }
    }
    /// Start unit 0 and enable the alarm interrupts of both comparators.
    pub fn init(&self) {
        self.wr(Self::CONF, self.rd(Self::CONF) | Self::CONF_CLK_EN | Self::CONF_UNIT0_WORK_EN);
        self.wr(Self::INT_ENA, self.rd(Self::INT_ENA) | 0b11);
    }
}
impl TickTimer for SysTimer {
    const HZ: u64 = 16_000_000; // UNVERIFIED
    fn now(&self) -> u64 {
        // latch the counter (UPDATE), wait for VALUE_VALID, read hi/lo (52-bit value)
        self.wr(Self::UNIT0_OP, Self::OP_UPDATE);
        while self.rd(Self::UNIT0_OP) & Self::OP_VALUE_VALID == 0 {}
        (self.rd(Self::UNIT0_VALUE_HI) as u64 & 0xF_FFFF) << 32 | self.rd(Self::UNIT0_VALUE_LO) as u64
    }
    fn arm(&self, hart: usize, deadline: u64) {
        let c = hart.min(1); // UNVERIFIED: comparator n serves hart n
        self.wr(Self::TARGET_CONF + 4 * c, 0); // one-shot, unit 0
        self.wr(Self::TARGET_HI + 8 * c, (deadline >> 32) as u32 & 0xF_FFFF);
        self.wr(Self::TARGET_LO + 8 * c, deadline as u32);
        self.wr(Self::COMP_LOAD + 4 * c, 1); // latch the target
        self.wr(Self::CONF, self.rd(Self::CONF) | (1 << (24 - c))); // TARGETn_WORK_EN
    }
    fn ack(&self, hart: usize) {
        self.wr(Self::INT_CLR, 1 << hart.min(1));
    }
}
