// SPDX-License-Identifier: GPL-2.0-only
//! Peripheral clock gate / reset (C3 SYSTEM block only).  C5/C6/P4 use PCR / HP_SYS_CLKRST whose layouts are not
//! provided: the bootloader leaves UART0/TIMG/SYSTIMER running and the kernel must not need others on those chips yet.
use crate::{Error, Mmio};
use esp_regs::regs::sysclk as c;

pub struct Sysclk<M: Mmio> {
    m: M,
    base: usize,
}

impl<M: Mmio> Sysclk<M> {
    pub fn new(m: M, base: usize) -> Self {
        Sysclk { m, base }
    }
    /// Enable the clock of the peripheral(s) in `mask` (one of the `sysclk::*` bits) and pulse its reset.
    pub fn enable_and_reset(&mut self, mask: u32) -> Result<(), Error> {
        if mask == 0 {
            return Err(Error::InvalidArg);
        }
        let ce = self.base + c::PERIP_CLK_EN0 as usize;
        let re = self.base + c::PERIP_RST_EN0 as usize;
        self.m.modify(ce, mask, mask);
        self.m.modify(re, mask, mask);
        self.m.modify(re, mask, 0);
        Ok(())
    }
    pub fn is_enabled(&self, mask: u32) -> bool {
        self.m.read32(self.base + c::PERIP_CLK_EN0 as usize) & mask == mask
    }
    pub fn disable(&mut self, mask: u32) {
        self.m.modify(self.base + c::PERIP_CLK_EN0 as usize, mask, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp_regs::mock::MockMmio;
    #[test]
    fn enable_pulses_reset_and_keeps_other_bits() {
        let m = MockMmio::new();
        m.poke(0x600C_0010, 0x4);
        let mut s = Sysclk::new(&m, 0x600C_0000);
        s.enable_and_reset(c::I2C_EXT0).unwrap();
        assert!(s.is_enabled(c::I2C_EXT0 | 0x4));
        assert_eq!(m.writes_to(0x600C_0018), vec![c::I2C_EXT0, 0]);
        s.disable(c::I2C_EXT0);
        assert!(!s.is_enabled(c::I2C_EXT0));
        assert!(s.enable_and_reset(0).is_err());
    }
}
