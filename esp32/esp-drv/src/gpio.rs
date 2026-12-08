// SPDX-License-Identifier: GPL-2.0-only
//! GPIO + IO_MUX driver (single 32-pad bank).  Pads >= 32 (P4 has 55) are rejected.
use crate::{Error, Mmio};
use esp_regs::regs::{gpio as g, iomux as io};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pull {
    None,
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntKind {
    Off,
    Rising,
    Falling,
    AnyEdge,
    LowLevel,
    HighLevel,
}

pub struct Gpio<M: Mmio> {
    m: M,
    gpio: usize,
    iomux: usize,
    npins: u8,
}

impl<M: Mmio> Gpio<M> {
    /// `npins` is clamped to 32 (single bank).
    pub fn new(m: M, gpio_base: usize, iomux_base: usize, npins: u8) -> Self {
        Gpio { m, gpio: gpio_base, iomux: iomux_base, npins: npins.min(32) }
    }
    fn chk(&self, pin: u8) -> Result<(), Error> {
        if pin < self.npins { Ok(()) } else { Err(Error::InvalidArg) }
    }
    fn g_rd(&self, off: u32) -> u32 {
        self.m.read32(self.gpio + off as usize)
    }
    fn g_wr(&self, off: u32, v: u32) {
        self.m.write32(self.gpio + off as usize, v)
    }
    fn pad(&self, pin: u8) -> usize {
        self.iomux + io::PAD0 as usize + 4 * pin as usize
    }
    fn pad_set(&self, pin: u8, mask: u32, val: u32) {
        self.m.modify(self.pad(pin), mask, val)
    }
    fn pull_bits(pull: Pull) -> u32 {
        match pull {
            Pull::None => 0,
            Pull::Up => io::FUN_WPU,
            Pull::Down => io::FUN_WPD,
        }
    }

    /// Route the pad to the GPIO matrix (function 1) as a plain input with optional pull.
    pub fn set_input(&mut self, pin: u8, pull: Pull) -> Result<(), Error> {
        self.chk(pin)?;
        self.pad_set(
            pin,
            io::MCU_SEL_MASK | io::FUN_IE | io::FUN_WPU | io::FUN_WPD | io::MCU_OE,
            (io::FUNC_GPIO << io::MCU_SEL_SHIFT) | io::FUN_IE | Self::pull_bits(pull),
        );
        self.g_wr(g::ENABLE_W1TC, 1 << pin);
        Ok(())
    }
    /// Plain push-pull output driving `level`.  Input buffer stays enabled so `read` returns the pad level.
    pub fn set_output(&mut self, pin: u8, level: bool) -> Result<(), Error> {
        self.chk(pin)?;
        self.pad_set(
            pin,
            io::MCU_SEL_MASK | io::FUN_IE | io::FUN_WPU | io::FUN_WPD,
            (io::FUNC_GPIO << io::MCU_SEL_SHIFT) | io::FUN_IE,
        );
        self.m.write32(self.gpio + g::FUNC_OUT_SEL_CFG0 as usize + 4 * pin as usize, g::OUT_SEL_SIMPLE_GPIO);
        self.write(pin, level)?;
        self.g_wr(g::ENABLE_W1TS, 1 << pin);
        Ok(())
    }
    pub fn set_open_drain(&mut self, pin: u8, on: bool) -> Result<(), Error> {
        self.chk(pin)?;
        let off = g::PIN0 as usize + 4 * pin as usize;
        self.m.modify(self.gpio + off, g::PIN_PAD_DRIVER, if on { g::PIN_PAD_DRIVER } else { 0 });
        Ok(())
    }
    pub fn set_pull(&mut self, pin: u8, pull: Pull) -> Result<(), Error> {
        self.chk(pin)?;
        self.pad_set(pin, io::FUN_WPU | io::FUN_WPD, Self::pull_bits(pull));
        Ok(())
    }
    pub fn write(&mut self, pin: u8, level: bool) -> Result<(), Error> {
        self.chk(pin)?;
        self.g_wr(if level { g::OUT_W1TS } else { g::OUT_W1TC }, 1 << pin);
        Ok(())
    }
    pub fn read(&self, pin: u8) -> Result<bool, Error> {
        self.chk(pin)?;
        Ok(self.g_rd(g::IN) & (1 << pin) != 0)
    }
    pub fn toggle(&mut self, pin: u8) -> Result<(), Error> {
        self.chk(pin)?;
        let cur = self.g_rd(g::OUT) & (1 << pin) != 0;
        self.write(pin, !cur)
    }
    /// Select an IO_MUX function (0..=7) instead of the GPIO matrix; function numbers are pad specific.
    pub fn set_function(&mut self, pin: u8, func: u8) -> Result<(), Error> {
        self.chk(pin)?;
        if func > 7 {
            return Err(Error::InvalidArg);
        }
        self.pad_set(pin, io::MCU_SEL_MASK, (func as u32) << io::MCU_SEL_SHIFT);
        Ok(())
    }
    /// Drive a pad from a peripheral output signal through the matrix (`signal` < 128).
    pub fn connect_out(&mut self, pin: u8, signal: u32, invert: bool) -> Result<(), Error> {
        self.chk(pin)?;
        if signal > 128 {
            return Err(Error::InvalidArg);
        }
        self.pad_set(pin, io::MCU_SEL_MASK, io::FUNC_GPIO << io::MCU_SEL_SHIFT);
        let v = signal | if invert { g::OUT_SEL_INV } else { 0 };
        self.m.write32(self.gpio + g::FUNC_OUT_SEL_CFG0 as usize + 4 * pin as usize, v);
        self.g_wr(g::ENABLE_W1TS, 1 << pin);
        Ok(())
    }
    /// Feed a peripheral input signal from a pad through the matrix.
    pub fn connect_in(&mut self, pin: u8, signal: u32, invert: bool) -> Result<(), Error> {
        self.chk(pin)?;
        if signal >= 128 {
            return Err(Error::InvalidArg);
        }
        self.pad_set(pin, io::MCU_SEL_MASK | io::FUN_IE, (io::FUNC_GPIO << io::MCU_SEL_SHIFT) | io::FUN_IE);
        let v = (pin as u32) | g::IN_SEL_MATRIX | if invert { g::IN_INV } else { 0 };
        self.m.write32(self.gpio + g::FUNC_IN_SEL_CFG0 as usize + 4 * signal as usize, v);
        Ok(())
    }

    pub fn set_interrupt(&mut self, pin: u8, kind: IntKind) -> Result<(), Error> {
        self.chk(pin)?;
        let (ty, ena) = match kind {
            IntKind::Off => (0, 0),
            IntKind::Rising => (g::INT_RISING, g::PIN_INT_ENA_CPU),
            IntKind::Falling => (g::INT_FALLING, g::PIN_INT_ENA_CPU),
            IntKind::AnyEdge => (g::INT_ANY_EDGE, g::PIN_INT_ENA_CPU),
            IntKind::LowLevel => (g::INT_LOW, g::PIN_INT_ENA_CPU),
            IntKind::HighLevel => (g::INT_HIGH, g::PIN_INT_ENA_CPU),
        };
        let off = g::PIN0 as usize + 4 * pin as usize;
        self.m.modify(self.gpio + off, g::PIN_INT_TYPE_MASK | g::PIN_INT_ENA_MASK, (ty << g::PIN_INT_TYPE_SHIFT) | ena);
        self.g_wr(g::STATUS_W1TC, 1 << pin);
        Ok(())
    }
    /// Pending interrupt bitmap.
    pub fn pending(&self) -> u32 {
        self.g_rd(g::STATUS)
    }
    pub fn clear_pending(&mut self, mask: u32) {
        self.g_wr(g::STATUS_W1TC, mask)
    }
    /// Read and clear pending (for the ISR); level interrupts re-fire while the level persists.
    pub fn take_pending(&mut self) -> u32 {
        let p = self.pending();
        self.clear_pending(p);
        p
    }
    /// Strapping-pin sample at reset.
    pub fn strapping(&self) -> u32 {
        self.g_rd(g::STRAP)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use esp_regs::mock::MockMmio;

    const G: usize = 0x6000_4000;
    const IOM: usize = 0x6000_9000;

    fn setup() -> (MockMmio, GpioHandle) {
        let (m, h) = GpioModel::new(G);
        (MockMmio::with_model(m), h)
    }

    #[test]
    fn output_and_readback() {
        let (m, _h) = setup();
        let mut gp = Gpio::new(&m, G, IOM, 22);
        gp.set_output(5, true).unwrap();
        assert!(gp.read(5).unwrap());
        gp.toggle(5).unwrap();
        assert!(!gp.read(5).unwrap());
        assert_eq!(m.peek(G + 0x554 + 20), 128);
        let pad = m.peek(IOM + 4 + 20);
        assert_eq!((pad >> 12) & 7, 1);
        assert_ne!(pad & io::FUN_IE, 0);
        assert_eq!(m.peek(G + g::ENABLE as usize) & (1 << 5), 1 << 5);
    }

    #[test]
    fn input_pull_and_external_level() {
        let (m, h) = setup();
        let mut gp = Gpio::new(&m, G, IOM, 22);
        gp.set_input(3, Pull::Up).unwrap();
        assert_eq!(m.peek(IOM + 4 + 12) & (io::FUN_WPU | io::FUN_WPD), io::FUN_WPU);
        gp.set_pull(3, Pull::Down).unwrap();
        assert_eq!(m.peek(IOM + 4 + 12) & (io::FUN_WPU | io::FUN_WPD), io::FUN_WPD);
        h.borrow_mut().ext_in = 1 << 3;
        assert!(gp.read(3).unwrap());
        assert_eq!(m.peek(G + g::ENABLE as usize) & (1 << 3), 0);
    }

    #[test]
    fn pin_range_checked() {
        let (m, _h) = setup();
        let mut gp = Gpio::new(&m, G, IOM, 22);
        assert_eq!(gp.set_output(22, true), Err(Error::InvalidArg));
        assert_eq!(gp.read(40), Err(Error::InvalidArg));
        assert_eq!(gp.set_interrupt(31, IntKind::Rising), Err(Error::InvalidArg));
        let gp2 = Gpio::new(&m, G, IOM, 55); // clamps to 32
        assert_eq!(gp2.read(32), Err(Error::InvalidArg));
        assert!(gp2.read(31).is_ok());
    }

    #[test]
    fn interrupts() {
        let (m, h) = setup();
        let mut gp = Gpio::new(&m, G, IOM, 22);
        gp.set_input(7, Pull::None).unwrap();
        gp.set_interrupt(7, IntKind::Falling).unwrap();
        let v = m.peek(G + 0x74 + 28);
        assert_eq!((v >> 7) & 7, 2);
        assert_ne!(v & g::PIN_INT_ENA_CPU, 0);
        h.borrow_mut().status = 1 << 7;
        assert_eq!(gp.pending(), 1 << 7);
        assert_eq!(gp.take_pending(), 1 << 7);
        assert_eq!(gp.pending(), 0);
        gp.set_interrupt(7, IntKind::Off).unwrap();
        assert_eq!(m.peek(G + 0x74 + 28) & g::PIN_INT_ENA_MASK, 0);
    }

    #[test]
    fn matrix_routing_and_open_drain() {
        let (m, _h) = setup();
        let mut gp = Gpio::new(&m, G, IOM, 22);
        gp.connect_out(9, 45, true).unwrap();
        assert_eq!(m.peek(G + 0x554 + 36), 45 | g::OUT_SEL_INV);
        gp.connect_in(10, 46, false).unwrap();
        assert_eq!(m.peek(G + 0x154 + 4 * 46), 10 | g::IN_SEL_MATRIX);
        assert!(gp.connect_in(10, 128, false).is_err());
        gp.set_open_drain(2, true).unwrap();
        assert_ne!(m.peek(G + 0x74 + 8) & g::PIN_PAD_DRIVER, 0);
        gp.set_function(4, 2).unwrap();
        assert_eq!((m.peek(IOM + 4 + 16) >> 12) & 7, 2);
        assert!(gp.set_function(4, 8).is_err());
    }
}
