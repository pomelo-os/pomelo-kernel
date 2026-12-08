// SPDX-License-Identifier: GPL-2.0-only
//! UART driver: polled access plus an interrupt-driven FIFO <-> ring buffer path.
//!
//! Interrupt use: unmask the UART source in the interrupt controller, call [`Uart::enable_interrupts`], then call
//! [`Uart::handle_irq`] from the ISR.  `write`/`read` move bytes through the rings; the kernel serialises ISR vs thread.
use crate::{Chip, Error, Mmio};
use crate::ring::Ring;
use esp_regs::regs::uart as r;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parity {
    None,
    Even,
    Odd,
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub baud: u32,
    /// Frequency of the selected UART source clock (C3 default APB = 80 MHz when selected by this driver).
    pub src_hz: u32,
    pub data_bits: u8, // 5..=8
    pub parity: Parity,
    pub two_stop: bool,
}

impl Config {
    pub const fn new_8n1(baud: u32, src_hz: u32) -> Self {
        Config { baud, src_hz, data_bits: 8, parity: Parity::None, two_stop: false }
    }
}

/// ESP divider: `baud = src / (int + frac/16)`.  Returns `(int, frac)` or `None` if not representable.
pub fn divisor(src_hz: u32, baud: u32) -> Option<(u32, u32)> {
    if baud == 0 || src_hz == 0 || baud > src_hz {
        return None;
    }
    let x16 = ((src_hz as u64) * 16 + (baud as u64) / 2) / baud as u64;
    let int = (x16 >> 4) as u32;
    let frac = (x16 & 15) as u32;
    if int == 0 || int > 0xFFF { None } else { Some((int, frac)) }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_bytes: u32,
    pub tx_bytes: u32,
    /// Bytes dropped because the software RX ring was full.
    pub rx_dropped: u32,
    pub parity_err: u32,
    pub frame_err: u32,
    /// Hardware FIFO overflow events.
    pub hw_overflow: u32,
    pub breaks: u32,
}

pub struct Uart<M: Mmio, const RX: usize, const TX: usize> {
    m: M,
    base: usize,
    lay: r::Layout,
    rx: Ring<RX>,
    tx: Ring<TX>,
    pub stats: Stats,
    irq_on: bool,
}

const RX_FULL_THRHD: u32 = 32;
const TX_EMPTY_THRHD: u32 = 16;
const RX_TOUT_SYMS: u32 = 10;
const SPIN_LIMIT: u32 = 2_000_000;

impl<M: Mmio, const RX: usize, const TX: usize> Uart<M, RX, TX> {
    pub fn new(m: M, base: usize, chip: Chip) -> Self {
        Uart { m, base, lay: r::layout(chip), rx: Ring::new(), tx: Ring::new(), stats: Stats::default(), irq_on: false }
    }
    pub fn into_mmio(self) -> M {
        self.m
    }
    fn rd(&self, off: u32) -> u32 {
        self.m.read32(self.base + off as usize)
    }
    fn wr(&self, off: u32, v: u32) {
        self.m.write32(self.base + off as usize, v)
    }

    /// Program framing and baud rate.  Where the layout knows the clock-select register (C3) it selects APB and enables
    /// the source clock; elsewhere it leaves the bootloader's selection and `cfg.src_hz` must describe it.
    pub fn configure(&mut self, cfg: &Config) -> Result<(), Error> {
        if !(5..=8).contains(&cfg.data_bits) {
            return Err(Error::InvalidArg);
        }
        let (int, frac) = divisor(cfg.src_hz, cfg.baud).ok_or(Error::InvalidArg)?;
        if let Some(cc) = self.lay.clk_conf {
            let mut v = self.rd(cc);
            v = r::CLK_CONF_SCLK_SEL.set(v, r::CLK_SEL_APB);
            v |= r::CLK_CONF_SCLK_EN | r::CLK_CONF_TX_SCLK_EN | r::CLK_CONF_RX_SCLK_EN;
            v &= !r::CLK_CONF_RST_CORE;
            // dividers a/b/num: integer prescaler 1 (DIV_NUM = 0), no fraction
            v = r::CLK_CONF_DIV_NUM.set(v, 0);
            self.wr(cc, v);
        }
        self.wr(r::CLKDIV, r::CLKDIV_INT.val(int) | r::CLKDIV_FRAG.val(frac));
        let mut c0 = self.rd(r::CONF0);
        c0 = r::CONF0_BIT_NUM.set(c0, (cfg.data_bits - 5) as u32);
        c0 = r::CONF0_STOP_BITS.set(c0, if cfg.two_stop { 3 } else { 1 });
        c0 &= !(r::CONF0_PARITY_EN | r::CONF0_PARITY_ODD);
        match cfg.parity {
            Parity::None => {}
            Parity::Even => c0 |= r::CONF0_PARITY_EN,
            Parity::Odd => c0 |= r::CONF0_PARITY_EN | r::CONF0_PARITY_ODD,
        }
        self.wr(r::CONF0, c0);
        Ok(())
    }

    /// Hardware FIFO fill levels `(rx, tx)`.
    pub fn fifo_levels(&self) -> (u32, u32) {
        let st = self.rd(r::STATUS);
        (r::ST_RXFIFO_CNT.get(st), r::ST_TXFIFO_CNT.get(st))
    }

    // ---- polled ----
    pub fn poll_write_byte(&mut self, b: u8) -> Result<(), Error> {
        for _ in 0..SPIN_LIMIT {
            if self.fifo_levels().1 < self.lay.fifo_depth {
                self.wr(r::FIFO, b as u32);
                self.stats.tx_bytes = self.stats.tx_bytes.wrapping_add(1);
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }
    pub fn poll_write(&mut self, data: &[u8]) -> Result<(), Error> {
        for &b in data {
            self.poll_write_byte(b)?;
        }
        Ok(())
    }
    pub fn poll_read_byte(&mut self) -> Option<u8> {
        if self.fifo_levels().0 == 0 {
            return None;
        }
        self.stats.rx_bytes = self.stats.rx_bytes.wrapping_add(1);
        Some((self.rd(r::FIFO) & 0xFF) as u8)
    }
    /// Wait until the TX FIFO is empty.
    pub fn poll_flush(&mut self) -> Result<(), Error> {
        for _ in 0..SPIN_LIMIT {
            if self.fifo_levels().1 == 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }

    // ---- interrupt-driven ----
    pub fn enable_interrupts(&mut self) {
        let mut c1 = self.rd(r::CONF1);
        c1 = r::CONF1_RXFULL_THRHD.set(c1, RX_FULL_THRHD);
        c1 = r::CONF1_TXEMPTY_THRHD.set(c1, TX_EMPTY_THRHD);
        self.wr(r::CONF1, c1);
        let mut t = self.rd(self.lay.tout_reg);
        t = self.lay.tout_thrhd.set(t, RX_TOUT_SYMS);
        t |= self.lay.tout_en;
        self.wr(self.lay.tout_reg, t);
        self.wr(r::INT_CLR, 0xFFFF_FFFF);
        self.wr(r::INT_ENA, r::INT_RXFIFO_FULL | r::INT_RXFIFO_TOUT | r::INT_ALL_ERR);
        self.irq_on = true;
    }
    pub fn disable_interrupts(&mut self) {
        self.wr(r::INT_ENA, 0);
        self.irq_on = false;
    }
    /// Queue bytes for transmission (non-blocking); returns how many fit in the software ring.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let n = self.tx.push_slice(data);
        self.kick_tx();
        n
    }
    /// Pop received bytes from the software ring.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        self.rx.pop_slice(out)
    }
    pub fn rx_available(&self) -> usize {
        self.rx.len()
    }
    pub fn tx_pending(&self) -> usize {
        self.tx.len()
    }

    fn kick_tx(&mut self) {
        let depth = self.lay.fifo_depth;
        loop {
            let (_, txc) = self.fifo_levels();
            if txc >= depth {
                break;
            }
            match self.tx.pop() {
                Some(b) => {
                    self.wr(r::FIFO, b as u32);
                    self.stats.tx_bytes = self.stats.tx_bytes.wrapping_add(1);
                }
                None => break,
            }
        }
        if self.irq_on {
            let ena = self.rd(r::INT_ENA);
            if self.tx.is_empty() {
                self.wr(r::INT_ENA, ena & !r::INT_TXFIFO_EMPTY);
            } else {
                self.wr(r::INT_CLR, r::INT_TXFIFO_EMPTY);
                self.wr(r::INT_ENA, ena | r::INT_TXFIFO_EMPTY);
            }
        }
    }

    /// Interrupt service routine body.  Returns the raw status that was handled.
    pub fn handle_irq(&mut self) -> u32 {
        let st = self.rd(r::INT_ST);
        if st == 0 {
            return 0;
        }
        if st & (r::INT_RXFIFO_FULL | r::INT_RXFIFO_TOUT | r::INT_RXFIFO_OVF) != 0 {
            // bounded by the FIFO depth + slack so a stuck status cannot hang the ISR
            let mut guard = self.lay.fifo_depth * 2;
            while self.fifo_levels().0 > 0 && guard > 0 {
                guard -= 1;
                let b = (self.rd(r::FIFO) & 0xFF) as u8;
                self.stats.rx_bytes = self.stats.rx_bytes.wrapping_add(1);
                if !self.rx.push(b) {
                    self.stats.rx_dropped = self.stats.rx_dropped.wrapping_add(1);
                }
            }
        }
        if st & r::INT_PARITY_ERR != 0 {
            self.stats.parity_err = self.stats.parity_err.wrapping_add(1);
        }
        if st & r::INT_FRM_ERR != 0 {
            self.stats.frame_err = self.stats.frame_err.wrapping_add(1);
        }
        if st & r::INT_RXFIFO_OVF != 0 {
            self.stats.hw_overflow = self.stats.hw_overflow.wrapping_add(1);
        }
        if st & r::INT_BRK_DET != 0 {
            self.stats.breaks = self.stats.breaks.wrapping_add(1);
        }
        self.wr(r::INT_CLR, st);
        if st & r::INT_TXFIFO_EMPTY != 0 {
            self.kick_tx();
        }
        st
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use esp_regs::mock::MockMmio;

    const B: usize = 0x6000_0000;

    #[test]
    fn divisor_math() {
        assert_eq!(divisor(80_000_000, 115_200), Some((694, 7)));
        assert_eq!(divisor(80_000_000, 0), None);
        assert_eq!(divisor(1_000_000, 2_000_000), None);
        assert_eq!(divisor(80_000_000, 1), None); // int > 4095
        let (i, f) = divisor(40_000_000, 921_600).unwrap();
        let eff = 40_000_000f64 / (i as f64 + f as f64 / 16.0);
        assert!((eff - 921_600.0).abs() / 921_600.0 < 0.01);
    }

    fn mk() -> (MockMmio, UartHandle) {
        let (model, h) = UartModel::new(B, 128);
        (MockMmio::with_model(model), h)
    }

    #[test]
    fn configure_8n1() {
        let (m, _h) = mk();
        let mut u: Uart<&MockMmio, 64, 64> = Uart::new(&m, B, Chip::C3);
        u.configure(&Config::new_8n1(115_200, 80_000_000)).unwrap();
        let d = m.peek(B + r::CLKDIV as usize);
        assert_eq!(r::CLKDIV_INT.get(d), 694);
        assert_eq!(r::CLKDIV_FRAG.get(d), 7); // 80e6/115200 = 694.44 -> frac 7/16 (0.4375) nearest
        let c0 = m.peek(B + r::CONF0 as usize);
        assert_eq!(r::CONF0_BIT_NUM.get(c0), 3);
        assert_eq!(r::CONF0_STOP_BITS.get(c0), 1);
        assert_eq!(c0 & r::CONF0_PARITY_EN, 0);
        // C3 clock select programmed
        let cc = m.peek(B + 0x78);
        assert_eq!(r::CLK_CONF_SCLK_SEL.get(cc), 1);
        assert!(u.configure(&Config { data_bits: 9, ..Config::new_8n1(38400, 80_000_000) }).is_err());
        u.configure(&Config { parity: Parity::Odd, two_stop: true, ..Config::new_8n1(38400, 80_000_000) }).unwrap();
        let c0 = m.peek(B + r::CONF0 as usize);
        assert_eq!(c0 & 3, 3);
        assert_eq!(r::CONF0_STOP_BITS.get(c0), 3);
    }

    #[test]
    fn c6_leaves_clock_select_alone() {
        let (m, _h) = mk();
        let mut u: Uart<&MockMmio, 8, 8> = Uart::new(&m, B, Chip::C6);
        u.configure(&Config::new_8n1(115_200, 40_000_000)).unwrap();
        assert!(m.writes_to(B + 0x78).is_empty());
    }

    #[test]
    fn polled_tx_rx() {
        let (m, h) = mk();
        let mut u: Uart<&MockMmio, 16, 16> = Uart::new(&m, B, Chip::C3);
        u.poll_write(b"hi").unwrap();
        h.borrow_mut().shift_out();
        assert_eq!(h.borrow().tx_out, b"hi");
        assert_eq!(u.poll_read_byte(), None);
        h.borrow_mut().rx_in(b"A");
        assert_eq!(u.poll_read_byte(), Some(b'A'));
        u.poll_flush().unwrap();
    }

    #[test]
    fn polled_tx_times_out_when_fifo_stuck() {
        let (m, h) = mk();
        let mut u: Uart<&MockMmio, 16, 16> = Uart::new(&m, B, Chip::C3);
        for _ in 0..128 {
            u.poll_write_byte(0x55).unwrap();
        }
        let _ = &h;
        assert_eq!(u.poll_write_byte(1), Err(Error::Timeout)); // never shifted out
    }

    #[test]
    fn irq_rx_path_and_overrun_accounting() {
        let (m, h) = mk();
        let mut u: Uart<&MockMmio, 8, 8> = Uart::new(&m, B, Chip::C3);
        u.enable_interrupts();
        assert_eq!(m.peek(B + r::INT_ENA as usize) & r::INT_RXFIFO_FULL, r::INT_RXFIFO_FULL);
        assert_eq!(u.handle_irq(), 0);
        h.borrow_mut().rx_in(&[1, 2, 3]); // below threshold: only timeout fires
        assert_ne!(u.handle_irq() & r::INT_RXFIFO_TOUT, 0);
        let mut o = [0u8; 16];
        assert_eq!(u.read(&mut o), 3);
        assert_eq!(&o[..3], &[1, 2, 3]);
        h.borrow_mut().rx_in(&[7u8; 40]); // above RX_FULL threshold and above ring size 8
        u.handle_irq();
        assert_eq!(u.rx_available(), 8);
        assert_eq!(u.stats.rx_dropped, 32);
        assert_eq!(h.borrow().rx.len(), 0);
        // error flags counted and cleared
        h.borrow_mut().err_raw = r::INT_FRM_ERR | r::INT_PARITY_ERR;
        u.handle_irq();
        assert_eq!((u.stats.frame_err, u.stats.parity_err), (1, 1));
        assert_eq!(h.borrow().err_raw, 0);
    }

    #[test]
    fn irq_tx_path_drains_ring_through_fifo() {
        let (m, h) = mk();
        let mut u: Uart<&MockMmio, 8, 300> = Uart::new(&m, B, Chip::C3);
        u.enable_interrupts();
        let data: std::vec::Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let n = u.write(&data);
        assert_eq!(n, 300);
        // 128 went straight to the FIFO; the rest wait for TXFIFO_EMPTY
        assert_eq!(u.tx_pending(), 172);
        assert_ne!(m.peek(B + r::INT_ENA as usize) & r::INT_TXFIFO_EMPTY, 0);
        for _ in 0..10 {
            h.borrow_mut().shift_out();
            u.handle_irq();
            if u.tx_pending() == 0 {
                break;
            }
        }
        h.borrow_mut().shift_out();
        u.handle_irq();
        assert_eq!(h.borrow().tx_out, data);
        assert_eq!(m.peek(B + r::INT_ENA as usize) & r::INT_TXFIFO_EMPTY, 0, "TX int masked when ring empty");
    }
}
