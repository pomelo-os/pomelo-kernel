// SPDX-License-Identifier: GPL-2.0-only
//! SPI master (general-purpose SPI2, CPU-driven, 64-byte buffer per transaction) and a raw user-command primitive on SPI1,
//! the flash controller.  Register layouts are the C3's, from memory (UNVERIFIED, esp. USER/CLOCK field positions).
//!
//! SPI1 WARNING: the flash is also the instruction source while running XIP.  [`SpiMem::user_command`] must be executed
//! from internal RAM with the flash cache disabled / no concurrent cache refill; the kernel (or the NOR flash driver agent)
//! owns that discipline.  This module only issues the register sequence.
use crate::{Error, Mmio};
use esp_regs::regs::{spi2 as s, spimem as sm};
use i2c_core::Env;

#[derive(Clone, Copy, Debug)]
pub struct SpiConfig {
    /// CPOL/CPHA mode 0..=3.
    pub mode: u8,
    pub hz: u32,
    /// Clock feeding the SPI block (C3 default APB 80 MHz).
    pub src_hz: u32,
}

/// Find `(pre, n)` with `src / (pre * n) <= hz`, n in 2..=64, pre in 1..=16, maximising frequency.  `None` if impossible.
pub fn divider(src_hz: u32, hz: u32) -> Option<(u32, u32)> {
    if hz == 0 || src_hz == 0 {
        return None;
    }
    let div = src_hz.div_ceil(hz); // total divide ratio needed (>= 1)
    if div <= 1 {
        return Some((1, 1));
    }
    for pre in 1..=16u32 {
        let n = div.div_ceil(pre);
        if (2..=64).contains(&n) || (n == 1 && pre == div) {
            return Some((pre, n.max(2).min(64)));
        }
    }
    None
}

pub struct SpiMaster<M: Mmio, E: Env> {
    m: M,
    base: usize,
    env: E,
    pub timeout_us: u32,
    actual_hz: u32,
}

impl<M: Mmio, E: Env> SpiMaster<M, E> {
    pub fn new(m: M, base: usize, env: E) -> Self {
        SpiMaster { m, base, env, timeout_us: 10_000, actual_hz: 0 }
    }
    fn rd(&self, o: u32) -> u32 {
        self.m.read32(self.base + o as usize)
    }
    fn wr(&self, o: u32, v: u32) {
        self.m.write32(self.base + o as usize, v)
    }
    pub fn actual_hz(&self) -> u32 {
        self.actual_hz
    }
    pub fn init(&mut self, cfg: &SpiConfig) -> Result<(), Error> {
        if cfg.mode > 3 {
            return Err(Error::InvalidArg);
        }
        let (pre, n) = divider(cfg.src_hz, cfg.hz).ok_or(Error::InvalidArg)?;
        self.wr(s::CLK_GATE, s::CLK_GATE_CLK_EN | s::CLK_GATE_MST_CLK_ACTIVE);
        if pre == 1 && n == 1 {
            self.wr(s::CLOCK, s::CLOCK_EQU_SYSCLK);
            self.actual_hz = cfg.src_hz;
        } else {
            self.wr(s::CLOCK, ((n - 1) << 12) | (((n / 2) - 1) << 6) | (n - 1) | ((pre - 1) << 18));
            self.actual_hz = cfg.src_hz / (pre * n);
        }
        let (idle_hi, out_edge) = match cfg.mode {
            0 => (false, false),
            1 => (false, true),
            2 => (true, true),
            _ => (true, false),
        };
        let mut misc = self.rd(s::MISC) & !(s::MISC_CK_IDLE_EDGE | s::MISC_CS0_DIS);
        if idle_hi {
            misc |= s::MISC_CK_IDLE_EDGE;
        }
        self.wr(s::MISC, misc);
        let user = s::USER_DOUTDIN | s::USER_USR_MOSI | s::USER_USR_MISO | if out_edge { s::USER_CK_OUT_EDGE } else { 0 };
        self.wr(s::USER, user);
        self.wr(s::CTRL, 0);
        Ok(())
    }

    /// Full-duplex transfer of equal-length buffers; at most `W_BYTES` per hardware transaction (chunked here).
    pub fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), Error> {
        if tx.len() != rx.len() {
            return Err(Error::InvalidArg);
        }
        let mut pos = 0;
        while pos < tx.len() {
            let n = (tx.len() - pos).min(s::W_BYTES);
            self.chunk(&tx[pos..pos + n], &mut rx[pos..pos + n])?;
            pos += n;
        }
        Ok(())
    }
    pub fn write(&mut self, tx: &[u8]) -> Result<(), Error> {
        let mut sink = [0u8; s::W_BYTES];
        for ch in tx.chunks(s::W_BYTES) {
            self.chunk(ch, &mut sink[..ch.len()])?;
        }
        Ok(())
    }
    /// Read by clocking out `0xFF`.
    pub fn read(&mut self, rx: &mut [u8]) -> Result<(), Error> {
        let ff = [0xFFu8; s::W_BYTES];
        for ch in rx.chunks_mut(s::W_BYTES) {
            let n = ch.len();
            self.chunk(&ff[..n], ch)?;
        }
        Ok(())
    }
    pub fn transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let mut tmp = [0u8; s::W_BYTES];
        for ch in buf.chunks_mut(s::W_BYTES) {
            let n = ch.len();
            tmp[..n].copy_from_slice(ch);
            self.chunk(&tmp[..n], ch)?;
        }
        Ok(())
    }

    fn wait_clear(&mut self, bit: u32) -> Result<(), Error> {
        let (m, base) = (&self.m, self.base);
        i2c_core::wait_for(&mut self.env, self.timeout_us, || if m.read32(base + s::CMD as usize) & bit == 0 { Some(()) } else { None })
            .ok_or(Error::Timeout)
    }

    fn chunk(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), Error> {
        debug_assert!(tx.len() == rx.len() && !tx.is_empty() && tx.len() <= s::W_BYTES);
        let n = tx.len();
        let words = n.div_ceil(4);
        for w in 0..words {
            let mut b = [0u8; 4];
            let k = (n - w * 4).min(4);
            b[..k].copy_from_slice(&tx[w * 4..w * 4 + k]);
            self.wr(s::W0 + 4 * w as u32, u32::from_le_bytes(b));
        }
        self.wr(s::MS_DLEN, (n as u32 * 8) - 1);
        self.wr(s::DMA_INT_CLR, s::INT_TRANS_DONE);
        self.wr(s::CMD, s::CMD_UPDATE);
        self.wait_clear(s::CMD_UPDATE)?;
        self.wr(s::CMD, s::CMD_USR);
        self.wait_clear(s::CMD_USR)?;
        for w in 0..words {
            let v = self.rd(s::W0 + 4 * w as u32).to_le_bytes();
            let k = (n - w * 4).min(4);
            rx[w * 4..w * 4 + k].copy_from_slice(&v[..k]);
        }
        Ok(())
    }
}

/// Raw command on the SPI1 flash controller (user mode), for JEDEC ID / status reads and simple commands.
pub struct SpiMem<M: Mmio> {
    m: M,
    base: usize,
}

const SPIMEM_SPIN: u32 = 100_000;

impl<M: Mmio> SpiMem<M> {
    pub fn new(m: M, base: usize) -> Self {
        SpiMem { m, base }
    }
    fn rd(&self, o: u32) -> u32 {
        self.m.read32(self.base + o as usize)
    }
    fn wr(&self, o: u32, v: u32) {
        self.m.write32(self.base + o as usize, v)
    }
    /// One user-mode command: `cmd`, optional 24-bit `addr`, `dummy` cycles, then `tx` out (<= 64 B) or `rx` in (<= 64 B).
    /// Both `tx` and `rx` non-empty is rejected.
    pub fn user_command(&mut self, cmd: u8, addr: Option<u32>, dummy: u8, tx: &[u8], rx: &mut [u8]) -> Result<(), Error> {
        if (!tx.is_empty() && !rx.is_empty()) || tx.len() > sm::W_BYTES || rx.len() > sm::W_BYTES || dummy > 63 {
            return Err(Error::InvalidArg);
        }
        if let Some(a) = addr {
            if a >> 24 != 0 {
                return Err(Error::InvalidArg);
            }
        }
        let mut user = sm::USER_USR_COMMAND;
        self.wr(sm::USER2, (7 << sm::USER2_BITLEN_SHIFT) | cmd as u32);
        let mut user1 = 0;
        if let Some(a) = addr {
            user |= sm::USER_USR_ADDR;
            user1 |= 23 << sm::USER1_ADDR_BITLEN_SHIFT;
            self.wr(sm::ADDR, a << 8);
        }
        if dummy > 0 {
            user |= sm::USER_USR_DUMMY;
            user1 |= (dummy as u32) - 1;
        }
        self.wr(sm::USER1, user1);
        if !tx.is_empty() {
            user |= sm::USER_USR_MOSI;
            for (w, ch) in tx.chunks(4).enumerate() {
                let mut b = [0u8; 4];
                b[..ch.len()].copy_from_slice(ch);
                self.wr(sm::W0 + 4 * w as u32, u32::from_le_bytes(b));
            }
            self.wr(sm::MOSI_DLEN, tx.len() as u32 * 8 - 1);
        }
        if !rx.is_empty() {
            user |= sm::USER_USR_MISO;
            self.wr(sm::MISO_DLEN, rx.len() as u32 * 8 - 1);
        }
        self.wr(sm::USER, user);
        self.wr(sm::CMD, sm::CMD_USR);
        let mut done = false;
        for _ in 0..SPIMEM_SPIN {
            if self.rd(sm::CMD) & sm::CMD_USR == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return Err(Error::Timeout);
        }
        for (w, ch) in rx.chunks_mut(4).enumerate() {
            let v = self.rd(sm::W0 + 4 * w as u32).to_le_bytes();
            ch.copy_from_slice(&v[..ch.len()]);
        }
        Ok(())
    }
    /// JEDEC manufacturer, type, capacity bytes.
    pub fn read_jedec_id(&mut self) -> Result<[u8; 3], Error> {
        let mut id = [0u8; 3];
        self.user_command(esp_regs::regs::flashcmd::RDID, None, 0, &[], &mut id)?;
        Ok(id)
    }
    pub fn read_status(&mut self) -> Result<u8, Error> {
        let mut st = [0u8; 1];
        self.user_command(esp_regs::regs::flashcmd::RDSR, None, 0, &[], &mut st)?;
        Ok(st[0])
    }
    pub fn write_enable(&mut self) -> Result<(), Error> {
        self.user_command(esp_regs::regs::flashcmd::WREN, None, 0, &[], &mut [])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use esp_regs::mock::MockMmio;

    const B: usize = 0x6002_4000;
    const F: usize = 0x6000_2000;

    struct TEnv(u64);
    impl Env for TEnv {
        fn now_us(&mut self) -> u64 {
            self.0 += 1;
            self.0
        }
        fn wait(&mut self, m: u32) {
            self.0 += m as u64;
        }
    }

    #[test]
    fn divider_math() {
        assert_eq!(divider(80_000_000, 80_000_000), Some((1, 1)));
        assert_eq!(divider(80_000_000, 40_000_000), Some((1, 2)));
        assert_eq!(divider(80_000_000, 10_000_000), Some((1, 8)));
        let (p, n) = divider(80_000_000, 100_000).unwrap(); // needs prescaler: 800
        assert!(80_000_000 / (p * n) <= 100_000 && n <= 64 && p <= 16);
        assert_eq!(divider(80_000_000, 0), None);
        assert_eq!(divider(80_000_000, 1000), None); // 80000 > 16*64
        for hz in [1_000_000u32, 3_000_000, 20_000_000] {
            let (p, n) = divider(80_000_000, hz).unwrap();
            assert!(80_000_000 / (p * n) <= hz);
        }
    }

    fn mk(rx_loop: bool) -> (MockMmio, SpiHandle) {
        let (m, h) = SpiModel::new(B, rx_loop);
        (MockMmio::with_model(m), h)
    }

    #[test]
    fn mode_bits() {
        for (mode, idle, edge) in [(0u8, false, false), (1, false, true), (2, true, true), (3, true, false)] {
            let (m, _h) = mk(true);
            let mut sp = SpiMaster::new(&m, B, TEnv(0));
            sp.init(&SpiConfig { mode, hz: 10_000_000, src_hz: 80_000_000 }).unwrap();
            assert_eq!(m.peek(B + s::MISC as usize) & s::MISC_CK_IDLE_EDGE != 0, idle);
            assert_eq!(m.peek(B + s::USER as usize) & s::USER_CK_OUT_EDGE != 0, edge);
            assert_eq!(sp.actual_hz(), 10_000_000);
        }
        let (m, _h) = mk(true);
        let mut sp = SpiMaster::new(&m, B, TEnv(0));
        assert!(sp.init(&SpiConfig { mode: 4, hz: 1, src_hz: 1 }).is_err());
    }

    #[test]
    fn loopback_transfer_chunks_and_lengths() {
        let (m, h) = mk(true);
        let mut sp = SpiMaster::new(&m, B, TEnv(0));
        sp.init(&SpiConfig { mode: 0, hz: 8_000_000, src_hz: 80_000_000 }).unwrap();
        for len in [1usize, 3, 4, 5, 63, 64, 65, 130] {
            let tx: std::vec::Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
            let mut rx = std::vec![0u8; len];
            sp.transfer(&tx, &mut rx).unwrap();
            assert_eq!(tx, rx, "len {len}");
        }
        assert_eq!(h.borrow().last_bits, 2 * 8 - 1, "last chunk of 130 = 64+64+2 bytes");
        let mut buf = [1u8, 2, 3];
        sp.transfer_in_place(&mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3]);
        let mut small = [0u8; 2];
        assert_eq!(sp.transfer(&[1, 2, 3], &mut small), Err(Error::InvalidArg));
        sp.write(&[9; 70]).unwrap();
        let mut r = [0u8; 5];
        sp.read(&mut r).unwrap(); // reads back 0xFF looped
        assert_eq!(r, [0xFF; 5]);
    }

    #[test]
    fn timeout_if_usr_never_clears() {
        let (m, h) = mk(true);
        h.borrow_mut().stuck = true;
        let mut sp = SpiMaster::new(&m, B, TEnv(0));
        sp.init(&SpiConfig { mode: 0, hz: 1_000_000, src_hz: 80_000_000 }).unwrap();
        assert_eq!(sp.transfer(&[1], &mut [0]), Err(Error::Timeout));
    }

    #[test]
    fn spimem_jedec_and_status() {
        let (model, h) = FlashModel::new(F);
        let m = MockMmio::with_model(model);
        let mut f = SpiMem::new(&m, F);
        assert_eq!(f.read_jedec_id().unwrap(), [0xEF, 0x40, 0x16]);
        assert_eq!(f.read_status().unwrap(), 0x02);
        f.write_enable().unwrap();
        assert_eq!(h.borrow().cmds, vec![0x9F, 0x05, 0x06]);
        // command encoding
        f.user_command(0x03, Some(0x123456), 0, &[], &mut [0u8; 4]).unwrap();
        assert_eq!(m.peek(F + sm::ADDR as usize), 0x1234_5600);
        assert_eq!(m.peek(F + sm::USER1 as usize) >> 26, 23);
        assert_eq!(m.peek(F + sm::MISO_DLEN as usize), 31);
        assert_eq!(f.user_command(0x02, Some(1 << 24), 0, &[], &mut []), Err(Error::InvalidArg));
        assert_eq!(f.user_command(0x02, None, 0, &[1], &mut [0u8; 1]), Err(Error::InvalidArg));
        assert_eq!(f.user_command(0x02, None, 0, &[0u8; 65], &mut []), Err(Error::InvalidArg));
        f.user_command(0x02, Some(0x100), 0, &[1, 2, 3, 4, 5], &mut []).unwrap();
        assert_eq!(m.peek(F + sm::MOSI_DLEN as usize), 39);
        assert_eq!(m.peek(F + sm::W0 as usize + 4), 5);
    }
}
