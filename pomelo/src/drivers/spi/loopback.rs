// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Software SPI controller for tests (`spi.selftest=1`).  Chip select 0 is a wire from MOSI to
//! MISO; chip select 1 is a 256-byte memory device (0x03 addr: read, 0x02 addr data: write) that
//! only answers in SPI mode 3, so the mode reaching the "wire" is checked too.

use super::*;
use core::sync::atomic::AtomicU32;

pub const MAX_HZ: u32 = 10_000_000;
const ID: [u8; 3] = [0x4d, 0x4c, 0x01];

pub struct Loopback {
    st: Spinlock<State>,
    /// How many times a chip select was asserted (tests).
    pub selects: AtomicU32,
}

struct State {
    mem: [u8; 256],
    /// Bytes seen since chip select 1 went active: (opcode, address, count).
    op: u8,
    addr: u8,
    seen: u32,
    pub last_speed: u32,
    pub last_mode: u32,
    pub last_bits: u8,
    pub cs_active: u16,
    pub cs_toggles: u32,
}


impl Loopback {
    pub fn new() -> Arc<Loopback> {
        let mut mem = [0u8; 256];
        for (i, m) in mem.iter_mut().enumerate() {
            *m = (i as u8).wrapping_mul(3).wrapping_add(1);
        }
        Arc::new(Loopback { st: Spinlock::new(State { mem, op: 0, addr: 0, seen: 0, last_speed: 0, last_mode: 0, last_bits: 0, cs_active: 0, cs_toggles: 0 }), selects: AtomicU32::new(0) })
    }
    /// (last speed, mode, bits, cs toggles)
    pub fn stats(&self) -> (u32, u32, u8, u32) {
        let s = self.st.lock();
        (s.last_speed, s.last_mode, s.last_bits, s.cs_toggles)
    }
    pub fn mem(&self, a: u8) -> u8 {
        self.st.lock().mem[a as usize]
    }
}

impl Controller for Loopback {
    fn name(&self) -> String {
        "spi-loopback (software model)".into()
    }
    fn num_cs(&self) -> u16 {
        2
    }
    fn max_speed_hz(&self) -> u32 {
        MAX_HZ
    }
    fn min_speed_hz(&self) -> u32 {
        1000
    }
    fn bits_range(&self) -> (u8, u8) {
        (4, 32)
    }
    fn mode_bits(&self) -> u32 {
        MODE_CPOL | MODE_CPHA | MODE_CS_HIGH | MODE_LOOP
    }
    fn set_cs(&self, cs: u16, active: bool, _cfg: &Cfg) {
        let mut s = self.st.lock();
        s.cs_toggles += 1;
        if active {
            self.selects.fetch_add(1, Ordering::Relaxed);
            s.cs_active |= 1 << cs;
            if cs == 1 {
                s.seen = 0;
            }
        } else {
            s.cs_active &= !(1 << cs);
        }
    }
    fn transfer(&self, cs: u16, cfg: &Cfg, x: &mut Xfer) -> Result<(), Errno> {
        let mut s = self.st.lock();
        if s.cs_active & (1 << cs) == 0 && cfg.mode & MODE_NO_CS == 0 {
            return Err(EIO); // the core must have selected the device
        }
        s.last_speed = cfg.speed_hz;
        s.last_mode = cfg.mode;
        s.last_bits = cfg.bits;
        x.effective_speed = cfg.speed_hz;
        let nb = words(cfg.bits);
        let mask = if cfg.bits >= 32 { u32::MAX } else { (1u32 << cfg.bits) - 1 };
        for i in 0..x.len {
            let tx = x.tx_at(i);
            let rx = if cs == 0 {
                // A wire from MOSI to MISO; words are cut to the word size.
                let m = (mask >> (8 * (i % nb) as u32).min(31)) as u8;
                if 8 * (i % nb + 1) as u32 <= cfg.bits as u32 { tx } else { tx & m }
            } else if cfg.mode & 3 != 3 {
                0xff
            } else {
                let k = s.seen;
                s.seen += 1;
                match (k, s.op) {
                    (0, _) => {
                        s.op = tx;
                        0xff
                    }
                    (1, 0x03 | 0x02) => {
                        s.addr = tx;
                        0xff
                    }
                    (k, 0x9f) if k <= 3 => ID[k as usize - 1],
                    (_, 0x03) => {
                        let v = s.mem[s.addr as usize];
                        s.addr = s.addr.wrapping_add(1);
                        v
                    }
                    (_, 0x02) => {
                        let a = s.addr as usize;
                        s.mem[a] = tx;
                        s.addr = s.addr.wrapping_add(1);
                        0xff
                    }
                    _ => 0xff,
                }
            };
            x.put_rx(i, rx);
        }
        Ok(())
    }
}
