// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Synopsys DesignWare SSI master, polled (no interrupts, no DMA), Motorola SPI frame format,
//! full duplex.  UNTESTED ON REAL HARDWARE: verified only against the software register model in
//! selftest.rs.  The ACPI ids Linux binds are `HISI0173` (APB SSI) and `LECA0002` (DWC SSI); the
//! Intel LPSS ids INT33C0/INT33C1/80860F0E are *not* DesignWare, they are PXA2xx-style SSP
//! controllers with another register layout, and are not supported.
//!
//! The bus clock (`max_freq`) comes from the platform in Linux (a clk); ACPI gives no portable
//! way, so it is `spi.dw_clock=<Hz>` (default 100 MHz).  A wrong value only mis-scales the speed.
//!
//! Register use follows drivers/spi/spi-dw-core.c (hw init, update_config, polled transfer).

use super::*;
use crate::drivers::gpio::Regs;

/// Ids Linux binds through ACPI (spi-dw-mmio.c): APB SSI and DWC SSI.
pub fn is_dw_hid(h: &str) -> Option<Ip> {
    match h {
        "HISI0173" => Some(Ip::Pssi),
        "LECA0002" => Some(Ip::Hssi),
        _ => None,
    }
}

/// Intel LPSS SSP controllers (spi-pxa2xx): a different block, not driven here.
pub fn is_pxa2xx_hid(h: &str) -> bool {
    matches!(h, "INT33C0" | "INT33C1" | "80860F0E" | "8086228E")
}

pub const CTRLR0: u32 = 0x00;
pub const SSIENR: u32 = 0x08;
pub const SER: u32 = 0x10;
pub const BAUDR: u32 = 0x14;
pub const TXFTLR: u32 = 0x18;
pub const TXFLR: u32 = 0x20;
pub const SR: u32 = 0x28;
pub const RXFLR: u32 = 0x24;
pub const IMR: u32 = 0x2c;
pub const RISR: u32 = 0x34;
pub const ICR: u32 = 0x48;
pub const VERSION: u32 = 0x5c;
pub const DR: u32 = 0x60;

pub const INT_TXOI: u32 = 1 << 1;
pub const INT_RXUI: u32 = 1 << 2;
pub const INT_RXOI: u32 = 1 << 3;

#[derive(Clone, Copy, PartialEq)]
pub enum Ip {
    /// DW APB SSI: CTRLR0 mode bits at 6/7, loop at 11.
    Pssi,
    /// DWC SSI: mode bits at 8/9, loop at 13, master bit 31.
    Hssi,
}

pub struct DwSpi {
    regs: Arc<dyn Regs>,
    ip: Ip,
    fifo_len: u32,
    num_cs: u16,
    dfs_offset: u32,
    dfs32: bool,
    max_freq: u32,
    version: u32,
    parent: String,
    cur_div: Spinlock<u32>,
}

impl DwSpi {
    pub fn new(regs: Arc<dyn Regs>, ip: Ip, max_freq: u32, parent: &str) -> Result<DwSpi, Errno> {
        if max_freq == 0 || regs.read(VERSION) == !0 {
            return Err(ENODEV); // all ones: nothing answers
        }
        // Reset: disable, mask interrupts, clear status, deselect, enable.
        regs.write(SSIENR, 0);
        regs.write(IMR, 0);
        regs.read(ICR);
        regs.write(SER, 0);
        regs.write(SSIENR, 1);
        // Chip selects: the writable bits of SER.
        regs.write(SER, 0xffff);
        let num_cs = (regs.read(SER) & 0xffff).count_ones() as u16;
        regs.write(SER, 0);
        // FIFO depth: highest TXFTLR value that sticks (2..=256 per the spec).
        let mut fifo = 1;
        while fifo < 256 {
            regs.write(TXFTLR, fifo);
            if regs.read(TXFTLR) != fifo {
                break;
            }
            fifo += 1;
        }
        regs.write(TXFTLR, 0);
        if fifo <= 1 || num_cs == 0 {
            return Err(ENODEV);
        }
        // 32-bit frames: on the APB SSI the 4-bit DFS field is read-only zero when CTRLR0[20:16] exists.
        let (mut dfs_offset, mut dfs32) = (0, true);
        if ip == Ip::Pssi {
            regs.write(SSIENR, 0);
            let save = regs.read(CTRLR0);
            regs.write(CTRLR0, 0xffff_ffff);
            let cr0 = regs.read(CTRLR0);
            regs.write(CTRLR0, save);
            regs.write(SSIENR, 1);
            if cr0 & 0xf == 0 {
                dfs_offset = 16;
            } else {
                dfs32 = false;
            }
        }
        let regs_version = regs.read(VERSION);
        Ok(DwSpi { regs, ip, fifo_len: fifo, num_cs, dfs_offset, dfs32, max_freq, version: regs_version, parent: parent.into(), cur_div: Spinlock::new(0) })
    }

    pub fn fifo_len(&self) -> u32 {
        self.fifo_len
    }

    /// The component version register holds ASCII, e.g. 0x3230302a = "200*" = 2.00.
    pub fn version_text(&self) -> String {
        let b = self.version.to_be_bytes();
        alloc::format!("{}.{}{}", b[0] as char, b[1] as char, b[2] as char)
    }

    fn cr0(&self, cfg: &Cfg) -> u32 {
        let (cpha, cpol, srl, tmod) = match self.ip {
            Ip::Pssi => (1 << 6, 1 << 7, 1 << 11, 8),
            Ip::Hssi => (1 << 8, 1 << 9, 1 << 13, 10),
        };
        let mut v = 0;
        if cfg.mode & MODE_CPHA != 0 {
            v |= cpha;
        }
        if cfg.mode & MODE_CPOL != 0 {
            v |= cpol;
        }
        if cfg.mode & MODE_LOOP != 0 {
            v |= srl;
        }
        if self.ip == Ip::Hssi {
            v |= 1 << 31;
        }
        let _ = tmod; // transmit-and-receive is 0
        v | (cfg.bits as u32 - 1) << self.dfs_offset
    }
}

impl Controller for DwSpi {
    fn name(&self) -> String {
        alloc::format!("Synopsys DesignWare SSI {} ({})", self.version_text(), match self.ip { Ip::Pssi => "APB", Ip::Hssi => "DWC" })
    }
    fn num_cs(&self) -> u16 {
        self.num_cs
    }
    fn max_speed_hz(&self) -> u32 {
        self.max_freq / 2
    }
    fn min_speed_hz(&self) -> u32 {
        self.max_freq.div_ceil(0xfffe)
    }
    fn bits_range(&self) -> (u8, u8) {
        (4, if self.dfs32 { 32 } else { 16 })
    }
    fn mode_bits(&self) -> u32 {
        MODE_CPOL | MODE_CPHA | MODE_LOOP
    }
    fn parent_path(&self) -> String {
        self.parent.clone()
    }
    fn set_cs(&self, cs: u16, active: bool, cfg: &Cfg) {
        // The SER bit makes the controller drive (and clock) that chip select, active low.
        let _ = cfg;
        self.regs.write(SER, if active && cs < 16 { 1 << cs } else { 0 });
    }
    fn transfer(&self, _cs: u16, cfg: &Cfg, x: &mut Xfer) -> Result<(), Errno> {
        let nb = words(cfg.bits);
        let (total, mut tx_left, mut rx_left) = (x.len / nb, x.len / nb, x.len / nb);
        let r = &self.regs;
        r.write(SSIENR, 0);
        r.write(CTRLR0, self.cr0(cfg));
        // The divider must be even (the hardware ignores bit 0); at least 2.
        let div = ((self.max_freq.div_ceil(cfg.speed_hz.max(1)) + 1) & 0xfffe).clamp(2, 0xfffe);
        {
            let mut cur = self.cur_div.lock();
            if *cur != div {
                r.write(BAUDR, div);
                *cur = div;
            }
        }
        x.effective_speed = self.max_freq / div;
        r.write(IMR, 0);
        r.write(SSIENR, 1);
        let (mut ti, mut ri) = (0usize, 0usize);
        let mut dl = crate::drivers::Deadline::after_ms(200 + total as u64 / 8);
        let txb = x.tx.clone().unwrap_or_default();
        let word = |buf: &[u8], i: usize| -> u32 { (0..nb).fold(0u32, |a, k| a | (buf.get(i * nb + k).copied().unwrap_or(0) as u32) << (8 * k)) };
        while rx_left > 0 {
            // Writer: bounded by the FIFO room and by how far tx may run ahead of rx.
            let room = self.fifo_len.saturating_sub(r.read(TXFLR)) as usize;
            let gap = self.fifo_len as usize - (rx_left - tx_left).min(self.fifo_len as usize);
            for _ in 0..tx_left.min(room).min(gap) {
                r.write(DR, word(&txb, ti));
                ti += 1;
                tx_left -= 1;
            }
            // Reader.
            let n = (r.read(RXFLR) as usize).min(rx_left);
            for _ in 0..n {
                let w = r.read(DR);
                for k in 0..nb {
                    x.put_rx(ri * nb + k, (w >> (8 * k)) as u8);
                }
                ri += 1;
                rx_left -= 1;
            }
            if r.read(RISR) & (INT_TXOI | INT_RXUI | INT_RXOI) != 0 {
                r.write(SSIENR, 0);
                return Err(EIO);
            }
            if dl.expired() {
                r.write(SSIENR, 0);
                return Err(ETIMEDOUT);
            }
        }
        Ok(())
    }
}

/// Probe one ACPI device (HISI0173, LECA0002).
pub fn probe(d: &crate::acpi::AcpiDevice, ip: Ip) {
    let Some((addr, len)) = d.resources.iter().find_map(|r| match r {
        crate::acpi::aml::resource::Resource::Mem { min, len, .. } if *len >= 0x100 => Some((*min, *len)),
        _ => None,
    }) else {
        println!("spi-dw: {} ({}) has no memory resource", d.path, d.hid);
        return;
    };
    let map = len.min(0x1000);
    // Safety: a range the firmware assigned to this device, the same trust as a PCI BAR.
    let Some(base) = (unsafe { crate::mm::paging::ioremap(addr, map) }) else {
        println!("spi-dw: {}: cannot map {addr:#x}+{map:#x}", d.path);
        return;
    };
    let regs: Arc<dyn Regs> = Arc::new(crate::drivers::gpio::Mmio::new(base, map));
    match DwSpi::new(regs, ip, super::acpi::dw_clock(), &d.devpath) {
        Ok(c) => {
            println!("spi-dw: {} ({}) mem {addr:#x}+{len:#x}: FIFO {} words, {} chip select(s) (UNTESTED ON REAL HARDWARE)", d.path, d.hid, c.fifo_len, c.num_cs);
            let b = add_controller(Arc::new(c));
            super::acpi::note_controller(b.nr, d.node);
        }
        Err(e) => println!("spi-dw: {} ({}): not a usable DesignWare SSI (errno {})", d.path, d.hid, e.0),
    }
}
