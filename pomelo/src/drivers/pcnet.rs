// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AMD PCnet-PCI II / PCnet-FAST III (Am79C970A, Am79C973: 1022:2000): the "AMD PCnet" adapter of VirtualBox (Intel PRO/1000 is
//! its newer default), of older VMware "flexible" adapters and of QEMU's `pcnet`.
//!
//! A polled NIC.  Registers through the memory BAR (BAR1) in 32-bit (DWIO) mode with the 32-bit software structure style
//! (SWSTYLE 2): an initialisation block (station address, logical filter all ones, ring addresses), a 16-entry receive
//! ring and an 8-entry transmit ring of 16-byte descriptors in DMA memory, one 2 KiB buffer each.  Interrupts stay masked.
//! The chip addresses 32 bits: DMA memory above 4 GiB is refused.
//!
//! Tested: QEMU `pcnet` (1022:2000); no real hardware, no VirtualBox/VMware.

use super::mmio::Mmio;
use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci::{self, Bar};
use super::virtio::Dma;
use super::{Deadline, EIO};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

const AMD: u16 = 0x1022;
const DEVICE: u16 = 0x2000;

// DWIO register offsets.
const RDP: u64 = 0x10;
const RAP: u64 = 0x14;
const RESET: u64 = 0x18;
const BDP: u64 = 0x1c;
const REGS_LEN: u64 = 0x20;

const CSR0_INIT: u32 = 1 << 0;
const CSR0_STRT: u32 = 1 << 1;
const CSR0_STOP: u32 = 1 << 2;
const CSR0_TDMD: u32 = 1 << 3;
const CSR0_IDON: u32 = 1 << 8;

const OWN: u16 = 0x8000;
const ERR: u16 = 0x4000;
const STP: u16 = 0x0200;
const ENP: u16 = 0x0100;

const RX_N: usize = 16;
const TX_N: usize = 8;
const BUF: usize = 2048;
const INIT: usize = 0;
const RXD: usize = 64;
const TXD: usize = RXD + RX_N * 16;
const RXB: usize = 4096;
const TXB: usize = RXB + RX_N * BUF;
const PAGES: usize = TXB / 4096 + TX_N * BUF / 4096;

struct Inner {
    pci: pci::Device,
    regs: Mmio,
    mem: Dma,
    rx_next: usize,
    tx_next: usize,
    stats: NicStats,
    dead: bool,
}

pub struct Pcnet {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<Inner>,
}

fn wait_until(ms: u64, mut f: impl FnMut() -> bool) -> bool {
    let mut d = Deadline::after_ms(ms);
    loop {
        if f() {
            return true;
        }
        if d.expired() {
            return false;
        }
        core::hint::spin_loop();
    }
}

impl Inner {
    fn csr_read(&self, n: u32) -> u32 {
        self.regs.write32(RAP, n);
        self.regs.read32(RDP) & 0xffff
    }
    fn csr_write(&self, n: u32, v: u32) {
        self.regs.write32(RAP, n);
        self.regs.write32(RDP, v);
    }
    fn bcr_write(&self, n: u32, v: u32) {
        self.regs.write32(RAP, n);
        self.regs.write32(BDP, v);
    }

    /// Reset the chip and switch it to DWIO mode (a 32-bit write to RDP does that).
    fn reset(&mut self) -> bool {
        let _ = self.regs.read32(RESET);
        wait_until(2, || false);
        self.regs.write32(RDP, 0);
        self.csr_write(0, CSR0_STOP);
        self.csr_read(0) & CSR0_STOP != 0
    }

    fn start(&mut self, mac: &[u8; 6]) -> bool {
        let m = &self.mem;
        let base = m.phys();
        for i in 0..RX_N {
            let d = RXD + i * 16;
            m.write32(d, (base + (RXB + i * BUF) as u64) as u32);
            m.write16(d + 4, 0xf000 | (-(1544i32) as u16 & 0x0fff));
            m.write16(d + 6, OWN);
            m.write32(d + 8, 0);
        }
        for i in 0..TX_N {
            let d = TXD + i * 16;
            m.write32(d, (base + (TXB + i * BUF) as u64) as u32);
            m.write16(d + 4, 0);
            m.write16(d + 6, 0);
        }
        // Initialisation block (SWSTYLE 2 layout).
        m.write16(INIT, 0); // mode: normal
        m.write16(INIT + 2, (3 << 12) | (4 << 4)); // 8 transmit, 16 receive descriptors (log2)
        m.write(INIT + 4, mac);
        m.write16(INIT + 10, 0);
        m.write32(INIT + 12, 0xffff_ffff); // logical address filter: all multicast
        m.write32(INIT + 16, 0xffff_ffff);
        m.write32(INIT + 20, (base + RXD as u64) as u32);
        m.write32(INIT + 24, (base + TXD as u64) as u32);
        self.rx_next = 0;
        self.tx_next = 0;
        self.bcr_write(20, 2); // software style 2: 32-bit structures
        self.csr_write(1, base as u32 & 0xffff);
        self.csr_write(2, (base >> 16) as u32 & 0xffff);
        self.csr_write(3, 0x5f00); // every interrupt source masked
        self.csr_write(4, 0x0915);
        self.csr_write(0, CSR0_INIT);
        if !wait_until(500, || self.csr_read(0) & CSR0_IDON != 0) {
            return false;
        }
        self.csr_write(0, CSR0_IDON | CSR0_STRT);
        true
    }
}

impl Nic for Pcnet {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return false;
        }
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        let slot = i.tx_next;
        let d = TXD + slot * 16;
        if i.mem.read16(d + 6) & OWN != 0 {
            i.stats.tx_dropped += 1;
            return false;
        }
        let len = frame.len().max(60);
        i.mem.write(TXB + slot * BUF, frame);
        if len > frame.len() {
            i.mem.write(TXB + slot * BUF + frame.len(), &[0u8; 60][..len - frame.len()]);
        }
        i.mem.write16(d + 4, 0xf000 | (-(len as i32) as u16 & 0x0fff));
        i.mem.write32(d + 8, 0);
        fence(Ordering::SeqCst);
        i.mem.write16(d + 6, OWN | STP | ENP);
        fence(Ordering::SeqCst);
        i.csr_write(0, CSR0_TDMD);
        i.tx_next = (slot + 1) % TX_N;
        i.stats.tx_frames += 1;
        i.stats.tx_bytes += frame.len() as u64;
        true
    }

    fn receive(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        for _ in 0..RX_N {
            let slot = i.rx_next;
            let d = RXD + slot * 16;
            let st = i.mem.read16(d + 6);
            if st & OWN != 0 {
                return false;
            }
            let len = (i.mem.read32(d + 8) & 0xfff) as usize;
            let ok = st & ERR == 0 && st & (STP | ENP) == (STP | ENP) && (14 + 4..=MAX_FRAME + 4).contains(&len);
            if ok {
                out.resize(len - 4, 0);
                i.mem.read(RXB + slot * BUF, out);
                i.stats.rx_frames += 1;
                i.stats.rx_bytes += (len - 4) as u64;
            } else {
                i.stats.rx_dropped += 1;
            }
            fence(Ordering::SeqCst);
            i.mem.write16(d + 4, 0xf000 | (-(1544i32) as u16 & 0x0fff));
            i.mem.write16(d + 6, OWN);
            i.rx_next = (slot + 1) % RX_N;
            if ok {
                return true;
            }
        }
        false
    }

    fn stats(&self) -> NicStats {
        self.inner.lock().stats
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if !self.reset() {
            core::mem::replace(&mut self.mem, Dma::empty()).leak();
        }
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
    }
}

fn start(pci: pci::Device, name: String) -> Result<Pcnet, Errno> {
    let Some(Bar::Memory { addr, size, .. }) = pci.bar(1) else { return Err(ENODEV) };
    if size < REGS_LEN {
        return Err(ENODEV);
    }
    pci.enable(true, false, true);
    // Safety: the range lies inside memory BAR 1 of this device.
    let regs = unsafe { Mmio::map(addr, REGS_LEN) }.ok_or(ENOMEM)?;
    let mem = Dma::alloc(PAGES)?;
    if mem.phys() + mem.len() as u64 > 1 << 32 {
        return Err(ENOMEM);
    }
    let mut inner = Inner { pci, regs, mem, rx_next: 0, tx_next: 0, stats: NicStats::default(), dead: false };
    // Station address PROM: the first six bytes of the register window.
    let mut mac = [0u8; 6];
    for (n, b) in mac.iter_mut().enumerate() {
        *b = inner.regs.read8(n as u64);
    }
    if mac.iter().all(|&b| b == 0) || mac[0] & 1 != 0 || mac.iter().all(|&b| b == 0xff) {
        return Err(ENODEV);
    }
    if !inner.reset() {
        return Err(EIO);
    }
    if !inner.start(&mac) {
        return Err(EIO);
    }
    Ok(Pcnet { name, mac, inner: Spinlock::new(inner) })
}

pub fn init() {
    for pci in pci::devices() {
        if pci.vendor != AMD || pci.device != DEVICE {
            continue;
        }
        let name = net::next_name();
        match start(pci, name.clone()) {
            Ok(nic) => {
                let m = nic.mac;
                println!("{}: pcnet, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", name, m[0], m[1], m[2], m[3], m[4], m[5]);
                net::set_model(&name, "AMD PCnet (Am79C970A/973)");
                net::register(Arc::new(nic));
            }
            Err(e) => println!("{}: cannot start the pcnet (errno {})", name, e.0),
        }
    }
}
