// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! DEC/Intel "Tulip" Fast Ethernet: the DC21140 (1011:0009, the legacy network adapter of Hyper-V Generation 1 and of
//! Virtual PC) and the DC21143 (1011:0019, what QEMU's `tulip` device models).
//!
//! A polled NIC: two descriptor rings in DMA memory (receive 16, transmit 8 descriptors, one 2 KiB buffer each, ring-end
//! flag instead of chaining), registers through the memory BAR (BAR1).  The station address is read from the serial ROM
//! (CSR9 bit-banged 93C46) and programmed with a 192-byte setup frame (perfect filter: own address and broadcast;
//! CSR6.PM passes multicast).  PHY / media selection is NOT done: the chip is left in its reset media mode, which is what
//! virtual implementations expect; a real 21140 with an unconfigured MII PHY may need more.  32-bit DMA only.
//!
//! Tested: QEMU `tulip` (1011:0019, DC21143).  The 21140 id (Hyper-V) is bound by the same code and was NOT tested.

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

const DEC: u16 = 0x1011;
const DEV_21140: u16 = 0x0009;
const DEV_21143: u16 = 0x0019;

const CSR0: u64 = 0x00;
const CSR1: u64 = 0x08;
const CSR2: u64 = 0x10;
const CSR3: u64 = 0x18;
const CSR4: u64 = 0x20;
const CSR5: u64 = 0x28;
const CSR6: u64 = 0x30;
const CSR7: u64 = 0x38;
const CSR9: u64 = 0x48;
const REGS_LEN: u64 = 0x80;

const CSR0_SWR: u32 = 1;
const CSR0_VALUE: u32 = 0x01a0_4800;
const CSR6_SR: u32 = 1 << 1;
const CSR6_PM: u32 = 1 << 7;
const CSR6_ST: u32 = 1 << 13;
/// 21140: must-be-one bit, port select (MII/symbol), scrambler, heartbeat disable.
const CSR6_MEDIA: u32 = 0x0200_0000 | 1 << 18 | 1 << 19 | 1 << 15;

const OWN: u32 = 1 << 31;
const RX_ERR: u32 = 1 << 15;
const RX_RER: u32 = 1 << 25;
const TX_LS: u32 = 1 << 30;
const TX_FS: u32 = 1 << 29;
const TX_SET: u32 = 1 << 27;
const TX_TER: u32 = 1 << 25;

const RX_N: usize = 16;
const TX_N: usize = 8;
const BUF: usize = 2048;
const RX_BUF_SIZE: u32 = 1536;
const DESC: usize = 16;
// DMA block: descriptors (1 page), rx buffers, tx buffers.
const RXD: usize = 0;
const TXD: usize = RX_N * DESC;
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

pub struct Tulip {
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

fn srom_read(regs: &Mmio, loc: u32) -> u16 {
    // 93C46, 6 address bits, bit-banged through CSR9 (the Linux tulip driver's sequence).
    const CS: u32 = 1;
    const CLK: u32 = 2;
    const DIN: u32 = 4;
    const DOUT: u32 = 8;
    const ENB: u32 = 0x4800 | CS;
    let cmd = loc | 6 << 6;
    let mut v: u32 = 0;
    regs.write32(CSR9, ENB & !CS);
    regs.write32(CSR9, ENB);
    for i in (0..=10).rev() {
        let d = if cmd & 1 << i != 0 { DIN } else { 0 };
        regs.write32(CSR9, ENB | d);
        let _ = regs.read32(CSR9);
        regs.write32(CSR9, ENB | d | CLK);
        let _ = regs.read32(CSR9);
        v = v << 1 | (regs.read32(CSR9) & DOUT != 0) as u32;
    }
    regs.write32(CSR9, ENB);
    for _ in 0..16 {
        regs.write32(CSR9, ENB | CLK);
        let _ = regs.read32(CSR9);
        v = v << 1 | (regs.read32(CSR9) & DOUT != 0) as u32;
        regs.write32(CSR9, ENB);
        let _ = regs.read32(CSR9);
    }
    regs.write32(CSR9, ENB & !CS);
    v as u16
}

impl Inner {
    fn reset(&mut self) -> bool {
        self.regs.write32(CSR7, 0);
        self.regs.write32(CSR6, 0);
        self.regs.write32(CSR0, CSR0_SWR);
        let _ = self.regs.read32(CSR0);
        // The chip needs a few bus cycles; no ready bit exists.
        wait_until(5, || false);
        self.regs.write32(CSR0, CSR0_VALUE);
        self.regs.read32(CSR5) != u32::MAX
    }

    fn setup_rings(&mut self) {
        let m = &self.mem;
        let base = m.phys();
        for i in 0..RX_N {
            let d = RXD + i * DESC;
            m.write32(d, OWN);
            m.write32(d + 4, RX_BUF_SIZE | if i == RX_N - 1 { RX_RER } else { 0 });
            m.write32(d + 8, (base + (RXB + i * BUF) as u64) as u32);
            m.write32(d + 12, 0);
        }
        for i in 0..TX_N {
            let d = TXD + i * DESC;
            m.write32(d, 0);
            m.write32(d + 4, if i == TX_N - 1 { TX_TER } else { 0 });
            m.write32(d + 8, (base + (TXB + i * BUF) as u64) as u32);
            m.write32(d + 12, 0);
        }
        self.rx_next = 0;
        self.tx_next = 0;
        self.regs.write32(CSR3, (base + RXD as u64) as u32);
        self.regs.write32(CSR4, (base + TXD as u64) as u32);
    }

    /// Send the setup frame (descriptor 0) that loads the perfect-filter table.
    fn setup_frame(&mut self, mac: &[u8; 6]) -> bool {
        let m = &self.mem;
        let mut frame = [0u8; 192];
        let words = [u16::from_le_bytes([mac[0], mac[1]]), u16::from_le_bytes([mac[2], mac[3]]), u16::from_le_bytes([mac[4], mac[5]])];
        for slot in 0..16 {
            let w: [u16; 3] = if slot == 0 { words } else { [0xffff; 3] };
            for (k, v) in w.iter().enumerate() {
                let o = slot * 12 + k * 4;
                frame[o..o + 2].copy_from_slice(&v.to_le_bytes());
            }
        }
        m.write(TXB, &frame);
        let d = TXD;
        m.write32(d + 4, TX_SET | 192);
        fence(Ordering::SeqCst);
        m.write32(d, OWN);
        self.tx_next = 1;
        self.regs.write32(CSR6, CSR6_MEDIA | CSR6_PM | CSR6_ST);
        self.regs.write32(CSR1, 1);
        wait_until(500, || self.mem.read32(TXD) & OWN == 0)
    }
}

impl Nic for Tulip {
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
        let slot = i.tx_next % TX_N;
        let d = TXD + slot * DESC;
        if i.mem.read32(d) & OWN != 0 {
            i.stats.tx_dropped += 1;
            return false;
        }
        let len = frame.len().max(60);
        i.mem.write(TXB + slot * BUF, frame);
        if len > frame.len() {
            i.mem.write(TXB + slot * BUF + frame.len(), &[0u8; 60][..len - frame.len()]);
        }
        i.mem.write32(d + 4, TX_FS | TX_LS | len as u32 | if slot == TX_N - 1 { TX_TER } else { 0 });
        fence(Ordering::SeqCst);
        i.mem.write32(d, OWN);
        fence(Ordering::SeqCst);
        i.regs.write32(CSR1, 1); // transmit poll demand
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
            let d = RXD + slot * DESC;
            let st = i.mem.read32(d);
            if st & OWN != 0 {
                return false;
            }
            let len = ((st >> 16) & 0x7fff) as usize;
            let ok = st & RX_ERR == 0 && (14 + 4..=MAX_FRAME + 4).contains(&len);
            if ok {
                out.resize(len - 4, 0);
                i.mem.read(RXB + slot * BUF, out);
                i.stats.rx_frames += 1;
                i.stats.rx_bytes += (len - 4) as u64;
            } else {
                i.stats.rx_dropped += 1;
            }
            fence(Ordering::SeqCst);
            i.mem.write32(d, OWN);
            i.rx_next = (slot + 1) % RX_N;
            i.regs.write32(CSR2, 1); // receive poll demand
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
        } else {
            self.regs.write32(CSR6, 0);
        }
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
    }
}

fn start(pci: pci::Device, name: String) -> Result<Tulip, Errno> {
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
    if !inner.reset() {
        return Err(EIO);
    }
    // Station address: the SROM holds it at byte 20 (DEC format); tolerate a plain address at 0.
    let mut rom = [0u8; 128];
    for w in 0..64 {
        let v = srom_read(&inner.regs, w as u32);
        rom[w * 2..w * 2 + 2].copy_from_slice(&v.to_le_bytes());
    }
    let valid = |m: &[u8]| m[0] & 1 == 0 && m.iter().any(|&b| b != 0) && !m.iter().all(|&b| b == 0xff);
    let mut mac = [0u8; 6];
    if valid(&rom[20..26]) {
        mac.copy_from_slice(&rom[20..26]);
    } else if valid(&rom[0..6]) {
        mac.copy_from_slice(&rom[0..6]);
    } else {
        return Err(ENODEV);
    }
    inner.setup_rings();
    if !inner.setup_frame(&mac) {
        return Err(EIO);
    }
    inner.regs.write32(CSR5, 0xffff_ffff);
    inner.regs.write32(CSR6, CSR6_MEDIA | CSR6_PM | CSR6_ST | CSR6_SR);
    inner.regs.write32(CSR2, 1);
    Ok(Tulip { name, mac, inner: Spinlock::new(inner) })
}

pub fn init() {
    for pci in pci::devices() {
        if pci.vendor != DEC || (pci.device != DEV_21140 && pci.device != DEV_21143) {
            continue;
        }
        let name = net::next_name();
        match start(pci, name.clone()) {
            Ok(nic) => {
                let m = nic.mac;
                let model = if pci.device == DEV_21140 { "DEC 21140 (Tulip)" } else { "DEC 21143 (Tulip)" };
                println!("{}: tulip {}, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", name, model, m[0], m[1], m[2], m[3], m[4], m[5]);
                net::set_model(&name, model);
                net::register(Arc::new(nic));
            }
            Err(e) => println!("{}: cannot start the tulip (errno {})", name, e.0),
        }
    }
}
