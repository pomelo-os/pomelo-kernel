// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel e1000 / e1000e (PRO/1000 family): a polled Ethernet NIC.
//!
//! Both generations share the legacy descriptor format, which is all that is
//! used: one 2 KiB buffer per receive descriptor (no jumbo frames, so a frame
//! never spans descriptors), one descriptor per transmitted frame.  The
//! interrupt mask stays cleared; the stack polls.  Checksum/segmentation
//! offloads, VLAN stripping, flow control and MSI-X are not used.
//!
//! Differences handled here (`Family`):
//!  * e1000 (82540EM, 82545EM, 82544GC ...): MAC from RAL/RAH (the device loads
//!    them from the EEPROM at reset), EEPROM read through EERD as fallback.
//!  * e1000e (82574L ...): same, EERD with other bit positions, the queue
//!    descriptor write-back policy in TXDCTL/TARC, MDIO ownership and PCIe master disable around resets, DRV_LOAD in
//!    CTRL_EXT, PHY power-up through MDIC.
//!
//! Tested: QEMU `e1000` (82540EM 8086:100e), `e1000-82545em` (100f),
//! `e1000-82544gc` (100c) and `e1000e` (82574L 8086:10d3).  Every other ID in
//! the tables is "same family, untested".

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
use core::sync::atomic::{Ordering, fence};

const INTEL: u16 = 0x8086;
/// Tested in QEMU.
const E1000_TESTED: &[u16] = &[0x100e, 0x100f, 0x100c];
/// Same legacy programming model, never run here.
const E1000_UNTESTED: &[u16] = &[0x1004, 0x1008, 0x1026, 0x1075];
const E1000E_TESTED: &[u16] = &[0x10d3];
const E1000E_UNTESTED: &[u16] = &[0x10f6, 0x150c];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    E1000,
    E1000e,
}

const CTRL: u64 = 0x0000;
const STATUS: u64 = 0x0008;
const EERD: u64 = 0x0014;
const EECD: u64 = 0x0010;
const CTRL_EXT: u64 = 0x0018;
const MDIC: u64 = 0x0020;
const ICR: u64 = 0x00c0;
const IMC: u64 = 0x00d8;
const RCTL: u64 = 0x0100;
const TCTL: u64 = 0x0400;
const TIPG: u64 = 0x0410;
const RDBAL: u64 = 0x2800;
const RDBAH: u64 = 0x2804;
const RDLEN: u64 = 0x2808;
const RDH: u64 = 0x2810;
const RDT: u64 = 0x2818;
const TDBAL: u64 = 0x3800;
const TDBAH: u64 = 0x3804;
const TDLEN: u64 = 0x3808;
const TDH: u64 = 0x3810;
const TDT: u64 = 0x3818;
const TXDCTL: u64 = 0x3828;
const TXDCTL1: u64 = 0x3928;
const TARC0: u64 = 0x3840;
const EXTCNF_CTRL: u64 = 0x0f00;
const MPC: u64 = 0x4010;
const RNBC: u64 = 0x40a0;
const MTA: u64 = 0x5200;
const MTA_ENTRIES: u64 = 128;
const RAL0: u64 = 0x5400;
const RAH0: u64 = 0x5404;
const RA_ENTRIES: u64 = 16;
/// Registers the driver touches end below this; the BAR must cover them.
const REGS_NEEDED: u64 = 0x5800;
const REGS_MAX_MAP: u64 = 0x20000;

const CTRL_GIO_MASTER_DISABLE: u32 = 1 << 2;
const STATUS_GIO_MASTER_ENABLE: u32 = 1 << 19;
const EECD_AUTO_RD: u32 = 1 << 9;
const EXTCNF_MDIO_SW_OWNERSHIP: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_ASDE: u32 = 1 << 5;
const CTRL_LRST: u32 = 1 << 3;
const CTRL_FRCSPD: u32 = 1 << 11;
const CTRL_FRCDPX: u32 = 1 << 12;
const CTRL_RST: u32 = 1 << 26;
const CTRL_VME: u32 = 1 << 30;
const CTRL_PHY_RST: u32 = 1 << 31;
const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
const STATUS_LU: u32 = 1 << 1;
const RCTL_EN: u32 = 1 << 1;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const XDCTL_GRAN: u32 = 1 << 24;
const XDCTL_WTHRESH1: u32 = 1 << 16;
/// TXDCTL: count the threshold in descriptors, not cache lines.
const TXDCTL_COUNT_DESC: u32 = 1 << 22;
const RAH_AV: u32 = 1 << 31;

const RX_DD: u8 = 1;
const RX_EOP: u8 = 2;
const TX_DD: u8 = 1;
/// End of packet | insert FCS | report status (so DD is written back).
const TX_CMD: u8 = 1 | 2 | 8;

const RX_N: usize = 128;
const TX_N: usize = 64;
const BUF: usize = 2048;
/// Receive descriptors recycled before RDT is written.
const RX_TAIL_BATCH: usize = 16;
const DESC: usize = 16;
const RX_RING: usize = 0;
const TX_RING: usize = RX_N * DESC;

struct Inner {
    pci: pci::Device,
    regs: Mmio,
    family: Family,
    /// Both descriptor rings.
    ring: Dma,
    rx: Dma,
    tx: Dma,
    rx_next: usize,
    /// Oldest transmit descriptor the device may still own, and the next to fill.
    tx_head: usize,
    tx_tail: usize,
    /// Descriptors given back to the device but not yet announced in RDT (one
    /// MMIO write per batch: a register write is a slow bus cycle or VM exit).
    rx_unreported: usize,
    /// Skipping the rest of a frame that spanned descriptors.
    rx_skip: bool,
    stats: NicStats,
    dead: bool,
}

pub struct E1000 {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<Inner>,
}

/// Sleep (busy-wait) for about `ms` milliseconds.
fn pause(ms: u64) {
    let mut d = Deadline::after_ms(ms);
    while !d.expired() {
        core::hint::spin_loop();
    }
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
    fn desc_rx(&self, i: usize) -> usize {
        RX_RING + i * DESC
    }

    fn desc_tx(&self, i: usize) -> usize {
        TX_RING + i * DESC
    }

    /// Stop the device and bring it to its power-on state.  False if the reset
    /// did not complete in time (the device may still use DMA memory).
    fn reset(&mut self) -> bool {
        let e = self.family == Family::E1000e;
        let r = self.regs;
        if e {
            // Let outstanding bus-master requests finish so the PCIe link cannot
            // stick during the reset (best effort: the reset follows anyway).
            r.write32(CTRL, r.read32(CTRL) | CTRL_GIO_MASTER_DISABLE);
            wait_until(100, || {
                let s = r.read32(STATUS);
                s == !0 || s & STATUS_GIO_MASTER_ENABLE == 0
            });
        }
        r.write32(IMC, !0);
        r.write32(RCTL, 0);
        r.write32(TCTL, TCTL_PSP);
        let _ = r.read32(STATUS); // flush the posted writes
        pause(10);
        // The PHY belongs to firmware after a reset: take it first, hand it back after.
        let owned = e && self.mdio_acquire();
        r.write32(CTRL, r.read32(CTRL) | CTRL_RST);
        if owned {
            self.mdio_release();
        }
        pause(5);
        // All ones: the device is gone, so it cannot do DMA either.
        let done = wait_until(200, || {
            let c = r.read32(CTRL);
            c == !0 || c & CTRL_RST == 0
        });
        if e && done {
            // The NVM contents (MAC address ...) are loaded after the reset;
            // the 82574 needs a while longer before the PHY and NVM are usable.
            wait_until(20, || r.read32(EECD) & EECD_AUTO_RD != 0);
            pause(25);
        }
        r.write32(IMC, !0);
        let _ = r.read32(ICR);
        done
    }

    /// Software ownership of the MDIO bus (PHY and NVM access) next to the
    /// management firmware.  False if the firmware does not let go.
    fn mdio_acquire(&self) -> bool {
        let r = &self.regs;
        wait_until(30, || {
            r.write32(EXTCNF_CTRL, r.read32(EXTCNF_CTRL) | EXTCNF_MDIO_SW_OWNERSHIP);
            r.read32(EXTCNF_CTRL) & EXTCNF_MDIO_SW_OWNERSHIP != 0
        })
    }

    fn mdio_release(&self) {
        self.regs.write32(EXTCNF_CTRL, self.regs.read32(EXTCNF_CTRL) & !EXTCNF_MDIO_SW_OWNERSHIP);
    }

    /// PHY register through MDIC; None on time-out or error.
    fn phy_read(&self, reg: u32) -> Option<u16> {
        let owned = self.mdio_acquire();
        let v = self.phy_read_locked(reg);
        if owned {
            self.mdio_release();
        }
        v
    }

    fn phy_read_locked(&self, reg: u32) -> Option<u16> {
        self.regs.write32(MDIC, reg << 16 | 1 << 21 | 2 << 26);
        let mut v = 0;
        wait_until(10, || {
            v = self.regs.read32(MDIC);
            v & (1 << 28) != 0
        });
        (v & (1 << 28) != 0 && v & (1 << 30) == 0).then_some(v as u16)
    }

    fn phy_write(&self, reg: u32, value: u16) {
        let owned = self.mdio_acquire();
        self.phy_write_locked(reg, value);
        if owned {
            self.mdio_release();
        }
    }

    fn phy_write_locked(&self, reg: u32, value: u16) {
        self.regs.write32(MDIC, value as u32 | reg << 16 | 1 << 21 | 1 << 26);
        wait_until(10, || self.regs.read32(MDIC) & (1 << 28) != 0);
    }

    fn eeprom_word(&self, word: u32) -> Option<u16> {
        let (shift, done) = match self.family {
            Family::E1000 => (8, 1 << 4),
            Family::E1000e => (2, 1 << 1),
        };
        self.regs.write32(EERD, 1 | word << shift);
        let mut v = 0;
        wait_until(20, || {
            v = self.regs.read32(EERD);
            v & done != 0
        });
        (v & done != 0).then_some((v >> 16) as u16)
    }

    /// Hand every receive descriptor to the device and enable reception.
    fn start_rx(&mut self) -> Result<(), Errno> {
        let ring = self.ring.phys() + RX_RING as u64;
        for i in 0..RX_N {
            let d = self.desc_rx(i);
            self.ring.write64(d, self.rx.phys() + (i * BUF) as u64);
            self.ring.write64(d + 8, 0); // length, checksum, status, errors, special
        }
        let r = &self.regs;
        r.write32(RDBAL, ring as u32);
        r.write32(RDBAH, (ring >> 32) as u32);
        r.write32(RDLEN, (RX_N * DESC) as u32);
        r.write32(RDH, 0);
        r.write32(RDT, 0);
        // Unicast to our address, broadcast; multicast table is empty; 2 KiB
        // buffers; the CRC is stripped.
        r.write32(RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC);
        r.write32(RDT, (RX_N - 1) as u32);
        Ok(())
    }

    fn start_tx(&mut self) {
        let ring = self.ring.phys() + TX_RING as u64;
        self.ring.write(TX_RING, &[0u8; TX_N * DESC]);
        let r = &self.regs;
        r.write32(TDBAL, ring as u32);
        r.write32(TDBAH, (ring >> 32) as u32);
        r.write32(TDLEN, (TX_N * DESC) as u32);
        r.write32(TDH, 0);
        r.write32(TDT, 0);
        r.write32(TIPG, 0x0060_200a);
        if self.family == Family::E1000e {
            // Write back every finished descriptor at once (the driver polls DD);
            // both queues alike, as the 82574 requires; arbitration bit per the datasheet.
            let dctl = (r.read32(TXDCTL) & !0x003f_0000) | XDCTL_GRAN | XDCTL_WTHRESH1 | TXDCTL_COUNT_DESC;
            r.write32(TXDCTL, dctl);
            r.write32(TXDCTL1, dctl);
            r.write32(TARC0, (r.read32(TARC0) & !(0xf << 27)) | 1 << 26);
        }
        // Collision threshold 15, collision distance 64 (full duplex), pad short frames.
        r.write32(TCTL, TCTL_EN | TCTL_PSP | 0x0f << 4 | 0x40 << 12);
    }

    /// Tell the device about descriptors handed back (all before `rx_next`).
    fn flush_rx_tail(&mut self) {
        if self.rx_unreported > 0 {
            fence(Ordering::SeqCst);
            self.regs.write32(RDT, ((self.rx_next + RX_N - 1) % RX_N) as u32);
            self.rx_unreported = 0;
        }
    }

    fn inflight(&self) -> usize {
        (self.tx_tail + TX_N - self.tx_head) % TX_N
    }

    /// Take back descriptors the device has finished with.
    fn reclaim_tx(&mut self) {
        while self.tx_head != self.tx_tail {
            let d = self.desc_tx(self.tx_head);
            if self.ring.read8(d + 12) & TX_DD == 0 {
                break;
            }
            self.tx_head = (self.tx_head + 1) % TX_N;
        }
    }
}

impl Nic for E1000 {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&self) -> bool {
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        let s = i.regs.read32(STATUS);
        if s == !0 {
            i.dead = true; // reads as all ones: the device was removed
            return false;
        }
        s & STATUS_LU != 0
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return false;
        }
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        i.reclaim_tx();
        // One slot stays empty so that head == tail means "nothing in flight".
        if i.inflight() >= TX_N - 1 {
            i.stats.tx_dropped += 1;
            return false;
        }
        let slot = i.tx_tail;
        // Frames below the 60 byte minimum are padded with zeros.
        let len = frame.len().max(60);
        let mut pad = [0u8; 60];
        i.tx.write(slot * BUF, frame);
        if frame.len() < len {
            pad[..len - frame.len()].fill(0);
            i.tx.write(slot * BUF + frame.len(), &pad[..len - frame.len()]);
        }
        let d = i.desc_tx(slot);
        i.ring.write64(d, i.tx.phys() + (slot * BUF) as u64);
        i.ring.write16(d + 8, len as u16);
        i.ring.write8(d + 10, 0); // checksum offset
        i.ring.write8(d + 11, TX_CMD);
        i.ring.write8(d + 12, 0); // status: DD is set by the device
        i.ring.write8(d + 13, 0);
        i.ring.write16(d + 14, 0);
        fence(Ordering::SeqCst);
        i.tx_tail = (slot + 1) % TX_N;
        i.regs.write32(TDT, i.tx_tail as u32);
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
        // At most one lap: a device that keeps presenting garbage cannot hold us here.
        for _ in 0..RX_N {
            let idx = i.rx_next;
            let d = i.desc_rx(idx);
            let status = i.ring.read8(d + 12);
            if status & RX_DD == 0 {
                i.flush_rx_tail();
                return false;
            }
            fence(Ordering::Acquire);
            // Everything below comes from the device: validate before use.
            let len = i.ring.read16(d + 8) as usize;
            let errors = i.ring.read8(d + 13);
            let eop = status & RX_EOP != 0;
            let good = !i.rx_skip && eop && errors == 0 && (14..=MAX_FRAME).contains(&len);
            i.rx_skip = !eop;
            if good {
                out.resize(len, 0);
                i.rx.read(idx * BUF, out);
                i.stats.rx_frames += 1;
                i.stats.rx_bytes += len as u64;
            } else {
                i.stats.rx_dropped += 1;
            }
            // Give the descriptor back: clear the status first, then move the tail.
            i.ring.write64(d + 8, 0);
            i.rx_next = (idx + 1) % RX_N;
            i.rx_unreported += 1;
            if i.rx_unreported >= RX_TAIL_BATCH {
                i.flush_rx_tail();
            }
            if good {
                return true;
            }
        }
        i.flush_rx_tail();
        false
    }

    fn stats(&self) -> NicStats {
        let mut i = self.inner.lock();
        if !i.dead {
            // Frames the device had to drop for lack of buffers (counters clear on read).
            let missed = i.regs.read32(MPC) as u64 + i.regs.read32(RNBC) as u64;
            if missed < 0xffff_ffff {
                i.stats.rx_dropped += missed;
            }
        }
        i.stats
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Quiesce the device before the buffers it uses are freed.
        if !self.reset() {
            core::mem::replace(&mut self.ring, Dma::empty()).leak();
            core::mem::replace(&mut self.rx, Dma::empty()).leak();
            core::mem::replace(&mut self.tx, Dma::empty()).leak();
        }
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
    }
}

fn valid_mac(m: &[u8; 6]) -> bool {
    m.iter().any(|&b| b != 0) && m[0] & 1 == 0 && m.iter().any(|&b| b != 0xff)
}

fn start(pci: pci::Device, family: Family, name: String) -> Result<E1000, Errno> {
    let Some(Bar::Memory { addr, size, .. }) = pci.bar(0) else { return Err(ENODEV) };
    if size < REGS_NEEDED {
        return Err(ENODEV);
    }
    pci.enable(true, false, true);
    // Safety: the range lies inside memory BAR 0 of this device.
    let regs = unsafe { Mmio::map(addr, size.min(REGS_MAX_MAP)) }.ok_or(ENOMEM)?;
    if regs.read32(STATUS) == !0 {
        return Err(ENODEV);
    }
    let mut inner = Inner {
        pci,
        regs,
        family,
        ring: Dma::alloc(1)?,
        rx: Dma::alloc(RX_N * BUF / 4096)?,
        tx: Dma::alloc(TX_N * BUF / 4096)?,
        rx_next: 0,
        tx_head: 0,
        tx_tail: 0,
        rx_unreported: 0,
        rx_skip: false,
        stats: NicStats::default(),
        dead: false,
    };
    // From here on dropping `inner` resets the device again.
    inner.ring.write(0, &[0u8; 4096]);
    if !inner.reset() {
        return Err(EIO);
    }
    let r = inner.regs;
    // Link: set link up, auto-negotiate speed; drop every forcing/reset bit.
    r.write32(CTRL, (r.read32(CTRL) | CTRL_SLU | CTRL_ASDE) & !(CTRL_LRST | CTRL_FRCSPD | CTRL_FRCDPX | CTRL_VME | CTRL_PHY_RST));
    if family == Family::E1000e {
        r.write32(CTRL_EXT, r.read32(CTRL_EXT) | CTRL_EXT_DRV_LOAD);
        // Power the PHY up if the firmware left it down (BMCR bit 11).
        if let Some(bmcr) = inner.phy_read(0).filter(|b| b & (1 << 11) != 0) {
            inner.phy_write(0, bmcr & !(1 << 11));
        }
    }
    // Station address: loaded from the EEPROM into RAL0/RAH0 by the reset; if
    // that did not happen read the EEPROM words directly.
    let ral = r.read32(RAL0);
    let rah = r.read32(RAH0);
    let mut mac = [ral as u8, (ral >> 8) as u8, (ral >> 16) as u8, (ral >> 24) as u8, rah as u8, (rah >> 8) as u8];
    if !valid_mac(&mac) {
        for w in 0..3 {
            let word = inner.eeprom_word(w).ok_or(EIO)?;
            mac[w as usize * 2] = word as u8;
            mac[w as usize * 2 + 1] = (word >> 8) as u8;
        }
        if !valid_mac(&mac) {
            return Err(ENODEV);
        }
    }
    // Receive filter: our address in slot 0, nothing else; empty multicast table.
    r.write32(RAL0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
    r.write32(RAH0, u32::from_le_bytes([mac[4], mac[5], 0, 0]) | RAH_AV);
    for n in 1..RA_ENTRIES {
        r.write32(RAL0 + n * 8, 0);
        r.write32(RAH0 + n * 8, 0);
    }
    for n in 0..MTA_ENTRIES {
        r.write32(MTA + n * 4, 0);
    }
    inner.start_tx();
    inner.start_rx()?;
    // Give the link a moment; it may also come up later (the stack polls link_up).
    wait_until(300, || r.read32(STATUS) & STATUS_LU != 0);
    Ok(E1000 { name, mac, inner: Spinlock::new(inner) })
}

pub fn init() {
    for pci in pci::devices() {
        if pci.vendor != INTEL {
            continue;
        }
        let (family, tested) = if E1000_TESTED.contains(&pci.device) {
            (Family::E1000, true)
        } else if E1000_UNTESTED.contains(&pci.device) {
            (Family::E1000, false)
        } else if E1000E_TESTED.contains(&pci.device) {
            (Family::E1000e, true)
        } else if E1000E_UNTESTED.contains(&pci.device) {
            (Family::E1000e, false)
        } else {
            continue;
        };
        let name = net::next_name();
        let kind = if family == Family::E1000 { "e1000" } else { "e1000e" };
        match start(pci, family, name.clone()) {
            Ok(nic) => {
                let m = nic.mac;
                println!(
                    "{}: {} [{:04x}:{:04x}]{}, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link {}",
                    name,
                    kind,
                    pci.vendor,
                    pci.device,
                    if tested { "" } else { " (untested model)" },
                    m[0],
                    m[1],
                    m[2],
                    m[3],
                    m[4],
                    m[5],
                    if nic.link_up() { "up" } else { "down" }
                );
                net::set_model(&name, &alloc::format!("Intel {} [{:04x}:{:04x}]", if family == Family::E1000 { "PRO/1000 (e1000)" } else { "gigabit (e1000e)" }, pci.vendor, pci.device));
                net::register(Arc::new(nic));
            }
            Err(e) => println!("{}: cannot start the {} device {:04x}:{:04x} (errno {})", name, kind, pci.vendor, pci.device, e.0),
        }
    }
}
