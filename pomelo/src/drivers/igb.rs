// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel gigabit Ethernet with "advanced" descriptors: igb (82575 ... i211) and,
//! through [`Layout`], igc (I225/I226, see `igc.rs`).
//!
//! The data path of both families is identical: one transmit and one receive
//! ring of 16-byte advanced descriptors, one buffer per frame, the device
//! reporting completion by writing back into the descriptor.  The families
//! differ in register offsets and in a few reset/link details, which is what a
//! `Layout` captures.  Everything else lives in [`Gbe`], which is generic over
//! the register accessor so that `gbe_selftest.rs` can run the same code
//! against a software model of the device.
//!
//! No checksum/segmentation offload, no VLAN, no interrupts (polled), a single
//! queue pair.  The hardware sequences follow Intel's documented behaviour as
//! visible in the Linux drivers' reset, link and ring set-up order; the code
//! itself is written from scratch.
//!
//! Status: igb is exercised against QEMU's `igb` model (82576) only.  Every
//! other chip ID listed in [`IGB_IDS`] is UNTESTED ON REAL HARDWARE.

use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci::{self, Bar};
use super::virtio::{Dma, Mmio};
use super::{Deadline, tsc_hz};
use crate::arch::cpu;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

/// Register access.  `Mmio` for real devices; the self-test supplies a model.
pub trait Regs {
    fn rd(&self, off: u32) -> u32;
    fn wr(&self, off: u32, value: u32);
}

impl Regs for Mmio {
    fn rd(&self, off: u32) -> u32 {
        self.read32(off as u64)
    }
    fn wr(&self, off: u32, value: u32) {
        self.write32(off as u64, value)
    }
}

// Registers common to both families.
pub const CTRL: u32 = 0x0000;
pub const STATUS: u32 = 0x0008;
pub const EECD: u32 = 0x0010;
pub const CTRL_EXT: u32 = 0x0018;
pub const MDIC: u32 = 0x0020;
pub const RCTL: u32 = 0x0100;
pub const TCTL: u32 = 0x0400;
pub const MTA: u32 = 0x5200;
pub const UTA: u32 = 0xa000;
pub const RAL0: u32 = 0x5400;
pub const RAH0: u32 = 0x5404;

pub const CTRL_FD: u32 = 1 << 0;
pub const CTRL_GIO_MASTER_DISABLE: u32 = 1 << 2;
pub const CTRL_SLU: u32 = 1 << 6;
pub const CTRL_FRCSPD: u32 = 1 << 11;
pub const CTRL_FRCDPX: u32 = 1 << 12;
pub const CTRL_RST: u32 = 1 << 26;
pub const STATUS_LU: u32 = 1 << 1;
pub const STATUS_GIO_MASTER_ENABLE: u32 = 1 << 19;
pub const EECD_AUTO_RD: u32 = 1 << 9;
pub const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
pub const CTRL_EXT_LINK_MODE_MASK: u32 = 3 << 22;
pub const RCTL_EN: u32 = 1 << 1;
pub const RCTL_BAM: u32 = 1 << 15;
pub const RCTL_SECRC: u32 = 1 << 26;
pub const TCTL_EN: u32 = 1 << 1;
pub const TCTL_PSP: u32 = 1 << 3;
pub const TCTL_CT_SHIFT: u32 = 4;
pub const TCTL_COLD_SHIFT: u32 = 12;
pub const TCTL_RTLC: u32 = 1 << 24;
pub const RAH_AV: u32 = 1 << 31;
pub const QUEUE_ENABLE: u32 = 1 << 25;
/// SRRCTL: advanced descriptors, one buffer; packet buffer size in KiB units.
pub const SRRCTL_ADV_ONEBUF: u32 = 1 << 25;
pub const SRRCTL_BSIZE_2K: u32 = 2;

const MDIC_READY: u32 = 1 << 28;
const MDIC_ERROR: u32 = 1 << 30;
const MII_BMCR: u32 = 0;
const MII_PHYID1: u32 = 2;
const BMCR_POWER_DOWN: u16 = 1 << 11;
const BMCR_ANENABLE: u16 = 1 << 12;
const BMCR_ANRESTART: u16 = 1 << 9;

// Advanced transmit descriptor, dword 2 (command/type/length) and 3.
const TXD_DTYP_DATA: u32 = 3 << 20;
const TXD_EOP: u32 = 1 << 24;
const TXD_IFCS: u32 = 1 << 25;
const TXD_RS: u32 = 1 << 27;
const TXD_DEXT: u32 = 1 << 29;
const TXD_PAYLEN_SHIFT: u32 = 14;
const TXD_STAT_DD: u32 = 1;
// Advanced receive descriptor write-back, dword 2.
const RXD_DD: u32 = 1 << 0;
const RXD_EOP: u32 = 1 << 1;
/// CRC, symbol, sequence, carrier-extension and RX data errors (not checksum errors:
/// the stack verifies checksums itself).
const RXD_ERR_FRAME: u32 = 0x97 << 24;

pub const RING: usize = 64;
const DESC: usize = 16;
const BUF: usize = 2048;
/// Both rings in one allocation.
const TX_RING_AT: usize = RING * DESC;

/// Register offsets and per-family behaviour.
pub struct Layout {
    pub family: &'static str,
    pub imc: u32,
    pub icr: u32,
    /// Extended interrupt mask clear (igb only).
    pub eimc: Option<u32>,
    pub rdbal: u32,
    pub rdbah: u32,
    pub rdlen: u32,
    pub srrctl: u32,
    pub rdh: u32,
    pub rdt: u32,
    pub rxdctl: u32,
    pub tdbal: u32,
    pub tdbah: u32,
    pub tdlen: u32,
    pub tdh: u32,
    pub tdt: u32,
    pub txdctl: u32,
    /// Drive the PHY through the MDIC register to make sure it is powered (igb).
    /// igc's PHY needs the SW/FW semaphore for MDIO access, which is not implemented.
    pub phy_via_mdic: bool,
    /// Receive/transmit prefetch, host and write-back thresholds.
    pub rxdctl_thresh: u32,
    pub txdctl_thresh: u32,
}

pub static IGB_LAYOUT: Layout = Layout {
    family: "igb",
    imc: 0x00d8,
    icr: 0x00c0,
    eimc: Some(0x1528),
    rdbal: 0x2800,
    rdbah: 0x2804,
    rdlen: 0x2808,
    srrctl: 0x280c,
    rdh: 0x2810,
    rdt: 0x2818,
    rxdctl: 0x2828,
    tdbal: 0x3800,
    tdbah: 0x3804,
    tdlen: 0x3808,
    tdh: 0x3810,
    tdt: 0x3818,
    txdctl: 0x3828,
    phy_via_mdic: true,
    // igb: PTHRESH 8, HTHRESH 4, WTHRESH 1 (rx); PTHRESH 8, HTHRESH 1, WTHRESH 1 (tx)
    rxdctl_thresh: 8 | 4 << 8 | 1 << 16,
    txdctl_thresh: 8 | 1 << 8 | 1 << 16,
};

/// Short busy-wait (interrupts are off and there is no timer to sleep on).
pub fn pause_us(us: u64) {
    let cycles = tsc_hz() / 1_000_000 * us;
    let start = cpu::rdtsc();
    // A TSC that does not advance must not hang the kernel: bounded spin count.
    let mut spins = 0u64;
    while cpu::rdtsc().wrapping_sub(start) < cycles && spins < 200_000_000 {
        core::hint::spin_loop();
        spins += 1;
    }
}

/// Poll `cond` until true or `ms` elapsed.
pub fn wait_for(ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let mut deadline = Deadline::after_ms(ms);
    loop {
        if cond() {
            return true;
        }
        if deadline.expired() {
            return cond();
        }
        core::hint::spin_loop();
    }
}

/// The part of a NIC reset shared by start-up and shutdown: stop DMA, then
/// reset the whole MAC.  False if the device still has bus-master requests
/// pending (its DMA memory must then not be freed).
pub fn quiesce<R: Regs>(regs: &R, lay: &Layout) -> bool {
    // Stop new bus-master requests first and wait for the pending ones, so the
    // reset cannot wedge the PCIe link.
    regs.wr(CTRL, regs.rd(CTRL) | CTRL_GIO_MASTER_DISABLE);
    let idle = wait_for(80, || regs.rd(STATUS) & STATUS_GIO_MASTER_ENABLE == 0);
    regs.wr(lay.imc, !0);
    regs.wr(RCTL, 0);
    regs.wr(TCTL, TCTL_PSP);
    regs.rd(STATUS); // flush the posted writes
    pause_us(10_000);
    regs.wr(CTRL, regs.rd(CTRL) | CTRL_RST);
    // The reset bit clears itself; the NVM auto-read that follows has its own
    // completion bit, but a board without NVM never sets it (not an error).
    wait_for(100, || regs.rd(CTRL) & CTRL_RST == 0);
    wait_for(20, || regs.rd(EECD) & EECD_AUTO_RD != 0);
    regs.wr(lay.imc, !0);
    regs.rd(lay.icr);
    idle
}

/// Read a PHY register through MDIC (igb).  Both the "ready" poll and the
/// error bit are checked: an absent PHY answers with the error flag or never.
fn mdic_read<R: Regs>(regs: &R, phy: u32, reg: u32) -> Option<u16> {
    regs.wr(MDIC, reg << 16 | phy << 21 | 2 << 26);
    if !wait_for(10, || regs.rd(MDIC) & MDIC_READY != 0) {
        return None;
    }
    let v = regs.rd(MDIC);
    if v & MDIC_ERROR != 0 { None } else { Some(v as u16) }
}

fn mdic_write<R: Regs>(regs: &R, phy: u32, reg: u32, value: u16) -> bool {
    regs.wr(MDIC, value as u32 | reg << 16 | phy << 21 | 1 << 26);
    wait_for(10, || regs.rd(MDIC) & MDIC_READY != 0) && regs.rd(MDIC) & MDIC_ERROR == 0
}

/// A previous OS (or the firmware) may have left the copper PHY powered down;
/// a global MAC reset does not necessarily undo that.  Power it up and let it
/// auto-negotiate.  Best effort: link state is read from STATUS anyway.
fn phy_power_up<R: Regs>(regs: &R) {
    for phy in 0..8 {
        let Some(id) = mdic_read(regs, phy, MII_PHYID1) else { continue };
        if id == 0 || id == 0xffff {
            continue;
        }
        if let Some(bmcr) = mdic_read(regs, phy, MII_BMCR) {
            // Restart negotiation when the PHY was off or no link came up by itself
            // (emulated PHYs only negotiate on request; real ones do it after reset).
            if bmcr & BMCR_POWER_DOWN != 0 || regs.rd(STATUS) & STATUS_LU == 0 {
                mdic_write(regs, phy, MII_BMCR, (bmcr & !BMCR_POWER_DOWN) | BMCR_ANENABLE | BMCR_ANRESTART);
                pause_us(1000);
            }
        }
        return;
    }
}

/// One started controller.
pub struct Gbe<R: Regs> {
    regs: R,
    lay: &'static Layout,
    /// Descriptor rings: receive at 0, transmit at `TX_RING_AT`.
    ring: Dma,
    rxbuf: Dma,
    txbuf: Dma,
    /// Next receive descriptor to look at.
    rx_next: usize,
    /// Next transmit descriptor to fill / oldest one not yet reclaimed.
    tx_next: usize,
    tx_clean: usize,
    pub stats: NicStats,
    pub mac: [u8; 6],
    quiet: bool,
}

impl<R: Regs> Gbe<R> {
    /// Reset and start the controller.  On failure the device is quiet again
    /// and everything allocated has been released.
    pub fn start(regs: R, lay: &'static Layout) -> Result<Gbe<R>, Errno> {
        if regs.rd(STATUS) == !0 {
            return Err(ENODEV); // device gone or not decoding memory
        }
        if !quiesce(&regs, lay) {
            // Bus-master requests still pending after the reset: leave the device alone.
            return Err(EIO);
        }
        // The MAC address was loaded from NVM into receive address 0 by the reset.
        let (lo, hi) = (regs.rd(RAL0), regs.rd(RAH0));
        let mac = [lo as u8, (lo >> 8) as u8, (lo >> 16) as u8, (lo >> 24) as u8, hi as u8, (hi >> 8) as u8];
        if mac == [0; 6] || mac[0] & 1 != 0 || mac == [0xff; 6] {
            return Err(ENODEV);
        }
        let ring = Dma::alloc(1)?;
        let rxbuf = Dma::alloc(RING * BUF / 4096)?;
        let txbuf = Dma::alloc(RING * BUF / 4096)?;
        let mut nic = Gbe { regs, lay, ring, rxbuf, txbuf, rx_next: 0, tx_next: 0, tx_clean: 0, stats: NicStats::default(), mac, quiet: false };
        nic.configure(mac)?;
        Ok(nic)
    }

    fn configure(&mut self, mac: [u8; 6]) -> Result<(), Errno> {
        let (r, l) = (&self.regs, self.lay);
        // Receive filters: our address in slot 0, everything else cleared, hash tables empty.
        r.wr(RAL0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        r.rd(STATUS);
        r.wr(RAH0, u16::from_le_bytes([mac[4], mac[5]]) as u32 | RAH_AV);
        for i in 1..16 {
            r.wr(RAL0 + i * 8, 0);
            r.wr(RAH0 + i * 8, 0);
        }
        for i in 0..128 {
            r.wr(MTA + i * 4, 0);
            r.wr(UTA + i * 4, 0);
        }
        if let Some(eimc) = l.eimc {
            r.wr(eimc, !0);
        }
        // Tell the management firmware that a driver owns the device now.
        r.wr(CTRL_EXT, r.rd(CTRL_EXT) | CTRL_EXT_DRV_LOAD);

        // Link: set-link-up with speed and duplex left to auto-negotiation.
        r.wr(CTRL, (r.rd(CTRL) | CTRL_SLU) & !(CTRL_FRCSPD | CTRL_FRCDPX));
        if l.phy_via_mdic {
            phy_power_up(r);
        }

        // Transmit ring.  The queue is disabled while it is programmed.
        r.wr(l.txdctl, 0);
        r.rd(STATUS);
        let ring = self.ring.phys();
        let tx = ring + TX_RING_AT as u64;
        r.wr(l.tdbal, tx as u32);
        r.wr(l.tdbah, (tx >> 32) as u32);
        r.wr(l.tdlen, (RING * DESC) as u32);
        r.wr(l.tdh, 0);
        r.wr(l.tdt, 0);
        r.wr(l.txdctl, l.txdctl_thresh | QUEUE_ENABLE);
        let tctl = TCTL_PSP | TCTL_RTLC | 15 << TCTL_CT_SHIFT | 63 << TCTL_COLD_SHIFT | TCTL_EN;
        r.wr(TCTL, tctl);

        // Receive ring: every descriptor owns a buffer; the hardware may use all but one.
        r.wr(l.rxdctl, 0);
        r.wr(RCTL, RCTL_BAM | RCTL_SECRC);
        r.rd(STATUS);
        for i in 0..RING {
            self.rx_arm(i);
        }
        let r = &self.regs;
        r.wr(l.rdbal, ring as u32);
        r.wr(l.rdbah, (ring >> 32) as u32);
        r.wr(l.rdlen, (RING * DESC) as u32);
        r.wr(l.srrctl, SRRCTL_ADV_ONEBUF | SRRCTL_BSIZE_2K);
        r.wr(l.rdh, 0);
        r.wr(l.rdt, 0);
        r.wr(l.rxdctl, l.rxdctl_thresh | QUEUE_ENABLE);
        // Both queue-enable bits read back as set once the queue is live.
        let (rxd, txd) = (l.rxdctl, l.txdctl);
        wait_for(20, || r.rd(rxd) & QUEUE_ENABLE != 0 && r.rd(txd) & QUEUE_ENABLE != 0);
        r.wr(RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC);
        // Hand the buffers over: the tail points at the last descriptor the device may NOT use.
        r.wr(l.rdt, (RING - 1) as u32);
        Ok(())
    }

    /// (Re)initialise receive descriptor `i` to its buffer.  Write-back overwrote it.
    fn rx_arm(&self, i: usize) {
        let at = i * DESC;
        self.ring.write64(at, self.rxbuf.phys() + (i * BUF) as u64);
        self.ring.write64(at + 8, 0);
    }

    pub fn link_up(&self) -> bool {
        self.regs.rd(STATUS) & STATUS_LU != 0
    }

    /// Give back descriptors the device has finished with.
    fn reclaim(&mut self) {
        while self.tx_clean != self.tx_next {
            let at = TX_RING_AT + self.tx_clean * DESC;
            if self.ring.read32(at + 12) & TXD_STAT_DD == 0 {
                break;
            }
            fence(Ordering::Acquire);
            self.tx_clean = (self.tx_clean + 1) % RING;
        }
    }

    pub fn transmit(&mut self, frame: &[u8]) -> bool {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return false;
        }
        self.reclaim();
        let next = (self.tx_next + 1) % RING;
        if next == self.tx_clean {
            self.stats.tx_dropped += 1;
            return false;
        }
        let slot = self.tx_next;
        // Pad to the Ethernet minimum ourselves; the hardware only adds the CRC.
        let len = frame.len().max(60);
        self.txbuf.write(slot * BUF, frame);
        if len > frame.len() {
            self.txbuf.write(slot * BUF + frame.len(), &[0u8; 60][..len - frame.len()]);
        }
        let at = TX_RING_AT + slot * DESC;
        self.ring.write64(at, self.txbuf.phys() + (slot * BUF) as u64);
        self.ring.write32(at + 8, len as u32 | TXD_DTYP_DATA | TXD_EOP | TXD_IFCS | TXD_RS | TXD_DEXT);
        self.ring.write32(at + 12, (len as u32) << TXD_PAYLEN_SHIFT);
        fence(Ordering::Release);
        self.tx_next = next;
        self.regs.wr(self.lay.tdt, next as u32);
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += frame.len() as u64;
        true
    }

    pub fn receive(&mut self, out: &mut Vec<u8>) -> bool {
        out.clear();
        // Bounded: a device that marks every descriptor done must not trap the caller.
        for _ in 0..RING {
            let i = self.rx_next;
            let at = i * DESC;
            let status = self.ring.read32(at + 8);
            if status & RXD_DD == 0 {
                return false;
            }
            fence(Ordering::Acquire);
            // The length is the device's word: clamp, then validate.
            let len = self.ring.read16(at + 12) as usize;
            let good = status & RXD_EOP != 0 && status & RXD_ERR_FRAME == 0 && (14..=MAX_FRAME).contains(&len);
            if good {
                out.resize(len, 0);
                self.rxbuf.read(i * BUF, out);
                self.stats.rx_frames += 1;
                self.stats.rx_bytes += len as u64;
            } else {
                self.stats.rx_dropped += 1;
            }
            self.rx_arm(i);
            fence(Ordering::Release);
            self.rx_next = (i + 1) % RING;
            // The refilled descriptor becomes available by moving the tail onto it.
            self.regs.wr(self.lay.rdt, i as u32);
            if good {
                return true;
            }
        }
        false
    }

    /// Stop the device.  Idempotent.  If it cannot be proven quiet, the DMA
    /// memory is leaked rather than freed under a device that may still write.
    pub fn stop(&mut self) {
        if self.quiet {
            return;
        }
        self.quiet = true;
        self.regs.wr(CTRL_EXT, self.regs.rd(CTRL_EXT) & !CTRL_EXT_DRV_LOAD);
        if !quiesce(&self.regs, self.lay) {
            core::mem::replace(&mut self.ring, Dma::empty()).leak();
            core::mem::replace(&mut self.rxbuf, Dma::empty()).leak();
            core::mem::replace(&mut self.txbuf, Dma::empty()).leak();
        }
    }

    pub fn regs(&self) -> &R {
        &self.regs
    }
}

impl<R: Regs> Drop for Gbe<R> {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The `Nic` face of a started controller.
pub struct GbeNic {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<Gbe<Mmio>>,
}

impl Nic for GbeNic {
    fn name(&self) -> &str {
        &self.name
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn link_up(&self) -> bool {
        self.inner.lock().link_up()
    }
    fn transmit(&self, frame: &[u8]) -> bool {
        self.inner.lock().transmit(frame)
    }
    fn receive(&self, out: &mut Vec<u8>) -> bool {
        self.inner.lock().receive(out)
    }
    fn stats(&self) -> NicStats {
        self.inner.lock().stats
    }
}

/// Map BAR 0 of `dev`, start the controller and register it.  `needed` is the
/// register space the driver touches.
pub fn probe(dev: pci::Device, lay: &'static Layout, needed: u64, label: &str, untested: bool) {
    let name = net::next_name();
    let Some(Bar::Memory { addr, size, .. }) = dev.bar(0) else {
        println!("{}: {} {:04x}: no usable register BAR", name, lay.family, dev.device);
        return;
    };
    if size < needed {
        println!("{}: {} {:04x}: register BAR too small ({:#x} bytes)", name, lay.family, dev.device, size);
        return;
    }
    dev.enable(true, false, true);
    // Safety: `[addr, addr + needed)` is inside BAR 0 of this device.
    let regs = match unsafe { Mmio::map_bar(addr, needed) } {
        Ok(m) => m,
        Err(e) => {
            println!("{}: {}: cannot map registers (errno {})", name, lay.family, e.0);
            return;
        }
    };
    match Gbe::start(regs, lay) {
        Ok(nic) => {
            let m = nic.mac;
            println!(
                "{}: {} {}, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}{}",
                name, lay.family, label, m[0], m[1], m[2], m[3], m[4], m[5],
                if untested { " (untested hardware path)" } else { "" }
            );
            net::register(Arc::new(GbeNic { name, mac: m, inner: Spinlock::new(nic) }));
        }
        Err(e) => println!("{}: {} {:04x}: cannot start the controller (errno {})", name, lay.family, dev.device, e.0),
    }
}

/// Copper PCI IDs of the igb family.  SerDes, fibre, SGMII and flash-less
/// variants need link or PLL set-up that is not implemented here.
/// 0x10c9 (82576) is the model QEMU provides (tested); the rest is UNTESTED.
pub const IGB_IDS: &[(u16, &str, bool)] = &[
    (0x10c9, "82576", false),
    (0x10e8, "82576 quad", true),
    (0x1526, "82576 quad ET2", true),
    (0x150a, "82576 NS", true),
    (0x10a7, "82575EB", true),
    (0x10d6, "82575GB quad", true),
    (0x150e, "82580", true),
    (0x1516, "82580 dual", true),
    (0x1521, "I350", true),
    (0x1533, "I210", true),
    (0x1539, "I211", true),
];

pub fn init() {
    for dev in pci::devices() {
        if dev.vendor != 0x8086 {
            continue;
        }
        if let Some(&(_, label, untested)) = IGB_IDS.iter().find(|e| e.0 == dev.device) {
            probe(dev, &IGB_LAYOUT, 0x20000, label, untested);
        }
    }
}
