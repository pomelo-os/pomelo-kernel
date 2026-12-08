// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Realtek RTL8125 2.5 Gigabit Ethernet ("r8169" family, 8125 generation).
//!
//! UNTESTED ON REAL HARDWARE.  QEMU has no model of these chips.  What exists
//! instead: the start-up, stop and ring code run against a software model of the
//! register file (`gbe.selftest`, see `gbe_selftest.rs`), and the hardware
//! sequences were compared with the Linux r8169 driver (`rtl8169_get_chip_version`,
//! `rtl_hw_start`, `rtl_hw_start_8125*`, `rtl_hw_reset`) while writing this.
//!
//! Supported chips (by the XID in TxConfig bits 30:20, as Linux identifies them):
//!   0x609  RTL8125A  (Linux MAC_VER_61)
//!   0x641  RTL8125B  (Linux MAC_VER_63)
//! NOT supported: every RTL8168/8111 generation and RTL8169 (each has its own start-up
//! variant with ERI/EPHY/FIFO tuning, which has not been ported), and the 8125D/8126/8127
//! generations (different start-up and extended chip IDs).
//!
//! Deliberate differences from Linux:
//! * the PHY is not configured with Realtek's per-revision parameter tables or
//!   firmware; auto-negotiation is just (re)started through MDIO.  The link may
//!   come up slower or at a lower speed than with Linux;
//! * ASPM / L1 power saving stays off (and the PCIe entry-latency byte at config
//!   offset 0x70f is not written: this kernel's PCI layer reads only the first
//!   256 bytes);
//! * no checksum, VLAN or segmentation offload, no jumbo frames, no interrupts.

use super::igb::{pause_us, wait_for};
use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci::{self, Bar};
use super::virtio::{Dma, Mmio};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

/// Register access by width (the chip needs byte, word and dword accesses).
pub trait Rtl {
    fn r8(&self, off: u32) -> u8;
    fn r16(&self, off: u32) -> u16;
    fn r32(&self, off: u32) -> u32;
    fn w8(&self, off: u32, v: u8);
    fn w16(&self, off: u32, v: u16);
    fn w32(&self, off: u32, v: u32);
}

impl Rtl for Mmio {
    fn r8(&self, off: u32) -> u8 {
        self.read8(off as u64)
    }
    fn r16(&self, off: u32) -> u16 {
        self.read16(off as u64)
    }
    fn r32(&self, off: u32) -> u32 {
        self.read32(off as u64)
    }
    fn w8(&self, off: u32, v: u8) {
        self.write8(off as u64, v)
    }
    fn w16(&self, off: u32, v: u16) {
        self.write16(off as u64, v)
    }
    fn w32(&self, off: u32, v: u32) {
        self.write32(off as u64, v)
    }
}

pub const MAC0: u32 = 0x00;
pub const MAR0: u32 = 0x08;
pub const TX_DESC_LO: u32 = 0x20;
pub const TX_DESC_HI: u32 = 0x24;
pub const CHIP_CMD: u32 = 0x37;
pub const INT_CFG0: u32 = 0x34;
pub const INTR_MASK: u32 = 0x38; // 8125 layout
pub const INTR_STATUS: u32 = 0x3c;
pub const TX_CONFIG: u32 = 0x40;
pub const RX_CONFIG: u32 = 0x44;
pub const CFG9346: u32 = 0x50;
pub const CONFIG1: u32 = 0x52;
pub const CONFIG2: u32 = 0x53;
pub const CONFIG3: u32 = 0x54;
pub const CONFIG5: u32 = 0x56;
pub const PHY_STATUS: u32 = 0x6c;
pub const INT_CFG1: u32 = 0x7a;
pub const EPHYAR: u32 = 0x80;
pub const TX_POLL: u32 = 0x90;
pub const OCPDR: u32 = 0xb0; // MAC OCP window (no completion flag)
pub const GPHY_OCP: u32 = 0xb8; // PHY OCP window (bit 31 = flag)
const OCP_STD_PHY_BASE: u32 = 0xa400;
pub const MCU: u32 = 0xd3;
pub const RX_MAX_SIZE: u32 = 0xda;
pub const CPLUS_CMD: u32 = 0xe0;
pub const INTR_MITIGATE: u32 = 0xe2;
pub const RX_DESC_LO: u32 = 0xe4;
pub const RX_DESC_HI: u32 = 0xe8;
pub const MISC: u32 = 0xf0;
pub const RSS_CTRL: u32 = 0x4500;
pub const Q_NUM_CTRL: u32 = 0x4800;
pub const EEE_TXIDLE_TIMER: u32 = 0x6048;

pub const CMD_RESET: u8 = 0x10;
pub const CMD_RX_ENB: u8 = 0x08;
pub const CMD_TX_ENB: u8 = 0x04;
pub const CMD_STOP_REQ: u8 = 0x80;
const RXTX_EMPTY: u8 = 0x03 << 4; // TX_EMPTY | RX_EMPTY in MCU
const CFG9346_LOCK: u8 = 0x00;
const CFG9346_UNLOCK: u8 = 0xc0;
const RX_ACCEPT_MASK: u32 = 0x3f;
const RX_ACCEPT_OK: u32 = 0x0e; // broadcast, multicast (hash), our address
const RX_DMA_BURST: u32 = 7 << 8;
const RX_PAUSE_SLOT_ON: u32 = 1 << 11;
const RX_FETCH_DFLT: u32 = 8 << 27;
const RX_VLAN_8125: u32 = 3 << 22;
const TX_DMA_BURST: u32 = 7 << 8;
const TX_IFG: u32 = 3 << 24;
const RXDV_GATED_EN: u32 = 1 << 19;
const RDY_TO_L23: u8 = 1 << 1;
const CLKREQ_EN: u8 = 1 << 7;
const ASPM_EN: u8 = 1 << 0;
const LINK_STATUS: u8 = 0x02;

// Descriptor bits.
const DESC_OWN: u32 = 1 << 31;
const RING_END: u32 = 1 << 30;
const FIRST_FRAG: u32 = 1 << 29;
const LAST_FRAG: u32 = 1 << 28;
const RX_RES: u32 = 1 << 21;
const LEN_MASK: u32 = 0x3fff;

pub const RING: usize = 64;
const DESC: usize = 16;
const BUF: usize = 2048;
const RX_RING_AT: usize = 0;
const TX_RING_AT: usize = RING * DESC;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Chip {
    /// RTL8125A, Linux MAC_VER_61.
    A,
    /// RTL8125B, Linux MAC_VER_63.
    B,
}

pub const PCI_VENDOR_REALTEK: u16 = 0x10ec;
/// PCI device IDs probed; the chip itself is identified by its XID.
pub const IDS: &[u16] = &[0x8125];

fn identify(tx_config: u32) -> Option<Chip> {
    let xid = (tx_config >> 20) & 0xfcf;
    match xid & 0x7cf {
        0x609 => Some(Chip::A),
        0x641 => Some(Chip::B),
        _ => None,
    }
}

// Indirect register interfaces.  Each has a flag bit that tells when the
// command completed; every wait is bounded.

// MAC OCP registers (the MCU's): Linux `r8168_mac_ocp_read/write` go through OCPDR (0xb0) and have
// no completion flag.  (Until this was fixed the driver used the PHY window at 0xb8 for them.)
fn mac_ocp_read<R: Rtl>(r: &R, reg: u32) -> Option<u16> {
    r.w32(OCPDR, reg << 15);
    Some(r.r32(OCPDR) as u16)
}

fn mac_ocp_write<R: Rtl>(r: &R, reg: u32, data: u16) {
    r.w32(OCPDR, 0x8000_0000 | reg << 15 | data as u32);
}

fn mac_ocp_modify<R: Rtl>(r: &R, reg: u32, mask: u16, set: u16) {
    let v = mac_ocp_read(r, reg).unwrap_or(0);
    mac_ocp_write(r, reg, (v & !mask) | set);
}

fn ephy_read<R: Rtl>(r: &R, reg: u32) -> u16 {
    r.w32(EPHYAR, (reg & 0x1f) << 16);
    if wait_for(1, || r.r32(EPHYAR) & 0x8000_0000 != 0) { r.r32(EPHYAR) as u16 } else { !0 }
}

fn ephy_write<R: Rtl>(r: &R, reg: u32, value: u16) {
    r.w32(EPHYAR, 0x8000_0000 | value as u32 | (reg & 0x1f) << 16);
    wait_for(1, || r.r32(EPHYAR) & 0x8000_0000 == 0);
    pause_us(10);
}

/// Read-modify-write list: `(register, mask of bits to replace, new bits)`.
fn ephy_init<R: Rtl>(r: &R, table: &[(u32, u16, u16)]) {
    for &(reg, mask, bits) in table {
        let v = (ephy_read(r, reg) & !mask) | bits;
        ephy_write(r, reg, v);
    }
}

// The 8125 PHY registers are reached through the PHY OCP window, MII register n at
// 0xa400 + 2n (Linux `r8168g_mdio_read/write` with the standard page).
fn mdio_read<R: Rtl>(r: &R, reg: u32) -> Option<u16> {
    r.w32(GPHY_OCP, (OCP_STD_PHY_BASE + (reg & 0x1f) * 2) << 15);
    if wait_for(5, || r.r32(GPHY_OCP) & 0x8000_0000 != 0) { Some(r.r32(GPHY_OCP) as u16) } else { None }
}

fn mdio_write<R: Rtl>(r: &R, reg: u32, value: u16) {
    r.w32(GPHY_OCP, 0x8000_0000 | (OCP_STD_PHY_BASE + (reg & 0x1f) * 2) << 15 | value as u32);
    wait_for(5, || r.r32(GPHY_OCP) & 0x8000_0000 == 0);
}

/// Stop DMA and reset the chip.  False if it did not come back from reset
/// (its memory must then not be freed).
fn hw_stop<R: Rtl>(r: &R, chip: Chip) -> bool {
    r.w32(INTR_MASK, 0);
    r.w32(INTR_STATUS, !0);
    // Stop accepting frames, then let the FIFOs drain (as rtl_wait_txrx_fifo_empty does).
    r.w32(RX_CONFIG, r.r32(RX_CONFIG) & !RX_ACCEPT_MASK);
    match chip {
        Chip::A => {
            wait_for(5, || r.r8(MCU) & RXTX_EMPTY == RXTX_EMPTY);
        }
        Chip::B => {
            r.w8(CHIP_CMD, r.r8(CHIP_CMD) | CMD_STOP_REQ);
            wait_for(5, || r.r8(MCU) & RXTX_EMPTY == RXTX_EMPTY);
            wait_for(5, || r.r16(INTR_MITIGATE) & 0x0103 == 0x0103);
        }
    }
    pause_us(2000);
    r.w8(CHIP_CMD, CMD_RESET);
    wait_for(10, || r.r8(CHIP_CMD) & CMD_RESET == 0)
}

fn hw_start_8125_common<R: Rtl>(r: &R, chip: Chip) {
    r.w8(CONFIG3, r.r8(CONFIG3) & !RDY_TO_L23); // rtl_pcie_state_l2l3_disable
    r.w16(0x382, 0x221b);
    r.w32(RSS_CTRL, 0);
    r.w16(Q_NUM_CTRL, 0);
    mac_ocp_modify(r, 0xd40a, 0x0010, 0x0000); // disable UPS
    r.w8(CONFIG1, r.r8(CONFIG1) & !0x10);
    mac_ocp_write(r, 0xc140, 0xffff);
    mac_ocp_write(r, 0xc142, 0xffff);
    mac_ocp_modify(r, 0xd3e2, 0x0fff, 0x03a9);
    mac_ocp_modify(r, 0xd3e4, 0x00ff, 0x0000);
    mac_ocp_modify(r, 0xe860, 0x0000, 0x0080);
    mac_ocp_modify(r, 0xeb58, 0x0001, 0x0000); // classic (not new) transmit descriptor format
    mac_ocp_modify(r, 0xe614, 0x0700, if chip == Chip::B { 0x0200 } else { 0x0300 });
    mac_ocp_modify(r, 0xe63e, 0x0c30, if chip == Chip::B { 0x0000 } else { 0x0020 });
    mac_ocp_modify(r, 0xc0b4, 0x0000, 0x000c);
    mac_ocp_modify(r, 0xeb6a, 0x00ff, 0x0033);
    mac_ocp_modify(r, 0xeb50, 0x03e0, 0x0040);
    mac_ocp_modify(r, 0xe056, 0x00f0, 0x0000);
    mac_ocp_modify(r, 0xe040, 0x1000, 0x0000);
    mac_ocp_modify(r, 0xea1c, 0x0003, 0x0001);
    mac_ocp_modify(r, 0xea1c, 0x0004, 0x0000);
    mac_ocp_modify(r, 0xe0c0, 0x4f0f, 0x4403);
    mac_ocp_modify(r, 0xe052, 0x0080, 0x0068);
    mac_ocp_modify(r, 0xd430, 0x0fff, 0x047f);
    mac_ocp_modify(r, 0xea1c, 0x0004, 0x0000);
    mac_ocp_modify(r, 0xeb54, 0x0000, 0x0001);
    pause_us(1);
    mac_ocp_modify(r, 0xeb54, 0x0001, 0x0000);
    r.w16(0x1880, r.r16(0x1880) & !0x0030);
    mac_ocp_write(r, 0xe098, 0xc302);
    // The MCU reports when it is done: bit 13 of 0xe00e goes low.
    wait_for(10, || mac_ocp_read(r, 0xe00e).is_none_or(|v| v & (1 << 13) == 0));
    r.w32(MISC, r.r32(MISC) & !RXDV_GATED_EN); // rtl_disable_rxdvgate
}

const EPHY_8125A_2: &[(u32, u16, u16)] = &[
    (0x04, 0xffff, 0xd000),
    (0x0a, 0xffff, 0x8653),
    (0x23, 0xffff, 0xab66),
    (0x20, 0xffff, 0x9455),
    (0x21, 0xffff, 0x99ff),
    (0x29, 0xffff, 0xfe04),
    (0x44, 0xffff, 0xd000),
    (0x4a, 0xffff, 0x8653),
    (0x63, 0xffff, 0xab66),
    (0x60, 0xffff, 0x9455),
    (0x61, 0xffff, 0x99ff),
    (0x69, 0xffff, 0xfe04),
];

const EPHY_8125B: &[(u32, u16, u16)] = &[
    (0x0b, 0xffff, 0xa908),
    (0x1e, 0xffff, 0x20eb),
    (0x4b, 0xffff, 0xa908),
    (0x5e, 0xffff, 0x20eb),
    (0x22, 0x0030, 0x0020),
    (0x62, 0x0030, 0x0020),
];

/// Everything between the reset and enabling the receiver/transmitter, in Linux's order.
fn hw_start<R: Rtl>(r: &R, chip: Chip, ring_pa: u64, mtu: u32) {
    r.w8(CFG9346, CFG9346_UNLOCK);
    // Power saving off before the EPHY is touched (rtl_hw_aspm_clkreq_enable(false)).
    mac_ocp_modify(r, 0xe092, 0x00ff, 0);
    r.w8(CONFIG2, r.r8(CONFIG2) & !CLKREQ_EN);
    r.w8(CONFIG5, r.r8(CONFIG5) & !ASPM_EN);
    // No VLAN stripping, no receive checksum offload (CPlusCmd RxVlan, RxChkSum).
    r.w16(CPLUS_CMD, r.r16(CPLUS_CMD) & !((1 << 6) | (1 << 5)));
    r.w16(EEE_TXIDLE_TIMER, (mtu + 14 + 0x20) as u16);

    // rtl_hw_start_8125: no interrupt coalescing.
    r.w8(INT_CFG0, 0);
    match chip {
        Chip::A => {
            for i in (0xa00..0xb00).step_by(4) {
                r.w32(i, 0);
            }
        }
        Chip::B => {
            for i in (0xa00..0xa80).step_by(4) {
                r.w32(i, 0);
            }
            r.w16(INT_CFG1, 0);
        }
    }
    mac_ocp_modify(r, 0xea84, 0, 3); // extended tally counter
    match chip {
        Chip::A => ephy_init(r, EPHY_8125A_2),
        Chip::B => ephy_init(r, EPHY_8125B),
    }
    hw_start_8125_common(r, chip);

    mac_ocp_modify(r, 0xc0ac, 0, 0x1f80); // rtl_enable_exit_l1
    r.w16(RX_MAX_SIZE, (BUF - 1) as u16);
    r.w32(TX_DESC_HI, ((ring_pa + TX_RING_AT as u64) >> 32) as u32);
    r.w32(TX_DESC_LO, (ring_pa + TX_RING_AT as u64) as u32);
    r.w32(RX_DESC_HI, ((ring_pa + RX_RING_AT as u64) >> 32) as u32);
    r.w32(RX_DESC_LO, (ring_pa + RX_RING_AT as u64) as u32);
    r.w8(CFG9346, CFG9346_LOCK);
    r.r8(CHIP_CMD); // commit the posted writes

    r.w8(CHIP_CMD, CMD_TX_ENB | CMD_RX_ENB);
    // rtl_init_rxcfg
    let fetch = RX_FETCH_DFLT | RX_DMA_BURST | if chip == Chip::B { RX_PAUSE_SLOT_ON } else { 0 };
    r.w32(RX_CONFIG, fetch);
    r.w32(TX_CONFIG, TX_DMA_BURST | TX_IFG);
    // rtl_set_rx_config_features: no bad frames, no VLAN handling; rtl_set_rx_mode: ours, broadcast, hashed multicast (all).
    let cfg = r.r32(RX_CONFIG) & !(0x30 | RX_VLAN_8125);
    r.w32(RX_CONFIG, cfg);
    r.w32(MAR0 + 4, !0);
    r.w32(MAR0, !0);
    r.w32(RX_CONFIG, (r.r32(RX_CONFIG) & !RX_ACCEPT_MASK) | RX_ACCEPT_OK);
}

pub struct R8169<R: Rtl> {
    regs: R,
    chip: Chip,
    ring: Dma,
    rxbuf: Dma,
    txbuf: Dma,
    rx_next: usize,
    tx_next: usize,
    tx_clean: usize,
    pub stats: NicStats,
    pub mac: [u8; 6],
    quiet: bool,
}

impl<R: Rtl> R8169<R> {
    pub fn start(regs: R) -> Result<R8169<R>, Errno> {
        let txcfg = regs.r32(TX_CONFIG);
        if txcfg == !0 {
            return Err(ENODEV);
        }
        let Some(chip) = identify(txcfg) else {
            println!("r8169: unsupported chip (XID {:#x}); only RTL8125A/B are handled", (txcfg >> 20) & 0xfcf);
            return Err(ENODEV);
        };
        if !hw_stop(&regs, chip) {
            return Err(EIO);
        }
        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            *b = regs.r8(MAC0 + i as u32);
        }
        if mac == [0; 6] || mac[0] & 1 != 0 || mac == [0xff; 6] {
            return Err(ENODEV);
        }
        let ring = Dma::alloc(1)?;
        let rxbuf = Dma::alloc(RING * BUF / 4096)?;
        let txbuf = Dma::alloc(RING * BUF / 4096)?;
        let mut nic = R8169 { regs, chip, ring, rxbuf, txbuf, rx_next: 0, tx_next: 0, tx_clean: 0, stats: NicStats::default(), mac, quiet: false };
        for i in 0..RING {
            nic.rx_arm(i);
        }
        hw_start(&nic.regs, chip, nic.ring.phys(), 1500);
        // Link: restart auto-negotiation (BMCR: power up, enable, restart).
        if let Some(bmcr) = mdio_read(&nic.regs, 0) {
            mdio_write(&nic.regs, 0, (bmcr & !(1 << 11)) | 1 << 12 | 1 << 9);
        }
        Ok(nic)
    }

    /// Give receive descriptor `i` (back) to the chip.
    fn rx_arm(&self, i: usize) {
        let at = RX_RING_AT + i * DESC;
        self.ring.write32(at + 4, 0);
        self.ring.write64(at + 8, self.rxbuf.phys() + (i * BUF) as u64);
        fence(Ordering::Release);
        let end = if i == RING - 1 { RING_END } else { 0 };
        self.ring.write32(at, DESC_OWN | end | BUF as u32);
    }

    pub fn link_up(&self) -> bool {
        self.regs.r8(PHY_STATUS) & LINK_STATUS != 0
    }

    fn reclaim(&mut self) {
        while self.tx_clean != self.tx_next {
            if self.ring.read32(TX_RING_AT + self.tx_clean * DESC) & DESC_OWN != 0 {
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
        let len = frame.len().max(60);
        self.txbuf.write(slot * BUF, frame);
        if len > frame.len() {
            self.txbuf.write(slot * BUF + frame.len(), &[0u8; 60][..len - frame.len()]);
        }
        let at = TX_RING_AT + slot * DESC;
        self.ring.write32(at + 4, 0);
        self.ring.write64(at + 8, self.txbuf.phys() + (slot * BUF) as u64);
        fence(Ordering::Release);
        let end = if slot == RING - 1 { RING_END } else { 0 };
        self.ring.write32(at, DESC_OWN | end | FIRST_FRAG | LAST_FRAG | len as u32);
        fence(Ordering::SeqCst);
        self.tx_next = next;
        self.regs.w8(TX_POLL, 1);
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += frame.len() as u64;
        true
    }

    pub fn receive(&mut self, out: &mut Vec<u8>) -> bool {
        out.clear();
        for _ in 0..RING {
            let i = self.rx_next;
            let at = RX_RING_AT + i * DESC;
            let status = self.ring.read32(at);
            if status & DESC_OWN != 0 {
                return false;
            }
            fence(Ordering::Acquire);
            // The length includes the 4-byte CRC the chip leaves on; it is the device's word.
            let raw = (status & LEN_MASK) as usize;
            let len = raw.saturating_sub(4);
            let good = status & (FIRST_FRAG | LAST_FRAG) == FIRST_FRAG | LAST_FRAG
                && status & RX_RES == 0
                && raw <= BUF
                && (14..=MAX_FRAME).contains(&len);
            if good {
                out.resize(len, 0);
                self.rxbuf.read(i * BUF, out);
                self.stats.rx_frames += 1;
                self.stats.rx_bytes += len as u64;
            } else {
                self.stats.rx_dropped += 1;
            }
            self.rx_arm(i);
            self.rx_next = (i + 1) % RING;
            if good {
                return true;
            }
        }
        false
    }

    pub fn stop(&mut self) {
        if self.quiet {
            return;
        }
        self.quiet = true;
        if !hw_stop(&self.regs, self.chip) {
            core::mem::replace(&mut self.ring, Dma::empty()).leak();
            core::mem::replace(&mut self.rxbuf, Dma::empty()).leak();
            core::mem::replace(&mut self.txbuf, Dma::empty()).leak();
        }
    }

    pub fn regs(&self) -> &R {
        &self.regs
    }
}

impl<R: Rtl> Drop for R8169<R> {
    fn drop(&mut self) {
        self.stop();
    }
}

struct RtlNic {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<R8169<Mmio>>,
}

impl Nic for RtlNic {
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

pub fn init() {
    for dev in pci::devices() {
        if dev.vendor != PCI_VENDOR_REALTEK || !IDS.contains(&dev.device) {
            continue;
        }
        let name = net::next_name();
        // The register block is the first memory BAR (BAR 2 on these chips, BAR 0 is I/O).
        let bar = (0..6).find_map(|i| match dev.bar(i) {
            Some(Bar::Memory { addr, size, .. }) => Some((addr, size)),
            _ => None,
        });
        let Some((addr, size)) = bar else {
            println!("{}: r8169 {:04x}: no memory BAR", name, dev.device);
            continue;
        };
        if size < 0x7000 {
            println!("{}: r8169: register BAR too small ({:#x})", name, size);
            continue;
        }
        dev.enable(true, false, true);
        // Safety: the first 0x7000 bytes are inside the memory BAR found above.
        let regs = match unsafe { Mmio::map_bar(addr, 0x7000) } {
            Ok(m) => m,
            Err(e) => {
                println!("{}: r8169: cannot map registers (errno {})", name, e.0);
                continue;
            }
        };
        match R8169::start(regs) {
            Ok(nic) => {
                let m = nic.mac;
                println!(
                    "{}: r8169 RTL8125{}, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (untested hardware path)",
                    name,
                    if nic.chip == Chip::A { "A" } else { "B" },
                    m[0], m[1], m[2], m[3], m[4], m[5]
                );
                net::register(Arc::new(RtlNic { name, mac: m, inner: Spinlock::new(nic) }));
            }
            Err(e) => println!("{}: r8169 {:04x}: cannot start the controller (errno {})", name, dev.device, e.0),
        }
    }
}
