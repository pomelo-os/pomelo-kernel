// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel I225 / I226 2.5 Gigabit Ethernet ("igc").
//!
//! UNTESTED ON REAL HARDWARE.  QEMU has no model of these chips; the data
//! path is shared with igb (`igb.rs`) and was exercised against a software
//! model of the register file (`gbe_selftest.rs`) plus a line-by-line review
//! of the reset, ring and link set-up against the Linux igc driver.
//!
//! Differences from igb that matter here: queue registers live at 0xC000
//! (receive) and 0xE000 (transmit), interrupt registers at 0x1500..., there is
//! no extended interrupt mask.  The PHY is left to auto-negotiate after the MAC
//! reset: its management interface (MDIO) is guarded by a software/firmware
//! semaphore that is not implemented, so a PHY powered down by a previous OS
//! stays down (no link) rather than being risked with a half-implemented
//! protocol.  Speeds above 1 Gb/s need nothing from the driver.
//!
//! The write-back threshold is 1 for both queues (Linux uses larger values and
//! relies on interrupts to flush the batching); polling needs every completed
//! descriptor written back at once.

use super::igb::{self, Layout};
use super::pci;

pub static IGC_LAYOUT: Layout = Layout {
    family: "igc",
    imc: 0x150c,
    icr: 0x1500,
    eimc: None,
    rdbal: 0xc000,
    rdbah: 0xc004,
    rdlen: 0xc008,
    srrctl: 0xc00c,
    rdh: 0xc010,
    rdt: 0xc018,
    rxdctl: 0xc028,
    tdbal: 0xe000,
    tdbah: 0xe004,
    tdlen: 0xe008,
    tdh: 0xe010,
    tdt: 0xe018,
    txdctl: 0xe028,
    phy_via_mdic: false,
    rxdctl_thresh: 8 | 8 << 8 | 1 << 16,
    txdctl_thresh: 8 | 1 << 8 | 1 << 16,
};

/// PCI IDs handled (all UNTESTED ON REAL HARDWARE).  The blank-NVM IDs
/// (0x125f, 0x15fd) are left out: no MAC address can be read from them.
pub const IGC_IDS: &[(u16, &str)] = &[
    (0x15f2, "I225-LM"),
    (0x15f3, "I225-V"),
    (0x15f8, "I225-IT"),
    (0x15f7, "I220-V"),
    (0x3100, "I225-K"),
    (0x3101, "I225-K2"),
    (0x3102, "I226-K"),
    (0x5502, "I225-LMvP"),
    (0x5503, "I226-LMvP"),
    (0x0d9f, "I225-IT"),
    (0x125b, "I226-LM"),
    (0x125c, "I226-V"),
    (0x125d, "I226-IT"),
    (0x125e, "I221-V"),
];

pub fn init() {
    for dev in pci::devices() {
        if dev.vendor != 0x8086 {
            continue;
        }
        if let Some(&(_, label)) = IGC_IDS.iter().find(|e| e.0 == dev.device) {
            igb::probe(dev, &IGC_LAYOUT, 0x10000, label, true);
        }
    }
}
