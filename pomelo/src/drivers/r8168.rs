// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Realtek RTL8168 / RTL8111 / RTL8411 / RTL8101 / RTL8102 / RTL8105 / RTL8106 Gigabit and
//! Fast Ethernet ("r8169" family, PCIe generations) in polled mode.
//!
//! *** UNTESTED ON REAL HARDWARE. ***  QEMU has no model of these chips.  What exists instead:
//! the start-up, stop, recovery and ring code run against a software model of the register file
//! (`gbe.selftest`, `gbe_selftest.rs`), and every hardware sequence below was transcribed from and
//! compared line by line with the Linux 7.3 `r8169_main.c`, `r8169_phy_config.c` and
//! `r8169_firmware.c` (GPL-2.0; copyright Realtek, Francois Romieu and the r8169 contributors).
//! Do not read "passes the self-test" as "works": the model proves self-consistency only.
//!
//! Supported chips: those Linux identifies by the XID in TxConfig bits 30:20 as
//!   8101/8102/8103/8105/8106/8401/8402 : MAC_VER 07 08 09 10 14 29 30 37 39 43 (43 = 8106eus)
//!   8168B/C/CP/D/E/F/G/H, 8411/8411B   : MAC_VER 17 18 19 20 21 22 23 24 25 26 32 33 34 35 36
//!                                        38 40 42 44 46 48 (48 = 8107e)
//! (the exact XID table is `CHIPS` below).  REFUSED with a log line, because their start-up has
//! parts that were not ported: the PCI 8169/8110 generation (MAC_VER 02-06), RTL8168dp (28, 31) and
//! RTL8168ep/fp/8117 (51, 52), which need the DASH/OOB management protocol, and the 2.5G+ chips
//! (61 and up: RTL8125 has its own driver, `r8169.rs`).
//!
//! Deliberate differences from Linux:
//! * polled, no interrupts, no jumbo frames, no checksum/VLAN/segmentation offload, no WOL;
//! * ASPM L0s/L1 and CLKREQ stay OFF (Linux disables L1 on most systems as well);
//! * the PCIe max-read-request is not raised (Linux sets 4096), the PCIe extended config space
//!   is not reachable here, so the L0s/L1 entry latency is written through CSI like Linux's own
//!   fallback;
//! * PHY firmware (`rtl_nic/*.fw`) is optional: without it the PHY keeps its factory state.

use super::firmware;
use super::igb::{pause_us, wait_for};
use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci::{self, Bar};
use super::r8169::Rtl;
use super::virtio::{Dma, Mmio};
use super::{Deadline, tsc_hz};
use crate::arch::cpu;
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{Ordering, fence};

// ---- registers (RTL8168 layout) ------------------------------------------------------------

pub const MAC0: u32 = 0x00;
pub const MAC4: u32 = 0x04;
pub const MAR0: u32 = 0x08;
pub const TX_DESC_LO: u32 = 0x20;
pub const TX_DESC_HI: u32 = 0x24;
pub const CHIP_CMD: u32 = 0x37;
pub const TX_POLL: u32 = 0x38;
pub const INTR_MASK: u32 = 0x3c;
pub const INTR_STATUS: u32 = 0x3e;
pub const TX_CONFIG: u32 = 0x40;
pub const RX_CONFIG: u32 = 0x44;
pub const CFG9346: u32 = 0x50;
pub const CONFIG1: u32 = 0x52;
pub const CONFIG2: u32 = 0x53;
pub const CONFIG3: u32 = 0x54;
pub const CONFIG4: u32 = 0x55;
pub const CONFIG5: u32 = 0x56;
pub const PHYAR: u32 = 0x60;
pub const CSIDR: u32 = 0x64;
pub const CSIAR: u32 = 0x68;
pub const PHY_STATUS: u32 = 0x6c;
pub const ERIDR: u32 = 0x70;
pub const ERIAR: u32 = 0x74;
pub const EPHYAR: u32 = 0x80;
pub const OCPDR: u32 = 0xb0;
pub const GPHY_OCP: u32 = 0xb8;
pub const DLLPR: u32 = 0xd0;
pub const DBG_REG: u32 = 0xd1;
pub const MCU: u32 = 0xd3;
pub const EFUSEAR: u32 = 0xdc;
pub const RX_MAX_SIZE: u32 = 0xda;
pub const CPLUS_CMD: u32 = 0xe0;
pub const INTR_MITIGATE: u32 = 0xe2;
pub const RX_DESC_LO: u32 = 0xe4;
pub const RX_DESC_HI: u32 = 0xe8;
pub const MAX_TX_PACKET_SIZE: u32 = 0xec;
pub const MISC: u32 = 0xf0; // "FuncEvent" on the 8101 generation
pub const MISC_1: u32 = 0xf2;

pub const CMD_STOP_REQ: u8 = 0x80;
pub const CMD_RESET: u8 = 0x10;
pub const CMD_RX_ENB: u8 = 0x08;
pub const CMD_TX_ENB: u8 = 0x04;
pub const NPQ: u8 = 0x40;
const CFG9346_LOCK: u8 = 0x00;
const CFG9346_UNLOCK: u8 = 0xc0;

// Interrupt status bits (read for diagnostics only; interrupts stay masked).
pub const SYS_ERR: u16 = 0x8000;
const RX_FIFO_OVER: u16 = 0x0040;
const RX_OVERFLOW: u16 = 0x0010;
const TX_ERR: u16 = 0x0008;
const RX_ERR: u16 = 0x0002;

const TXCFG_AUTO_FIFO: u32 = 1 << 7;
pub const TXCFG_EMPTY: u32 = 1 << 11;
const RX128_INT_EN: u32 = 1 << 15;
const RX_MULTI_EN: u32 = 1 << 14;
const RX_FIFO_THRESH: u32 = 7 << 13;
const RX_EARLY_OFF: u32 = 1 << 11;
const RX_DMA_BURST: u32 = 7 << 8;
const RX_ACCEPT_OK_MASK: u32 = 0x0f;
const RX_ACCEPT_MASK: u32 = 0x3f;
const RX_ACCEPT_ERR_MASK: u32 = 0x30;
const ACCEPT_BROADCAST: u32 = 0x08;
const ACCEPT_MULTICAST: u32 = 0x04;
const ACCEPT_MY_PHYS: u32 = 0x02;
const TX_DMA_BURST: u32 = 7 << 8;
const TX_IFG: u32 = 3 << 24;

const SPEED_DOWN: u8 = 1 << 4;
const CLKREQ_EN_CFG2: u8 = 1 << 7;
const RDY_TO_L23: u8 = 1 << 1;
const JUMBO_EN0: u8 = 1 << 2;
const JUMBO_EN1: u8 = 1 << 1;
const BEACON_EN: u8 = 1 << 0;
const ASPM_EN: u8 = 1 << 0;
const SPI_EN: u8 = 1 << 3;

const CP_RX_VLAN: u16 = 1 << 6;
const CP_RX_CHKSUM: u16 = 1 << 5;
const CPCMD_MASK: u16 = (1 << 13) | CP_RX_VLAN | CP_RX_CHKSUM | 3;

const PFM_EN: u8 = 1 << 6;
const TX_10M_PS_EN: u8 = 1 << 7;
const FIX_NAK_1: u8 = 1 << 4;
const FIX_NAK_2: u8 = 1 << 3;
const NOW_IS_OOB: u8 = 1 << 7;
const TX_EMPTY: u8 = 1 << 5;
const RX_EMPTY: u8 = 1 << 4;
const RXTX_EMPTY: u8 = TX_EMPTY | RX_EMPTY;
const EN_NDP: u8 = 1 << 3;
const EN_OOB_RESET: u8 = 1 << 2;
const LINK_LIST_RDY: u8 = 1 << 1;
const PFM_D3COLD_EN: u8 = 1 << 6;
const TXPLA_RST: u32 = 1 << 29;
const DISABLE_LAN_EN: u32 = 1 << 23;
const PWM_EN: u32 = 1 << 22;
const RXDV_GATED_EN: u32 = 1 << 19;
const EARLY_TALLY_EN: u32 = 1 << 16;

const ERIAR_WRITE: u32 = 0x8000_0000;
const ERIAR_MASK_0001: u32 = 0x1 << 12;
const ERIAR_MASK_0011: u32 = 0x3 << 12;
const ERIAR_MASK_1111: u32 = 0xf << 12;
const OCP_STD_PHY_BASE: u32 = 0xa400;
const MAX_TX_EARLY: u8 = 0x27; // EarlySize
const MAX_TX_PACKET: u8 = (8064 >> 7) as u8; // TxPacketMax

// PHYstatus
const PS_1000F: u8 = 0x10;
const PS_100: u8 = 0x08;
const PS_10: u8 = 0x04;
const PS_LINK: u8 = 0x02;
const PS_FULL: u8 = 0x01;
const PS_TXFLOW: u8 = 0x40;
const PS_RXFLOW: u8 = 0x20;

// MII
const BMCR: u32 = 0;
const BMSR: u32 = 1;
const ADVERTISE: u32 = 4;
const CTRL1000: u32 = 9;
const BMCR_RESET: u16 = 0x8000;
const BMCR_PDOWN: u16 = 0x0800;
const BMCR_ISOLATE: u16 = 0x0400;
const BMCR_ANENABLE: u16 = 0x1000;
const BMCR_ANRESTART: u16 = 0x0200;

// Descriptors.
const DESC_OWN: u32 = 1 << 31;
const RING_END: u32 = 1 << 30;
const FIRST_FRAG: u32 = 1 << 29;
const LAST_FRAG: u32 = 1 << 28;
const RX_RES: u32 = 1 << 21;
const LEN_MASK: u32 = 0x3fff;

pub const RING: usize = 128;
const DESC: usize = 16;
pub const BUF: usize = 2048;
const RX_RING_AT: usize = 0;
const TX_RING_AT: usize = RING * DESC;
/// How long the oldest transmit descriptor may stay with the chip before the chip is reset.
const TX_STALL_MS: u64 = 1500;
/// Chip resets after which the interface gives up (a chip that needs more is not coming back).
const MAX_RECOVERIES: u32 = 16;
/// Consecutive MDIO time-outs after which the PHY is declared dead.
const PHY_DEAD_AFTER: u32 = 6;


/// PCI ids probed: `(vendor, device, subsystem vendor, subsystem device, no gigabit PHY)`;
/// a subsystem of `None` matches any.  Same list as Linux `rtl8169_pci_tbl`, minus the ids that
/// are 2.5G and faster (8125 is the r8169 driver's, 8126/8127/3000/5000/0e10 are not supported).
pub const IDS: &[(u16, u16, Option<(u16, u16)>, bool)] = &[
    (0x10ec, 0x2502, None, false),
    (0x10ec, 0x2600, None, false),
    (0x10ec, 0x8129, None, false),
    (0x10ec, 0x8136, None, true),
    (0x10ec, 0x8161, None, false),
    (0x10ec, 0x8162, None, false),
    (0x10ec, 0x8167, None, false),
    (0x10ec, 0x8168, None, false),
    (0x10ff, 0x8168, None, false), // nCube
    (0x10ec, 0x8169, None, false),
    (0x1186, 0x4300, None, false), // D-Link
    (0x1186, 0x4302, None, false),
    (0x1259, 0xc107, None, false), // Allied Telesyn
    (0x16ec, 0x0116, None, false), // US Robotics
    (0x1737, 0x1032, Some((0x1737, 0x0024)), false), // Linksys
    (0x0001, 0x8168, Some((0x0001, 0x2410)), false),
];

// ---- chip identification -------------------------------------------------------------------

/// One row of Linux's `rtl_chip_infos` (same order: first match wins).
struct ChipInfo {
    mask: u32,
    val: u32,
    ver: u8,
    name: &'static str,
    fw: Option<&'static str>,
}

macro_rules! chip {
    ($m:expr, $v:expr, $ver:expr, $n:expr) => {
        ChipInfo { mask: $m, val: $v, ver: $ver, name: $n, fw: None }
    };
    ($m:expr, $v:expr, $ver:expr, $n:expr, $fw:expr) => {
        ChipInfo { mask: $m, val: $v, ver: $ver, name: $n, fw: Some($fw) }
    };
}

/// XID = `(TxConfig >> 20) & 0xfcf`.
const CHIPS: &[ChipInfo] = &[
    chip!(0x7cf, 0x6c9, 80, "RTL8127A"),
    chip!(0x7cf, 0x64a, 70, "RTL8126A"),
    chip!(0x7cf, 0x649, 70, "RTL8126A"),
    chip!(0x7cf, 0x681, 66, "RTL8125BP"),
    chip!(0x7cf, 0x708, 65, "RTL8125CP"),
    chip!(0x7cf, 0x68b, 64, "RTL9151A"),
    chip!(0x7cf, 0x68a, 64, "RTL8125K"),
    chip!(0x7cf, 0x689, 64, "RTL8125D"),
    chip!(0x7cf, 0x688, 64, "RTL8125D"),
    chip!(0x7cf, 0x641, 63, "RTL8125B"),
    chip!(0x7cf, 0x609, 61, "RTL8125A"),
    chip!(0x7cf, 0x54b, 52, "RTL8168fp/RTL8117"),
    chip!(0x7cf, 0x54a, 52, "RTL8168fp/RTL8117"),
    chip!(0x7cf, 0x502, 51, "RTL8168ep/8111ep"),
    chip!(0x7cf, 0x541, 46, "RTL8168h/8111h", "rtl_nic/rtl8168h-2.fw"),
    chip!(0x7cf, 0x6c0, 46, "RTL8168M", "rtl_nic/rtl8168h-2.fw"),
    chip!(0x7cf, 0x5c8, 44, "RTL8411b", "rtl_nic/rtl8411-2.fw"),
    chip!(0x7cf, 0x509, 42, "RTL8168gu/8111gu", "rtl_nic/rtl8168g-3.fw"),
    chip!(0x7cf, 0x4c0, 40, "RTL8168g/8111g", "rtl_nic/rtl8168g-2.fw"),
    chip!(0x7c8, 0x488, 38, "RTL8411", "rtl_nic/rtl8411-1.fw"),
    chip!(0x7cf, 0x481, 36, "RTL8168f/8111f", "rtl_nic/rtl8168f-2.fw"),
    chip!(0x7cf, 0x480, 35, "RTL8168f/8111f", "rtl_nic/rtl8168f-1.fw"),
    chip!(0x7c8, 0x2c8, 34, "RTL8168evl/8111evl", "rtl_nic/rtl8168e-3.fw"),
    chip!(0x7cf, 0x2c1, 32, "RTL8168e/8111e", "rtl_nic/rtl8168e-1.fw"),
    chip!(0x7c8, 0x2c0, 33, "RTL8168e/8111e", "rtl_nic/rtl8168e-2.fw"),
    chip!(0x7cf, 0x281, 25, "RTL8168d/8111d", "rtl_nic/rtl8168d-1.fw"),
    chip!(0x7c8, 0x280, 26, "RTL8168d/8111d", "rtl_nic/rtl8168d-2.fw"),
    chip!(0x7cf, 0x28a, 28, "RTL8168dp/8111dp"),
    chip!(0x7cf, 0x28b, 31, "RTL8168dp/8111dp"),
    chip!(0x7cf, 0x3c9, 23, "RTL8168cp/8111cp"),
    chip!(0x7cf, 0x3c8, 18, "RTL8168cp/8111cp"),
    chip!(0x7c8, 0x3c8, 24, "RTL8168cp/8111cp"),
    chip!(0x7cf, 0x3c0, 19, "RTL8168c/8111c"),
    chip!(0x7cf, 0x3c2, 20, "RTL8168c/8111c"),
    chip!(0x7cf, 0x3c3, 21, "RTL8168c/8111c"),
    chip!(0x7c8, 0x3c0, 22, "RTL8168c/8111c"),
    chip!(0x7c8, 0x380, 17, "RTL8168b/8111b"),
    chip!(0x7c8, 0x448, 39, "RTL8106e", "rtl_nic/rtl8106e-1.fw"),
    chip!(0x7c8, 0x440, 37, "RTL8402", "rtl_nic/rtl8402-1.fw"),
    chip!(0x7cf, 0x409, 29, "RTL8105e", "rtl_nic/rtl8105e-1.fw"),
    chip!(0x7c8, 0x408, 30, "RTL8105e", "rtl_nic/rtl8105e-1.fw"),
    chip!(0x7cf, 0x349, 8, "RTL8102e"),
    chip!(0x7cf, 0x249, 8, "RTL8102e"),
    chip!(0x7cf, 0x348, 7, "RTL8102e"),
    chip!(0x7cf, 0x248, 7, "RTL8102e"),
    chip!(0x7cf, 0x240, 14, "RTL8401"),
    chip!(0x7c8, 0x348, 9, "RTL8102e/RTL8103e"),
    chip!(0x7c8, 0x248, 9, "RTL8102e/RTL8103e"),
    chip!(0x7c8, 0x340, 10, "RTL8101e/RTL8100e"),
    chip!(0xfc8, 0x980, 6, "RTL8169sc/8110sc"),
    chip!(0xfc8, 0x180, 5, "RTL8169sc/8110sc"),
    chip!(0xfc8, 0x100, 4, "RTL8169sb/8110sb"),
    chip!(0xfc8, 0x040, 3, "RTL8110s"),
    chip!(0xfc8, 0x008, 2, "RTL8169s"),
    // Extended XID family (RTL9151AS): TxConfig alone does not tell.
    chip!(0x7cf, 0x7c8, 255, "extended-XID chip"),
];

#[derive(Clone, Copy, Debug)]
pub struct Chip {
    pub ver: u8,
    pub name: &'static str,
    pub fw: Option<&'static str>,
}

/// Linux `rtl8169_get_chip_version`, including the two chips that combine a gigabit MAC with a
/// Fast Ethernet PHY (`gmii` false).
pub fn identify(xid: u32, gmii: bool) -> Option<Chip> {
    let p = CHIPS.iter().find(|c| xid & c.mask == c.val)?;
    if p.ver == 42 && !gmii {
        return Some(Chip { ver: 43, name: "RTL8106eus", fw: Some("rtl_nic/rtl8106e-2.fw") });
    }
    if p.ver == 46 && !gmii {
        return Some(Chip { ver: 48, name: "RTL8107e", fw: Some("rtl_nic/rtl8107e-2.fw") });
    }
    Some(Chip { ver: p.ver, name: p.name, fw: p.fw })
}

/// Why a chip that was identified is not driven here (`None`: it is).
pub fn refusal(ver: u8) -> Option<&'static str> {
    match ver {
        2..=6 => Some("PCI RTL8169/8110 generation: start-up and PHY tables not ported"),
        28 | 31 => Some("RTL8168dp: needs the DASH/OOB management protocol, not ported"),
        51 | 52 => Some("RTL8168ep/fp/8117: needs the DASH/OOB management protocol, not ported"),
        61..=66 => Some("RTL8125 family: use the r8169 driver (only 8125A/B are handled there)"),
        67..=254 => Some("2.5G/5G/10G generation, not ported"),
        255 => Some("extended-XID chip, not ported"),
        _ => None,
    }
}

// ---- helpers the driver needs from the PCI layer -------------------------------------------

/// PCI configuration access the register sequences depend on (a stub in the self-test).
pub trait Cfg {
    /// PCI function number (goes into CSI accesses).
    fn func(&self) -> u32;
    /// Clear the ASPM L0s/L1 enables in the PCIe Link Control register; returns `(before, after)`
    /// or `None` for a device without PCIe capability.
    fn disable_aspm(&self) -> Option<(u16, u16)>;
    /// Set or clear the Link Control CLKREQ enable (Linux `rtl_{en,dis}able_clock_request`).
    fn clock_request(&self, enable: bool);
}

pub struct PciCfg(pub pci::Device);

impl PciCfg {
    fn modify_lnkctl(&self, clear: u16, set: u16) -> Option<(u16, u16)> {
        pci::pcie_link_ctl_modify(&self.0, clear, set)
    }
}

impl Cfg for PciCfg {
    fn func(&self) -> u32 {
        self.0.func as u32
    }
    fn disable_aspm(&self) -> Option<(u16, u16)> {
        self.modify_lnkctl(0x0003, 0)
    }
    fn clock_request(&self, enable: bool) {
        let bit = 1 << 8;
        self.modify_lnkctl(if enable { 0 } else { bit }, if enable { bit } else { 0 });
    }
}

// ---- firmware ------------------------------------------------------------------------------

/// What happened with the optional PHY/MAC-MCU firmware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FwState {
    /// This chip has no firmware file.
    None,
    /// Wanted, not found (yet).
    Missing,
    /// File present but unusable.
    Bad,
    /// Applied; the string is the version.
    Applied(String),
}

/// A parsed Realtek firmware script (`rtl_fw_phy_action`).
pub struct FwScript {
    pub code: Vec<u32>,
    pub version: String,
}

const FW_VER_SIZE: usize = 32;

/// Linux `rtl_fw_format_ok` + `rtl_fw_data_ok`.
pub fn fw_parse(data: &[u8], name: &str) -> Result<FwScript, &'static str> {
    if data.len() < 4 {
        return Err("too short");
    }
    let le = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let (code_bytes, version): (&[u8], String) = if le(0) == 0 {
        // struct fw_info: magic u32, version[32], fw_start u32, fw_len u32, chksum u8 (packed).
        let hdr = 4 + FW_VER_SIZE + 4 + 4 + 1;
        if data.len() < hdr {
            return Err("short header");
        }
        if data.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0 {
            return Err("bad checksum");
        }
        let start = le(4 + FW_VER_SIZE) as usize;
        let len = le(4 + FW_VER_SIZE + 4) as usize;
        if start > data.len() || len > (data.len() - start) / 4 {
            return Err("code outside the file");
        }
        let ver = &data[4..4 + FW_VER_SIZE];
        let end = ver.iter().position(|&b| b == 0).unwrap_or(FW_VER_SIZE);
        (&data[start..start + len * 4], String::from_utf8_lossy(&ver[..end]).into_owned())
    } else {
        if data.len() % 4 != 0 {
            return Err("size not a multiple of 4");
        }
        (data, String::from(name))
    };
    let code: Vec<u32> = code_bytes.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    let size = code.len();
    for (index, &action) in code.iter().enumerate() {
        let val = action & 0xffff;
        let regno = ((action >> 16) & 0xfff) as usize;
        match action >> 28 {
            0 | 1 | 2 | 7 | 8 | 0xc | 0xe => {}
            4 => {
                if val > 1 {
                    return Err("bad MDIO switch");
                }
            }
            3 => {
                if regno > index {
                    return Err("jump before the start");
                }
            }
            9 => {
                if index + 2 >= size {
                    return Err("skip beyond the end");
                }
            }
            0xa | 0xb | 0xd => {
                if index + 1 + regno >= size {
                    return Err("skip beyond the end");
                }
            }
            _ => return Err("invalid opcode"),
        }
    }
    Ok(FwScript { code, version })
}

// ---- the register-level engine ------------------------------------------------------------

/// Everything that talks to the registers (also used by the self-test with a software model).
pub struct Hw<R: Rtl, C: Cfg> {
    pub r: R,
    pub cfg: C,
    pub ver: u8,
    pub xid: u32,
    pub name: &'static str,
    pub gmii: bool,
    fw_name: Option<&'static str>,
    pub fw: RefCell<Option<FwScript>>,
    pub fw_state: RefCell<FwState>,
    ocp_base: Cell<u32>,
    pub timeouts: Cell<u32>,
    phy_fail: Cell<u32>,
    pub phy_dead: Cell<bool>,
    cp_cmd: Cell<u16>,
    /// Set once the root file system is mounted (changes the wording of the firmware message).
    pub late: Cell<bool>,
}

impl<R: Rtl, C: Cfg> Hw<R, C> {
    pub fn new(r: R, cfg: C, chip: Chip, xid: u32, gmii: bool) -> Hw<R, C> {
        Hw {
            r,
            cfg,
            ver: chip.ver,
            xid,
            name: chip.name,
            gmii,
            fw_name: chip.fw,
            fw: RefCell::new(None),
            fw_state: RefCell::new(if chip.fw.is_some() { FwState::Missing } else { FwState::None }),
            ocp_base: Cell::new(OCP_STD_PHY_BASE),
            timeouts: Cell::new(0),
            phy_fail: Cell::new(0),
            phy_dead: Cell::new(false),
            cp_cmd: Cell::new(0),
            late: Cell::new(false),
        }
    }

    pub fn fw_name(&self) -> Option<&'static str> {
        self.fw_name
    }

    /// Every wait in this driver ends here when it times out: log (the first few), count, go on.
    fn timeout(&self, what: &str) {
        let n = self.timeouts.get();
        self.timeouts.set(n.saturating_add(1));
        if n < 12 {
            println!("r8168: {} failed, XID={:#x}", what, self.xid);
        } else if n == 12 {
            println!("r8168: further time-outs are counted but not logged, XID={:#x}", self.xid);
        }
    }

    fn wait(&self, ms: u64, what: &str, f: impl FnMut() -> bool) -> bool {
        if wait_for(ms, f) {
            true
        } else {
            self.timeout(what);
            false
        }
    }

    // -- small register helpers

    fn unlock(&self) {
        self.r.w8(CFG9346, CFG9346_UNLOCK);
    }
    fn lock(&self) {
        self.r.w8(CFG9346, CFG9346_LOCK);
    }
    fn commit(&self) {
        self.r.r8(CHIP_CMD); // read back to push posted writes out
    }
    fn mod8(&self, reg: u32, clear: u8, set: u8) {
        let v = self.r.r8(reg);
        self.r.w8(reg, (v & !clear) | set);
    }
    fn mod_cond8(&self, reg: u32, bits: u8, on: bool) {
        let old = self.r.r8(reg);
        let new = if on { old | bits } else { old & !bits };
        if new != old {
            self.r.w8(reg, new);
        }
    }
    fn is_evl_up(&self) -> bool {
        self.ver >= 34 && self.ver != 39 && self.ver <= 52
    }

    // -- indirect register interfaces (each completion flag wait is bounded)

    pub fn eri_write(&self, addr: u32, mask: u32, val: u32) {
        if addr & 3 != 0 || mask == 0 {
            println!("r8168: ERI write to {addr:#x} refused (bad address/mask), XID={:#x}", self.xid);
            return;
        }
        self.r.w32(ERIDR, val);
        self.r.w32(ERIAR, ERIAR_WRITE | mask | addr);
        self.wait(10, "ERI write", || self.r.r32(ERIAR) & 0x8000_0000 == 0);
    }

    pub fn eri_read(&self, addr: u32) -> Option<u32> {
        self.r.w32(ERIAR, ERIAR_MASK_1111 | addr);
        if self.wait(10, "ERI read", || self.r.r32(ERIAR) & 0x8000_0000 != 0) { Some(self.r.r32(ERIDR)) } else { None }
    }

    fn eri_w0w1(&self, addr: u32, set: u32, clear: u32) {
        // A read that timed out would turn into a write of garbage: skip the write then.
        if let Some(v) = self.eri_read(addr) {
            self.eri_write(addr, ERIAR_MASK_1111, (v & !clear) | set);
        }
    }
    fn eri_set(&self, addr: u32, set: u32) {
        self.eri_w0w1(addr, set, 0);
    }
    fn eri_clear(&self, addr: u32, clear: u32) {
        self.eri_w0w1(addr, 0, clear);
    }

    fn csi_write(&self, addr: u32, value: u32) {
        self.r.w32(CSIDR, value);
        self.r.w32(CSIAR, 0x8000_0000 | (addr & 0xfff) | 0xf000 | self.cfg.func() << 16);
        self.wait(5, "CSI write", || self.r.r32(CSIAR) & 0x8000_0000 == 0);
    }
    fn csi_read(&self, addr: u32) -> Option<u32> {
        self.r.w32(CSIAR, (addr & 0xfff) | self.cfg.func() << 16 | 0xf000);
        if self.wait(5, "CSI read", || self.r.r32(CSIAR) & 0x8000_0000 != 0) { Some(self.r.r32(CSIDR)) } else { None }
    }
    fn csi_mod(&self, addr: u32, mask: u32, set: u32) {
        if let Some(v) = self.csi_read(addr) {
            self.csi_write(addr, (v & !mask) | set);
        }
    }

    pub fn ephy_read(&self, reg: u32) -> u16 {
        self.r.w32(EPHYAR, (reg & 0x1f) << 16);
        if self.wait(5, "EPHY read", || self.r.r32(EPHYAR) & 0x8000_0000 != 0) { self.r.r32(EPHYAR) as u16 } else { 0xffff }
    }
    pub fn ephy_write(&self, reg: u32, value: u16) {
        self.r.w32(EPHYAR, 0x8000_0000 | value as u32 | (reg & 0x1f) << 16);
        self.wait(5, "EPHY write", || self.r.r32(EPHYAR) & 0x8000_0000 == 0);
        pause_us(10);
    }
    fn ephy_init(&self, table: &[(u32, u16, u16)]) {
        for &(reg, mask, bits) in table {
            let v = (self.ephy_read(reg) & !mask) | bits;
            self.ephy_write(reg, v);
        }
    }

    // MAC OCP (the MCU's registers): OCPDR window, no completion flag.
    fn ocp_ok(&self, reg: u32) -> bool {
        if reg & 0xffff_0001 != 0 {
            println!("r8168: invalid OCP register {reg:#x} refused, XID={:#x}", self.xid);
            return false;
        }
        true
    }
    pub fn mac_ocp_write(&self, reg: u32, data: u16) {
        if self.ocp_ok(reg) {
            self.r.w32(OCPDR, 0x8000_0000 | reg << 15 | data as u32);
        }
    }
    pub fn mac_ocp_read(&self, reg: u32) -> u16 {
        if !self.ocp_ok(reg) {
            return 0;
        }
        self.r.w32(OCPDR, reg << 15);
        self.r.r32(OCPDR) as u16
    }
    pub fn mac_ocp_modify(&self, reg: u32, mask: u16, set: u16) {
        let v = self.mac_ocp_read(reg);
        self.mac_ocp_write(reg, (v & !mask) | set);
    }

    // PHY OCP (RTL8168g and later reach the PHY registers through this window).
    fn phy_ocp_write(&self, reg: u32, data: u16) -> bool {
        if !self.ocp_ok(reg) {
            return false;
        }
        self.r.w32(GPHY_OCP, 0x8000_0000 | reg << 15 | data as u32);
        self.wait(5, "PHY OCP write", || self.r.r32(GPHY_OCP) & 0x8000_0000 == 0)
    }
    fn phy_ocp_read(&self, reg: u32) -> Option<u16> {
        if !self.ocp_ok(reg) {
            return None;
        }
        self.r.w32(GPHY_OCP, reg << 15);
        if self.wait(5, "PHY OCP read", || self.r.r32(GPHY_OCP) & 0x8000_0000 != 0) { Some(self.r.r32(GPHY_OCP) as u16) } else { None }
    }

    // -- PHY register access (MII numbering, version dependent transport)

    fn phy_ok(&self, ok: bool) {
        if ok {
            self.phy_fail.set(0);
        } else {
            let n = self.phy_fail.get() + 1;
            self.phy_fail.set(n);
            if n >= PHY_DEAD_AFTER && !self.phy_dead.get() {
                self.phy_dead.set(true);
                println!("r8168: PHY does not answer on MDIO, giving up on it, XID={:#x}", self.xid);
            }
        }
    }

    fn mdio_read(&self, reg: u32) -> Option<u16> {
        self.r.w32(PHYAR, (reg & 0x1f) << 16);
        let ok = self.wait(5, "PHY read", || self.r.r32(PHYAR) & 0x8000_0000 != 0);
        let v = self.r.r32(PHYAR) as u16;
        pause_us(20); // the hardware wants 20 us between accesses
        ok.then_some(v)
    }
    fn mdio_write(&self, reg: u32, value: u16) -> bool {
        self.r.w32(PHYAR, 0x8000_0000 | (reg & 0x1f) << 16 | value as u32);
        let ok = self.wait(5, "PHY write", || self.r.r32(PHYAR) & 0x8000_0000 == 0);
        pause_us(20);
        ok
    }

    /// Linux `rtl_readphy`.
    pub fn phy_read(&self, reg: u32) -> Option<u16> {
        if self.phy_dead.get() {
            return None;
        }
        let v = if self.ver >= 40 {
            let base = self.ocp_base.get();
            if reg == 0x1f {
                Some(if base == OCP_STD_PHY_BASE { 0 } else { (base >> 4) as u16 })
            } else {
                let reg = if base != OCP_STD_PHY_BASE { reg.wrapping_sub(0x10) } else { reg };
                self.phy_ocp_read(base.wrapping_add(reg.wrapping_mul(2)))
            }
        } else {
            self.mdio_read(reg)
        };
        self.phy_ok(v.is_some());
        v
    }

    /// Linux `rtl_writephy`.
    pub fn phy_write(&self, reg: u32, value: u16) {
        if self.phy_dead.get() {
            return;
        }
        let ok = if self.ver >= 40 {
            let base = self.ocp_base.get();
            if reg == 0x1f {
                self.ocp_base.set(if value != 0 { (value as u32) << 4 } else { OCP_STD_PHY_BASE });
                return;
            }
            let reg = if base != OCP_STD_PHY_BASE { reg.wrapping_sub(0x10) } else { reg };
            if self.ver == 40 && base == OCP_STD_PHY_BASE && reg == BMCR {
                // PHY MCU interrupts off before power-down (rtl8168g_phy_suspend_quirk).
                if value & BMCR_RESET != 0 || value & BMCR_PDOWN == 0 {
                    self.eri_set(0x1a8, 0xfc00_0000);
                } else {
                    self.eri_clear(0x1a8, 0xfc00_0000);
                }
            }
            self.phy_ocp_write(base.wrapping_add(reg.wrapping_mul(2)), value)
        } else {
            self.mdio_write(reg, value)
        };
        self.phy_ok(ok);
    }

    /// `phy_modify`: read, replace, write only when the value changes.
    pub fn phy_modify(&self, reg: u32, mask: u16, set: u16) {
        if let Some(v) = self.phy_read(reg) {
            let n = (v & !mask) | set;
            if n != v {
                self.phy_write(reg, n);
            }
        }
    }
    pub fn phy_set_bits(&self, reg: u32, bits: u16) {
        self.phy_modify(reg, 0, bits);
    }
    pub fn phy_clear_bits(&self, reg: u32, bits: u16) {
        self.phy_modify(reg, bits, 0);
    }

    // Paged access: register 0x1f selects the page.
    fn select_page(&self, page: u16) -> u16 {
        let old = self.phy_read(0x1f).unwrap_or(0);
        if old != page {
            self.phy_write(0x1f, page);
        }
        old
    }
    fn restore_page(&self, old: u16) {
        self.phy_write(0x1f, old);
    }
    pub fn phy_write_paged(&self, page: u16, reg: u32, val: u16) {
        let old = self.select_page(page);
        self.phy_write(reg, val);
        self.restore_page(old);
    }
    pub fn phy_modify_paged(&self, page: u16, reg: u32, mask: u16, set: u16) {
        let old = self.select_page(page);
        self.phy_modify(reg, mask, set);
        self.restore_page(old);
    }
    pub fn phy_read_paged(&self, page: u16, reg: u32) -> u16 {
        let old = self.select_page(page);
        let v = self.phy_read(reg).unwrap_or(0);
        self.restore_page(old);
        v
    }

    /// Clause-45 style MMD write through registers 13/14 (the pre-8168g PHYs).
    pub fn phy_write_mmd(&self, devad: u16, reg: u16, val: u16) {
        self.phy_write(13, devad);
        self.phy_write(14, reg);
        self.phy_write(13, 0x4000 | devad);
        self.phy_write(14, val);
    }

    fn mac_mcu_write(&self, reg: u32, value: u16) {
        if reg == 0x1f {
            self.ocp_base.set((value as u32) << 4);
            return;
        }
        self.mac_ocp_write(self.ocp_base.get().wrapping_add(reg), value);
    }
    fn mac_mcu_read(&self, reg: u32) -> u16 {
        self.mac_ocp_read(self.ocp_base.get().wrapping_add(reg))
    }

    pub fn efuse_read(&self, reg: u32) -> u8 {
        self.r.w32(EFUSEAR, (reg & 0x3ff) << 8);
        if self.wait(30, "eFuse read", || self.r.r32(EFUSEAR) & 0x8000_0000 != 0) { self.r.r32(EFUSEAR) as u8 } else { 0xff }
    }

    // -- firmware

    /// Linux `rtl_fw_write_firmware`.  Bounded: a script cannot loop for longer than a few
    /// seconds, whatever the file says.
    pub fn fw_run(&self, fw: &FwScript) {
        let code = &fw.code;
        let (mut mcu, mut predata, mut count) = (false, 0i32, 0u32);
        let mut index: i64 = 0;
        let mut budget = Deadline::after_ms(3000);
        let mut steps = 0u64;
        while (index as usize) < code.len() && index >= 0 {
            steps += 1;
            if steps > 2_000_000 || budget.expired() {
                println!("r8168: firmware script ran too long, aborted, XID={:#x}", self.xid);
                return;
            }
            let action = code[index as usize];
            let data = action & 0xffff;
            let regno = (action >> 16) & 0xfff;
            match action >> 28 {
                0 => {
                    predata = if mcu { self.mac_mcu_read(regno) as i32 } else { self.phy_read(regno).map_or(-110, |v| v as i32) };
                    count += 1;
                }
                1 => predata |= data as i32,
                2 => predata &= data as i32,
                3 => index -= regno as i64 + 1,
                4 => mcu = data != 0,
                7 => count = 0,
                8 => {
                    if mcu {
                        self.mac_mcu_write(regno, data as u16)
                    } else {
                        self.phy_write(regno, data as u16)
                    }
                }
                9 => {
                    if count == data {
                        index += 1;
                    }
                }
                0xa => {
                    if predata == data as i32 {
                        index += regno as i64;
                    }
                }
                0xb => {
                    if predata != data as i32 {
                        index += regno as i64;
                    }
                }
                0xc => {
                    if mcu {
                        self.mac_mcu_write(regno, predata as u16)
                    } else {
                        self.phy_write(regno, predata as u16)
                    }
                }
                0xd => index += regno as i64,
                0xe => pause_us(data as u64 * 1000),
                _ => {}
            }
            index += 1;
        }
    }

    /// Linux `r8169_apply_firmware`: use the loaded script, or try to load it now.  Without the
    /// file the chip runs on its factory PHY code (logged once per attempt).
    pub fn apply_firmware(&self) {
        let Some(name) = self.fw_name else { return };
        if self.fw.borrow().is_none() {
            match firmware::request(name) {
                Ok(bytes) => match fw_parse(&bytes, name) {
                    Ok(s) => *self.fw.borrow_mut() = Some(s),
                    Err(why) => {
                        *self.fw_state.borrow_mut() = FwState::Bad;
                        println!("r8168: firmware {} unusable ({}), continuing without, XID={:#x}", name, why, self.xid);
                        return;
                    }
                },
                Err(e) => {
                    *self.fw_state.borrow_mut() = FwState::Missing;
                    let hint = if self.late.get() { "" } else { " (will be retried once the root file system is mounted)" };
                    println!("r8168: firmware {}{} not loaded: {}{}, continuing without, XID={:#x}", firmware::DIR, name, e, hint, self.xid);
                    return;
                }
            }
        }
        if let Some(s) = self.fw.borrow().as_ref() {
            self.fw_run(s);
            // "At least one firmware doesn't reset ocp_base" (Linux), and a PHY soft reset may still run.
            self.ocp_base.set(OCP_STD_PHY_BASE);
            let mut d = Deadline::after_ms(600);
            while !self.phy_dead.get() && self.phy_read(BMCR).is_some_and(|v| v & BMCR_RESET != 0) && !d.expired() {
                pause_us(1000);
            }
            *self.fw_state.borrow_mut() = FwState::Applied(s.version.clone());
            println!("r8168: firmware {} applied (version {}), XID={:#x}", name, s.version, self.xid);
        }
    }

    // -- chip control

    fn disable_clock_request(&self) {
        self.cfg.clock_request(false);
    }
    fn pcie_state_l2l3_disable(&self) {
        self.mod8(CONFIG3, RDY_TO_L23, 0);
    }

    fn set_aspm_entry_latency(&self, val: u8) {
        // Config space 0x70f is out of reach (256 byte PCI window): CSI, Linux's fallback.
        self.csi_mod(0x070c, 0xff00_0000, (val as u32) << 24);
    }
    fn set_def_aspm_entry_latency(&self) {
        self.set_aspm_entry_latency(0x27); // L0 7 us, L1 16 us
    }

    fn enable_exit_l1(&self) {
        match self.ver {
            34..=36 => self.eri_set(0xd4, 0x1f00),
            37..=38 => self.eri_set(0xd4, 0x0c00),
            40..=254 => self.mac_ocp_modify(0xc0ac, 0, 0x1f80),
            _ => {}
        }
    }

    /// Linux `rtl_hw_aspm_clkreq_enable(false)`: the only direction this driver uses.
    fn aspm_clkreq_off(&self) {
        if self.ver < 32 {
            return;
        }
        if matches!(self.ver, 46..=48) {
            self.mac_ocp_modify(0xe092, 0x00ff, 0);
        }
        self.mod8(CONFIG2, CLKREQ_EN_CFG2, 0);
        self.mod8(CONFIG5, ASPM_EN, 0);
    }

    fn set_fifo_size(&self, rx_stat: u32, tx_stat: u32, rx_dyn: u32, tx_dyn: u32) {
        self.eri_write(0xc8, ERIAR_MASK_1111, (rx_stat << 16) | rx_dyn);
        self.eri_write(0xe8, ERIAR_MASK_1111, (tx_stat << 16) | tx_dyn);
    }
    fn set_pause_thresholds(&self, low: u32, high: u32) {
        self.eri_write(0xcc, ERIAR_MASK_0001, low);
        self.eri_write(0xd0, ERIAR_MASK_0001, high);
    }
    fn reset_packet_filter(&self) {
        self.eri_clear(0xdc, 1);
        self.eri_set(0xdc, 1);
    }
    fn disable_rxdvgate(&self) {
        self.r.w32(MISC, self.r.r32(MISC) & !RXDV_GATED_EN);
    }
    fn wait_txrx_fifo_empty(&self) {
        if (40..=52).contains(&self.ver) {
            self.wait(5, "TX FIFO drain", || self.r.r32(TX_CONFIG) & TXCFG_EMPTY != 0);
            self.wait(5, "RX/TX FIFO drain", || self.r.r8(MCU) & RXTX_EMPTY == RXTX_EMPTY);
        }
    }
    fn enable_rxdvgate(&self) {
        self.r.w32(MISC, self.r.r32(MISC) | RXDV_GATED_EN);
        pause_us(2000);
        self.wait_txrx_fifo_empty();
    }

    /// Linux `rtl_hw_initialize` (before the first reset).
    pub fn hw_initialize(&self) {
        if (40..=48).contains(&self.ver) {
            self.enable_rxdvgate();
            self.r.w8(CHIP_CMD, self.r.r8(CHIP_CMD) & !(CMD_TX_ENB | CMD_RX_ENB));
            pause_us(1000);
            self.mod8(MCU, NOW_IS_OOB, 0);
            self.mac_ocp_modify(0xe8de, 1 << 14, 0);
            self.wait(5, "link list ready", || self.r.r8(MCU) & LINK_LIST_RDY != 0);
            self.mac_ocp_modify(0xe8de, 0, 1 << 15);
            self.wait(5, "link list ready", || self.r.r8(MCU) & LINK_LIST_RDY != 0);
        }
    }

    pub fn init_rxcfg(&self) {
        let v = match self.ver {
            2..=6 | 10..=17 => RX_FIFO_THRESH | RX_DMA_BURST,
            18..=24 | 34..=36 | 38 => RX128_INT_EN | RX_MULTI_EN | RX_DMA_BURST,
            40..=52 => RX128_INT_EN | RX_MULTI_EN | RX_DMA_BURST | RX_EARLY_OFF,
            _ => RX128_INT_EN | RX_DMA_BURST,
        };
        self.r.w32(RX_CONFIG, v);
    }

    pub fn irq_mask_and_ack(&self) {
        self.r.w16(INTR_MASK, 0);
        self.r.w16(INTR_STATUS, 0xffff);
    }

    /// Linux `rtl_hw_reset`.  False if the reset bit did not clear.
    pub fn hw_reset(&self) -> bool {
        self.r.w8(CHIP_CMD, CMD_RESET);
        self.wait(100, "chip reset", || self.r.r8(CHIP_CMD) & CMD_RESET == 0)
    }

    /// Linux `rtl8169_cleanup` minus the software state: mask, close the receiver, stop the DMA
    /// engines in the order the chip generation wants, reset.  False: the chip did not reset.
    pub fn cleanup(&self) -> bool {
        self.irq_mask_and_ack();
        self.r.w32(RX_CONFIG, self.r.r32(RX_CONFIG) & !RX_ACCEPT_MASK);
        match self.ver {
            34..=38 => {
                self.r.w8(CHIP_CMD, self.r.r8(CHIP_CMD) | CMD_STOP_REQ);
                self.wait(66, "TX FIFO empty", || self.r.r32(TX_CONFIG) & TXCFG_EMPTY != 0);
            }
            40..=254 => {
                self.enable_rxdvgate();
                pause_us(2000);
            }
            _ => {
                self.r.w8(CHIP_CMD, self.r.r8(CHIP_CMD) | CMD_STOP_REQ);
                pause_us(100);
            }
        }
        self.hw_reset()
    }

    /// Where the MAC address lives (Linux `rtl_read_mac_address`): ERI on 8168evl and later.
    pub fn read_mac(&self) -> ([u8; 6], &'static str) {
        let mut mac = [0u8; 6];
        if self.is_evl_up() && self.ver != 34 {
            if let (Some(lo), Some(hi)) = (self.eri_read(0xe0), self.eri_read(0xe4)) {
                mac[..4].copy_from_slice(&lo.to_le_bytes());
                mac[4..].copy_from_slice(&(hi as u16).to_le_bytes());
                if mac_valid(&mac) {
                    return (mac, "ERI");
                }
            }
        }
        for (i, b) in mac.iter_mut().enumerate() {
            *b = self.r.r8(MAC0 + i as u32);
        }
        (mac, "IDR")
    }

    /// Linux `rtl_rar_set`.
    pub fn set_mac(&self, mac: &[u8; 6]) {
        self.unlock();
        self.r.w32(MAC4, u16::from_le_bytes([mac[4], mac[5]]) as u32);
        self.commit();
        self.r.w32(MAC0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        self.commit();
        if self.ver == 34 {
            self.eri_write(0xe0, ERIAR_MASK_1111, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
            self.eri_write(0xe4, ERIAR_MASK_1111, u16::from_le_bytes([mac[4], mac[5]]) as u32);
            self.eri_write(0xf0, ERIAR_MASK_1111, (u16::from_le_bytes([mac[0], mac[1]]) as u32) << 16);
            self.eri_write(0xf4, ERIAR_MASK_1111, u32::from_le_bytes([mac[2], mac[3], mac[4], mac[5]]));
        }
        self.lock();
    }

    // -- per generation start-up (Linux rtl_hw_start_*)

    fn start_8168b(&self) {
        self.mod8(CONFIG3, BEACON_EN, 0);
    }
    fn start_8168cp_common(&self) {
        self.mod8(CONFIG1, 0, SPEED_DOWN);
        self.mod8(CONFIG3, BEACON_EN, 0);
        self.disable_clock_request();
    }
    fn start_8168cp_1(&self) {
        const E: &[(u32, u16, u16)] = &[(0x01, 0, 0x0001), (0x02, 0x0800, 0x1000), (0x03, 0, 0x0042), (0x06, 0x0080, 0x0000), (0x07, 0, 0x2000)];
        self.set_def_aspm_entry_latency();
        self.ephy_init(E);
        self.start_8168cp_common();
    }
    fn start_8168cp_2(&self) {
        self.set_def_aspm_entry_latency();
        self.mod8(CONFIG3, BEACON_EN, 0);
    }
    fn start_8168cp_3(&self) {
        self.set_def_aspm_entry_latency();
        self.mod8(CONFIG3, BEACON_EN, 0);
        self.r.w8(DBG_REG, 0x20); // "magic" in Linux as well
    }
    fn start_8168c_1(&self) {
        const E: &[(u32, u16, u16)] = &[(0x02, 0x0800, 0x1000), (0x03, 0, 0x0002), (0x06, 0x0080, 0x0000)];
        self.set_def_aspm_entry_latency();
        self.r.w8(DBG_REG, 0x06 | FIX_NAK_1 | FIX_NAK_2);
        self.ephy_init(E);
        self.start_8168cp_common();
    }
    fn start_8168c_2(&self) {
        const E: &[(u32, u16, u16)] = &[(0x01, 0, 0x0001), (0x03, 0x0400, 0x0020)];
        self.set_def_aspm_entry_latency();
        self.ephy_init(E);
        self.start_8168cp_common();
    }
    fn start_8168c_4(&self) {
        self.set_def_aspm_entry_latency();
        self.start_8168cp_common();
    }
    fn start_8168d(&self) {
        self.set_def_aspm_entry_latency();
        self.disable_clock_request();
    }
    fn start_8168e_1(&self) {
        const E: &[(u32, u16, u16)] = &[
            (0x00, 0x0200, 0x0100),
            (0x00, 0x0000, 0x0004),
            (0x06, 0x0002, 0x0001),
            (0x06, 0x0000, 0x0030),
            (0x07, 0x0000, 0x2000),
            (0x00, 0x0000, 0x0020),
            (0x03, 0x5800, 0x2000),
            (0x03, 0x0000, 0x0001),
            (0x01, 0x0800, 0x1000),
            (0x07, 0x0000, 0x4000),
            (0x1e, 0x0000, 0x2000),
            (0x19, 0xffff, 0xfe6c),
            (0x0a, 0x0000, 0x0040),
        ];
        self.set_def_aspm_entry_latency();
        self.ephy_init(E);
        self.disable_clock_request();
        // Reset the TX FIFO pointer.
        self.r.w32(MISC, self.r.r32(MISC) | TXPLA_RST);
        self.r.w32(MISC, self.r.r32(MISC) & !TXPLA_RST);
        self.mod8(CONFIG5, SPI_EN, 0);
    }
    fn start_8168e_2(&self) {
        const E: &[(u32, u16, u16)] = &[(0x09, 0x0000, 0x0080), (0x19, 0x0000, 0x0224), (0x00, 0x0000, 0x0004), (0x0c, 0x3df0, 0x0200)];
        self.set_def_aspm_entry_latency();
        self.ephy_init(E);
        self.eri_write(0xc0, ERIAR_MASK_0011, 0x0000);
        self.eri_write(0xb8, ERIAR_MASK_1111, 0x0000);
        self.set_fifo_size(0x10, 0x10, 0x02, 0x06);
        self.eri_set(0x1d0, 1 << 1);
        self.reset_packet_filter();
        self.eri_set(0x1b0, 1 << 4);
        self.eri_write(0xcc, ERIAR_MASK_1111, 0x0000_0050);
        self.eri_write(0xd0, ERIAR_MASK_1111, 0x07ff_0060);
        self.disable_clock_request();
        self.mod8(MCU, NOW_IS_OOB, 0);
        self.mod8(DLLPR, 0, PFM_EN);
        self.r.w32(MISC, self.r.r32(MISC) | PWM_EN);
        self.mod8(CONFIG5, SPI_EN, 0);
    }
    fn start_8168f(&self) {
        self.set_def_aspm_entry_latency();
        self.eri_write(0xc0, ERIAR_MASK_0011, 0x0000);
        self.eri_write(0xb8, ERIAR_MASK_1111, 0x0000);
        self.set_fifo_size(0x10, 0x10, 0x02, 0x06);
        self.reset_packet_filter();
        self.eri_set(0x1b0, 1 << 4);
        self.eri_set(0x1d0, (1 << 4) | (1 << 1));
        self.eri_write(0xcc, ERIAR_MASK_1111, 0x0000_0050);
        self.eri_write(0xd0, ERIAR_MASK_1111, 0x0000_0060);
        self.disable_clock_request();
        self.mod8(MCU, NOW_IS_OOB, 0);
        self.mod8(DLLPR, 0, PFM_EN);
        self.r.w32(MISC, self.r.r32(MISC) | PWM_EN);
        self.mod8(CONFIG5, SPI_EN, 0);
    }
    fn start_8168f_1(&self) {
        const E: &[(u32, u16, u16)] = &[(0x06, 0x00c0, 0x0020), (0x08, 0x0001, 0x0002), (0x09, 0x0000, 0x0080), (0x19, 0x0000, 0x0224), (0x00, 0x0000, 0x0008), (0x0c, 0x3df0, 0x0200)];
        self.start_8168f();
        self.ephy_init(E);
    }
    fn start_8411(&self) {
        const E: &[(u32, u16, u16)] = &[(0x06, 0x00c0, 0x0020), (0x0f, 0xffff, 0x5200), (0x19, 0x0000, 0x0224), (0x00, 0x0000, 0x0008), (0x0c, 0x3df0, 0x0200)];
        self.start_8168f();
        self.pcie_state_l2l3_disable();
        self.ephy_init(E);
    }
    fn start_8168g(&self) {
        self.set_fifo_size(0x08, 0x10, 0x02, 0x06);
        self.set_pause_thresholds(0x38, 0x48);
        self.set_def_aspm_entry_latency();
        self.reset_packet_filter();
        self.eri_write(0x2f8, ERIAR_MASK_0011, 0x1d8f);
        self.disable_rxdvgate();
        self.eri_write(0xc0, ERIAR_MASK_0011, 0x0000);
        self.eri_write(0xb8, ERIAR_MASK_0011, 0x0000);
        // rtl_w0w1_eri(0x2fc, 0x01, 0x06)
        self.eri_w0w1(0x2fc, 0x01, 0x06);
        self.eri_clear(0x1b0, 1 << 12);
        self.pcie_state_l2l3_disable();
    }
    fn start_8168g_1(&self) {
        const E: &[(u32, u16, u16)] = &[(0x00, 0x0008, 0x0000), (0x0c, 0x3ff0, 0x0820), (0x1e, 0x0000, 0x0001), (0x19, 0x8000, 0x0000)];
        self.start_8168g();
        self.ephy_init(E);
    }
    fn start_8168g_2(&self) {
        const E: &[(u32, u16, u16)] = &[
            (0x00, 0x0008, 0x0000),
            (0x0c, 0x3ff0, 0x0820),
            (0x19, 0xffff, 0x7c00),
            (0x1e, 0xffff, 0x20eb),
            (0x0d, 0xffff, 0x1666),
            (0x00, 0xffff, 0x10a3),
            (0x06, 0xffff, 0xf050),
            (0x04, 0x0000, 0x0010),
            (0x1d, 0x4000, 0x0000),
        ];
        self.start_8168g();
        self.ephy_init(E);
    }
    fn start_8411_2(&self) {
        const E: &[(u32, u16, u16)] = &[
            (0x00, 0x0008, 0x0000),
            (0x0c, 0x37d0, 0x0820),
            (0x1e, 0x0000, 0x0001),
            (0x19, 0x8021, 0x0000),
            (0x1e, 0x0000, 0x2000),
            (0x0d, 0x0100, 0x0200),
            (0x00, 0x0000, 0x0080),
            (0x06, 0x0000, 0x0010),
            (0x04, 0x0000, 0x0010),
            (0x1d, 0x0000, 0x4000),
        ];
        self.start_8168g();
        self.ephy_init(E);
        // Realtek-provided magic that keeps the RX unit from getting confused after the PHY
        // was powered down (same sequence as Linux).
        for r in [0xfc28, 0xfc2a, 0xfc2c, 0xfc2e, 0xfc30, 0xfc32, 0xfc34, 0xfc36] {
            self.mac_ocp_write(r, 0x0000);
        }
        pause_us(3000);
        self.mac_ocp_write(0xfc26, 0x0000);
        for (i, &w) in FIX_8411B.iter().enumerate() {
            self.mac_ocp_write(0xf800 + 2 * i as u32, w);
        }
        self.mac_ocp_write(0xfc26, 0x8000);
        self.mac_ocp_write(0xfc2a, 0x0743);
        self.mac_ocp_write(0xfc2c, 0x0801);
        self.mac_ocp_write(0xfc2e, 0x0be9);
        self.mac_ocp_write(0xfc30, 0x02fd);
        self.mac_ocp_write(0xfc32, 0x0c25);
        self.mac_ocp_write(0xfc34, 0x00a9);
        self.mac_ocp_write(0xfc36, 0x012d);
    }
    fn start_8168h_1(&self) {
        const E: &[(u32, u16, u16)] = &[(0x1e, 0x0800, 0x0001), (0x1d, 0x0000, 0x0800), (0x05, 0xffff, 0x2089), (0x06, 0xffff, 0x5881), (0x04, 0xffff, 0x854a), (0x01, 0xffff, 0x068b)];
        self.ephy_init(E);
        self.set_fifo_size(0x08, 0x10, 0x02, 0x06);
        self.set_pause_thresholds(0x38, 0x48);
        self.set_def_aspm_entry_latency();
        self.reset_packet_filter();
        self.eri_set(0xdc, 0x001c);
        self.eri_write(0x5f0, ERIAR_MASK_0011, 0x4f87);
        self.disable_rxdvgate();
        self.eri_write(0xc0, ERIAR_MASK_0011, 0x0000);
        self.eri_write(0xb8, ERIAR_MASK_0011, 0x0000);
        self.mod8(DLLPR, PFM_EN, 0);
        self.mod8(MISC_1, PFM_D3COLD_EN, 0);
        self.mod8(DLLPR, TX_10M_PS_EN, 0);
        self.eri_clear(0x1b0, 1 << 12);
        self.pcie_state_l2l3_disable();
        let rg_saw_cnt = (self.phy_read_paged(0x0c42, 0x13) & 0x3fff) as u32;
        if rg_saw_cnt > 0 {
            let sw_cnt_1ms_ini = (16_000_000 / rg_saw_cnt) & 0x0fff;
            self.mac_ocp_modify(0xd412, 0x0fff, sw_cnt_1ms_ini as u16);
        }
        self.mac_ocp_modify(0xe056, 0x00f0, 0x0000);
        self.mac_ocp_modify(0xe052, 0x6000, 0x8008);
        self.mac_ocp_modify(0xe0d6, 0x01ff, 0x017f);
        self.mac_ocp_modify(0xd420, 0x0fff, 0x047f);
        self.mac_ocp_write(0xe63e, 0x0001);
        self.mac_ocp_write(0xe63e, 0x0000);
        self.mac_ocp_write(0xc094, 0x0000);
        self.mac_ocp_write(0xc09e, 0x0000);
    }
    fn start_8102e_1(&self) {
        const E: &[(u32, u16, u16)] = &[(0x01, 0, 0x6e65), (0x02, 0, 0x091f), (0x03, 0, 0xc2f9), (0x06, 0, 0xafb5), (0x07, 0, 0x0e00), (0x19, 0, 0xec80), (0x01, 0, 0x2e65), (0x01, 0, 0x6e65)];
        self.set_def_aspm_entry_latency();
        self.r.w8(DBG_REG, FIX_NAK_1);
        // LEDS1 | LEDS0 | Speed_down | MEMMAP | IOMAP | VPD | PMEnable
        self.r.w8(CONFIG1, 0x80 | 0x40 | SPEED_DOWN | 0x08 | 0x04 | 0x02 | 0x01);
        self.mod8(CONFIG3, BEACON_EN, 0);
        let cfg1 = self.r.r8(CONFIG1);
        if cfg1 & 0x40 != 0 && cfg1 & 0x80 != 0 {
            self.r.w8(CONFIG1, cfg1 & !0x40);
        }
        self.ephy_init(E);
    }
    fn start_8102e_2(&self) {
        self.set_def_aspm_entry_latency();
        self.r.w8(CONFIG1, 0x08 | 0x04 | 0x02 | 0x01); // MEMMAP | IOMAP | VPD | PMEnable
        self.mod8(CONFIG3, BEACON_EN, 0);
    }
    fn start_8102e_3(&self) {
        self.start_8102e_2();
        self.ephy_write(0x03, 0xc2f9);
    }
    fn start_8401(&self) {
        const E: &[(u32, u16, u16)] = &[(0x01, 0xffff, 0x6fe5), (0x03, 0xffff, 0x0599), (0x06, 0xffff, 0xaf25), (0x07, 0xffff, 0x8e68)];
        self.ephy_init(E);
        self.mod8(CONFIG3, BEACON_EN, 0);
    }
    fn start_8105e_1(&self) {
        const E: &[(u32, u16, u16)] = &[(0x07, 0, 0x4000), (0x19, 0, 0x0200), (0x19, 0, 0x0020), (0x1e, 0, 0x2000), (0x03, 0, 0x0001), (0x19, 0, 0x0100), (0x19, 0, 0x0004), (0x0a, 0, 0x0020)];
        // Force the LAN out of ASPM if RX/TX are not idle; disable the early tally counter.
        self.r.w32(MISC, self.r.r32(MISC) | 0x002800);
        self.r.w32(MISC, self.r.r32(MISC) & !0x010000);
        self.mod8(MCU, 0, EN_NDP | EN_OOB_RESET);
        self.mod8(DLLPR, 0, PFM_EN);
        self.ephy_init(E);
        self.pcie_state_l2l3_disable();
    }
    fn start_8105e_2(&self) {
        self.start_8105e_1();
        let v = self.ephy_read(0x1e) | 0x8000;
        self.ephy_write(0x1e, v);
    }
    fn start_8402(&self) {
        const E: &[(u32, u16, u16)] = &[(0x19, 0xffff, 0xff64), (0x1e, 0, 0x4000)];
        self.set_def_aspm_entry_latency();
        self.r.w32(MISC, self.r.r32(MISC) | 0x002800);
        self.mod8(MCU, NOW_IS_OOB, 0);
        self.ephy_init(E);
        self.set_fifo_size(0x00, 0x00, 0x02, 0x06);
        self.reset_packet_filter();
        self.eri_write(0xc0, ERIAR_MASK_0011, 0x0000);
        self.eri_write(0xb8, ERIAR_MASK_0011, 0x0000);
        self.eri_w0w1(0x0d4, 0x0e00, 0xff00);
        self.eri_write(0x1b0, ERIAR_MASK_0011, 0x0000); // EEE off
        self.pcie_state_l2l3_disable();
    }
    fn start_8106(&self) {
        self.r.w32(MISC, self.r.r32(MISC) | 0x002800);
        self.r.w32(MISC, (self.r.r32(MISC) | DISABLE_LAN_EN) & !EARLY_TALLY_EN);
        self.mod8(MCU, 0, EN_NDP | EN_OOB_RESET);
        self.mod8(DLLPR, PFM_EN, 0);
        // L0 7 us, L1 32 us: needed for reliable link-up detection.
        self.set_aspm_entry_latency(0x2f);
        self.eri_write(0x1d0, ERIAR_MASK_0011, 0x0000);
        self.eri_write(0x1b0, ERIAR_MASK_0011, 0x0000); // EEE off
        self.pcie_state_l2l3_disable();
    }

    /// Linux `rtl_hw_config` for the versions handled here.
    fn hw_config(&self) {
        match self.ver {
            7 => self.start_8102e_1(),
            8 => self.start_8102e_3(),
            9 => self.start_8102e_2(),
            14 => self.start_8401(),
            17 => self.start_8168b(),
            18 => self.start_8168cp_1(),
            19 => self.start_8168c_1(),
            20 | 21 => self.start_8168c_2(),
            22 => self.start_8168c_4(),
            23 => self.start_8168cp_2(),
            24 => self.start_8168cp_3(),
            25 | 26 => self.start_8168d(),
            29 => self.start_8105e_1(),
            30 => self.start_8105e_2(),
            32 | 33 => self.start_8168e_1(),
            34 => self.start_8168e_2(),
            35 | 36 => self.start_8168f_1(),
            37 => self.start_8402(),
            38 => self.start_8411(),
            39 => self.start_8106(),
            40 => self.start_8168g_1(),
            42 | 43 => self.start_8168g_2(),
            44 => self.start_8411_2(),
            46 | 48 => self.start_8168h_1(),
            _ => {} // 10: nothing to do
        }
    }

    /// Jumbo frames off (Linux `rtl_jumbo_config` with a 1500 byte MTU), plus the
    /// Linux-faithful side effects some generations get from it.
    fn jumbo_off(&self) {
        self.unlock();
        match self.ver {
            17 => self.mod_cond8(CONFIG4, 1, false),
            18..=26 => {
                self.mod_cond8(CONFIG3, JUMBO_EN0, false);
                self.mod_cond8(CONFIG4, JUMBO_EN1, false);
            }
            31..=33 => {
                self.r.w8(MAX_TX_PACKET_SIZE, 0x3f);
                self.mod_cond8(CONFIG3, JUMBO_EN0, false);
                self.mod_cond8(CONFIG4, 1, false);
            }
            _ => {}
        }
        self.lock();
    }

    /// Linux `rtl_hw_start` (everything between the reset and the first frame).  `tx`/`rx` are the
    /// bus addresses of the descriptor rings.
    pub fn hw_start(&self, tx: u64, rx: u64) {
        self.unlock();
        // ASPM and clock request off before the EPHY is touched.
        self.aspm_clkreq_off();
        // No VLAN stripping, no receive checksum offload.
        let cp = self.cp_cmd.get() & !(CP_RX_VLAN | CP_RX_CHKSUM);
        self.cp_cmd.set(cp);
        self.r.w16(CPLUS_CMD, cp);
        if matches!(self.ver, 46 | 48) {
            self.mac_ocp_write(0xe048, 1500 + 14 + 0x20); // EEE TX idle timer
        }
        // rtl_hw_start_8168
        self.r.w8(MAX_TX_PACKET_SIZE, if self.is_evl_up() { MAX_TX_EARLY } else { MAX_TX_PACKET });
        self.hw_config();
        self.r.w16(INTR_MITIGATE, 0); // no interrupt coalescing
        self.enable_exit_l1();
        // (rtl_hw_aspm_clkreq_enable(true) deliberately not called.)
        self.r.w16(RX_MAX_SIZE, (BUF - 1) as u16);
        self.r.w32(TX_DESC_HI, (tx >> 32) as u32);
        self.r.w32(TX_DESC_LO, tx as u32);
        self.r.w32(RX_DESC_HI, (rx >> 32) as u32);
        self.r.w32(RX_DESC_LO, rx as u32);
        self.lock();
        self.jumbo_off();
        self.commit();
        self.r.w8(CHIP_CMD, CMD_TX_ENB | CMD_RX_ENB);
        self.init_rxcfg();
        // rtl_set_tx_config_registers
        let mut txc = TX_DMA_BURST | TX_IFG;
        if self.is_evl_up() {
            txc |= TXCFG_AUTO_FIFO;
        }
        self.r.w32(TX_CONFIG, txc);
        // rtl_set_rx_config_features: bad frames are not wanted.
        self.r.w32(RX_CONFIG, self.r.r32(RX_CONFIG) & !RX_ACCEPT_ERR_MASK);
        // rtl_set_rx_mode: own address, broadcast, every multicast (hash filter open).
        self.r.w32(MAR0 + 4, 0xffff_ffff);
        self.r.w32(MAR0, 0xffff_ffff);
        let rc = self.r.r32(RX_CONFIG);
        self.r.w32(RX_CONFIG, (rc & !RX_ACCEPT_OK_MASK) | ACCEPT_BROADCAST | ACCEPT_MY_PHYS | ACCEPT_MULTICAST);
    }

    pub fn load_cp_cmd(&self) {
        self.cp_cmd.set(self.r.r16(CPLUS_CMD) & CPCMD_MASK);
    }

    // -- PHY bring-up and link

    /// Power up, configure (tables + firmware), soft-reset, (re)start auto-negotiation.
    pub fn phy_init(&self) {
        // phy_resume: leave power-down; "internal PHYs from RTL8168h up may not be instantly ready".
        self.phy_clear_bits(BMCR, BMCR_PDOWN);
        pause_us(20_000);
        self.phy_hw_config();
        // genphy_soft_reset
        self.phy_modify(BMCR, BMCR_ISOLATE, BMCR_RESET | BMCR_ANRESTART);
        let mut d = Deadline::after_ms(600);
        while !self.phy_dead.get() && self.phy_read(BMCR).is_some_and(|v| v & BMCR_RESET != 0) {
            if d.expired() {
                self.timeout("PHY soft reset");
                break;
            }
        }
        self.aneg_start();
    }

    /// Advertise everything the chip does and restart auto-negotiation (Linux `phy_start_aneg`).
    pub fn aneg_start(&self) {
        // 10/100 half/full, pause + asymmetric pause; 1000 half/full where there is a gigabit PHY.
        self.phy_write(0x1f, 0);
        self.phy_write(ADVERTISE, 0x0de1);
        if self.gmii {
            self.phy_write(CTRL1000, 0x0300);
        }
        self.phy_modify(BMCR, BMCR_PDOWN | BMCR_ISOLATE, BMCR_ANENABLE | BMCR_ANRESTART);
    }

    pub fn phy_status(&self) -> u8 {
        self.r.r8(PHY_STATUS)
    }
}

pub fn mac_valid(m: &[u8; 6]) -> bool {
    *m != [0; 6] && *m != [0xff; 6] && m[0] & 1 == 0
}

/// "1000 Mb/s full duplex" etc. from the PHYstatus register.
pub fn link_text(ps: u8) -> String {
    if ps & PS_LINK == 0 {
        return String::from("down");
    }
    let speed = if ps & PS_1000F != 0 {
        "1000"
    } else if ps & PS_100 != 0 {
        "100"
    } else if ps & PS_10 != 0 {
        "10"
    } else {
        "?"
    };
    alloc::format!(
        "up {} Mb/s {} duplex{}{}",
        speed,
        if ps & PS_FULL != 0 { "full" } else { "half" },
        if ps & PS_TXFLOW != 0 { ", tx pause" } else { "" },
        if ps & PS_RXFLOW != 0 { ", rx pause" } else { "" }
    )
}

/// MAC-MCU patch words of Linux `rtl8411b_fix_phy_down` (0xf800 upward).
const FIX_8411B: [u16; 111] = [
    0xe008, 0xe00a, 0xe00c, 0xe00e, 0xe027, 0xe04f, 0xe05e, 0xe065, 0xc602, 0xbe00, 0x0000, 0xc502, 0xbd00, 0x074c, 0xc302, 0xbb00, 0x080a, 0x6420, 0x48c2, 0x8c20, 0xc516, 0x64a4, 0x49c0, 0xf009, 0x74a2, 0x8ca5,
    0x74a0, 0xc50e, 0x9ca2, 0x1c11, 0x9ca0, 0xe006, 0x74f8, 0x48c4, 0x8cf8, 0xc404, 0xbc00, 0xc403, 0xbc00, 0x0bf2, 0x0c0a, 0xe434, 0xd3c0, 0x49d9, 0xf01f, 0xc526, 0x64a5, 0x1400, 0xf007, 0x0c01, 0x8ca5, 0x1c15,
    0xc51b, 0x9ca0, 0xe013, 0xc519, 0x74a0, 0x48c4, 0x8ca0, 0xc516, 0x74a4, 0x48c8, 0x48ca, 0x9ca4, 0xc512, 0x1b00, 0x9ba0, 0x1b1c, 0x483f, 0x9ba2, 0x1b04, 0xc508, 0x9ba0, 0xc505, 0xbd00, 0xc502, 0xbd00, 0x0300,
    0x051e, 0xe434, 0xe018, 0xe092, 0xde20, 0xd3c0, 0xc50f, 0x76a4, 0x49e3, 0xf007, 0x49c0, 0xf103, 0xc607, 0xbe00, 0xc606, 0xbe00, 0xc602, 0xbe00, 0x0c4c, 0x0c28, 0x0c2c, 0xdc00, 0xc707, 0x1d00, 0x8de2, 0x48c1,
    0xc502, 0xbd00, 0x00aa, 0xe0c0, 0xc502, 0xbd00, 0x0132,
];

// ---- the NIC: rings, transmit, receive, recovery --------------------------------------------

/// Counters for the diagnostics block / sysfs (beyond `NicStats`).
#[derive(Clone, Copy, Default, Debug)]
pub struct Extra {
    pub rx_res: u64,
    pub rx_fragmented: u64,
    pub rx_bad_len: u64,
    pub rx_fifo_over: u64,
    pub rx_overflow: u64,
    pub tx_err: u64,
    pub rx_err: u64,
    pub sys_err: u64,
    pub recoveries: u32,
    pub link_changes: u32,
}

pub struct R8168<R: Rtl, C: Cfg> {
    pub hw: Hw<R, C>,
    ring: Dma,
    rxbuf: Dma,
    txbuf: Dma,
    rx_next: usize,
    tx_next: usize,
    tx_clean: usize,
    pub stats: NicStats,
    pub extra: Extra,
    pub mac: [u8; 6],
    pub mac_source: &'static str,
    quiet: bool,
    /// The chip stopped answering for good: no more I/O, DMA memory is leaked on drop.
    pub dead: bool,
    /// The DMA memory may still be touched by the chip.
    unsafe_dma: bool,
    stall_since: Option<u64>,
    pub stall_ms: u64,
    pub last_service: u64,
    link: bool,
    ever_linked: bool,
}

impl<R: Rtl, C: Cfg> R8168<R, C> {
    /// Identify, reset and start the chip.  Everything that can fail logs why.
    pub fn start(r: R, cfg: C, gmii: bool) -> Result<R8168<R, C>, Errno> {
        let txcfg = r.r32(TX_CONFIG);
        if txcfg == !0 {
            println!("r8168: TxConfig reads all ones: no device behind the BAR");
            return Err(ENODEV);
        }
        let xid = (txcfg >> 20) & 0xfcf;
        let Some(chip) = identify(xid, gmii) else {
            println!("r8168: unknown chip XID={:#x} (TxConfig={:#010x}), refused", xid, txcfg);
            return Err(ENODEV);
        };
        if let Some(why) = refusal(chip.ver) {
            println!("r8168: {} (MAC_VER_{:02}) XID={:#x} refused: {}", chip.name, chip.ver, xid, why);
            return Err(ENODEV);
        }
        let hw = Hw::new(r, cfg, chip, xid, gmii);
        let aspm = hw.cfg.disable_aspm();
        hw.load_cp_cmd();
        hw.init_rxcfg();
        hw.irq_mask_and_ack();
        hw.hw_initialize();
        if !hw.cleanup() {
            println!("r8168: chip does not leave reset, XID={:#x}", xid);
            return Err(EIO);
        }
        let (mut mac, mut source) = hw.read_mac();
        if !mac_valid(&mac) {
            // Linux does the same: a random locally administered address beats no network.
            let mut b = [0u8; 6];
            crate::rng::fill(&mut b);
            b[0] = (b[0] & 0xfe) | 0x02;
            println!("r8168: MAC address {:02x?} from {} is not valid, using random {:02x?}, XID={:#x}", mac, source, b, xid);
            mac = b;
            source = "random";
        }
        hw.set_mac(&mac);
        let ring = Dma::alloc(1)?;
        let rxbuf = Dma::alloc(RING * BUF / 4096)?;
        let txbuf = Dma::alloc(RING * BUF / 4096)?;
        if hw.ver < 18 {
            // Chips before the 8168c have 32-bit DMA only.
            let top = [&ring, &rxbuf, &txbuf].iter().map(|d| d.phys() + d.len() as u64).max().unwrap_or(0);
            if top > 1 << 32 {
                println!("r8168: {} needs DMA memory below 4 GiB, got {:#x}, refused, XID={:#x}", hw.name, top, xid);
                return Err(ENOMEM);
            }
        }
        let mut nic = R8168 {
            hw,
            ring,
            rxbuf,
            txbuf,
            rx_next: 0,
            tx_next: 0,
            tx_clean: 0,
            stats: NicStats::default(),
            extra: Extra::default(),
            mac,
            mac_source: source,
            quiet: false,
            dead: false,
            unsafe_dma: false,
            stall_since: None,
            stall_ms: TX_STALL_MS,
            last_service: cpu::rdtsc(),
            link: false,
            ever_linked: false,
        };
        // rtl8169_up: PHY first (the 8168h start-up reads it), then the MAC.
        nic.hw.phy_init();
        if !nic.bring_up() {
            println!("r8168: chip does not leave reset, XID={:#x}", xid);
            nic.dead = true;
            nic.unsafe_dma = true;
            return Err(EIO);
        }
        nic.diag_block(aspm);
        Ok(nic)
    }

    /// `rtl_reset_work`: reset, give every receive descriptor to the chip, start.
    fn bring_up(&mut self) -> bool {
        if !self.hw.cleanup() {
            return false;
        }
        for i in 0..RING {
            self.tx_clear(i);
            self.rx_arm(i);
        }
        self.rx_next = 0;
        self.tx_next = 0;
        self.tx_clean = 0;
        self.stall_since = None;
        let (tx, rx) = (self.ring.phys() + TX_RING_AT as u64, self.ring.phys() + RX_RING_AT as u64);
        self.hw.set_mac(&self.mac);
        self.hw.hw_start(tx, rx);
        true
    }

    fn tx_clear(&self, i: usize) {
        let at = TX_RING_AT + i * DESC;
        self.ring.write32(at, if i == RING - 1 { RING_END } else { 0 });
        self.ring.write32(at + 4, 0);
        self.ring.write64(at + 8, 0);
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

    /// Print the block the user pastes into a bug report.
    fn diag_block(&self, aspm: Option<(u16, u16)>) {
        let h = &self.hw;
        let ps = h.phy_status();
        let phyid = (h.phy_read_paged(0, 2) as u32) << 16 | h.phy_read_paged(0, 3) as u32;
        let (bmcr, bmsr) = (h.phy_read(BMCR).unwrap_or(0xffff), {
            h.phy_read(BMSR); // latched-low bits: read twice
            h.phy_read(BMSR).unwrap_or(0xffff)
        });
        println!("r8168: ---- diagnostics (UNTESTED ON REAL HARDWARE) ----");
        println!(
            "r8168: chip {} MAC_VER_{:02} XID={:#x} TxConfig={:#010x} gigabit_phy={}",
            h.name,
            h.ver,
            h.xid,
            h.r.r32(TX_CONFIG),
            h.gmii
        );
        let m = self.mac;
        println!("r8168: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (from {})", m[0], m[1], m[2], m[3], m[4], m[5], self.mac_source);
        println!("r8168: PHY id={:#010x} BMCR={:#06x} BMSR={:#06x} dead={}", phyid, bmcr, bmsr, h.phy_dead.get());
        println!("r8168: link {} (PHYstatus={:#04x})", link_text(ps), ps);
        match aspm {
            Some((b, a)) => println!("r8168: PCIe LNKCTL {:#06x} -> {:#06x} (ASPM off)", b, a),
            None => println!("r8168: no PCIe capability found, ASPM untouched"),
        }
        println!(
            "r8168: Config1={:#04x} Config2={:#04x} Config3={:#04x} Config4={:#04x} Config5={:#04x} CPlusCmd={:#06x} RxConfig={:#010x}",
            h.r.r8(CONFIG1),
            h.r.r8(CONFIG2),
            h.r.r8(CONFIG3),
            h.r.r8(CONFIG4),
            h.r.r8(CONFIG5),
            h.r.r16(CPLUS_CMD),
            h.r.r32(RX_CONFIG)
        );
        println!("r8168: firmware {:?} wanted={:?}, MDIO/indirect time-outs so far: {}", h.fw_state.borrow(), h.fw_name(), h.timeouts.get());
        println!("r8168: rings: {} RX + {} TX descriptors, {} byte buffers", RING, RING, BUF);
        println!("r8168: ---- end of diagnostics ----");
    }

    pub fn info(&self) -> String {
        let h = &self.hw;
        let ps = h.phy_status();
        let e = &self.extra;
        alloc::format!(
            "driver: r8168 (untested hardware path)\nchip: {} MAC_VER_{:02} XID={:#x}\nmac: {:02x?} (from {})\nlink: {}\nfirmware: {:?}\nstate: dead={} phy_dead={} timeouts={} recoveries={} link_changes={}\nrx: frames={} bytes={} dropped={} res={} fragmented={} bad_len={} fifo_over={} overflow={} rx_err={}\ntx: frames={} bytes={} dropped={} tx_err={} sys_err={}\n",
            h.name,
            h.ver,
            h.xid,
            self.mac,
            self.mac_source,
            link_text(ps),
            h.fw_state.borrow(),
            self.dead,
            h.phy_dead.get(),
            h.timeouts.get(),
            e.recoveries,
            e.link_changes,
            self.stats.rx_frames,
            self.stats.rx_bytes,
            self.stats.rx_dropped,
            e.rx_res,
            e.rx_fragmented,
            e.rx_bad_len,
            e.rx_fifo_over,
            e.rx_overflow,
            e.rx_err,
            self.stats.tx_frames,
            self.stats.tx_bytes,
            self.stats.tx_dropped,
            e.tx_err,
            e.sys_err
        )
    }

    pub fn link_up(&self) -> bool {
        !self.dead && self.hw.phy_status() & PS_LINK != 0 && self.hw.phy_status() != 0xff
    }

    /// Chip reset after a stuck transmitter, a bus error or similar; gives up after too many.
    pub fn recover(&mut self, why: &str) {
        if self.dead {
            return;
        }
        self.extra.recoveries += 1;
        println!("r8168: {}: resetting the chip (#{}), XID={:#x}", why, self.extra.recoveries, self.hw.xid);
        if self.extra.recoveries > MAX_RECOVERIES {
            println!("r8168: too many resets, interface disabled, XID={:#x}", self.hw.xid);
            self.dead = true;
            self.quiesce();
            return;
        }
        if !self.bring_up() {
            println!("r8168: chip did not come back from reset, interface disabled, XID={:#x}", self.hw.xid);
            self.dead = true;
            self.unsafe_dma = true;
            return;
        }
        self.hw.aneg_start();
        self.link = false;
    }

    /// Slow-path housekeeping, a few times a second: link changes, error status bits.
    fn service(&mut self) {
        let now = cpu::rdtsc();
        if now.wrapping_sub(self.last_service) < tsc_hz() / 4 {
            return;
        }
        self.last_service = now;
        self.reclaim();
        self.check_tx_stall(now);
        if self.dead {
            return;
        }
        let ps = self.hw.phy_status();
        if ps == 0xff && self.hw.r.r8(CHIP_CMD) == 0xff {
            println!("r8168: device stopped answering (reads all ones), interface disabled, XID={:#x}", self.hw.xid);
            self.dead = true;
            self.unsafe_dma = true;
            return;
        }
        let up = ps & PS_LINK != 0;
        if up != self.link {
            self.link = up;
            self.extra.link_changes += 1;
            println!("r8168: link {} (PHYstatus={:#04x}), XID={:#x}", link_text(ps), ps, self.hw.xid);
            if up && !self.ever_linked {
                self.ever_linked = true;
                println!("r8168: first link since start-up: speed/duplex above are what the PHY negotiated, XID={:#x}", self.hw.xid);
            }
        }
        let st = self.hw.r.r16(INTR_STATUS);
        if st != 0 {
            self.hw.r.w16(INTR_STATUS, st);
            if st == 0xffff {
                return; // reads of a vanished device
            }
            if st & RX_FIFO_OVER != 0 {
                self.extra.rx_fifo_over += 1;
            }
            if st & RX_OVERFLOW != 0 {
                self.extra.rx_overflow += 1;
            }
            if st & TX_ERR != 0 {
                self.extra.tx_err += 1;
            }
            if st & RX_ERR != 0 {
                self.extra.rx_err += 1;
            }
            if st & SYS_ERR != 0 {
                self.extra.sys_err += 1;
                self.recover("PCI system error reported by the chip");
            }
        }
    }

    fn reclaim(&mut self) {
        while self.tx_clean != self.tx_next {
            if self.ring.read32(TX_RING_AT + self.tx_clean * DESC) & DESC_OWN != 0 {
                break;
            }
            fence(Ordering::Acquire);
            self.tx_clean = (self.tx_clean + 1) % RING;
            self.stall_since = None;
        }
    }

    /// Descriptors have been waiting for the chip for longer than `stall_ms`: reset it.  Called
    /// from the slow path and when the ring is full, so a stall is found even when traffic is light.
    fn check_tx_stall(&mut self, now: u64) {
        if self.tx_clean == self.tx_next {
            self.stall_since = None;
            return;
        }
        match self.stall_since {
            None => self.stall_since = Some(now),
            Some(t) if now.wrapping_sub(t) > tsc_hz() / 1000 * self.stall_ms => {
                self.recover("transmit ring stuck");
            }
            _ => {}
        }
    }

    pub fn transmit(&mut self, frame: &[u8]) -> bool {
        if self.dead || frame.len() < 14 || frame.len() > MAX_FRAME {
            return false;
        }
        self.reclaim();
        let next = (self.tx_next + 1) % RING;
        if next == self.tx_clean {
            self.stats.tx_dropped += 1;
            // Full ring: is the chip still taking descriptors?  Linux gets a TX timeout from the
            // stack; here the oldest descriptor's age decides.
            let now = cpu::rdtsc();
            self.check_tx_stall(now);
            self.hw.r.w8(TX_POLL, NPQ); // "TxPoll requests get lost": kick again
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
        self.hw.r.w8(TX_POLL, NPQ);
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += frame.len() as u64;
        true
    }

    pub fn receive(&mut self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.dead {
            return false;
        }
        self.service();
        if self.dead {
            return false;
        }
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
            let frag_ok = status & (FIRST_FRAG | LAST_FRAG) == FIRST_FRAG | LAST_FRAG;
            let good = frag_ok && status & RX_RES == 0 && raw <= BUF && (14..=MAX_FRAME).contains(&len);
            if good {
                out.resize(len, 0);
                self.rxbuf.read(i * BUF, out);
                self.stats.rx_frames += 1;
                self.stats.rx_bytes += len as u64;
            } else {
                self.stats.rx_dropped += 1;
                if status & RX_RES != 0 {
                    self.extra.rx_res += 1;
                } else if !frag_ok {
                    self.extra.rx_fragmented += 1;
                } else {
                    self.extra.rx_bad_len += 1;
                }
            }
            self.rx_arm(i);
            self.rx_next = (i + 1) % RING;
            if good {
                return true;
            }
        }
        false
    }

    /// Stop the chip; if it does not reset, its DMA memory must never be freed.
    fn quiesce(&mut self) {
        if !self.hw.cleanup() {
            self.unsafe_dma = true;
        }
    }

    pub fn stop(&mut self) {
        if self.quiet {
            return;
        }
        self.quiet = true;
        // Even a chip that was given up on may have come back: one more try before leaking.
        if self.hw.cleanup() {
            self.unsafe_dma = false;
        } else {
            self.unsafe_dma = true;
        }
        if self.unsafe_dma {
            println!("r8168: chip not quiet at shutdown, its DMA memory is leaked on purpose, XID={:#x}", self.hw.xid);
            core::mem::replace(&mut self.ring, Dma::empty()).leak();
            core::mem::replace(&mut self.rxbuf, Dma::empty()).leak();
            core::mem::replace(&mut self.txbuf, Dma::empty()).leak();
        }
    }
}

impl<R: Rtl, C: Cfg> Drop for R8168<R, C> {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Nic8168 {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<R8168<Mmio, PciCfg>>,
}

impl Nic for Nic8168 {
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
    fn info(&self) -> Option<String> {
        Some(self.inner.lock().info())
    }
    fn late_init(&self) {
        let nic = self.inner.lock();
        if nic.dead || nic.hw.fw_name().is_none() || matches!(*nic.hw.fw_state.borrow(), FwState::Applied(_) | FwState::Bad) {
            return;
        }
        // The root file system exists now: try the firmware again and redo the PHY set-up.
        nic.hw.late.set(true);
        nic.hw.phy_init();
        println!("r8168: {}: PHY set-up repeated with the firmware that is now available", self.name);
    }
}

fn id_match(dev: &pci::Device) -> Option<bool> {
    IDS.iter().find_map(|&(v, d, sub, nogbit)| {
        if dev.vendor != v || dev.device != d {
            return None;
        }
        if let Some((sv, sd)) = sub {
            let (a, b) = (dev.read16(0x2c), dev.read16(0x2e));
            if (a, b) != (sv, sd) {
                return None;
            }
        }
        Some(nogbit)
    })
}

pub fn init() {
    for dev in pci::devices() {
        let Some(nogbit) = id_match(&dev) else { continue };
        let name = net::next_name();
        let tag = alloc::format!(
            "PCI {:04x}:{:04x} sub {:04x}:{:04x} rev {:02x} at {:02x}:{:02x}.{}",
            dev.vendor,
            dev.device,
            dev.read16(0x2c),
            dev.read16(0x2e),
            dev.revision,
            dev.bus,
            dev.dev,
            dev.func
        );
        println!("r8168: {} {} (untested hardware path)", name, tag);
        // The register block is the first memory BAR (BAR 2 on PCIe parts, BAR 1 on the PCI 8169).
        let bar = (0..6).find_map(|i| match dev.bar(i) {
            Some(Bar::Memory { addr, size, .. }) => Some((addr, size)),
            _ => None,
        });
        let Some((addr, size)) = bar else {
            println!("r8168: {} no memory BAR, skipped", name);
            continue;
        };
        if size < 0x100 {
            println!("r8168: {} register BAR too small ({:#x}), skipped", name, size);
            continue;
        }
        dev.enable(true, false, true);
        // Safety: the first 0x100 bytes are inside the memory BAR found above.
        let regs = match unsafe { Mmio::map_bar(addr, 0x100) } {
            Ok(m) => m,
            Err(e) => {
                println!("r8168: {} cannot map the registers (errno {})", name, e.0);
                continue;
            }
        };
        match R8168::start(regs, PciCfg(dev), !nogbit) {
            Ok(nic) => {
                let m = nic.mac;
                println!(
                    "{}: r8168 {} MAC_VER_{:02}, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (untested hardware path)",
                    name, nic.hw.name, nic.hw.ver, m[0], m[1], m[2], m[3], m[4], m[5]
                );
                net::register(Arc::new(Nic8168 { name, mac: m, inner: Spinlock::new(nic) }));
            }
            Err(e) => println!("r8168: {} {}: cannot start the controller (errno {}), the system boots without it", name, tag, e.0),
        }
    }
}
