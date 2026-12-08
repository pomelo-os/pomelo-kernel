// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Software model of an RTL8168 for `gbe.selftest` (see `gbe_selftest.rs`).
//!
//! The model implements the register semantics the driver relies on, as Linux's r8169 driver
//! and the register names in its source document them: the self-clearing reset bit, the
//! flag-polled indirect interfaces (PHYAR, EPHYAR, ERIAR, CSIAR, GPHY_OCP, EFUSEAR) that complete
//! only after a few polls, the Cfg9346 write lock on the configuration registers, TxPoll,
//! descriptor ownership with DMA to and from guest memory, and the interrupt status register.
//! Error injection: stuck reset bit, dead MDIO, stuck transmitter, link flaps, bus-error status,
//! a device that vanishes (reads all ones), hostile descriptors.
//!
//! It proves that the driver's USE of the registers is self-consistent and defensive.  It
//! cannot prove that a real chip accepts the sequences.

use super::gbe_selftest::{Report, pattern};
use super::net::MAX_FRAME;
use super::r8168::*;
use super::r8169::Rtl;
use crate::mm::paging::phys_to_virt;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

/// A flag-polled indirect access that completes after `left` more reads of its register.
struct Ind {
    left: u32,
    pending: u32,
    done: u32,
}

#[derive(Default)]
struct St {
    regs: BTreeMap<u32, u32>,
    ind: BTreeMap<u32, Ind>,
    eri: BTreeMap<u32, u32>,
    csi: BTreeMap<u32, u32>,
    ephy: BTreeMap<u32, u16>,
    mac_ocp: BTreeMap<u32, u16>,
    /// MDIO registers by (page, register) for the pre-8168g PHYs.
    mdio: BTreeMap<(u32, u32), u16>,
    /// PHY registers by OCP address (8168g and later).
    phy_ocp: BTreeMap<u32, u16>,
    page: u16,
    sent: Vec<Vec<u8>>,
    tx_head: usize,
    rx_head: usize,
    resets: u32,
    isr: u16,
    // behaviour switches
    link: bool,
    hold: bool, // transmitter stuck until the next chip reset
    reset_stuck: bool,
    phy_dead: bool,
    vanished: bool,
    // violations the driver must never commit
    locked_writes: u32,
    wrong_mdio_path: u32,
    bad_descriptors: u32,
}

#[derive(Clone)]
struct Model {
    st: Rc<RefCell<St>>,
    xid: u32,
    ver: u8,
    mac: [u8; 6],
}

struct CfgStub {
    aspm_cleared: Rc<RefCell<u32>>,
}

impl Cfg for CfgStub {
    fn func(&self) -> u32 {
        0
    }
    fn disable_aspm(&self) -> Option<(u16, u16)> {
        *self.aspm_cleared.borrow_mut() += 1;
        Some((0x0003, 0x0000))
    }
    fn clock_request(&self, _enable: bool) {}
}

const MCU_IDLE: u32 = 0x32; // TX_EMPTY | RX_EMPTY | LINK_LIST_RDY

impl Model {
    fn new(xid: u32, ver: u8) -> Model {
        let m = Model { st: Rc::new(RefCell::new(St::default())), xid, ver, mac: [0x00, 0xe0, 0x4c, 0x68, ver, 0x01] };
        {
            let mut st = m.st.borrow_mut();
            st.link = true;
                        // Firmware/BIOS left the chip with ASPM and CLKREQ enabled: the driver must switch them off.
            st.regs.insert(0x50, 0x8000_0000); // Cfg9346 locked; Config2 (byte 0x53) has CLKREQ (bit 7)
            st.regs.insert(0x54, 0x0001_0000); // Config5 (byte 0x56) ASPM enable (bit 0)
            let evl_up = ver >= 34 && ver != 39 && ver <= 52;
            let (lo, hi) = (u32::from_le_bytes([m.mac[0], m.mac[1], m.mac[2], m.mac[3]]), u16::from_le_bytes([m.mac[4], m.mac[5]]) as u32);
            if evl_up && ver != 34 {
                // The real MAC address is in the ERI; the ID registers hold a decoy.
                st.eri.insert(0xe0, lo);
                st.eri.insert(0xe4, hi);
                st.regs.insert(0x00, 0x1111_1111);
                st.regs.insert(0x04, 0x1111);
            } else {
                st.regs.insert(0x00, lo);
                st.regs.insert(0x04, hi);
            }
            st.mdio.insert((0, 0), 0x1140);
            st.phy_ocp.insert(0xa400, 0x1140);
        }
        m
    }

    fn base(st: &St, lo: u32, hi: u32) -> u64 {
        (st.regs.get(&hi).copied().unwrap_or(0) as u64) << 32 | st.regs.get(&lo).copied().unwrap_or(0) as u64
    }

    fn phy_get(&self, st: &St, ocp: Option<u32>, reg: u32) -> u16 {
        let link = st.link;
        // OCP addresses 0xa400 + 2n are the standard registers n.
        let std = match ocp {
            Some(a) if (0xa400..0xa440).contains(&a) => Some((a - 0xa400) / 2),
            Some(_) => None,
            None if st.page == 0 => Some(reg),
            None => None,
        };
        match std {
            Some(1) => 0x7809 | if link { 0x0024 } else { 0 },
            Some(2) => 0x001c,
            Some(3) => 0xc912,
            Some(0x1f) if ocp.is_none() => st.page,
            _ => match ocp {
                Some(a) => st.phy_ocp.get(&a).copied().unwrap_or(0),
                None => st.mdio.get(&(st.page as u32, reg)).copied().unwrap_or(0),
            },
        }
    }

    fn phy_put(&self, st: &mut St, ocp: Option<u32>, reg: u32, v: u16) {
        match ocp {
            Some(a) => {
                let v = if a == 0xa400 && v & 0x8000 != 0 { v & !0x8000 } else { v };
                st.phy_ocp.insert(a, v);
            }
            None if reg == 0x1f => st.page = v,
            None => {
                let v = if st.page == 0 && reg == 0 && v & 0x8000 != 0 { v & !0x8000 } else { v };
                st.mdio.insert((st.page as u32, reg), v);
            }
        }
    }

    /// Process transmit descriptors from the head while the driver owns... the chip owns them.
    fn run_tx(&self, st: &mut St) {
        let base = Self::base(st, TX_DESC_LO, TX_DESC_HI);
        if st.hold || base == 0 || st.regs.get(&0x34).copied().unwrap_or(0) >> 24 & CMD_TX_ENB as u32 == 0 {
            return;
        }
        loop {
            let p = phys_to_virt(base + st.tx_head as u64 * 16) as *mut u8;
            // Safety: the descriptor lies in the driver's ring allocation (a live `Dma`).
            let (opts1, opts2, addr) = unsafe { ((p as *const u32).read_volatile(), (p.add(4) as *const u32).read_volatile(), (p.add(8) as *const u64).read_volatile()) };
            if opts1 & (1 << 31) == 0 {
                break;
            }
            let len = (opts1 & 0x3fff) as usize;
            let want_end = if st.tx_head == RING - 1 { 1 << 30 } else { 0 };
            if opts1 & (3 << 28) != 3 << 28 || opts1 & (1 << 30) != want_end || opts2 != 0 || !(60..=MAX_FRAME).contains(&len) {
                st.bad_descriptors += 1;
            } else {
                let mut f = alloc::vec![0u8; len];
                // Safety: the buffer is inside the driver's transmit buffer allocation.
                unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(addr) as *const u8, f.as_mut_ptr(), len) };
                st.sent.push(f);
            }
            // Safety: as above; completion clears the ownership bit.
            unsafe { (p as *mut u32).write_volatile(opts1 & !(1 << 31)) };
            st.tx_head = (st.tx_head + 1) % RING;
        }
    }

    fn release(&self) {
        let mut st = self.st.borrow_mut();
        st.hold = false;
        self.run_tx(&mut st);
    }

    /// Deliver a frame (plus the 4 CRC bytes); `flags`/`wire_len` let the test lie.
    fn inject(&self, frame: &[u8], flags: u32, wire_len: usize) -> bool {
        let mut st = self.st.borrow_mut();
        let base = Self::base(&st, RX_DESC_LO, RX_DESC_HI);
        if base == 0 || st.regs.get(&0x34).copied().unwrap_or(0) >> 24 & CMD_RX_ENB as u32 == 0 {
            return false;
        }
        let p = phys_to_virt(base + st.rx_head as u64 * 16) as *mut u8;
        // Safety: descriptor and buffer belong to the driver's DMA allocations.
        unsafe {
            let opts1 = (p as *const u32).read_volatile();
            if opts1 & (1 << 31) == 0 {
                return false;
            }
            let addr = (p.add(8) as *const u64).read_volatile();
            core::ptr::copy_nonoverlapping(frame.as_ptr(), phys_to_virt(addr) as *mut u8, frame.len().min(BUF));
            (p as *mut u32).write_volatile((opts1 & (1 << 30)) | flags | wire_len as u32);
        }
        st.rx_head = (st.rx_head + 1) % RING;
        true
    }

    fn begin(st: &mut St, reg: u32, cmd: u32, done: u32, slow: bool) {
        st.ind.insert(reg, Ind { left: if slow { u32::MAX } else { 3 }, pending: cmd, done });
        st.regs.insert(reg, cmd);
    }

    fn word(&self, off: u32) -> u32 {
        let mut st = self.st.borrow_mut();
        if st.vanished {
            return !0;
        }
        let o = off & !3;
        if let Some(p) = st.ind.get_mut(&o) {
            if p.left > 0 {
                if p.left != u32::MAX {
                    p.left -= 1;
                }
                return p.pending;
            }
            let d = p.done;
            st.ind.remove(&o);
            st.regs.insert(o, d);
            return d;
        }
        let stored = st.regs.get(&o).copied().unwrap_or(0);
        match o {
            TX_CONFIG => self.xid << 20 | TXCFG_EMPTY | (stored & 0x000f_f0ff),
            0x3c => stored & 0xffff | (st.isr as u32) << 16,
            0x6c => {
                let ps = if st.link { 0x02 | 0x10 | 0x01 } else { 0 };
                (stored & !0xff) | ps
            }
            0xd0 => stored | MCU_IDLE << 24,
            _ => stored,
        }
    }

    fn store(&self, off: u32, word: u32, value: u32, width: u32) {
        let mut st = self.st.borrow_mut();
        if st.vanished {
            return;
        }
        let reg = off & !3;
        // Configuration registers (Config0..5, ID registers) are read-only while Cfg9346 is locked.
        let unlocked = st.regs.get(&0x50).copied().unwrap_or(0) as u8 & 0xc0 == 0xc0;
        if !unlocked && ((0x51..=0x57).contains(&off) || off < 8) {
            st.locked_writes += 1;
            return;
        }
        // The command register accepts nothing while the chip is still resetting.
        match reg {
            0x34 => {
                let mut cmd = (word >> 24) as u8;
                if cmd & CMD_RESET != 0 {
                    st.resets += 1;
                    st.tx_head = 0;
                    st.rx_head = 0;
                    st.hold = false;
                    st.isr = 0;
                    for r in [0x20, 0x24, 0xe4, 0xe8, 0x44, 0x40, 0x3c] {
                        st.regs.remove(&r);
                    }
                    if st.reset_stuck {
                        st.regs.insert(0x34, word & 0x00ff_ffff | (cmd as u32) << 24);
                        return;
                    }
                    cmd = 0;
                }
                st.regs.insert(0x34, word & 0x00ff_ffff | (cmd as u32) << 24);
            }
            0x38 => {
                st.regs.insert(0x38, word & !(NPQ as u32));
                if word & NPQ as u32 != 0 {
                    self.run_tx(&mut st);
                }
            }
            0x3c => {
                if off == 0x3e && width == 2 {
                    st.isr &= !(value as u16); // write one to clear
                } else if off == 0x3c && width == 2 {
                    st.regs.insert(0x3c, value & 0xffff);
                } else if width == 4 {
                    st.regs.insert(0x3c, value & 0xffff);
                    st.isr &= !((value >> 16) as u16);
                }
            }
            PHYAR => {
                // pre-8168g PHY access
                if self.ver >= 40 {
                    st.wrong_mdio_path += 1;
                }
                let r = (word >> 16) & 0x1f;
                let slow = st.phy_dead;
                if word & 0x8000_0000 != 0 {
                    self.phy_put(&mut st, None, r, word as u16);
                    Self::begin(&mut st, reg, word, word & 0x7fff_ffff, slow);
                } else {
                    let d = self.phy_get(&st, None, r) as u32;
                    Self::begin(&mut st, reg, word, 0x8000_0000 | r << 16 | d, slow);
                }
            }
            GPHY_OCP => {
                if self.ver < 40 {
                    st.wrong_mdio_path += 1;
                }
                let a = (word >> 15) & 0xffff;
                let slow = st.phy_dead;
                if word & 0x8000_0000 != 0 {
                    self.phy_put(&mut st, Some(a), 0, word as u16);
                    Self::begin(&mut st, reg, word, word & 0x7fff_ffff, slow);
                } else {
                    let d = self.phy_get(&st, Some(a), 0) as u32;
                    Self::begin(&mut st, reg, word, 0x8000_0000 | d, slow);
                }
            }
            EPHYAR => {
                let r = (word >> 16) & 0x1f;
                if word & 0x8000_0000 != 0 {
                    st.ephy.insert(r, word as u16);
                    Self::begin(&mut st, reg, word, word & 0x7fff_ffff, false);
                } else {
                    let d = st.ephy.get(&r).copied().unwrap_or(0) as u32;
                    Self::begin(&mut st, reg, word, 0x8000_0000 | r << 16 | d, false);
                }
            }
            ERIAR => {
                let addr = word & 0xfff;
                let mask = (word >> 12) & 0xf;
                if word & 0x8000_0000 != 0 {
                    let data = st.regs.get(&ERIDR).copied().unwrap_or(0);
                    let old = st.eri.get(&addr).copied().unwrap_or(0);
                    let mut new = old;
                    for b in 0..4 {
                        if mask >> b & 1 != 0 {
                            new = new & !(0xff << (8 * b)) | data & (0xff << (8 * b));
                        }
                    }
                    st.eri.insert(addr, new);
                    Self::begin(&mut st, reg, word, word & 0x7fff_ffff, false);
                } else {
                    let d = st.eri.get(&addr).copied().unwrap_or(0);
                    st.regs.insert(ERIDR, d);
                    Self::begin(&mut st, reg, word, 0x8000_0000 | addr, false);
                }
            }
            CSIAR => {
                let addr = word & 0xfff;
                if word & 0x8000_0000 != 0 {
                    let d = st.regs.get(&CSIDR).copied().unwrap_or(0);
                    st.csi.insert(addr, d);
                    Self::begin(&mut st, reg, word, word & 0x7fff_ffff, false);
                } else {
                    let d = st.csi.get(&addr).copied().unwrap_or(0);
                    st.regs.insert(CSIDR, d);
                    Self::begin(&mut st, reg, word, 0x8000_0000 | addr, false);
                }
            }
            EFUSEAR => Self::begin(&mut st, reg, word, 0x8000_0000, false),
            OCPDR => {
                let r = (word >> 15) & 0xffff;
                if word & 0x8000_0000 != 0 {
                    st.mac_ocp.insert(r, word as u16);
                    st.regs.insert(reg, word & 0x7fff_ffff);
                } else {
                    let d = st.mac_ocp.get(&r).copied().unwrap_or(0);
                    st.regs.insert(reg, d as u32);
                }
            }
            _ => {
                st.regs.insert(reg, word);
            }
        }
    }
}

impl Rtl for Model {
    fn r8(&self, off: u32) -> u8 {
        (self.word(off) >> ((off & 3) * 8)) as u8
    }
    fn r16(&self, off: u32) -> u16 {
        (self.word(off) >> ((off & 2) * 8)) as u16
    }
    fn r32(&self, off: u32) -> u32 {
        self.word(off)
    }
    fn w8(&self, off: u32, v: u8) {
        let sh = (off & 3) * 8;
        let w = (self.stored(off) & !(0xff << sh)) | (v as u32) << sh;
        self.store(off, w, v as u32, 1);
    }
    fn w16(&self, off: u32, v: u16) {
        let sh = (off & 2) * 8;
        let w = (self.stored(off) & !(0xffff << sh)) | (v as u32) << sh;
        self.store(off, w, v as u32, 2);
    }
    fn w32(&self, off: u32, v: u32) {
        self.store(off, v, v, 4);
    }
}

impl Model {
    /// Current contents of the word for a read-modify-write of a narrow store (no side effects).
    fn stored(&self, off: u32) -> u32 {
        let st = self.st.borrow();
        let o = off & !3;
        let s = st.regs.get(&o).copied().unwrap_or(0);
        if o == 0x3c { s & 0xffff } else { s }
    }
}

/// One supported chip as the test sees it: an XID that identifies it and the MAC_VER it must map to.
const CASES: &[(u32, u8)] = &[
    (0x348, 7),
    (0x349, 8),
    (0x34a, 9),
    (0x340, 10),
    (0x240, 14),
    (0x380, 17),
    (0x3c8, 18),
    (0x3c0, 19),
    (0x3c2, 20),
    (0x3c3, 21),
    (0x3c4, 22),
    (0x3c9, 23),
    (0x3ca, 24),
    (0x281, 25),
    (0x280, 26),
    (0x409, 29),
    (0x408, 30),
    (0x2c1, 32),
    (0x2c0, 33),
    (0x2c8, 34),
    (0x480, 35),
    (0x481, 36),
    (0x440, 37),
    (0x488, 38),
    (0x448, 39),
    (0x4c0, 40),
    (0x509, 42),
    (0x5c8, 44),
    (0x541, 46),
];

fn has_ephy(ver: u8) -> bool {
    !matches!(ver, 9 | 10 | 17 | 22 | 23 | 24 | 25 | 26 | 39)
}

fn start(m: &Model, gmii: bool) -> Result<R8168<Model, CfgStub>, crate::errno::Errno> {
    R8168::start(m.clone(), CfgStub { aspm_cleared: Rc::new(RefCell::new(0)) }, gmii)
}

pub fn run(rep: &mut Report) {
    // Chip identification: the table and the Fast-Ethernet-PHY variants.
    for &(xid, ver) in CASES {
        rep.check(identify(xid, true).is_some_and(|c| c.ver == ver && refusal(c.ver).is_none()), &alloc::format!("r8168: XID {xid:#x} identified as MAC_VER_{ver:02}"));
    }
    rep.check(identify(0x509, false).is_some_and(|c| c.ver == 43) && identify(0x541, false).is_some_and(|c| c.ver == 48), "r8168: 8106eus/8107e (gigabit MAC, Fast Ethernet PHY) told apart");
    for (xid, ver) in [(0x28a, 28), (0x28b, 31), (0x502, 51), (0x54a, 52), (0x609, 61), (0x100, 4), (0x7c8, 255)] {
        rep.check(identify(xid, true).is_some_and(|c| c.ver == ver && refusal(c.ver).is_some()), &alloc::format!("r8168: XID {xid:#x} (MAC_VER_{ver:02}) is refused by name"));
        let m = Model::new(xid, ver);
        let r = start(&m, true);
        rep.check(r.is_err() && m.st.borrow().resets == 0 && m.st.borrow().regs.get(&0x34).is_none(), &alloc::format!("r8168: refused XID {xid:#x} leaves the chip untouched"));
    }
    rep.check(identify(0x7f0, true).is_none(), "r8168: unknown XID has no entry");
    {
        let m = Model::new(0x7f0, 99);
        rep.check(start(&m, true).is_err() && m.st.borrow().resets == 0, "r8168: unknown XID refused without touching the chip");
        let m = Model::new(0x2c8, 34);
        m.st.borrow_mut().vanished = true;
        rep.check(start(&m, true).is_err(), "r8168: TxConfig all ones (no device) refused");
    }

    for &(xid, ver) in CASES {
        let m = Model::new(xid, ver);
        let mut nic = match start(&m, true) {
            Ok(n) => n,
            Err(e) => {
                println!("gbe-selftest: FAIL r8168 MAC_VER_{ver:02}: start failed (errno {})", e.0);
                rep.fail += 1;
                continue;
            }
        };
        let tag = alloc::format!("r8168 MAC_VER_{ver:02}");
        let mut ck = |ok: bool, what: &str| rep.check(ok, &alloc::format!("{}: {}", tag, what));
        ck(nic.mac == m.mac, "MAC address read from the right place");
        {
            let st = m.st.borrow();
            ck(st.resets >= 1, "chip reset during start");
            ck(st.regs.get(&RX_DESC_LO).is_some() && st.regs.get(&TX_DESC_LO).is_some(), "descriptor ring addresses programmed after the last reset");
            ck(st.regs.get(&0xd8).is_some_and(|v| v >> 16 == (BUF as u32 - 1)), "receive size limit fits the buffers");
            ck(st.regs.get(&0x34).is_some_and(|v| v >> 24 & 0x0c == 0x0c), "receiver and transmitter enabled");
            ck(st.regs.get(&RX_CONFIG).is_some_and(|v| v & 0x3f == 0x0e), "receive filter: own address, broadcast, multicast; no error frames");
            ck(st.regs.get(&0x50).is_some_and(|v| v & 0xff == 0), "configuration registers locked again");
            ck(st.locked_writes == 0, "no write to a locked configuration register");
            ck(st.wrong_mdio_path == 0, "PHY reached through the right interface for this generation");
            ck(st.bad_descriptors == 0, "no malformed descriptor");
            if ver >= 32 {
                ck(st.regs.get(&0x54).is_some_and(|v| v >> 16 & 1 == 0) && st.regs.get(&0x50).is_some_and(|v| v >> 24 & 0x80 == 0), "ASPM and CLKREQ enables cleared in Config5/Config2");
            }
            ck(has_ephy(ver) == !st.ephy.is_empty(), "EPHY table applied exactly where Linux has one");
            let bmcr = if ver >= 40 { st.phy_ocp.get(&0xa400) } else { st.mdio.get(&(0, 0)) };
            ck(bmcr.is_some_and(|&v| v & 0x1000 != 0 && v & 0x0200 != 0 && v & 0x0800 == 0), "auto-negotiation restarted, PHY powered");
            let adv = if ver >= 40 { st.phy_ocp.get(&0xa408) } else { st.mdio.get(&(0, 4)) };
            ck(adv == Some(&0x0de1), "advertisement register written");
            if ver >= 40 {
                ck(st.mac_ocp.get(&0xc0ac).is_some_and(|v| v & 0x1f80 == 0x1f80), "L1 exit events enabled (rtl_enable_exit_l1)");
            }
            if ver == 34 {
                ck(st.eri.get(&0xe0).copied() == Some(u32::from_le_bytes([m.mac[0], m.mac[1], m.mac[2], m.mac[3]])), "8168e-vl: MAC mirrored into the ERI");
            }
            let evl_up = (34..=52).contains(&ver) && ver != 39;
            ck(st.regs.get(&TX_CONFIG).is_some_and(|v| (v & 0x80 != 0) == evl_up), "auto-FIFO in TxConfig exactly on 8168evl and later");
        }
        ck(nic.hw.timeouts.get() == 0 && !nic.hw.phy_dead.get(), "no time-out on a healthy chip");
        // Firmware: applied exactly when the file exists in /lib/firmware (the 8168d scripts also need a PHY condition).
        if let Some(name) = nic.hw.fw_name().filter(|_| !matches!(ver, 25 | 26)) {
            let present = super::firmware::request(name).is_ok();
            let applied = matches!(*nic.hw.fw_state.borrow(), FwState::Applied(_));
            ck(present == applied, &alloc::format!("firmware {name} {}", if present { "found in /lib/firmware and applied" } else { "absent: chip runs without it, no error" }));
        }
        ck(nic.link_up(), "link reported up");
        // Link flap
        m.st.borrow_mut().link = false;
        let down = !nic.link_up();
        m.st.borrow_mut().link = true;
        ck(down && nic.link_up(), "link flap followed");
        // Traffic
        let n_frames = if matches!(ver, 7 | 17 | 34 | 40 | 46) { 300 } else { 40 };
        let mut expect = Vec::new();
        let mut ok = true;
        for n in 0..n_frames {
            let len = [14, 20, 59, 60, 61, 100, 576, 1000, 1500, MAX_FRAME][n % 10];
            let f = pattern(len, n as u8);
            ok &= nic.transmit(&f);
            let mut p = f.clone();
            p.resize(len.max(60), 0);
            expect.push(p);
        }
        ck(ok && m.st.borrow().sent == expect, "frames out in order and padded");
        ck(!nic.transmit(&[0u8; 13]) && !nic.transmit(&alloc::vec![0u8; MAX_FRAME + 1]), "bad sizes refused");
        let mut out = Vec::new();
        let mut ok = true;
        for n in 0..n_frames {
            let f = pattern(60 + n * 7 % 1400, n as u8);
            ok &= m.inject(&f, 3 << 28, f.len() + 4);
            ok &= nic.receive(&mut out) && out == f;
        }
        ck(ok && !nic.receive(&mut out), "frames in, ring wrapped");
        if matches!(ver, 7 | 34 | 40) {
            // Ring full: refuses, then resumes.
            m.st.borrow_mut().hold = true;
            m.st.borrow_mut().sent.clear();
            let mut accepted = 0;
            for n in 0..RING * 2 {
                if nic.transmit(&pattern(100, n as u8)) {
                    accepted += 1;
                }
            }
            ck(accepted == RING - 1, "full transmit ring refuses further frames");
            m.release();
            ck(m.st.borrow().sent.len() == RING - 1 && nic.transmit(&pattern(100, 1)), "transmit resumes after completion");
            // Burst fills the receive ring.
            let mut stored = 0;
            for n in 0..RING + 5 {
                if m.inject(&pattern(80, n as u8), 3 << 28, 84) {
                    stored += 1;
                }
            }
            let (mut got, mut in_order) = (0, true);
            while nic.receive(&mut out) {
                in_order &= out == pattern(80, got as u8);
                got += 1;
            }
            ck(stored == RING && got == stored && in_order, "burst fills the whole receive ring and arrives in order");
            // Hostile descriptors never reach the stack and never panic.
            let before = nic.stats.rx_dropped;
            let junk: [(u32, usize); 8] = [(3 << 28, 0), (3 << 28, 17), (3 << 28, 5000), (3 << 28, 0x3fff), (1 << 29, 100), (3 << 28 | 1 << 21, 100), (1 << 28, 100), (3 << 28, 3)];
            for (flags, len) in junk {
                m.inject(&pattern(100, 9), flags, len);
            }
            m.inject(&pattern(300, 7), 3 << 28, 304);
            ck(nic.receive(&mut out) && out == pattern(300, 7) && nic.stats.rx_dropped - before == junk.len() as u64, "runt, oversize, split and errored frames dropped");
        }
        let resets = m.st.borrow().resets;
        drop(nic);
        rep.check(m.st.borrow().resets == resets + 1, &alloc::format!("{tag}: drop resets the chip"));
    }

    // ---- error injection (one pre-8168g and one 8168g+ generation) ----
    for (xid, ver) in [(0x2c8u32, 34u8), (0x4c0, 40), (0x541, 46)] {
        let tag = alloc::format!("r8168 MAC_VER_{ver:02}");
        // 1. The reset bit never clears: start fails, no hang, nothing leaked (the model is quiet again at drop).
        {
            let m = Model::new(xid, ver);
            m.st.borrow_mut().reset_stuck = true;
            let t = crate::arch::cpu::rdtsc();
            let r = start(&m, true);
            let ms = super::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t)) / 1000;
            rep.check(r.is_err() && ms < 2000, &alloc::format!("{tag}: stuck reset bit makes start fail in bounded time ({ms} ms)"));
        }
        // 2. MDIO never answers: the system still gets a NIC (without link), bounded delay.
        {
            let m = Model::new(xid, ver);
            m.st.borrow_mut().phy_dead = true;
            let t = crate::arch::cpu::rdtsc();
            let r = start(&m, true);
            let ms = super::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t)) / 1000;
            match r {
                Ok(mut nic) => {
                    rep.check(nic.hw.phy_dead.get() && ms < 3000 && nic.hw.timeouts.get() < 200, &alloc::format!("{tag}: dead MDIO gives up on the PHY quickly ({ms} ms, {} time-outs)", nic.hw.timeouts.get()));
                    let ok = nic.transmit(&pattern(80, 1));
                    rep.check(ok, &alloc::format!("{tag}: MAC still usable without a PHY"));
                }
                Err(e) => {
                    println!("gbe-selftest: FAIL {tag}: dead MDIO made start fail (errno {})", e.0);
                    rep.fail += 1;
                }
            }
        }
        // 3. Stuck transmitter: the chip is reset and transmission resumes.
        {
            let m = Model::new(xid, ver);
            let mut nic = start(&m, true).unwrap_or_else(|_| panic!("start"));
            nic.stall_ms = 5;
            m.st.borrow_mut().hold = true;
            let mut n = 0;
            let t = crate::arch::cpu::rdtsc();
            while nic.extra.recoveries == 0 && super::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t)) < 3_000_000 {
                nic.transmit(&pattern(100, n as u8));
                n += 1;
            }
            rep.check(nic.extra.recoveries == 1 && !nic.dead, &alloc::format!("{tag}: stuck TX ring recovered by a chip reset"));
            m.st.borrow_mut().sent.clear();
            let ok = nic.transmit(&pattern(90, 3)) && m.st.borrow().sent == [pattern(90, 3)];
            rep.check(ok, &alloc::format!("{tag}: transmission works again after the reset"));
            let mut out = Vec::new();
            m.inject(&pattern(70, 2), 3 << 28, 74);
            rep.check(nic.receive(&mut out) && out == pattern(70, 2), &alloc::format!("{tag}: reception works again after the reset"));
            // 4. Bus error status: reset.
            m.st.borrow_mut().isr = SYS_ERR | 1;
            nic.last_service = 0;
            let r0 = nic.extra.recoveries;
            nic.receive(&mut out);
            rep.check(nic.extra.recoveries == r0 + 1 && nic.extra.sys_err == 1 && m.st.borrow().isr == 0, &alloc::format!("{tag}: SYSErr status acknowledged and answered with a reset"));
            // 5. The device vanishes: interface disabled, no panic, no I/O afterwards.
            m.st.borrow_mut().vanished = true;
            nic.last_service = 0;
            nic.receive(&mut out);
            rep.check(nic.dead && !nic.link_up() && !nic.transmit(&pattern(80, 1)) && !nic.receive(&mut out), &alloc::format!("{tag}: vanished device disables the interface"));
            m.st.borrow_mut().vanished = false; // comes back before drop: no memory has to be leaked
        }
        // 3b. A stall with only three frames outstanding (ring nowhere near full) is found by the slow path too.
        {
            let m = Model::new(xid, ver);
            let mut nic = start(&m, true).unwrap_or_else(|_| panic!("start"));
            nic.stall_ms = 5;
            m.st.borrow_mut().hold = true;
            for n in 0..3 {
                nic.transmit(&pattern(100, n));
            }
            let mut out = Vec::new();
            let t = crate::arch::cpu::rdtsc();
            while nic.extra.recoveries == 0 && super::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t)) < 3_000_000 {
                nic.last_service = 0;
                nic.receive(&mut out);
            }
            rep.check(nic.extra.recoveries == 1 && !nic.dead, &alloc::format!("{tag}: stall with a nearly empty ring found by the periodic check"));
            m.st.borrow_mut().sent.clear();
            rep.check(nic.transmit(&pattern(90, 3)) && m.st.borrow().sent.len() == 1, &alloc::format!("{tag}: transmission works again after that reset"));
        }
        // 6. Too many resets: the interface gives up instead of looping forever.
        {
            let m = Model::new(xid, ver);
            let mut nic = start(&m, true).unwrap_or_else(|_| panic!("start"));
            for _ in 0..40 {
                nic.recover("test");
            }
            rep.check(nic.dead && m.st.borrow().resets < 40, &alloc::format!("{tag}: repeated resets end in a disabled interface"));
        }
    }

    // ---- churn: many start/stop cycles must not leak a frame or a heap byte (checked at shutdown) ----
    let mut ok = true;
    for i in 0..60usize {
        let (xid, ver) = CASES[(i * 7) % CASES.len()];
        let m = Model::new(xid, ver);
        let Ok(mut nic) = start(&m, true) else {
            ok = false;
            continue;
        };
        ok &= nic.transmit(&pattern(64 + i, i as u8)) && m.st.borrow().sent.len() == 1;
        m.inject(&pattern(90, 1), 3 << 28, 94);
        let mut out = Vec::new();
        ok &= nic.receive(&mut out) && out == pattern(90, 1);
    }
    rep.check(ok, "r8168: 60 start/transmit/receive/stop cycles over all generations");

    // ---- firmware script parser and interpreter ----
    firmware_tests(rep);
}

fn le(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn firmware_tests(rep: &mut Report) {
    // opcodes: 8 = PHY_WRITE, 0 = PHY_READ, 1 = OR, 2 = AND, 0xc = WRITE_PREVIOUS, 3 = BJMPN, 0xd = SKIPN, 4 = MDIO_CHG
    let w = |op: u32, reg: u32, data: u32| op << 28 | reg << 16 | data;
    let good = le(&[w(8, 0x1f, 0x0001), w(8, 0x06, 0x1234), w(0, 0x06, 0), w(1, 0, 0x00f0), w(2, 0, 0xfff0), w(0xc, 0x07, 0), w(8, 0x1f, 0)]);
    let parsed = fw_parse(&good, "test.fw");
    rep.check(parsed.is_ok(), "r8168 firmware: plain script (no header) accepted");
    // Header format: magic 0, version, start, len, checksum making the byte sum 0.
    let code = le(&[w(8, 0x1f, 0), w(8, 0x00, 0x1140)]);
    let mut blob = alloc::vec![0u8; 45];
    blob[4..4 + 8].copy_from_slice(b"RTL-TEST");
    blob[36..40].copy_from_slice(&45u32.to_le_bytes());
    blob[40..44].copy_from_slice(&2u32.to_le_bytes());
    blob.extend_from_slice(&code);
    let sum = blob.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    blob[44] = 0u8.wrapping_sub(sum);
    let p = fw_parse(&blob, "x.fw");
    rep.check(p.as_ref().is_ok_and(|s| s.code.len() == 2 && s.version == "RTL-TEST"), "r8168 firmware: header format accepted, version read");
    let mut bad = blob.clone();
    bad[50] ^= 1;
    rep.check(fw_parse(&bad, "x").is_err(), "r8168 firmware: bad checksum refused");
    let mut bad = blob.clone();
    bad[40..44].copy_from_slice(&1000u32.to_le_bytes());
    let sum = bad.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    bad[44] = bad[44].wrapping_sub(sum);
    rep.check(fw_parse(&bad, "x").is_err(), "r8168 firmware: code length beyond the file refused");
    rep.check(fw_parse(&le(&[w(0xf, 0, 0)]), "x").is_err(), "r8168 firmware: invalid opcode refused");
    rep.check(fw_parse(&le(&[w(0xd, 5, 0)]), "x").is_err(), "r8168 firmware: skip beyond the end refused");
    rep.check(fw_parse(&le(&[w(3, 2, 0)]), "x").is_err(), "r8168 firmware: jump before the start refused");
    rep.check(fw_parse(&le(&[w(4, 0, 2)]), "x").is_err(), "r8168 firmware: bad MDIO switch refused");
    rep.check(fw_parse(&[1, 2, 3], "x").is_err() && fw_parse(&[], "x").is_err(), "r8168 firmware: truncated files refused");
    // Run a script against a model chip.
    let m = Model::new(0x2c8, 34);
    let nic = start(&m, true).unwrap_or_else(|_| panic!("start"));
    if let Ok(s) = parsed {
        nic.hw.fw_run(&s);
        let st = m.st.borrow();
        rep.check(st.mdio.get(&(1, 6)) == Some(&0x1234) && st.mdio.get(&(1, 7)) == Some(&0x12f0), "r8168 firmware: read/or/and/write-previous executed in order");
    }
    // A script that loops forever (jump back to itself) is cut off.
    let spin = fw_parse(&le(&[w(1, 0, 0), w(3, 0, 0)]), "spin");
    let t = crate::arch::cpu::rdtsc();
    if let Ok(s) = spin {
        nic.hw.fw_run(&s);
    }
    let ms = super::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t)) / 1000;
    rep.check(ms < 6000, &alloc::format!("r8168 firmware: endless loop aborted ({ms} ms)"));
    drop(nic);
    // Every real Realtek firmware file that is installed in /lib/firmware must parse and run to the end.
    let mut seen = 0;
    for &(xid, ver) in CASES {
        let Some(name) = identify(xid, true).and_then(|c| c.fw) else { continue };
        let Ok(bytes) = super::firmware::request(name) else { continue };
        seen += 1;
        let m = Model::new(xid, ver);
        let nic = start(&m, true).unwrap_or_else(|_| panic!("start"));
        let ok = fw_parse(&bytes, name).is_ok_and(|s| {
            nic.hw.fw_run(&s);
            !nic.hw.phy_dead.get() && nic.hw.timeouts.get() == 0
        });
        rep.check(ok, &alloc::format!("r8168 firmware {name} ({} bytes): parsed and executed against the model", bytes.len()));
    }
    println!("gbe-selftest: r8168: {seen} real firmware files found in /lib/firmware (none is fine: pass a disk with them to test more)");
    // The helper: names that escape the firmware directory, and a missing file.
    rep.check(!super::firmware::valid_name("../etc/passwd") && !super::firmware::valid_name("/abs") && !super::firmware::valid_name("a//b") && !super::firmware::valid_name("") && super::firmware::valid_name("rtl_nic/rtl8168e-1.fw"), "firmware::request refuses names outside /lib/firmware");
    rep.check(super::firmware::request("rtl_nic/does-not-exist.fw") == Err(super::firmware::FwError::NotFound), "firmware::request: a missing file is reported, not fatal");
}
