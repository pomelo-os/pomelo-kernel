// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Self-test of the igb/igc ring logic against a software model of the device.
//!
//! Run with `gbe.selftest` on the kernel command line.  The model implements
//! the registers the driver uses with the semantics the Intel datasheets give
//! them (reset, queue base/length/head/tail, descriptor write-back), and
//! processes descriptors in guest memory like a bus-mastering device would.
//! It is how the igc path, for which no emulator exists, gets exercised at all:
//! it proves the driver's *use* of the register file is self-consistent, NOT
//! that the real chip accepts it.

use super::igb::*;
use super::net::MAX_FRAME;
use crate::mm::paging::phys_to_virt;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

#[derive(Default)]
struct State {
    regs: BTreeMap<u32, u32>,
    /// Every register write, in order: `(offset, value)`.
    log: Vec<(u32, u32)>,
    sent: Vec<Vec<u8>>,
    /// Do not complete transmit descriptors until `release`.
    hold: bool,
    tx_head: u32,
    rx_head: u32,
    resets: u32,
    /// Descriptors the driver wrote that violate the format.
    bad_descriptors: u32,
}

#[derive(Clone)]
struct Model {
    st: Rc<RefCell<State>>,
    lay: &'static Layout,
    mac: [u8; 6],
}

fn desc_ptr(base: u64, index: u32) -> *mut u8 {
    phys_to_virt(base + index as u64 * 16) as *mut u8
}

impl Model {
    fn new(lay: &'static Layout, mac: [u8; 6]) -> Model {
        Model { st: Rc::new(RefCell::new(State::default())), lay, mac }
    }

    fn base(st: &State, lo: u32, hi: u32) -> u64 {
        *st.regs.get(&lo).unwrap_or(&0) as u64 | (*st.regs.get(&hi).unwrap_or(&0) as u64) << 32
    }

    /// Process transmit descriptors between head and tail.
    fn run_tx(&self, st: &mut State) {
        if st.hold {
            return;
        }
        let l = self.lay;
        let tail = *st.regs.get(&l.tdt).unwrap_or(&0);
        let len_regs = *st.regs.get(&l.tdlen).unwrap_or(&0) / 16;
        let base = Self::base(st, l.tdbal, l.tdbah);
        if len_regs == 0 || *st.regs.get(&l.txdctl).unwrap_or(&0) & QUEUE_ENABLE == 0 || *st.regs.get(&TCTL).unwrap_or(&0) & TCTL_EN == 0 {
            return;
        }
        while st.tx_head != tail {
            let p = desc_ptr(base, st.tx_head);
            // Safety: the descriptor lies in the driver's ring (a `Dma` allocation kept alive by the test).
            let (addr, cmd, olinfo) = unsafe { ((p as *const u64).read_volatile(), (p.add(8) as *const u32).read_volatile(), (p.add(12) as *const u32).read_volatile()) };
            let len = (cmd & 0xffff) as usize;
            let want = (3 << 20) | (1 << 24) | (1 << 25) | (1 << 27) | (1 << 29);
            if cmd & want != want || olinfo >> 14 != len as u32 || len == 0 || len > 2048 || olinfo & 1 != 0 {
                st.bad_descriptors += 1;
            } else {
                let mut frame = alloc::vec![0u8; len];
                // Safety: the buffer is inside the driver's transmit buffer allocation.
                unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(addr) as *const u8, frame.as_mut_ptr(), len) };
                st.sent.push(frame);
            }
            // Safety: as above; write-back sets DD in dword 3.
            unsafe { (p.add(12) as *mut u32).write_volatile(olinfo | 1) };
            st.tx_head = (st.tx_head + 1) % len_regs;
        }
    }

    fn release(&self) {
        let mut st = self.st.borrow_mut();
        st.hold = false;
        self.run_tx(&mut st);
    }

    /// Deliver a frame like the MAC would; `status`/`len` let the test lie.
    fn inject(&self, frame: &[u8], status: u32, len: u16) -> bool {
        let mut st = self.st.borrow_mut();
        let l = self.lay;
        let tail = *st.regs.get(&l.rdt).unwrap_or(&0);
        let count = *st.regs.get(&l.rdlen).unwrap_or(&0) / 16;
        let rctl = *st.regs.get(&RCTL).unwrap_or(&0);
        if count == 0 || rctl & RCTL_EN == 0 || *st.regs.get(&l.rxdctl).unwrap_or(&0) & QUEUE_ENABLE == 0 || st.rx_head == tail {
            return false; // no descriptor owned by the device: frame lost
        }
        let base = Self::base(&st, l.rdbal, l.rdbah);
        let p = desc_ptr(base, st.rx_head);
        // Safety: descriptor and buffer belong to the driver's DMA allocations.
        unsafe {
            let addr = (p as *const u64).read_volatile();
            let n = frame.len().min(2048);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), phys_to_virt(addr) as *mut u8, n);
            (p as *mut u64).write_volatile(0);
            (p.add(8) as *mut u32).write_volatile(status);
            (p.add(12) as *mut u16).write_volatile(len);
            (p.add(14) as *mut u16).write_volatile(0);
        }
        st.rx_head = (st.rx_head + 1) % count;
        true
    }
}

impl Regs for Model {
    fn rd(&self, off: u32) -> u32 {
        let st = self.st.borrow();
        match off {
            STATUS => STATUS_LU,
            EECD => EECD_AUTO_RD,
            MDIC => MDIC_READY_FOR_TEST,
            RAL0 => u32::from_le_bytes([self.mac[0], self.mac[1], self.mac[2], self.mac[3]]),
            RAH0 => u16::from_le_bytes([self.mac[4], self.mac[5]]) as u32 | RAH_AV,
            o if o == self.lay.rdh => st.rx_head,
            o if o == self.lay.tdh => st.tx_head,
            o => *st.regs.get(&o).unwrap_or(&0),
        }
    }

    fn wr(&self, off: u32, value: u32) {
        let mut st = self.st.borrow_mut();
        st.log.push((off, value));
        if off == CTRL && value & CTRL_RST != 0 {
            // Global reset: queue state and filters are gone; the bit clears itself.
            st.regs.clear();
            st.tx_head = 0;
            st.rx_head = 0;
            st.resets += 1;
            return;
        }
        st.regs.insert(off, value);
        if off == self.lay.tdt {
            self.run_tx(&mut st);
        }
    }
}

/// MDIC read answer of the model: ready, error clear, data 0 (no PHY found).
const MDIC_READY_FOR_TEST: u32 = 1 << 28;

pub(super) fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

pub(super) struct Report {
    pub(super) fail: u32,
}

impl Report {
    pub(super) fn check(&mut self, ok: bool, what: &str) {
        if ok {
            println!("gbe-selftest: ok   {}", what);
        } else {
            println!("gbe-selftest: FAIL {}", what);
            self.fail += 1;
        }
    }
}

fn run_layout(lay: &'static Layout, rep: &mut Report) {
    let family = lay.family;
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let model = Model::new(lay, mac);
    let mut nic = match Gbe::start(model.clone(), lay) {
        Ok(n) => n,
        Err(e) => {
            println!("gbe-selftest: FAIL {}: start failed (errno {})", family, e.0);
            rep.fail += 1;
            return;
        }
    };
    rep.check(nic.mac == mac, &alloc::format!("{}: MAC read from receive address 0", family));
    {
        let st = model.st.borrow();
        let pos = |off: u32, pred: &dyn Fn(u32) -> bool| st.log.iter().position(|&(o, v)| o == off && pred(v));
        let rst = pos(CTRL, &|v| v & CTRL_RST != 0);
        let imc = pos(lay.imc, &|v| v == !0);
        let rctl0 = pos(RCTL, &|v| v == 0);
        let rctl_en = st.log.iter().rposition(|&(o, v)| o == RCTL && v & RCTL_EN != 0);
        let rdt = st.log.iter().rposition(|&(o, _)| o == lay.rdt);
        let rdbal = pos(lay.rdbal, &|_| true);
        rep.check(rst.is_some() && imc.is_some() && rctl0.is_some() && imc < rst && rctl0 < rst, &alloc::format!("{}: interrupts and receiver off before the reset", family));
        rep.check(rdbal < rctl_en && rctl_en < rdt, &alloc::format!("{}: ring programmed, receiver enabled, only then tail written", family));
        rep.check(st.regs.get(&lay.rdt) == Some(&((RING - 1) as u32)), &alloc::format!("{}: receive tail leaves one descriptor back", family));
        rep.check(st.regs.get(&lay.rdlen) == Some(&((RING * 16) as u32)) && st.regs.get(&lay.tdlen) == Some(&((RING * 16) as u32)), &alloc::format!("{}: ring lengths in bytes", family));
        rep.check(st.regs.get(&lay.srrctl).is_some_and(|v| v & (7 << 25) == 1 << 25 && v & 0x7f == 2), &alloc::format!("{}: advanced one-buffer descriptors, 2 KiB buffers", family));
        rep.check(st.regs.get(&RAH0).is_some_and(|v| v & RAH_AV != 0), &alloc::format!("{}: address 0 marked valid", family));
        rep.check(st.regs.get(&CTRL_EXT).is_some_and(|v| v & CTRL_EXT_DRV_LOAD != 0), &alloc::format!("{}: firmware told the driver is loaded", family));
    }

    // Transmit: a few hundred frames of many sizes through a 64-entry ring.
    let mut expect: Vec<Vec<u8>> = Vec::new();
    let mut ok = true;
    for n in 0..300usize {
        let len = [14, 20, 59, 60, 61, 100, 576, 1000, 1500, MAX_FRAME][n % 10];
        let f = pattern(len, n as u8);
        ok &= nic.transmit(&f);
        let mut padded = f.clone();
        padded.resize(len.max(60), 0);
        expect.push(padded);
    }
    {
        let st = model.st.borrow();
        rep.check(ok && st.sent == expect && st.bad_descriptors == 0, &alloc::format!("{}: 300 frames out in order, padded, well-formed descriptors", family));
    }
    rep.check(!nic.transmit(&[0u8; 13]) && !nic.transmit(&alloc::vec![0u8; MAX_FRAME + 1]), &alloc::format!("{}: bad sizes refused", family));

    // Transmit ring full: exactly RING-1 frames fit while the device is stalled.
    model.st.borrow_mut().hold = true;
    model.st.borrow_mut().sent.clear();
    let mut accepted = 0;
    for n in 0..RING * 2 {
        if nic.transmit(&pattern(100, n as u8)) {
            accepted += 1;
        }
    }
    rep.check(accepted == RING - 1 && nic.stats.tx_dropped as usize >= RING + 1, &alloc::format!("{}: full ring refuses (accepted {})", family, accepted));
    model.release();
    rep.check(model.st.borrow().sent.len() == RING - 1 && nic.transmit(&pattern(100, 1)), &alloc::format!("{}: transmit resumes after completion", family));

    // Receive: wrap the ring several times, one at a time.
    let mut out = Vec::new();
    let mut ok = true;
    for n in 0..200usize {
        let f = pattern(60 + n * 7 % 1400, n as u8);
        ok &= model.inject(&f, 3, f.len() as u16);
        ok &= nic.receive(&mut out) && out == f;
    }
    rep.check(ok && !nic.receive(&mut out), &alloc::format!("{}: 200 frames in, ring wrapped", family));
    // Burst: the device may fill all but one descriptor, the next frame is lost.
    let mut stored = 0;
    for n in 0..RING + 5 {
        if model.inject(&pattern(80, n as u8), 3, 80) {
            stored += 1;
        }
    }
    let mut got = 0;
    let mut in_order = true;
    while nic.receive(&mut out) {
        in_order &= out == pattern(80, got as u8);
        got += 1;
    }
    rep.check(stored == RING - 1 && got == stored && in_order, &alloc::format!("{}: burst of {} stored, all received in order", family, stored));
    // Hostile descriptors: each dropped, the ring keeps working.
    let before = nic.stats.rx_dropped;
    let junk: [(u32, u16); 6] = [(3, 0), (3, 13), (3, 5000), (3, 1515), (1, 100), (3 | 1 << 31, 100)];
    for (status, len) in junk {
        model.inject(&pattern(100, 9), status, len);
    }
    model.inject(&pattern(300, 7), 3, 300);
    let ok = nic.receive(&mut out) && out == pattern(300, 7);
    rep.check(ok && nic.stats.rx_dropped - before == junk.len() as u64, &alloc::format!("{}: bad length / no EOP / error frames dropped, next frame delivered", family));

    // Shutdown resets the device.
    let resets = model.st.borrow().resets;
    drop(nic);
    let st = model.st.borrow();
    rep.check(st.resets == resets + 1, &alloc::format!("{}: drop resets the device", family));
    rep.check(st.log.iter().rev().take(40).any(|&(o, v)| o == CTRL_EXT && v & CTRL_EXT_DRV_LOAD == 0), &alloc::format!("{}: driver-loaded flag released", family));
}

// ---------------------------------------------------------------------------
// RTL8125 model
// ---------------------------------------------------------------------------

mod rtl {
    use super::{Report, pattern};
    use crate::drivers::net::MAX_FRAME;
    use crate::drivers::r8169::*;
    use crate::mm::paging::phys_to_virt;
    use alloc::collections::BTreeMap;
    use alloc::rc::Rc;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    #[derive(Default)]
    struct St {
        regs: BTreeMap<u32, u32>, // 32-bit aligned register words
        ocp: BTreeMap<u32, u16>,
        ephy: BTreeMap<u32, u16>,
        mdio: BTreeMap<u32, u16>,
        log: Vec<(u32, u32)>,
        sent: Vec<Vec<u8>>,
        hold: bool,
        tx_head: usize,
        rx_head: usize,
        resets: u32,
    }

    #[derive(Clone)]
    struct Model {
        st: Rc<RefCell<St>>,
        xid: u32,
        mac: [u8; 6],
    }

    impl Model {
        fn new(xid: u32) -> Model {
            let m = Model { st: Rc::new(RefCell::new(St::default())), xid, mac: [0x00, 0xe0, 0x4c, 1, 2, 3] };
            m.st.borrow_mut().mdio.insert(0, 0x1140);
            m
        }
        fn word(&self, off: u32) -> u32 {
            let st = self.st.borrow();
            match off & !3 {
                TX_CONFIG => self.xid << 20,
                0x00 => u32::from_le_bytes([self.mac[0], self.mac[1], self.mac[2], self.mac[3]]),
                0x04 => u16::from_le_bytes([self.mac[4], self.mac[5]]) as u32,
                0xd0 => 0x30 << 24, // MCU (0xd3): TX and RX FIFOs empty
                0xe0 => 0x0103 << 16 | st.regs.get(&0xe0).copied().unwrap_or(0) & 0xffff, // IntrMitigate reads "idle"
                o => st.regs.get(&o).copied().unwrap_or(0),
            }
        }
        fn run_tx(&self, st: &mut St) {
            let base = (st.regs.get(&TX_DESC_HI).copied().unwrap_or(0) as u64) << 32 | st.regs.get(&TX_DESC_LO).copied().unwrap_or(0) as u64;
            if st.hold || base == 0 {
                return;
            }
            loop {
                let p = phys_to_virt(base + st.tx_head as u64 * 16) as *mut u8;
                // Safety: descriptor inside the driver's ring allocation.
                let (opts1, addr) = unsafe { ((p as *const u32).read_volatile(), (p.add(8) as *const u64).read_volatile()) };
                if opts1 & (1 << 31) == 0 {
                    break;
                }
                let len = (opts1 & 0x3fff) as usize;
                if opts1 & (3 << 28) == 3 << 28 && len > 0 {
                    let mut f = alloc::vec![0u8; len];
                    // Safety: buffer inside the driver's transmit buffer allocation.
                    unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(addr) as *const u8, f.as_mut_ptr(), len) };
                    st.sent.push(f);
                }
                // Safety: as above.
                unsafe { (p as *mut u32).write_volatile(opts1 & !(1 << 31)) };
                st.tx_head = (st.tx_head + 1) % RING;
            }
        }
        fn release(&self) {
            let mut st = self.st.borrow_mut();
            st.hold = false;
            self.run_tx(&mut st);
        }
        /// Deliver a frame (plus the 4 CRC bytes the chip leaves on).  `bits` are extra descriptor flags.
        fn inject(&self, frame: &[u8], flags: u32, wire_len: usize) -> bool {
            let mut st = self.st.borrow_mut();
            let base = (st.regs.get(&RX_DESC_HI).copied().unwrap_or(0) as u64) << 32 | st.regs.get(&RX_DESC_LO).copied().unwrap_or(0) as u64;
            if st.regs.get(&(CHIP_CMD & !3)).copied().unwrap_or(0) >> 24 & CMD_RX_ENB as u32 == 0 {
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
                core::ptr::copy_nonoverlapping(frame.as_ptr(), phys_to_virt(addr) as *mut u8, frame.len().min(2048));
                let ring_end = opts1 & (1 << 30);
                (p as *mut u32).write_volatile(ring_end | flags | wire_len as u32);
            }
            st.rx_head = (st.rx_head + 1) % RING;
            true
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
            let w = (self.word(off) & !(0xff << sh)) | (v as u32) << sh;
            self.store(off, w, v as u32, 1);
        }
        fn w16(&self, off: u32, v: u16) {
            let sh = (off & 2) * 8;
            let w = (self.word(off) & !(0xffff << sh)) | (v as u32) << sh;
            self.store(off, w, v as u32, 2);
        }
        fn w32(&self, off: u32, v: u32) {
            self.store(off, v, v, 4);
        }
    }

    impl Model {
        fn store(&self, off: u32, word: u32, value: u32, width: u32) {
            let mut st = self.st.borrow_mut();
            st.log.push((off, value));
            let _ = width;
            let reg = off & !3;
            match reg {
                OCPDR => {
                    // MAC OCP: no completion flag, the data is there at once.
                    let r = (word >> 15) & 0xffff;
                    if word & 0x8000_0000 != 0 {
                        st.ocp.insert(r, word as u16);
                        st.regs.insert(reg, word & 0x7fff_ffff);
                    } else {
                        let d = st.ocp.get(&r).copied().unwrap_or(0);
                        st.regs.insert(reg, d as u32);
                    }
                }
                GPHY_OCP => {
                    // PHY OCP: MII register n lives at 0xa400 + 2n; bit 31 flags completion.
                    let r = ((word >> 15) & 0xffff).wrapping_sub(0xa400) / 2;
                    if word & 0x8000_0000 != 0 {
                        st.mdio.insert(r, word as u16);
                        st.regs.insert(reg, word & 0x7fff_ffff);
                    } else {
                        let d = st.mdio.get(&r).copied().unwrap_or(0);
                        st.regs.insert(reg, 0x8000_0000 | d as u32);
                    }
                }
                EPHYAR => {
                    let r = (word >> 16) & 0x1f;
                    if word & 0x8000_0000 != 0 {
                        st.ephy.insert(r, word as u16);
                        st.regs.insert(reg, word & 0x7fff_ffff);
                    } else {
                        let d = st.ephy.get(&r).copied().unwrap_or(0);
                        st.regs.insert(reg, 0x8000_0000 | d as u32);
                    }
                }
                0x34 if off == CHIP_CMD & !3 => {}
                0x34 => {
                    // ChipCmd lives at 0x37, the top byte of this word.
                    let cmd = (word >> 24) as u8;
                    if cmd & CMD_RESET != 0 {
                        st.resets += 1;
                        st.tx_head = 0;
                        st.rx_head = 0;
                        st.regs.clear();
                        st.regs.insert(0x34, 0);
                    } else {
                        st.regs.insert(reg, word);
                    }
                }
                0x90 => {
                    st.regs.insert(reg, word);
                    if word & 1 != 0 {
                        self.run_tx(&mut st);
                    }
                }
                _ => {
                    st.regs.insert(reg, word);
                }
            }
        }
    }

    pub fn run(rep: &mut Report) {
        for (xid, name) in [(0x609u32, "RTL8125A"), (0x641, "RTL8125B")] {
            let m = Model::new(xid);
            let mut nic = match R8169::start(m.clone()) {
                Ok(n) => n,
                Err(e) => {
                    println!("gbe-selftest: FAIL {}: start failed (errno {})", name, e.0);
                    rep.fail += 1;
                    continue;
                }
            };
            let mut ck = |ok: bool, what: &str| rep.check(ok, &alloc::format!("{}: {}", name, what));
            ck(nic.mac == m.mac, "MAC read from the ID registers");
            {
                let st = m.st.borrow();
                // The model clears all state on reset, so what remains was programmed after it.
                ck(st.resets >= 1, "chip reset during start");
                ck(st.regs.get(&RX_DESC_LO).is_some() && st.regs.get(&TX_DESC_LO).is_some(), "descriptor ring addresses programmed after the reset");
                ck(st.regs.get(&(RX_MAX_SIZE & !3)).is_some_and(|&v| v >> 16 == 2047), "receive size limit programmed (fits the 2 KiB buffers)");
                ck(st.ocp.get(&0xeb58).is_some_and(|v| v & 1 == 0), "classic transmit descriptor format selected");
                ck(!st.ephy.is_empty(), "EPHY table applied");
                ck(st.mdio.get(&0).is_some_and(|&v| v & (1 << 9) != 0 && v & (1 << 12) != 0), "auto-negotiation restarted");
                ck(st.regs.get(&(CHIP_CMD & !3)).is_some_and(|v| v >> 24 & 0x0c == 0x0c), "receiver and transmitter enabled");
                ck(st.regs.get(&RX_CONFIG).is_some_and(|v| v & 0x3f == 0x0e), "receive filter: own address, broadcast, multicast");
            }
            let mut expect = Vec::new();
            let mut ok = true;
            for n in 0..300usize {
                let len = [14, 20, 59, 60, 61, 100, 576, 1000, 1500, MAX_FRAME][n % 10];
                let f = pattern(len, n as u8);
                ok &= nic.transmit(&f);
                let mut p = f.clone();
                p.resize(len.max(60), 0);
                expect.push(p);
            }
            ck(ok && m.st.borrow().sent == expect, "300 frames out in order and padded");
            ck(!nic.transmit(&[0u8; 13]) && !nic.transmit(&alloc::vec![0u8; MAX_FRAME + 1]), "bad sizes refused");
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
            let mut out = Vec::new();
            let mut ok = true;
            for n in 0..200usize {
                let f = pattern(60 + n * 7 % 1400, n as u8);
                ok &= m.inject(&f, 3 << 28, f.len() + 4);
                ok &= nic.receive(&mut out) && out == f;
            }
            ck(ok && !nic.receive(&mut out), "200 frames in, ring wrapped");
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
            ck(stored == RING && got == stored && in_order, "burst fills the whole ring and arrives in order");
            let before = nic.stats.rx_dropped;
            let junk: [(u32, usize); 6] = [(3 << 28, 0), (3 << 28, 17), (3 << 28, 5000), (1 << 29, 100), (3 << 28 | 1 << 21, 100), (1 << 28, 100)];
            for (flags, len) in junk {
                m.inject(&pattern(100, 9), flags, len);
            }
            m.inject(&pattern(300, 7), 3 << 28, 304);
            ck(nic.receive(&mut out) && out == pattern(300, 7) && nic.stats.rx_dropped - before == junk.len() as u64, "runt, oversize, split and errored frames dropped");
            let resets = m.st.borrow().resets;
            drop(nic);
            ck(m.st.borrow().resets == resets + 1, "drop resets the chip");
        }
        // A chip that is not in the supported list must be refused before anything is written to rings.
        let m = Model::new(0x540);
        rep.check(R8169::start(m.clone()).is_err() && m.st.borrow().resets == 0, "r8169: unknown XID refused without touching the chip");
    }
}

/// Run when the kernel command line has `gbe.selftest`.
pub fn boot_args(cmdline: &str) {
    if !cmdline.split_ascii_whitespace().any(|w| w == "gbe.selftest") {
        return;
    }
    let mut rep = Report { fail: 0 };
    run_layout(&IGB_LAYOUT, &mut rep);
    run_layout(&super::igc::IGC_LAYOUT, &mut rep);
    rtl::run(&mut rep);
    super::r8168_selftest::run(&mut rep);
    println!("gbe-selftest: {}", if rep.fail == 0 { "PASSED" } else { "FAILED" });
}
