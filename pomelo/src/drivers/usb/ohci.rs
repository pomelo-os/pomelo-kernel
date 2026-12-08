// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! OHCI (USB 1.1) host controller: HID keyboards, mice and tablets on the root ports.
//!
//! VirtualBox's default USB controller is OHCI (and its EHCI setting adds OHCI companion controllers that carry the
//! full/low-speed devices), so this is what makes a USB keyboard or mouse work there without choosing xHCI.
//! Scope: root ports only (no hubs behind them), control and interrupt transfers, HID class only.  The controller is
//! polled from the timer tick like the xHCI driver (no interrupt is enabled); every wait is bounded and a controller
//! that does not answer is given up on without delaying boot.
//!
//! Memory: one DMA area for the HCCA (256 bytes) and the endpoint descriptors, one for the transfer descriptors and
//! the data buffers.  OHCI pointers are 32 bits wide, so the areas must lie below 4 GiB (the allocator hands out low
//! frames first; if it ever does not, the controller is not used).

use super::hid::{self, Hid};
use super::{Class, DevInfo};
use crate::arch::pic;
use crate::drivers::pci::{self, Bar};
use crate::drivers::virtio::Dma;
use crate::errno::*;
use crate::mm::paging;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

// --- operational registers ------------------------------------------------------
const HC_REVISION: u64 = 0x00;
const HC_CONTROL: u64 = 0x04;
const HC_CMD_STATUS: u64 = 0x08;
const HC_INT_STATUS: u64 = 0x0c;
const HC_INT_DISABLE: u64 = 0x14;
const HC_HCCA: u64 = 0x18;
const HC_CONTROL_HEAD: u64 = 0x20;
const HC_BULK_HEAD: u64 = 0x28;
const HC_FM_INTERVAL: u64 = 0x34;
const HC_PERIODIC_START: u64 = 0x40;
const HC_LS_THRESHOLD: u64 = 0x44;
const HC_RH_DESC_A: u64 = 0x48;
const HC_RH_STATUS: u64 = 0x50;
const HC_RH_PORT: u64 = 0x54;

const CTRL_CLE: u32 = 1 << 4;
const CTRL_PLE: u32 = 1 << 2;
const CTRL_IR: u32 = 1 << 8;
const CTRL_HCFS_MASK: u32 = 3 << 6;
const CTRL_HCFS_OPERATIONAL: u32 = 2 << 6;
const CMD_HCR: u32 = 1;
const CMD_CLF: u32 = 1 << 1;
const CMD_OCR: u32 = 1 << 3;
const INT_WDH: u32 = 1 << 1;

const PORT_CCS: u32 = 1; // read: connected; write: clear port enable
const PORT_PES: u32 = 1 << 1;
const PORT_PRS: u32 = 1 << 4;
const PORT_PPS: u32 = 1 << 8; // write: set port power
const PORT_LSDA: u32 = 1 << 9;
const PORT_CSC: u32 = 1 << 16;
const PORT_PRSC: u32 = 1 << 20;

// --- descriptors -------------------------------------------------------------------
const ED_LOW_SPEED: u32 = 1 << 13;
const ED_SKIP: u32 = 1 << 14;
const ED_DIR_TD: u32 = 0;
const ED_HALT: u32 = 1;
const ED_CARRY: u32 = 2;
const TD_R: u32 = 1 << 18;
const TD_DP_SETUP: u32 = 0;
const TD_DP_OUT: u32 = 1 << 19;
const TD_DP_IN: u32 = 2 << 19;
/// Delay interrupt 0: a completed descriptor reaches the done queue at once (with 7 the controller never writes it back).
const TD_DI_NONE: u32 = 0;
const TD_T_DATA0: u32 = 2 << 24;
const TD_T_DATA1: u32 = 3 << 24;
const TD_CC_SHIFT: u32 = 28;
const TD_NOT_ACCESSED: u32 = 0xf;

// DMA layout.  Area A: HCCA at 0, endpoint descriptors from 0x100.  Area B: transfer descriptors, then buffers.
const ED_BASE: usize = 0x100;
const ED_COUNT: usize = 64;
const TD_COUNT: usize = 96;
const CTL_BUF: usize = 1536; // area B: control data stage (up to 1 KiB) at 1536
const CTL_BUF_LEN: usize = 1024;
const INT_BUF: usize = 2560; // interrupt IN buffers, 64 bytes each
const INT_BUFS: usize = 24;
const MAX_DEVS: usize = 8;
const MAX_EPS: usize = INT_BUFS;
const CTL_TIMEOUT_MS: u64 = 500;
const LIMIT_4G: u64 = 1 << 32;

fn now() -> u64 {
    pic::now_ns()
}

fn wait_ms(ms: u64) {
    let end = now() + ms * 1_000_000;
    while now() < end {
        core::hint::spin_loop();
    }
}

struct IntEp {
    dev: usize,
    ed: usize,
    /// TD currently owned by the controller, and the dummy that ends the queue.
    live: usize,
    dummy: usize,
    buf: usize,
    len: usize,
    owner: Arc<Hid>,
}

#[allow(dead_code)]
struct OhDev {
    port: u8,
    addr: u8,
    ed: usize,
    ctl_dummy: usize,
    low_speed: bool,
    mps0: u16,
}

pub struct Ohci {
    pub index: u8,
    pub name: String,
    base: u64,
    nports: u8,
    a: Dma,
    b: Dma,
    ed_used: u64,
    td_used: u128,
    /// Descriptor ids of the devices by root port (0 = nothing / not ours).
    port_dev: Vec<Option<usize>>,
    /// Ports waiting for the connect debounce: when to enumerate.
    pending: Vec<Option<u64>>,
    buf_used: u32,
    devs: Vec<Option<OhDev>>,
    eps: Vec<IntEp>,
    /// Address 0 endpoint used while enumerating.
    default_ed: usize,
    next_addr: u8,
    int_head: u32,
    ctl_head: u32,
    pci: pci::Device,
    dead: bool,
}

fn rd(base: u64, off: u64) -> u32 {
    // Safety: `base` maps the controller's register BAR (at least 0x100 bytes, checked in `start`).
    unsafe { ((base + off) as *const u32).read_volatile() }
}
fn wr(base: u64, off: u64, v: u32) {
    // Safety: as for `rd`.
    unsafe { ((base + off) as *mut u32).write_volatile(v) }
}

impl Ohci {
    pub fn start(index: u8, dev: pci::Device) -> Result<Box<Ohci>, Errno> {
        let Some(Bar::Memory { addr, size, .. }) = dev.bar(0) else { return Err(ENODEV) };
        if size < 0x100 {
            return Err(ENODEV);
        }
        dev.enable(true, false, true);
        // Safety: the range is inside memory BAR 0 of this PCI function.
        let base = unsafe { paging::ioremap(addr, 0x1000.min(size)) }.ok_or(ENOMEM)?;
        let rev = rd(base, HC_REVISION);
        if rev == 0xffff_ffff || rev & 0xff != 0x10 {
            return Err(ENODEV);
        }
        let a = Dma::alloc(1)?;
        let b = Dma::alloc(1)?;
        if a.phys() + 4096 > LIMIT_4G || b.phys() + 4096 > LIMIT_4G {
            a.leak();
            b.leak();
            return Err(ENOMEM);
        }
        let mut hc = Box::new(Ohci {
            index,
            name: alloc::format!("ohci{}", index),
            base,
            nports: 0,
            a,
            b,
            ed_used: 0,
            td_used: 0,
            port_dev: Vec::new(),
            pending: Vec::new(),
            buf_used: 0,
            devs: (0..MAX_DEVS).map(|_| None).collect(),
            eps: Vec::new(),
            default_ed: 0,
            next_addr: 1,
            int_head: 0,
            ctl_head: 0,
            pci: dev,
            dead: false,
        });
        hc.reset_and_run()?;
        Ok(hc)
    }

    pub fn port_count(&self) -> u8 {
        self.nports
    }

    fn r(&self, off: u64) -> u32 {
        rd(self.base, off)
    }
    fn w(&self, off: u64, v: u32) {
        wr(self.base, off, v)
    }

    // -----------------------------------------------------------------------
    // Bring-up.
    // -----------------------------------------------------------------------

    fn reset_and_run(&mut self) -> Result<(), Errno> {
        // Take the controller from firmware (SMM): ask, wait a bounded time.
        if self.r(HC_CONTROL) & CTRL_IR != 0 {
            self.w(HC_CMD_STATUS, CMD_OCR);
            let end = now() + 100_000_000;
            while self.r(HC_CONTROL) & CTRL_IR != 0 && now() < end {}
        }
        let fm = self.r(HC_FM_INTERVAL);
        self.w(HC_INT_DISABLE, 0xc000_007f);
        self.w(HC_CMD_STATUS, CMD_HCR);
        let end = now() + 10_000_000;
        while self.r(HC_CMD_STATUS) & CMD_HCR != 0 {
            if now() > end {
                println!("{}: controller reset did not finish", self.name);
                return Err(EIO);
            }
        }
        // From here the 2 ms limit of the specification for going operational applies.
        let fi = (fm & 0x3fff).clamp(0x2000, 0x2edf); // frame interval, default 11999 (0x2edf)
        let fi = if fm & 0x3fff == 0 { 0x2edf } else { fi };
        let toggle = (self.r(HC_FM_INTERVAL) ^ 0x8000_0000) & 0x8000_0000;
        let fsmps = ((fi - 210) * 6 / 7) & 0x7fff;
        self.hcca_init();
        self.w(HC_HCCA, self.a.phys() as u32);
        self.w(HC_CONTROL_HEAD, 0);
        self.w(HC_BULK_HEAD, 0);
        self.w(HC_FM_INTERVAL, fi | fsmps << 16 | toggle);
        self.w(HC_PERIODIC_START, fi * 9 / 10);
        self.w(HC_LS_THRESHOLD, 0x628);
        let ctl = (self.r(HC_CONTROL) & !(CTRL_HCFS_MASK | CTRL_CLE | CTRL_PLE | 0x3)) | CTRL_HCFS_OPERATIONAL | CTRL_CLE | CTRL_PLE;
        self.w(HC_CONTROL, ctl);
        self.nports = (self.r(HC_RH_DESC_A) & 0xff).min(15) as u8;
        if self.nports == 0 {
            return Err(ENODEV);
        }
        self.port_dev = alloc::vec![None; self.nports as usize];
        self.pending = alloc::vec![None; self.nports as usize];
        // Power: all ports together; the wait is the descriptor's power-on-to-power-good time.
        let a = self.r(HC_RH_DESC_A);
        self.w(HC_RH_STATUS, 1 << 16);
        for p in 0..self.nports as u64 {
            self.w(HC_RH_PORT + 4 * p, PORT_PPS);
        }
        wait_ms((((a >> 24) & 0xff) as u64 * 2).clamp(2, 100));
        // The default (address 0) endpoint lives in the control list for good, idle (head == tail) between uses.
        let ed = self.alloc_ed().ok_or(ENOMEM)?;
        let dummy = self.alloc_td().ok_or(ENOMEM)?;
        self.default_ed = ed;
        self.ed_write(ed, 0, 8, false, dummy);
        self.link_control(ed);
        Ok(())
    }

    fn hcca_init(&self) {
        for i in 0..64 {
            self.a.write32(i * 4, 0);
        }
    }

    // --- pools ----------------------------------------------------------------------

    fn alloc_ed(&mut self) -> Option<usize> {
        let i = (0..ED_COUNT).find(|i| self.ed_used >> i & 1 == 0)?;
        self.ed_used |= 1 << i;
        Some(i)
    }
    fn free_ed(&mut self, i: usize) {
        self.ed_used &= !(1u64 << i);
    }
    fn alloc_td(&mut self) -> Option<usize> {
        let i = (0..TD_COUNT).find(|i| self.td_used >> i & 1 == 0)?;
        self.td_used |= 1 << i;
        Some(i)
    }
    fn free_td(&mut self, i: usize) {
        self.td_used &= !(1u128 << i);
    }
    fn ed_phys(&self, i: usize) -> u32 {
        (self.a.phys() + (ED_BASE + i * 16) as u64) as u32
    }
    fn td_phys(&self, i: usize) -> u32 {
        (self.b.phys() + (i * 16) as u64) as u32
    }
    fn td_index(&self, phys: u32) -> Option<usize> {
        let off = (phys as u64).checked_sub(self.b.phys())? as usize;
        (off % 16 == 0 && off / 16 < TD_COUNT).then_some(off / 16)
    }
    fn buf_phys(&self, off: usize) -> u32 {
        (self.b.phys() + off as u64) as u32
    }

    /// Fill an endpoint descriptor: function address, endpoint number, speed, max packet size, empty queue at `dummy`.
    fn ed_write(&self, ed: usize, fa: u32, mps: u16, low: bool, dummy: usize) {
        let o = ED_BASE + ed * 16;
        let d0 = fa | ED_DIR_TD | if low { ED_LOW_SPEED } else { 0 } | (mps as u32) << 16;
        self.a.write32(o + 4, self.td_phys(dummy)); // TailP
        self.a.write32(o + 8, self.td_phys(dummy)); // HeadP
        self.a.write32(o + 12, 0);
        self.a.write32(o, d0);
    }

    fn link_control(&mut self, ed: usize) {
        let o = ED_BASE + ed * 16;
        self.a.write32(o + 12, self.ctl_head);
        self.ctl_head = self.ed_phys(ed);
        self.w(HC_CONTROL_HEAD, self.ctl_head);
    }

    fn link_periodic(&mut self, ed: usize) {
        let o = ED_BASE + ed * 16;
        self.a.write32(o + 12, self.int_head);
        self.int_head = self.ed_phys(ed);
        for i in 0..32 {
            self.a.write32(i * 4, self.int_head); // HCCA interrupt table: every slot, so the endpoint is served each frame
        }
    }

    fn td_write(&self, td: usize, flags: u32, buf: u32, len: usize, next: usize) {
        let o = td * 16;
        self.b.write32(o + 4, if len == 0 { 0 } else { buf });
        self.b.write32(o + 8, self.td_phys(next));
        self.b.write32(o + 12, if len == 0 { 0 } else { buf + len as u32 - 1 });
        self.b.write32(o, flags | TD_NOT_ACCESSED << TD_CC_SHIFT);
    }

    // -----------------------------------------------------------------------
    // Control transfers (synchronous, bounded).
    // -----------------------------------------------------------------------

    fn control_on(&mut self, ed: usize, dummy: &mut usize, rt: u8, req: u8, val: u16, idx: u16, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.len() > CTL_BUF_LEN {
            return Err(EINVAL);
        }
        let inbound = rt & 0x80 != 0;
        let len = buf.len();
        // Setup packet at the start of the buffer area, data after it.
        let setup = [rt, req, val as u8, (val >> 8) as u8, idx as u8, (idx >> 8) as u8, len as u8, (len >> 8) as u8];
        self.b.write(CTL_BUF - 16, &setup);
        if !inbound && len > 0 {
            self.b.write(CTL_BUF, buf);
        }
        let t_setup = *dummy;
        let t_data = if len > 0 { Some(self.alloc_td().ok_or(ENOMEM)?) } else { None };
        let (Some(t_status), Some(t_new)) = (self.alloc_td(), self.alloc_td()) else {
            if let Some(t) = t_data {
                self.free_td(t);
            }
            return Err(ENOMEM);
        };
        let first_next = t_data.unwrap_or(t_status);
        self.td_write(t_setup, TD_DP_SETUP | TD_DI_NONE | TD_T_DATA0, self.buf_phys(CTL_BUF - 16), 8, first_next);
        if let Some(t) = t_data {
            let dp = if inbound { TD_DP_IN | TD_R } else { TD_DP_OUT };
            self.td_write(t, dp | TD_DI_NONE | TD_T_DATA1, self.buf_phys(CTL_BUF), len, t_status);
        }
        let st_dp = if inbound && len > 0 { TD_DP_OUT } else { TD_DP_IN };
        self.td_write(t_status, st_dp | TD_DI_NONE | TD_T_DATA1, 0, 0, t_new);
        self.b.write32(t_new * 16, 0);
        self.b.write32(t_new * 16 + 4, 0);
        self.b.write32(t_new * 16 + 8, 0);
        self.b.write32(t_new * 16 + 12, 0);
        let o = ED_BASE + ed * 16;
        // The endpoint is idle (head == tail == t_setup): clear halt/carry, then move the tail to start the transfer.
        self.a.write32(o + 8, self.td_phys(t_setup));
        self.a.write32(o + 4, self.td_phys(t_new));
        self.w(HC_CMD_STATUS, CMD_CLF);
        let end = now() + CTL_TIMEOUT_MS * 1_000_000;
        let mut done = false;
        let mut halted = false;
        loop {
            self.reap();
            let head = self.a.read32(o + 8);
            if head & ED_HALT != 0 {
                halted = true;
                break;
            }
            if head & !0xf == self.td_phys(t_new) {
                done = true;
                break;
            }
            if now() > end {
                break;
            }
        }
        let mut result = Err(EIO);
        let cc_of = |hc: &Ohci, t: usize| hc.b.read32(t * 16) >> TD_CC_SHIFT;
        if done {
            let cc = [Some(t_setup), t_data, Some(t_status)].into_iter().flatten().map(|t| cc_of(self, t)).find(|&c| c != 0);
            match cc {
                None => {
                    let mut got = len;
                    if let Some(t) = t_data {
                        let cbp = self.b.read32(t * 16 + 4);
                        if cbp != 0 {
                            got = len - (self.buf_phys(CTL_BUF) as usize + len - cbp as usize).min(len);
                        }
                    }
                    if inbound && got > 0 {
                        self.b.read(CTL_BUF, &mut buf[..got]);
                    }
                    result = Ok(got);
                }
                Some(c) => result = Err(if c == 4 { EPIPE } else { EIO }),
            }
        }
        if halted || !done {
            // Park the endpoint on the new dummy so that it is idle again, whatever the controller made of the transfer.
            self.a.write32(o + 8, self.td_phys(t_new));
            self.a.write32(o + 4, self.td_phys(t_new));
            wait_ms(2); // the controller may still hold the old descriptors
        }
        self.free_td(t_setup);
        if let Some(t) = t_data {
            self.free_td(t);
        }
        self.free_td(t_status);
        *dummy = t_new;
        result
    }

    fn control_dev(&mut self, dev: usize, rt: u8, req: u8, val: u16, idx: u16, buf: &mut [u8]) -> Result<usize, Errno> {
        let (ed, mut dummy) = {
            let d = self.devs.get(dev).and_then(|d| d.as_ref()).ok_or(ENODEV)?;
            (d.ed, d.ctl_dummy)
        };
        let r = self.control_on(ed, &mut dummy, rt, req, val, idx, buf);
        if let Some(Some(d)) = self.devs.get_mut(dev) {
            d.ctl_dummy = dummy;
        }
        r
    }

    // -----------------------------------------------------------------------
    // Done queue: retire interrupt transfers.
    // -----------------------------------------------------------------------

    /// Acknowledge the controller's done-queue write-back (the queue itself is not used: the live descriptor of every
    /// interrupt endpoint is looked at directly, which cannot be confused by stale queue entries).
    fn reap(&mut self) {
        if self.r(HC_INT_STATUS) & INT_WDH != 0 {
            self.a.write32(0x84, 0);
            self.w(HC_INT_STATUS, INT_WDH);
        }
    }

    /// Retire every interrupt transfer the controller has finished.
    fn poll_eps(&mut self) {
        for i in 0..self.eps.len() {
            let w0 = self.b.read32(self.eps[i].live * 16);
            if w0 >> TD_CC_SHIFT != TD_NOT_ACCESSED {
                self.int_done(i, w0);
            }
        }
    }

    fn int_done(&mut self, i: usize, w0: u32) {
        let cc = w0 >> TD_CC_SHIFT;
        let (ed, live, dummy, buf, len) = {
            let e = &self.eps[i];
            (e.ed, e.live, e.dummy, e.buf, e.len)
        };
        let mut data = [0u8; 64];
        let mut got = 0;
        if cc == 0 {
            let cbp = self.b.read32(live * 16 + 4);
            got = if cbp == 0 { len } else { len - (self.buf_phys(buf) as usize + len - cbp as usize).min(len) };
            self.b.read(buf, &mut data[..got.min(64)]);
        }
        // Re-arm: the old dummy becomes the live descriptor, the retired one the new dummy.
        let o = ED_BASE + ed * 16;
        self.td_write(dummy, TD_DP_IN | TD_R | TD_DI_NONE, self.buf_phys(buf), len, live);
        self.b.write32(live * 16, 0);
        self.b.write32(live * 16 + 4, 0);
        self.b.write32(live * 16 + 8, 0);
        self.b.write32(live * 16 + 12, 0);
        if self.a.read32(o + 8) & ED_HALT != 0 {
            // Error (stall, device gone): restart the queue, keep the data toggle.
            let carry = self.a.read32(o + 8) & ED_CARRY;
            self.a.write32(o + 8, self.td_phys(dummy) | carry);
        }
        self.a.write32(o + 4, self.td_phys(live));
        {
            let e = &mut self.eps[i];
            e.live = dummy;
            e.dummy = live;
        }
        if got > 0 {
            let owner = self.eps[i].owner.clone();
            owner.report(&data[..got.min(64)]);
        }
    }

    // -----------------------------------------------------------------------
    // Ports and devices.
    // -----------------------------------------------------------------------

    fn port_reg(&self, p: usize) -> u64 {
        HC_RH_PORT + 4 * p as u64
    }

    /// Timer-tick entry.
    /// `ports` = also handle connects, disconnects and pending enumerations (the worker); otherwise only transfers.
    pub fn poll(&mut self, ports: bool) {
        if self.dead {
            return;
        }
        self.reap();
        self.poll_eps();
        if !ports {
            return;
        }
        for p in 0..self.nports as usize {
            if let Some(t) = self.pending[p] {
                if now() >= t {
                    self.pending[p] = None;
                    if self.r(self.port_reg(p)) & PORT_CCS != 0 {
                        if let Err(e) = self.enumerate(p) {
                            println!("{}: port {}: enumeration failed (errno {})", self.name, p + 1, e.0);
                        }
                    }
                }
                continue;
            }
            let st = self.r(self.port_reg(p));
            if st & PORT_CSC == 0 {
                continue;
            }
            self.w(self.port_reg(p), PORT_CSC);
            if st & PORT_CCS == 0 {
                self.remove_port(p);
            } else {
                // Connect: let the contacts settle (100 ms, as the specification asks) before the reset; the tick does it.
                self.remove_port(p);
                self.pending[p] = Some(now() + 100_000_000);
            }
        }
    }

    /// Is there a port change or an enumeration waiting that `poll(true)` has to handle?
    pub fn needs_work(&self) -> bool {
        if self.dead {
            return false;
        }
        (0..self.nports as usize).any(|p| self.pending[p].is_some() || self.r(self.port_reg(p)) & PORT_CSC != 0)
    }

    fn unlink(&mut self, ed: usize, periodic: bool) {
        let target = self.ed_phys(ed);
        let next = self.a.read32(ED_BASE + ed * 16 + 12);
        let head = if periodic { self.int_head } else { self.ctl_head };
        if head == target {
            if periodic {
                self.int_head = next;
                for i in 0..32 {
                    self.a.write32(i * 4, next);
                }
            } else {
                self.ctl_head = next;
                self.w(HC_CONTROL_HEAD, next);
            }
            return;
        }
        let mut cur = head;
        for _ in 0..ED_COUNT {
            let Some(off) = (cur as u64).checked_sub(self.a.phys() + ED_BASE as u64).map(|o| o as usize).filter(|o| o % 16 == 0 && o / 16 < ED_COUNT) else { return };
            let n = self.a.read32(ED_BASE + off + 12);
            if n == target {
                self.a.write32(ED_BASE + off + 12, next);
                return;
            }
            cur = n;
        }
    }

    fn remove_port(&mut self, p: usize) {
        self.pending[p] = None;
        let Some(dev) = self.port_dev[p].take() else { return };
        let mut gone = Vec::new();
        self.eps.retain(|e| {
            if e.dev == dev {
                gone.push((e.ed, e.live, e.dummy, e.buf, e.owner.clone()));
                false
            } else {
                true
            }
        });
        let dev_ed = self.devs[dev].take().map(|d| (d.ed, d.ctl_dummy));
        for (ed, ..) in &gone {
            let o = ED_BASE + ed * 16;
            self.a.write32(o, self.a.read32(o) | ED_SKIP);
        }
        if let Some((ed, _)) = dev_ed {
            let o = ED_BASE + ed * 16;
            self.a.write32(o, self.a.read32(o) | ED_SKIP);
        }
        wait_ms(2); // the controller finishes the pass over its lists
        for (ed, live, dummy, buf, owner) in gone {
            <Hid as Class>::removed(&owner);
            self.unlink(ed, true);
            self.free_td(live);
            self.free_td(dummy);
            self.free_ed(ed);
            self.buf_used &= !(1 << ((buf - INT_BUF) / 64));
        }
        if let Some((ed, dummy)) = dev_ed {
            self.unlink(ed, false);
            self.free_td(dummy);
            self.free_ed(ed);
        }
        println!("{}: port {}: device removed", self.name, p + 1);
    }

    fn reset_port(&mut self, p: usize) -> Result<bool, Errno> {
        let reg = self.port_reg(p);
        self.w(reg, PORT_PRS);
        let end = now() + 100_000_000;
        while self.r(reg) & PORT_PRSC == 0 {
            if now() > end {
                return Err(EIO);
            }
        }
        self.w(reg, PORT_PRSC);
        wait_ms(10); // reset recovery
        let st = self.r(reg);
        if st & PORT_CCS == 0 || st & PORT_PES == 0 {
            return Err(ENODEV);
        }
        Ok(st & PORT_LSDA != 0)
    }

    fn string(&mut self, dev: usize, index: u8) -> String {
        if index == 0 {
            return String::new();
        }
        let mut b = [0u8; 64];
        let Ok(n) = self.control_dev(dev, 0x80, 6, 0x0300 | index as u16, 0x0409, &mut b) else { return String::new() };
        let n = n.min(64);
        if n < 2 || b[1] != 3 {
            return String::new();
        }
        b[2..(b[0] as usize).min(n)].chunks_exact(2).map(|c| if c[1] == 0 && (0x20..0x7f).contains(&c[0]) { c[0] as char } else { '?' }).collect()
    }

    fn enumerate(&mut self, p: usize) -> Result<(), Errno> {
        let low = self.reset_port(p)?;
        let ed = self.default_ed;
        // Address 0: learn the endpoint-0 packet size from the first 8 bytes of the device descriptor.
        let o = ED_BASE + ed * 16;
        let mps_guess: u16 = if low { 8 } else { 64 };
        self.a.write32(o, ED_SKIP);
        wait_ms(2);
        self.a.write32(o, (if low { ED_LOW_SPEED } else { 0 }) | (mps_guess as u32) << 16);
        let mut dummy = {
            // The default endpoint's idle dummy is its current head.
            let head = self.a.read32(o + 8) & !0xf;
            self.td_index(head).ok_or(EIO)?
        };
        let mut d8 = [0u8; 8];
        let n = self.control_on(ed, &mut dummy, 0x80, 6, 0x0100, 0, &mut d8)?;
        if n < 8 || d8[1] != 1 {
            return Err(EIO);
        }
        let mps0 = if matches!(d8[7], 8 | 16 | 32 | 64) { d8[7] as u16 } else { 8 };
        self.a.write32(o, ED_SKIP);
        wait_ms(2);
        self.a.write32(o, (if low { ED_LOW_SPEED } else { 0 }) | (mps0 as u32) << 16);
        let slot = (0..MAX_DEVS).find(|&i| self.devs[i].is_none()).ok_or(ENOSPC)?;
        let addr = self.next_addr;
        self.next_addr = if self.next_addr >= 127 { 1 } else { self.next_addr + 1 };
        self.control_on(ed, &mut dummy, 0x00, 5, addr as u16, 0, &mut [])?;
        wait_ms(3); // SET_ADDRESS recovery
        // The device's own endpoint 0.
        let dd = self.alloc_td().ok_or(ENOMEM)?;
        let ded = self.alloc_ed().ok_or(ENOMEM)?;
        self.ed_write(ded, addr as u32, mps0, low, dd);
        self.link_control(ded);
        self.devs[slot] = Some(OhDev { port: p as u8, addr, ed: ded, ctl_dummy: dd, low_speed: low, mps0 });
        let r = self.setup_device(slot, p);
        if r.is_err() || self.port_dev[p] != Some(slot) {
            // Failed, or nothing to drive (hub, no HID interface): give the endpoint back.
            if let Some(d) = self.devs[slot].take() {
                let o = ED_BASE + d.ed * 16;
                self.a.write32(o, self.a.read32(o) | ED_SKIP);
                wait_ms(2);
                self.unlink(d.ed, false);
                self.free_td(d.ctl_dummy);
                self.free_ed(d.ed);
            }
        }
        r
    }

    fn setup_device(&mut self, slot: usize, p: usize) -> Result<(), Errno> {
        let mut dd = [0u8; 18];
        let n = self.control_dev(slot, 0x80, 6, 0x0100, 0, &mut dd)?;
        if n < 18 {
            return Err(EIO);
        }
        let mut c9 = [0u8; 9];
        self.control_dev(slot, 0x80, 6, 0x0200, 0, &mut c9)?;
        let total = (u16::from_le_bytes([c9[2], c9[3]]) as usize).clamp(9, CTL_BUF_LEN);
        let mut cfg = alloc::vec![0u8; total];
        let got = self.control_dev(slot, 0x80, 6, 0x0200, 0, &mut cfg)?;
        cfg.truncate(got);
        let mut info = DevInfo::parse(&dd, &cfg).ok_or(EIO)?;
        info.product = self.string(slot, dd[15]);
        info.manufacturer = self.string(slot, dd[14]);
        let (addr, low) = self.devs[slot].as_ref().map(|d| (d.addr, d.low_speed)).ok_or(ENODEV)?;
        println!(
            "usb {}-{}: {:04x}:{:04x} \"{}\" {} speed, ohci port {} ({} interfaces)",
            self.index + 1,
            addr,
            info.vid,
            info.pid,
            info.product,
            if low { "low" } else { "full" },
            p + 1,
            info.interfaces.len()
        );
        if info.class == 9 {
            println!("{}: hubs behind an OHCI port are not supported (attach the device directly)", self.name);
            return Ok(());
        }
        self.control_dev(slot, 0x00, 9, info.config_value as u16, 0, &mut [])?;
        self.port_dev[p] = Some(slot);
        let ifaces: Vec<_> = info.interfaces.iter().filter(|i| i.alt == 0 && i.class == 3).cloned().collect();
        for iface in ifaces {
            if self.eps.len() >= MAX_EPS {
                break;
            }
            let phys = alloc::format!("usb-ohci{}-{}/input{}", self.index, addr, iface.number);
            let Some((hid, ep_addr)) = hid::build(&info, &iface, phys, &mut |rt, req, val, idx, buf| self.control_dev(slot, rt, req, val, idx, buf).ok()) else {
                continue;
            };
            let ep = iface.eps.iter().find(|e| e.addr == ep_addr);
            let len = ep.map(|e| (e.mps as usize).clamp(1, 64)).unwrap_or(8);
            if let Err(e) = self.start_int(slot, ep_addr, len, hid.clone(), low) {
                println!("{}: cannot start the interrupt endpoint (errno {})", self.name, e.0);
                <Hid as Class>::removed(&hid);
            }
        }
        Ok(())
    }

    fn start_int(&mut self, dev: usize, ep_addr: u8, len: usize, owner: Arc<Hid>, low: bool) -> Result<(), Errno> {
        let addr = self.devs[dev].as_ref().ok_or(ENODEV)?.addr;
        let ed = self.alloc_ed().ok_or(ENOMEM)?;
        let (Some(live), Some(dummy)) = (self.alloc_td(), self.alloc_td()) else { return Err(ENOMEM) };
        let bi = (0..INT_BUFS).find(|i| self.buf_used >> i & 1 == 0).ok_or(ENOMEM)?;
        self.buf_used |= 1 << bi;
        let buf = INT_BUF + bi * 64;
        self.td_write(live, TD_DP_IN | TD_R | TD_DI_NONE, self.buf_phys(buf), len, dummy);
        for t in [dummy] {
            for k in 0..4 {
                self.b.write32(t * 16 + k * 4, 0);
            }
        }
        let o = ED_BASE + ed * 16;
        let d0 = addr as u32 | ((ep_addr & 0xf) as u32) << 7 | if low { ED_LOW_SPEED } else { 0 } | (len as u32) << 16;
        self.a.write32(o + 4, self.td_phys(dummy));
        self.a.write32(o + 8, self.td_phys(live));
        self.a.write32(o + 12, 0);
        self.a.write32(o, d0);
        self.eps.push(IntEp { dev, ed, live, dummy, buf, len, owner });
        self.link_periodic(ed);
        Ok(())
    }

    /// First scan after bring-up: devices that are already plugged in.
    pub fn scan_ports(&mut self) {
        for p in 0..self.nports as usize {
            let st = self.r(self.port_reg(p));
            if st & PORT_CCS != 0 {
                self.w(self.port_reg(p), PORT_CSC);
                if let Err(e) = self.enumerate(p) {
                    println!("{}: port {}: enumeration failed (errno {})", self.name, p + 1, e.0);
                }
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.dead = true;
        let eps = core::mem::take(&mut self.eps);
        for e in eps {
            <Hid as Class>::removed(&e.owner);
        }
        // Reset the controller (it stops all DMA), then the memory can go back to the allocator.
        self.w(HC_CONTROL, 0);
        self.w(HC_CMD_STATUS, CMD_HCR);
        let end = now() + 10_000_000;
        while self.r(HC_CMD_STATUS) & CMD_HCR != 0 && now() < end {}
        self.w(HC_HCCA, 0);
        let (a, b) = (core::mem::replace(&mut self.a, Dma::empty()), core::mem::replace(&mut self.b, Dma::empty()));
        if self.r(HC_CMD_STATUS) & CMD_HCR != 0 {
            // The controller did not stop: never give its memory back.
            a.leak();
            b.leak();
        }
        let _ = &self.pci;
    }
}
