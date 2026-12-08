// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! xHCI host controller (USB 3.x register interface; also drives USB 2 devices).
//!
//! Polled like every driver here: the controller's interrupts stay off and the
//! event ring is drained from the timer tick (`Xhci::process_events`) and from
//! the loops that wait for a command or transfer.  One synchronous transfer
//! (control or bulk) per endpoint at a time; "continuous IN" endpoints (hub
//! status, HID reports, serial input) keep one TRB posted permanently.
//!
//! The controller and the attached devices are untrusted: every length,
//! pointer and index read from a register, an event or a descriptor is
//! checked, every wait has a time-out, and a controller that stops answering
//! commands is marked dead (its devices then fail with `EIO`).

mod iso;

use super::{DevInfo, Owner};
use crate::drivers::pci::{self, Bar};
use crate::drivers::virtio::Dma;
use crate::drivers::Deadline;
use crate::errno::*;
use crate::mm::paging;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

// --- capability registers -------------------------------------------------
const CAP_LENGTH: u64 = 0x00;
const CAP_HCSPARAMS1: u64 = 0x04;
const CAP_HCSPARAMS2: u64 = 0x08;
const CAP_HCCPARAMS1: u64 = 0x10;
const CAP_DBOFF: u64 = 0x14;
const CAP_RTSOFF: u64 = 0x18;

// --- operational registers (offset from CAPLENGTH) ---------------------------
const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_CRCR: u64 = 0x18;
const CRCR_CA: u64 = 1 << 2;
const CRCR_CRR: u32 = 1 << 3;
const CMD_ABORT_TIMEOUT_MS: u64 = 2000;
const OP_DCBAAP: u64 = 0x30;
const OP_CONFIG: u64 = 0x38;
const OP_PORTS: u64 = 0x400;

const CMD_RUN: u32 = 1;
const CMD_RESET: u32 = 1 << 1;
const STS_HALTED: u32 = 1;
const STS_NOT_READY: u32 = 1 << 11;

// --- PORTSC ---------------------------------------------------------------------
const PORT_CCS: u32 = 1;
const PORT_PED: u32 = 1 << 1;
const PORT_RESET: u32 = 1 << 4;
const PORT_POWER: u32 = 1 << 9;
const PORT_CSC: u32 = 1 << 17;
const PORT_PRC: u32 = 1 << 21;
/// All the RW1C change bits (17..=23) plus PED (RW1C too: writing 1 disables the port).
const PORT_W1C: u32 = 0x00fe_0000 | PORT_PED;
/// Bits that read back what was written and must be preserved across a write.
const PORT_KEEP: u32 = PORT_POWER | (3 << 14) | (7 << 25);

// --- TRB types -------------------------------------------------------------------
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const CMD_ENABLE_SLOT: u32 = 9;
const CMD_DISABLE_SLOT: u32 = 10;
const CMD_ADDRESS_DEVICE: u32 = 11;
const CMD_CONFIGURE_EP: u32 = 12;
const CMD_EVALUATE: u32 = 13;
const CMD_RESET_EP: u32 = 14;
const CMD_STOP_EP: u32 = 15;
const CMD_SET_TR_DEQUEUE: u32 = 16;
const EV_TRANSFER: u32 = 32;
const EV_COMMAND: u32 = 33;
const EV_PORT_STATUS: u32 = 34;

const TRB_CYCLE: u32 = 1;
const TRB_TC: u32 = 1 << 1;
const TRB_ISP: u32 = 1 << 2;
const TRB_CHAIN: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;

pub const CC_SUCCESS: u8 = 1;
pub const CC_STALL: u8 = 6;
pub const CC_SHORT: u8 = 13;

/// TRBs per ring segment (one page); the last one is the link TRB.
const RING_TRBS: usize = 256;
/// Largest control/bulk transfer per call (the bounce buffer).
pub const BOUNCE_PAGES: usize = 32;
pub const BOUNCE_BYTES: usize = BOUNCE_PAGES * 4096;
const CMD_TIMEOUT_MS: u64 = 3000;
pub const XFER_TIMEOUT_MS: u64 = 2000;

/// Test hook `usb.xhci.failfirst=1`: the first enumeration attempt of every root-port device fails
/// artificially (after Address Device), so the retry path runs.
pub static FAILFIRST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Test hook `usb.xhci.stall=N` (N = 1: every control transfer during enumeration is slow, 300 ms extra; N = 2: devices on
/// root port 2 never answer a control transfer, so each enumeration step runs into its timeout; N = 3: both).
/// Test hook: the N-th command (1-based, 0 = none) is never started.
pub static CMDHANG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub static STALL: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
/// Enumeration attempts per root-port connect (first try + retries) and the delays before the retries.
const ENUM_ATTEMPTS: u8 = 3;
const RETRY_DELAY_MS: [u64; 2] = [100, 200];
/// No retry is scheduled when it would end later than this after the connect was seen.
const RETRY_BUDGET_MS: u64 = 1000;
/// Control transfers during enumeration give up sooner than ordinary ones.
const ENUM_XFER_TIMEOUT_MS: u64 = 400;

/// A root-port enumeration waiting for its retry time (handled from the timer tick, never by sleeping).
struct Retry {
    port: u8,
    /// Attempt number the retry will be (1 = first retry).
    attempt: u8,
    due: Deadline,
    /// Time since the first attempt started, for the overall budget.
    budget: Deadline,
}

/// Slot ids and device ids in the controller's tables.
pub type SlotId = u8;

fn dci_of(ep_addr: u8) -> usize {
    ((ep_addr & 0xf) as usize) * 2 + (ep_addr >> 7) as usize
}

// ---------------------------------------------------------------------------
// Registers.
// ---------------------------------------------------------------------------

struct Regs {
    base: u64,
    len: u64,
}

impl Regs {
    fn at(&self, off: u64, size: u64) -> u64 {
        assert!(off % size == 0 && off.checked_add(size).is_some_and(|e| e <= self.len), "xhci: register access {off:#x} out of range");
        self.base + off
    }
    fn r32(&self, off: u64) -> u32 {
        // Safety: `at` proved the access lies inside the mapping made by ioremap (permanent).
        unsafe { (self.at(off, 4) as *const u32).read_volatile() }
    }
    fn w32(&self, off: u64, v: u32) {
        // Safety: as for `r32`.
        unsafe { (self.at(off, 4) as *mut u32).write_volatile(v) }
    }
    fn w64(&self, off: u64, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }
    fn covers(&self, off: u64, size: u64) -> bool {
        off.checked_add(size).is_some_and(|e| e <= self.len)
    }
}

// ---------------------------------------------------------------------------
// Rings.
// ---------------------------------------------------------------------------

pub struct Ring {
    dma: Dma,
    idx: usize,
    cycle: bool,
}

impl Ring {
    fn new() -> Result<Ring, Errno> {
        Ok(Ring { dma: Dma::alloc(1)?, idx: 0, cycle: true })
    }

    fn phys(&self) -> u64 {
        self.dma.phys()
    }

    /// Physical address of the next TRB to be written, with the cycle state (for dequeue pointers).
    fn dequeue_ptr(&self) -> u64 {
        // A pending wrap (idx at the link slot) means the next TRB is slot 0 with the flipped cycle.
        let (idx, cycle) = if self.idx == RING_TRBS - 1 { (0, !self.cycle) } else { (self.idx, self.cycle) };
        self.dma.phys() + idx as u64 * 16 + cycle as u64
    }

    /// Append a TRB; returns its physical address.  The cycle bit is written
    /// last so the controller never sees a half-written TRB.
    fn push(&mut self, param: u64, status: u32, control: u32) -> u64 {
        if self.idx == RING_TRBS - 1 {
            // Chain bit of the link follows the TRB about to be queued, so a TD may span the wrap.
            let link = (TRB_LINK << 10) | TRB_TC | (control & TRB_CHAIN) | self.cycle as u32;
            self.dma.write64(self.idx * 16, self.dma.phys());
            self.dma.write32(self.idx * 16 + 8, 0);
            self.dma.write32(self.idx * 16 + 12, link);
            self.cycle = !self.cycle;
            self.idx = 0;
        }
        let off = self.idx * 16;
        self.dma.write64(off, param);
        self.dma.write32(off + 8, status);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.dma.write32(off + 12, (control & !TRB_CYCLE) | self.cycle as u32);
        self.idx += 1;
        self.dma.phys() + off as u64
    }
}

// ---------------------------------------------------------------------------
// Per-device state.
// ---------------------------------------------------------------------------

/// A transfer in flight on a control/bulk endpoint.
struct Td {
    /// (physical address, length) of each TRB, in order.
    trbs: Vec<(u64, u32)>,
    control: bool,
    /// Residual reported for the data stage of a control transfer.
    data_resid: Option<u32>,
    total_data: u32,
    /// Asynchronous (usbfs) transfer: owns its buffer, completion arrives as `Note::Urb`.
    async_buf: Option<Dma>,
    inbound: bool,
}

#[derive(Clone, Copy)]
pub struct Done {
    pub cc: u8,
    /// Bytes actually transferred in the data stage / bulk TD.
    pub actual: usize,
}

/// TRBs posted permanently on an IN endpoint (interrupt or bulk): `trbs.len()` buffers of
/// `stride` bytes each, so a burst of frames survives between two polls.
struct Continuous {
    buf: Dma,
    len: u32,
    stride: usize,
    /// (TRB physical address, posted) per buffer.
    trbs: Vec<(u64, bool)>,
    errors: u32,
}

#[derive(Default)]
struct Ep {
    ring: Option<Ring>,
    td: Option<Td>,
    done: Option<Done>,
    cont: Option<Continuous>,
    iso: Option<iso::IsoStream>,
    owner: Owner,
    /// Endpoint context parameters, for rebuilding the input context.
    ty: u8,
    mps: u16,
    interval: u8,
    max_burst: u8,
}

pub struct Slot {
    pub id: SlotId,
    pub generation: u32,
    pub port: u8,
    pub route: u32,
    pub speed: u8,
    pub depth: u8,
    pub parent: Option<SlotId>,
    tt: (u8, u8),
    dev_ctx: Dma,
    in_ctx: Dma,
    eps: Vec<Ep>,
    pub info: DevInfo,
    /// For hubs: child slot per downstream port (index 0 = port 1).
    pub children: Vec<Option<SlotId>>,
    pub hub_ports: u8,
    pub hub_tt_think: u8,
    /// Transfers that timed out; a device that keeps doing so is dropped (see `faulty_slots`).
    faults: u8,
    /// Interfaces claimed through usbfs (bit per interface number).
    claimed: u32,
    /// Kernel driver bound to each interface, for usbfs GETDRIVER / DISCONNECT.
    pub iface_drivers: Vec<(u8, Arc<dyn super::Class>)>,
    /// Alternate setting selected per interface (only those that left 0).
    alts: Vec<(u8, u8)>,
    /// Kernel drivers bound to this device (told when it goes away).
    pub classes: Vec<alloc::sync::Arc<dyn super::Class>>,
}

/// Something the event ring told us, to be handled outside the event loop.
pub enum Note {
    PortChange(u8),
    /// Data from a continuous IN endpoint.
    In { slot: SlotId, generation: u32, dci: usize, data: Vec<u8> },
    /// An asynchronous transfer finished (`data` holds what an IN transfer received).
    Urb { slot: SlotId, generation: u32, dci: usize, cc: u8, data: Vec<u8> },
}

pub struct Xhci {
    pub index: u8,
    pub name: alloc::string::String,
    regs: Regs,
    op: u64,
    rt: u64,
    db: u64,
    ctx_size: usize,
    max_slots: u8,
    pub max_ports: u8,
    /// Per root port: true if it is a USB 3 port (from the Supported Protocol capabilities).
    port_usb3: Vec<bool>,
    dcbaa: Dma,
    scratch_array: Dma,
    scratch: Vec<Dma>,
    cmd: Ring,
    cmd_trb: u64,
    cmd_result: Option<(u8, u8)>,
    erst: Dma,
    ev: Dma,
    ev_idx: usize,
    ev_cycle: bool,
    slots: Vec<Option<Box<Slot>>>,
    bounce: Dma,
    pub notes: VecDeque<Note>,
    dead: bool,
    cmd_count: u32,
    cmd_timeouts: u32,
    next_gen: u32,
    pci: pci::Device,
    running: bool,
    /// Enumeration progress for diagnostics: current step and completion code of the last failure (0 = none/timeout).
    step: &'static str,
    last_cc: u8,
    /// Timeout of control transfers (shortened while a device is being enumerated).
    ctl_timeout: u64,
    /// Make the current enumeration fail artificially (`usb.xhci.failfirst`).
    inject: bool,
    /// The enumeration in progress is a retry (extra recovery delays).
    retrying: bool,
    retries: Vec<Retry>,
    /// Hub ports whose state has to be looked at (status change reported, or a hub just came up): handled one at a time
    /// by the USB worker, each can mean a port reset and a full device enumeration.
    pub hub_ports: VecDeque<(SlotId, u8)>,
}

impl Xhci {
    // -----------------------------------------------------------------------
    // Bring-up and tear-down.
    // -----------------------------------------------------------------------

    pub fn start(index: u8, dev: pci::Device) -> Result<Box<Xhci>, Errno> {
        let Some(Bar::Memory { addr, size, .. }) = dev.bar(0) else { return Err(ENODEV) };
        dev.enable(true, false, true);
        let mapped = size.min(1 << 16);
        if mapped < 0x440 {
            return Err(ENODEV);
        }
        // Safety: the range is inside memory BAR 0 of this PCI function.
        let base = unsafe { paging::ioremap(addr, mapped) }.ok_or(ENOMEM)?;
        let regs = Regs { base, len: mapped };
        let caplen = regs.r32(CAP_LENGTH) & 0xff;
        let version = regs.r32(CAP_LENGTH) >> 16;
        if caplen < 0x20 || caplen as u64 + OP_PORTS > mapped || version == 0xffff || version == 0 {
            return Err(ENODEV);
        }
        let hcs1 = regs.r32(CAP_HCSPARAMS1);
        let hcs2 = regs.r32(CAP_HCSPARAMS2);
        let hcc1 = regs.r32(CAP_HCCPARAMS1);
        let max_slots = (hcs1 & 0xff) as u8;
        let max_ports = (hcs1 >> 24) as u8;
        if max_slots == 0 || max_ports == 0 {
            return Err(ENODEV);
        }
        let op = caplen as u64;
        let rt = (regs.r32(CAP_RTSOFF) & !0x1f) as u64;
        let db = (regs.r32(CAP_DBOFF) & !3) as u64;
        if !regs.covers(op + OP_PORTS + 0x10 * max_ports as u64, 4)
            || !regs.covers(rt + 0x20 + 0x20, 4)
            || !regs.covers(db + 4 * (max_slots as u64 + 1), 4)
        {
            return Err(ENODEV);
        }
        let ctx_size = if hcc1 & 4 != 0 { 64 } else { 32 };
        let scratch_n = (((hcs2 >> 21) & 0x1f) << 5 | (hcs2 >> 27) & 0x1f) as usize;

        let mut hc = Box::new(Xhci {
            index,
            name: alloc::format!("xhci{}", index),
            regs,
            op,
            rt,
            db,
            ctx_size,
            max_slots,
            max_ports,
            port_usb3: alloc::vec![false; max_ports as usize + 1],
            dcbaa: Dma::alloc(1)?,
            scratch_array: Dma::empty(),
            scratch: Vec::new(),
            cmd: Ring::new()?,
            cmd_trb: 0,
            cmd_result: None,
            erst: Dma::alloc(1)?,
            ev: Dma::alloc(1)?,
            ev_idx: 0,
            ev_cycle: true,
            slots: (0..=max_slots as usize).map(|_| None).collect(),
            bounce: Dma::alloc(BOUNCE_PAGES)?,
            notes: VecDeque::new(),
            dead: false,
            cmd_count: 0,
            cmd_timeouts: 0,
            next_gen: 1,
            pci: dev,
            running: false,
            step: "",
            last_cc: 0,
            ctl_timeout: XFER_TIMEOUT_MS,
            inject: false,
            retrying: false,
            retries: Vec::new(),
            hub_ports: VecDeque::new(),
        });
        hc.parse_extended_caps(hcc1);
        hc.reset()?;
        hc.regs.w32(hc.op + OP_CONFIG, max_slots as u32);

        if scratch_n > 0 {
            // Controller scratch memory: one page per entry (we only support 4 KiB controller pages).
            if scratch_n > 1023 {
                return Err(ENODEV);
            }
            hc.scratch_array = Dma::alloc((scratch_n * 8).div_ceil(4096))?;
            for i in 0..scratch_n {
                let page = Dma::alloc(1)?;
                hc.scratch_array.write64(i * 8, page.phys());
                hc.scratch.push(page);
            }
            hc.dcbaa.write64(0, hc.scratch_array.phys());
        }
        hc.regs.w64(hc.op + OP_DCBAAP, hc.dcbaa.phys());
        hc.regs.w64(hc.op + OP_CRCR, hc.cmd.phys() | 1);
        // One event ring segment, interrupter 0.
        hc.erst.write64(0, hc.ev.phys());
        hc.erst.write32(8, RING_TRBS as u32);
        let ir = hc.rt + 0x20;
        hc.regs.w32(ir, 3); // IMAN: clear IP, interrupts stay disabled in USBCMD
        hc.regs.w32(ir + 8, 1); // ERSTSZ
        hc.regs.w64(ir + 0x18, hc.ev.phys()); // ERDP
        hc.regs.w64(ir + 0x10, hc.erst.phys()); // ERSTBA (last: arms the ring)
        hc.regs.w32(hc.op + OP_USBCMD, CMD_RUN);
        let mut d = Deadline::after_ms(500);
        while hc.regs.r32(hc.op + OP_USBSTS) & STS_HALTED != 0 {
            if d.expired() {
                return Err(ETIMEDOUT);
            }
        }
        hc.running = true;
        // Ports may need power.
        for p in 1..=max_ports {
            let v = hc.portsc(p);
            if v & PORT_POWER == 0 {
                hc.set_portsc(p, PORT_POWER);
            }
        }
        if (0..max_ports).any(|p| hc.portsc(p + 1) & PORT_POWER == 0) {
            delay_ms(20);
        }
        Ok(hc)
    }

    fn parse_extended_caps(&mut self, hcc1: u32) {
        let mut off = ((hcc1 >> 16) as u64) * 4;
        for _ in 0..32 {
            if off == 0 || !self.regs.covers(off, 12) {
                break;
            }
            let head = self.regs.r32(off);
            match head & 0xff {
                1 => {
                    // BIOS hand-off: ask for ownership and wait for the firmware to let go.
                    self.regs.w32(off, head | (1 << 24));
                    let mut d = Deadline::after_ms(1000);
                    while self.regs.r32(off) & (1 << 16) != 0 && !d.expired() {}
                }
                2 => {
                    let major = (head >> 24) as u8;
                    let w2 = self.regs.r32(off + 8);
                    let (first, count) = ((w2 & 0xff) as usize, ((w2 >> 8) & 0xff) as usize);
                    if major == 3 {
                        for p in first..(first + count).min(self.max_ports as usize + 1) {
                            self.port_usb3[p] = true;
                        }
                    }
                }
                _ => {}
            }
            let next = (head >> 8) & 0xff;
            if next == 0 {
                break;
            }
            off += next as u64 * 4;
        }
    }

    fn reset(&mut self) -> Result<(), Errno> {
        let cmd = self.regs.r32(self.op + OP_USBCMD);
        self.regs.w32(self.op + OP_USBCMD, cmd & !CMD_RUN);
        let mut d = Deadline::after_ms(500);
        while self.regs.r32(self.op + OP_USBSTS) & STS_HALTED == 0 {
            if d.expired() {
                return Err(ETIMEDOUT);
            }
        }
        self.regs.w32(self.op + OP_USBCMD, CMD_RESET);
        let mut d = Deadline::after_ms(1000);
        while self.regs.r32(self.op + OP_USBCMD) & CMD_RESET != 0 || self.regs.r32(self.op + OP_USBSTS) & STS_NOT_READY != 0 {
            if d.expired() {
                return Err(ETIMEDOUT);
            }
        }
        Ok(())
    }

    /// Stop the controller and free everything it could still be using.
    pub fn shutdown(&mut self) {
        for id in 1..self.slots.len() {
            if let Some(slot) = self.slots[id].take() {
                for c in &slot.classes {
                    c.removed();
                }
            }
        }
        self.notes.clear();
        let stopped = self.reset().is_ok();
        self.running = false;
        if !stopped {
            // Cannot prove the controller stopped: it may still write to its rings.
            println!("{}: controller did not stop; leaking its DMA memory", self.name);
            for s in self.slots.iter_mut() {
                if let Some(s) = s.take() {
                    core::mem::forget(s);
                }
            }
            for d in [&mut self.dcbaa, &mut self.scratch_array, &mut self.erst, &mut self.ev, &mut self.bounce] {
                core::mem::replace(d, Dma::empty()).leak();
            }
            for d in core::mem::take(&mut self.scratch) {
                d.leak();
            }
            let ring = core::mem::replace(&mut self.cmd, Ring { dma: Dma::empty(), idx: 0, cycle: true });
            ring.dma.leak();
        }
        let _ = self.pci; // bus mastering stays on; the controller is in reset
    }

    // -----------------------------------------------------------------------
    // Registers, doorbells, rings.
    // -----------------------------------------------------------------------

    fn portsc(&self, port: u8) -> u32 {
        self.regs.r32(self.op + OP_PORTS + 0x10 * (port as u64 - 1))
    }

    /// Write PORTSC keeping the preserved bits and without touching any RW1C bit but those in `set`.
    fn set_portsc(&self, port: u8, set: u32) {
        let cur = self.portsc(port);
        self.regs.w32(self.op + OP_PORTS + 0x10 * (port as u64 - 1), (cur & PORT_KEEP) | set);
    }

    fn ring_db(&self, slot: u8, target: u32) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.regs.w32(self.db + 4 * slot as u64, target);
    }

    /// Controller-side endpoint reset (clears a halted state) without touching the device.
    pub fn reset_ep(&mut self, slot: u8, ep_addr: u8) -> Result<(), Errno> {
        self.reset_endpoint(slot, dci_of(ep_addr))
    }

    /// Mark interface `n` as claimed by a user-space driver; false if somebody else has it.
    pub fn claim(&mut self, slot: u8, n: u8) -> bool {
        let Some(s) = self.slot_mut(slot) else { return false };
        if n >= 32 || s.claimed & (1 << n) != 0 {
            return false;
        }
        s.claimed |= 1 << n;
        true
    }

    pub fn release_claim(&mut self, slot: u8, n: u8) {
        if let Some(s) = self.slot_mut(slot) {
            if n < 32 {
                s.claimed &= !(1 << n);
            }
        }
    }

    pub fn slot_count(&self) -> u8 {
        self.max_slots
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    pub fn slot(&self, id: SlotId) -> Option<&Slot> {
        self.slots.get(id as usize).and_then(|s| s.as_deref())
    }

    pub fn slot_mut(&mut self, id: SlotId) -> Option<&mut Slot> {
        self.slots.get_mut(id as usize).and_then(|s| s.as_deref_mut())
    }

    /// Slot `id` if it still is the device generation `generation`.
    pub fn slot_gen(&self, id: SlotId, generation: u32) -> Option<&Slot> {
        self.slot(id).filter(|s| s.generation == generation)
    }

    /// Devices that timed out three times: unresponsive, to be disconnected by the caller.
    pub fn faulty_slots(&self) -> Vec<SlotId> {
        self.slot_ids().into_iter().filter(|&i| self.slot(i).is_some_and(|s| s.faults >= 3)).collect()
    }

    pub fn slot_ids(&self) -> Vec<SlotId> {
        (1..self.slots.len()).filter(|&i| self.slots[i].is_some()).map(|i| i as u8).collect()
    }

    // -----------------------------------------------------------------------
    // Event ring.
    // -----------------------------------------------------------------------

    /// Drain the event ring, recording completions and notes.
    pub fn process_events(&mut self) {
        self.process_events_n(4 * RING_TRBS);
    }

    /// Like `process_events`, at most `max` events (interrupt context: bounded work per call).
    pub fn process_events_n(&mut self, max: usize) {
        if !self.running {
            return;
        }
        let mut any = false;
        for _ in 0..max {
            let off = self.ev_idx * 16;
            let control = self.ev.read32(off + 12);
            if (control & 1 != 0) != self.ev_cycle {
                break;
            }
            let mut p = [0u8; 8];
            self.ev.read(off, &mut p);
            let param = u64::from_le_bytes(p);
            let status = self.ev.read32(off + 8);
            self.ev_idx += 1;
            if self.ev_idx == RING_TRBS {
                self.ev_idx = 0;
                self.ev_cycle = !self.ev_cycle;
            }
            any = true;
            match (control >> 10) & 0x3f {
                EV_TRANSFER => self.transfer_event(param, status, control),
                EV_COMMAND => {
                    if param == self.cmd_trb {
                        self.cmd_result = Some(((status >> 24) as u8, (control >> 24) as u8));
                    }
                }
                EV_PORT_STATUS => {
                    let port = (param >> 24) as u8;
                    if port >= 1 && port <= self.max_ports {
                        self.notes.push_back(Note::PortChange(port));
                    }
                }
                _ => {}
            }
        }
        if any {
            let erdp = self.ev.phys() + self.ev_idx as u64 * 16;
            self.regs.w64(self.rt + 0x20 + 0x18, erdp | (1 << 3));
        }
    }

    fn transfer_event(&mut self, ptr: u64, status: u32, control: u32) {
        let (slot_id, dci) = ((control >> 24) as usize, ((control >> 16) & 0x1f) as usize);
        let cc = (status >> 24) as u8;
        let resid = status & 0xff_ffff;
        let Some(slot) = self.slots.get_mut(slot_id).and_then(|s| s.as_deref_mut()) else { return };
        let Some(ep) = slot.eps.get_mut(dci) else { return };
        // Synchronous transfer?
        if let Some(td) = &mut ep.td {
            if let Some(i) = td.trbs.iter().position(|t| t.0 == ptr) {
                let ok = cc == CC_SUCCESS || cc == CC_SHORT;
                if td.control && ok && i + 1 < td.trbs.len() && td.trbs.len() == 3 {
                    // Data-stage short packet: remember, the status stage still follows.
                    if i == 1 {
                        td.data_resid = Some(resid);
                    }
                    return;
                }
                let actual = if td.control {
                    td.total_data.saturating_sub(td.data_resid.unwrap_or(0)) as usize
                } else {
                    let before: u32 = td.trbs[..i].iter().map(|t| t.1).sum();
                    let this = td.trbs[i].1;
                    (before + this.saturating_sub(resid)) as usize
                };
                let actual = if ok { actual } else { 0 };
                let td = ep.td.take();
                if let Some(Td { async_buf: Some(buf), inbound, .. }) = td {
                    let mut data = alloc::vec![0u8; if inbound { actual.min(buf.len()) } else { actual }];
                    if inbound {
                        buf.read(0, &mut data);
                    }
                    let generation = slot.generation;
                    self.notes.push_back(Note::Urb { slot: slot_id as u8, generation, dci, cc, data });
                } else {
                    ep.done = Some(Done { cc, actual });
                }
                return;
            }
        }
        let generation = slot.generation;
        if ep.iso.is_some() {
            self.iso_event(slot_id as u8, dci, ptr, cc, resid);
            return;
        }
        let mut rearm: Option<usize> = None;
        let mut reset = false;
        if let Some(c) = &mut ep.cont {
            if let Some(i) = c.trbs.iter().position(|t| t.0 == ptr && t.1) {
                c.trbs[i].1 = false;
                if cc == CC_SUCCESS || cc == CC_SHORT {
                    c.errors = 0;
                    let n = (c.len.saturating_sub(resid)) as usize;
                    let mut data = alloc::vec![0u8; n.min(c.stride)];
                    c.buf.read(i * c.stride, &mut data);
                    self.notes.push_back(Note::In { slot: slot_id as u8, generation, dci, data });
                    rearm = Some(i);
                } else if cc == CC_STALL || cc == 4 {
                    c.errors += 1;
                    if c.errors < 8 {
                        rearm = Some(i);
                        reset = cc == CC_STALL;
                    }
                }
            }
        }
        if let Some(i) = rearm {
            self.rearm_cont(slot_id as u8, dci, Some(i), reset);
        }
    }

    /// Post buffer `i` of a continuous reader again.  After a stall the endpoint reset drops
    /// every queued TRB, so all buffers are posted anew.
    fn rearm_cont(&mut self, slot_id: u8, dci: usize, only: Option<usize>, reset_first: bool) {
        if reset_first {
            if let Some(c) = self.slot_mut(slot_id).and_then(|s| s.eps.get_mut(dci)).and_then(|e| e.cont.as_mut()) {
                for t in c.trbs.iter_mut() {
                    t.1 = false;
                }
            }
            let _ = self.reset_endpoint(slot_id, dci);
        }
        let Some(slot) = self.slots.get_mut(slot_id as usize).and_then(|s| s.as_deref_mut()) else { return };
        let Some(ep) = slot.eps.get_mut(dci) else { return };
        let (Some(ring), Some(c)) = (&mut ep.ring, &mut ep.cont) else { return };
        let range = match only {
            Some(i) if !reset_first => i..i + 1,
            _ => 0..c.trbs.len(),
        };
        for k in range {
            if c.trbs[k].1 {
                continue;
            }
            let phys = c.buf.phys() + (k * c.stride) as u64;
            c.trbs[k] = (ring.push(phys, c.len, (TRB_NORMAL << 10) | TRB_IOC | TRB_ISP), true);
        }
        self.ring_db(slot_id, dci as u32);
    }

    // -----------------------------------------------------------------------
    // Commands.
    // -----------------------------------------------------------------------

    fn command(&mut self, param: u64, status: u32, control: u32) -> Result<(u8, u8), Errno> {
        if self.dead || !self.running {
            return Err(EIO);
        }
        self.cmd_result = None;
        self.cmd_trb = self.cmd.push(param, status, control);
        // Test hook (`usb.xhci.cmdhang=N`): the N-th command is never started, so it times out.
        let hang = CMDHANG.load(core::sync::atomic::Ordering::Relaxed);
        self.cmd_count += 1;
        if hang == 0 || self.cmd_count != hang {
            self.ring_db(0, 0);
        }
        let mut d = Deadline::after_ms(CMD_TIMEOUT_MS);
        loop {
            self.process_events();
            if let Some(r) = self.cmd_result.take() {
                self.cmd_timeouts = 0;
                return Ok(r);
            }
            if d.expired() {
                println!("{}: command timed out; aborting the command ring", self.name);
                self.cmd_timeouts += 1;
                if self.cmd_timeouts > 3 || !self.abort_command_ring() {
                    println!("{}: command ring did not recover; controller disabled", self.name);
                    self.dead = true;
                } else {
                    println!("{}: command ring recovered, controller stays enabled", self.name);
                }
                return Err(ETIMEDOUT);
            }
        }
    }

    /// xHCI 4.6.1.2: abort the stuck command (CRCR.CA), wait for the ring to stop (CRR = 0, a Command Ring Stopped
    /// event follows), then point the ring at the next free TRB and let later commands run.  False: it did not stop.
    fn abort_command_ring(&mut self) -> bool {
        self.regs.w64(self.op + OP_CRCR, CRCR_CA);
        let mut d = Deadline::after_ms(CMD_ABORT_TIMEOUT_MS);
        while self.regs.r32(self.op + OP_CRCR) & CRCR_CRR != 0 {
            self.process_events();
            if d.expired() {
                return false;
            }
        }
        self.process_events();
        // The ring is stopped: skip whatever is left (only the stuck command) and restart at the enqueue position.
        self.regs.w64(self.op + OP_CRCR, self.cmd.dequeue_ptr());
        self.cmd_result = None;
        self.cmd_trb = 0;
        // Stale completion events (Command Ring Stopped / Aborted) are ignored: they carry an old TRB pointer.
        true
    }

    fn command_ok(&mut self, param: u64, status: u32, control: u32) -> Result<u8, Errno> {
        let (cc, slot) = self.command(param, status, control)?;
        if cc != CC_SUCCESS {
            self.last_cc = cc;
            return Err(EIO);
        }
        Ok(slot)
    }

    fn reset_endpoint(&mut self, slot: u8, dci: usize) -> Result<(), Errno> {
        self.command_ok(0, 0, (CMD_RESET_EP << 10) | ((slot as u32) << 24) | ((dci as u32) << 16))?;
        self.set_dequeue(slot, dci)
    }

    /// Point the endpoint's dequeue pointer at the ring's enqueue position (drops anything unfinished).
    fn set_dequeue(&mut self, slot: u8, dci: usize) -> Result<(), Errno> {
        let ptr = {
            let s = self.slot_mut(slot).ok_or(ENODEV)?;
            let ring = s.eps.get(dci).and_then(|e| e.ring.as_ref()).ok_or(EINVAL)?;
            ring.dequeue_ptr()
        };
        self.command_ok(ptr, 0, (CMD_SET_TR_DEQUEUE << 10) | ((slot as u32) << 24) | ((dci as u32) << 16))?;
        Ok(())
    }

    /// Give up on the transfer in flight on an endpoint.
    fn abort_transfer(&mut self, slot: u8, dci: usize) {
        let stopped = self.command(0, 0, (CMD_STOP_EP << 10) | ((slot as u32) << 24) | ((dci as u32) << 16)).is_ok_and(|(cc, _)| cc == CC_SUCCESS || cc == 19);
        let _ = self.set_dequeue(slot, dci);
        let dead = self.dead;
        if let Some(ep) = self.slot_mut(slot).and_then(|s| s.eps.get_mut(dci)) {
            // Not confirmed stopped: the controller may still write into an async buffer, so leak it instead of freeing.
            if !stopped || dead {
                if let Some(td) = ep.td.take() {
                    core::mem::forget(td);
                }
            }
            ep.td = None;
            ep.done = None;
        }
    }

    // -----------------------------------------------------------------------
    // Transfers.
    // -----------------------------------------------------------------------

    fn wait_done(&mut self, slot: u8, generation: u32, dci: usize, timeout_ms: u64) -> Result<Done, Errno> {
        let mut d = Deadline::after_ms(timeout_ms);
        loop {
            self.process_events();
            let Some(s) = self.slot_mut(slot).filter(|s| s.generation == generation) else { return Err(ENODEV) };
            if let Some(done) = s.eps[dci].done.take() {
                return Ok(done);
            }
            if d.expired() {
                self.abort_transfer(slot, dci);
                if let Some(s) = self.slot_mut(slot) {
                    s.faults = s.faults.saturating_add(1);
                }
                return Err(ETIMEDOUT);
            }
            if self.dead {
                return Err(EIO);
            }
        }
    }

    /// Run a control transfer.  `buf` is the data stage (IN: filled, OUT: sent).
    /// Returns the number of data bytes transferred.
    pub fn control(&mut self, slot: u8, request_type: u8, request: u8, value: u16, index: u16, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.len() > BOUNCE_BYTES || buf.len() > 0xffff {
            return Err(EINVAL);
        }
        let generation = self.slot(slot).ok_or(ENODEV)?.generation;
        let stall = STALL.load(core::sync::atomic::Ordering::Relaxed);
        if stall != 0 && self.ctl_timeout == ENUM_XFER_TIMEOUT_MS {
            if stall & 1 != 0 {
                delay_ms(300); // a slow device
            }
            if stall & 2 != 0 && self.slot(slot).is_some_and(|s| s.port == 2 && s.depth == 0) {
                delay_ms(self.ctl_timeout); // a device that never answers: the transfer runs into its timeout
                return Err(ETIMEDOUT);
            }
        }
        let inbound = request_type & 0x80 != 0;
        let len = buf.len();
        if !inbound && len > 0 {
            self.bounce.write(0, buf);
        }
        let setup = u64::from_le_bytes([request_type, request, value as u8, (value >> 8) as u8, index as u8, (index >> 8) as u8, len as u8, (len >> 8) as u8]);
        let bounce = self.bounce.phys();
        let s = self.slot_mut(slot).ok_or(ENODEV)?;
        let ep = &mut s.eps[1];
        let ring = ep.ring.as_mut().ok_or(ENODEV)?;
        let trt = if len == 0 { 0 } else if inbound { 3 } else { 2 };
        let mut trbs = Vec::new();
        let t = ring.push(setup, 8, (TRB_SETUP << 10) | TRB_IDT | (trt << 16));
        trbs.push((t, 8));
        if len > 0 {
            let t = ring.push(bounce, len as u32, (TRB_DATA << 10) | TRB_ISP | if inbound { 1 << 16 } else { 0 });
            trbs.push((t, len as u32));
        }
        // Status stage runs opposite to the data stage (IN when there is none).
        let status_in = len == 0 || !inbound;
        let t = ring.push(0, 0, (TRB_STATUS << 10) | TRB_IOC | if status_in { 1 << 16 } else { 0 });
        trbs.push((t, 0));
        // A zero-length control transfer has no data stage: keep the 3-entry layout meaningful.
        let control = len > 0;
        ep.done = None;
        ep.td = Some(Td { trbs, control, data_resid: None, total_data: len as u32, async_buf: None, inbound });
        self.ring_db(slot, 1);
        let done = self.wait_done(slot, generation, 1, self.ctl_timeout)?;
        if done.cc != CC_SUCCESS && done.cc != CC_SHORT {
            self.last_cc = done.cc;
            if done.cc == CC_STALL {
                let _ = self.reset_endpoint(slot, 1);
                return Err(EPIPE);
            }
            let _ = self.reset_endpoint(slot, 1);
            return Err(EIO);
        }
        let n = done.actual.min(len);
        if inbound && n > 0 {
            self.bounce.read(0, &mut buf[..n]);
        }
        Ok(if len == 0 { 0 } else { n })
    }

    /// Bulk (or interrupt) transfer on endpoint address `ep_addr` through the bounce buffer.
    /// Returns the byte count; a STALL is `EPIPE` (the endpoint has been reset, not cleared on the device).
    pub fn bulk(&mut self, slot: u8, ep_addr: u8, buf: &mut [u8], timeout_ms: u64) -> Result<usize, Errno> {
        if buf.len() > BOUNCE_BYTES {
            return Err(EINVAL);
        }
        let dci = dci_of(ep_addr);
        let inbound = ep_addr & 0x80 != 0;
        if dci < 2 || dci > 31 {
            return Err(EINVAL);
        }
        let generation = self.slot(slot).ok_or(ENODEV)?.generation;
        if !inbound {
            self.bounce.write(0, buf);
        }
        let base = self.bounce.phys();
        let s = self.slot_mut(slot).ok_or(ENODEV)?;
        let ep = &mut s.eps[dci];
        if ep.cont.is_some() {
            return Err(EBUSY); // owned by a class driver's continuous reader
        }
        let mps = ep.mps.max(8) as u32;
        let ring = ep.ring.as_mut().ok_or(ENODEV)?;
        let mut trbs = Vec::new();
        let (mut off, total) = (0u32, buf.len() as u32);
        if total == 0 {
            let t = ring.push(base, 0, (TRB_NORMAL << 10) | TRB_IOC);
            trbs.push((t, 0));
        }
        while off < total {
            let addr = base + off as u64;
            // A TRB must not cross a 64 KiB boundary.
            let n = (total - off).min((0x10000 - (addr & 0xffff)) as u32);
            let last = off + n == total;
            let remaining_packets = (total - off - n).div_ceil(mps).min(31);
            let ctl = (TRB_NORMAL << 10) | TRB_ISP | if last { TRB_IOC } else { TRB_CHAIN };
            let t = ring.push(addr, n | (remaining_packets << 17), ctl);
            trbs.push((t, n));
            off += n;
        }
        ep.done = None;
        ep.td = Some(Td { trbs, control: false, data_resid: None, total_data: total, async_buf: None, inbound });
        self.ring_db(slot, dci as u32);
        let done = self.wait_done(slot, generation, dci, timeout_ms)?;
        if done.cc != CC_SUCCESS && done.cc != CC_SHORT {
            let _ = self.reset_endpoint(slot, dci);
            return Err(if done.cc == CC_STALL { EPIPE } else { EIO });
        }
        let n = done.actual.min(buf.len());
        if inbound && n > 0 {
            self.bounce.read(0, &mut buf[..n]);
        }
        Ok(n)
    }

    /// Start a bulk/interrupt transfer without waiting (usbfs).  The transfer owns a private
    /// buffer; the result arrives as `Note::Urb`.  `EBUSY` if the endpoint is occupied.
    pub fn submit_async(&mut self, slot: u8, ep_addr: u8, len: usize, out_data: &[u8]) -> Result<(), Errno> {
        let dci = dci_of(ep_addr);
        let inbound = ep_addr & 0x80 != 0;
        if len > BOUNCE_BYTES || !(2..32).contains(&dci) {
            return Err(EINVAL);
        }
        let buf = Dma::alloc(len.div_ceil(4096).max(1))?;
        if !inbound {
            buf.write(0, &out_data[..len.min(out_data.len())]);
        }
        let base = buf.phys();
        let s = self.slot_mut(slot).ok_or(ENODEV)?;
        let ep = &mut s.eps[dci];
        if ep.td.is_some() || ep.cont.is_some() {
            return Err(EBUSY);
        }
        let mps = ep.mps.max(8) as u32;
        let ring = ep.ring.as_mut().ok_or(ENODEV)?;
        let mut trbs = Vec::new();
        let (mut off, total) = (0u32, len as u32);
        if total == 0 {
            trbs.push((ring.push(base, 0, (TRB_NORMAL << 10) | TRB_IOC), 0));
        }
        while off < total {
            let addr = base + off as u64;
            let n = (total - off).min((0x10000 - (addr & 0xffff)) as u32);
            let last = off + n == total;
            let remaining_packets = (total - off - n).div_ceil(mps).min(31);
            let ctl = (TRB_NORMAL << 10) | TRB_ISP | if last { TRB_IOC } else { TRB_CHAIN };
            trbs.push((ring.push(addr, n | (remaining_packets << 17), ctl), n));
            off += n;
        }
        ep.done = None;
        ep.td = Some(Td { trbs, control: false, data_resid: None, total_data: total, async_buf: Some(buf), inbound });
        self.ring_db(slot, dci as u32);
        Ok(())
    }

    /// Abandon an asynchronous transfer (usbfs DISCARDURB, close, ...).
    pub fn cancel_async(&mut self, slot: u8, ep_addr: u8) {
        let dci = dci_of(ep_addr);
        if self.slot(slot).and_then(|s| s.eps.get(dci)).is_some_and(|e| e.td.is_some()) {
            self.abort_transfer(slot, dci);
        }
    }

    /// Does the endpoint currently run a transfer?
    pub fn endpoint_busy(&self, slot: u8, ep_addr: u8) -> bool {
        self.slot(slot).and_then(|s| s.eps.get(dci_of(ep_addr))).is_none_or(|e| e.td.is_some() || e.cont.is_some())
    }

    /// CLEAR_FEATURE(ENDPOINT_HALT) after a stall, plus the controller-side reset.
    pub fn clear_halt(&mut self, slot: u8, ep_addr: u8) -> Result<(), Errno> {
        let dci = dci_of(ep_addr);
        let _ = self.reset_endpoint(slot, dci);
        self.control(slot, 0x02, 1, 0, ep_addr as u16, &mut []).map(|_| ())
    }

    /// Start a continuous IN reader on `ep_addr`: completions arrive as `Note::In`.
    pub fn start_continuous(&mut self, slot: u8, ep_addr: u8, owner: alloc::sync::Arc<dyn super::Class>) -> Result<(), Errno> {
        self.start_continuous_ex(slot, ep_addr, owner, 0, 1)
    }

    /// Like `start_continuous` with `depth` buffers of `len` bytes (0: the packet size) posted at once.
    /// A transfer ends at a short packet, so a buffer larger than the packet size takes whole
    /// frames of a bulk protocol (Ethernet) in one event.
    pub fn start_continuous_ex(&mut self, slot: u8, ep_addr: u8, owner: alloc::sync::Arc<dyn super::Class>, len: usize, depth: usize) -> Result<(), Errno> {
        let dci = dci_of(ep_addr);
        if ep_addr & 0x80 == 0 || !(2..32).contains(&dci) || depth == 0 || depth > 32 || len > 4096 {
            return Err(EINVAL);
        }
        let s = self.slot_mut(slot).ok_or(ENODEV)?;
        let ep = &mut s.eps[dci];
        if ep.ring.is_none() {
            return Err(ENODEV);
        }
        let len = if len == 0 { (ep.mps as u32).clamp(8, 1024) } else { len as u32 };
        // Page-sized strides keep every TRB inside one 64 KiB window.
        ep.cont = Some(Continuous { buf: Dma::alloc(depth)?, len, stride: 4096, trbs: alloc::vec![(0, false); depth], errors: 0 });
        ep.owner = Some(owner);
        self.rearm_cont(slot, dci, None, false);
        Ok(())
    }

    /// Stop the continuous reader on an endpoint (its driver is being detached).
    pub fn stop_continuous(&mut self, slot: u8, ep_addr: u8) {
        let dci = dci_of(ep_addr);
        if !self.slot(slot).and_then(|s| s.eps.get(dci)).is_some_and(|e| e.cont.is_some()) {
            return;
        }
        if let Some(c) = self.slot_mut(slot).and_then(|s| s.eps.get_mut(dci)).and_then(|e| e.cont.as_mut()) {
            for t in c.trbs.iter_mut() {
                t.1 = false; // the stopped TRBs' events must not re-arm them
            }
        }
        let _ = self.command(0, 0, (CMD_STOP_EP << 10) | ((slot as u32) << 24) | ((dci as u32) << 16));
        let _ = self.set_dequeue(slot, dci);
        if let Some(e) = self.slot_mut(slot).and_then(|s| s.eps.get_mut(dci)) {
            e.cont = None;
            e.owner = None;
        }
    }

    pub fn owner_of(&self, slot: u8, dci: usize) -> Owner {
        self.slot(slot).and_then(|s| s.eps.get(dci)).and_then(|e| e.owner.clone())
    }

    // -----------------------------------------------------------------------
    // Device enumeration.
    // -----------------------------------------------------------------------

    fn write_ep_ctx(cs: usize, ctx: &Dma, dci: usize, ep: &Ep) {
        let o = cs * (1 + dci);
        let (ty, mps, burst) = (ep.ty as u32, ep.mps as u32, ep.max_burst as u32);
        let interval = ep.interval as u32;
        let max_esit = if matches!(ep.ty, 1 | 3 | 5 | 7) { (mps * (burst + 1)).min(0xffff) } else { 0 };
        ctx.write32(o, interval << 16 | (max_esit >> 16) << 24);
        // Isochronous endpoints are never retried by the controller (CErr 0).
        let cerr = if matches!(ep.ty, 1 | 5) { 0 } else { 3 };
        ctx.write32(o + 4, (cerr << 1) | ty << 3 | burst << 8 | mps << 16);
        let deq = ep.ring.as_ref().map_or(0, |r| r.dequeue_ptr());
        ctx.write64(o + 8, deq);
        let avg = if ty == 4 { 8 } else if matches!(ty, 1 | 3 | 5 | 7) { max_esit.min(0xffff) } else { 1024 };
        ctx.write32(o + 16, avg | (max_esit & 0xffff) << 16);
    }

    fn write_slot_ctx(cs: usize, slot: &Slot, ctx: &Dma, entries: u32) {
        let o = cs;
        let hub = if slot.hub_ports > 0 { 1 << 26 } else { 0 };
        ctx.write32(o, slot.route | (slot.speed as u32) << 20 | hub | entries << 27);
        ctx.write32(o + 4, (slot.port as u32) << 16 | (slot.hub_ports as u32) << 24);
        ctx.write32(o + 8, slot.tt.0 as u32 | (slot.tt.1 as u32) << 8 | (slot.hub_tt_think as u32) << 16);
    }

    /// Reset root port `port` (or confirm a USB 3 port is up) and return the device speed id.
    fn reset_root_port(&mut self, port: u8, force: bool) -> Result<u8, Errno> {
        let v = self.portsc(port);
        if v & PORT_CCS == 0 {
            return Err(ENODEV);
        }
        let usb3 = self.port_usb3.get(port as usize).copied().unwrap_or(false);
        // USB 3 ports train by themselves; give them a moment, otherwise reset like USB 2.
        if usb3 && !force {
            let mut d = Deadline::after_ms(200);
            while self.portsc(port) & PORT_PED == 0 && !d.expired() {
            }
        }
        if self.portsc(port) & PORT_PED == 0 || !usb3 || force {
            self.set_portsc(port, PORT_RESET | (self.portsc(port) & PORT_W1C & !PORT_PED));
            let mut d = Deadline::after_ms(500);
            loop {
                let v = self.portsc(port);
                if v & PORT_PRC != 0 {
                    break;
                }
                if d.expired() || v & PORT_CCS == 0 {
                    return Err(ETIMEDOUT);
                }
            }
            self.set_portsc(port, PORT_PRC);
            delay_ms(10); // reset recovery time
        }
        let v = self.portsc(port);
        self.set_portsc(port, v & PORT_W1C & !PORT_PED); // acknowledge change bits
        if v & PORT_PED == 0 || v & PORT_CCS == 0 {
            return Err(EIO);
        }
        let speed = ((v >> 10) & 0xf) as u8;
        if !(1..=5).contains(&speed) {
            return Err(EIO);
        }
        Ok(speed)
    }

    /// Handle a connect/disconnect on a root port.
    pub fn root_port_event(&mut self, port: u8) {
        let v = self.portsc(port);
        self.set_portsc(port, v & PORT_W1C & !PORT_PED); // acknowledge
        let existing = self.slot_ids().into_iter().find(|&id| self.slot(id).is_some_and(|s| s.port == port && s.depth == 0));
        if v & PORT_CCS == 0 {
            if let Some(id) = existing {
                self.remove_device(id);
            }
            return;
        }
        // Our own port resets raise status events without a connect change: only a connect change
        // starts a new enumeration here (failed attempts are retried by `run_retries`, bounded).
        if v & PORT_CSC == 0 {
            return;
        }
        self.connect_port(port);
    }

    /// A device is (re)connected on root port `port`: drop what was there and enumerate afresh.
    fn connect_port(&mut self, port: u8) {
        if let Some(id) = self.slot_ids().into_iter().find(|&id| self.slot(id).is_some_and(|s| s.port == port && s.depth == 0)) {
            self.remove_device(id); // reconnected: the old device is gone
        }
        self.retries.retain(|r| r.port != port); // a fresh connect supersedes a pending retry
        self.try_root_port(port, 0, Deadline::after_ms(RETRY_BUDGET_MS));
    }

    /// One enumeration attempt on a root port; on failure schedule the next one (from the tick).
    fn try_root_port(&mut self, port: u8, attempt: u8, budget: Deadline) {
        self.step = "port-reset";
        self.last_cc = 0;
        let speed = match self.reset_root_port(port, attempt > 0) {
            Ok(s) => s,
            Err(e) => {
                println!("{}: port {} reset failed (errno {})", self.name, port, e.0);
                self.schedule_retry(port, attempt, budget);
                return;
            }
        };
        self.inject = FAILFIRST.load(core::sync::atomic::Ordering::Relaxed) && attempt == 0;
        self.retrying = attempt > 0;
        let r = self.enumerate(port, speed, 0, 0, None);
        self.inject = false;
        self.retrying = false;
        self.ctl_timeout = XFER_TIMEOUT_MS;
        if let Err(e) = r {
            println!("{}: port {}: enumeration failed at {} (cc={}, errno {}){}", self.name, port, self.step, self.last_cc, e.0, if attempt > 0 { " [retry]" } else { "" });
            // A command that timed out used up the whole budget (3 s): the retry gets a fresh one.
            let budget = if e.0 == ETIMEDOUT.0 { Deadline::after_ms(RETRY_BUDGET_MS) } else { budget };
            self.schedule_retry(port, attempt, budget);
        } else if attempt > 0 {
            println!("{}: port {}: enumerated on retry {}", self.name, port, attempt);
        }
    }

    fn schedule_retry(&mut self, port: u8, attempt: u8, mut budget: Deadline) {
        let next = attempt + 1;
        if next >= ENUM_ATTEMPTS || self.dead {
            return;
        }
        // Skip the retry when the overall budget is already spent.
        if budget.expired() {
            return;
        }
        self.retries.push(Retry { port, attempt: next, due: Deadline::after_ms(RETRY_DELAY_MS[attempt as usize]), budget });
    }

    /// Timer tick: run one retry that is due.  Never waits for one that is not.
    pub fn run_retries(&mut self) {
        let Some(i) = (0..self.retries.len()).find(|&i| self.retries[i].due.expired()) else { return };
        let r = self.retries.remove(i);
        let busy = self.slot_ids().into_iter().any(|id| self.slot(id).is_some_and(|s| s.port == r.port && s.depth == 0));
        if self.portsc(r.port) & PORT_CCS != 0 && !busy {
            self.try_root_port(r.port, r.attempt, r.budget);
        }
    }

    /// Port changes or retries waiting for the worker (an enumeration is about to run).
    pub fn has_port_work(&self) -> bool {
        !self.retries.is_empty() || !self.hub_ports.is_empty() || self.notes.iter().any(|n| matches!(n, Note::PortChange(_)))
    }

    /// Is a retry of a failed root-port enumeration due?
    pub fn retry_due(&mut self) -> bool {
        self.retries.iter_mut().any(|r| r.due.expired())
    }

    /// Scan every root port (initial enumeration).
    pub fn scan_ports(&mut self) {
        for p in 1..=self.max_ports {
            if self.portsc(p) & PORT_CCS != 0 {
                let v = self.portsc(p);
                self.set_portsc(p, v & PORT_W1C & !PORT_PED);
                self.connect_port(p);
            }
        }
    }

    /// Address a newly reset device, read its descriptors, configure it and bind drivers.
    /// `parent` = (hub slot, hub port number) for devices behind a hub.
    pub fn enumerate(&mut self, port: u8, speed: u8, route: u32, depth: u8, parent: Option<(SlotId, u8)>) -> Result<SlotId, Errno> {
        if depth > 5 {
            return Err(EINVAL);
        }
        self.step = "enable-slot";
        let slot_id = self.command_ok(0, 0, CMD_ENABLE_SLOT << 10)?;
        if slot_id == 0 || slot_id as usize >= self.slots.len() || self.slots[slot_id as usize].is_some() {
            return Err(EIO);
        }
        match self.build_slot(slot_id, port, speed, route, depth, parent) {
            Ok(in_phys) => {
                let result = self.setup_device(slot_id, in_phys);
                self.ctl_timeout = XFER_TIMEOUT_MS;
                if let Err(e) = result {
                    self.remove_device(slot_id);
                    return Err(e);
                }
                Ok(slot_id)
            }
            Err(e) => {
                // Out of memory after the controller handed us a slot: give it back.
                let _ = self.command(0, 0, (CMD_DISABLE_SLOT << 10) | (slot_id as u32) << 24);
                Err(e)
            }
        }
    }

    /// Allocate the slot's state and its input context for Address Device; returns the context's address.
    fn build_slot(&mut self, slot_id: SlotId, port: u8, speed: u8, route: u32, depth: u8, parent: Option<(SlotId, u8)>) -> Result<u64, Errno> {
        let generation = self.next_gen;
        self.next_gen += 1;
        let tt = match parent {
            Some((h, hub_port)) => {
                let hs = self.slot(h);
                match hs {
                    Some(hs) if hs.speed == 3 && speed < 3 => (h, hub_port),
                    Some(hs) => hs.tt,
                    None => (0, 0),
                }
            }
            None => (0, 0),
        };
        let mut eps: Vec<Ep> = (0..32).map(|_| Ep::default()).collect();
        let mps0 = match speed {
            // Low and full speed: 8 until the first 8 descriptor bytes tell the real size (Evaluate Context).
            1 | 2 => 8,
            3 => 64,
            _ => 512,
        };
        eps[1] = Ep { ring: Some(Ring::new()?), ty: 4, mps: mps0, ..Ep::default() };
        let slot = Box::new(Slot {
            id: slot_id,
            generation,
            port,
            route,
            speed,
            depth,
            parent: parent.map(|p| p.0),
            tt,
            dev_ctx: Dma::alloc(1)?,
            in_ctx: Dma::alloc(1)?,
            eps,
            info: DevInfo::default(),
            children: Vec::new(),
            hub_ports: 0,
            hub_tt_think: 0,
            faults: 0,
            claimed: 0,
            iface_drivers: Vec::new(),
            alts: Vec::new(),
            classes: Vec::new(),
        });
        self.dcbaa.write64(slot_id as usize * 8, slot.dev_ctx.phys());
        // Input context: control (add slot + EP0), slot context, EP0 context.
        slot.in_ctx.write32(4, 0b11);
        Self::write_slot_ctx(self.ctx_size, &slot, &slot.in_ctx, 1);
        Self::write_ep_ctx(self.ctx_size, &slot.in_ctx, 1, &slot.eps[1]);
        let in_phys = slot.in_ctx.phys();
        self.slots[slot_id as usize] = Some(slot);
        if let Some((h, hub_port)) = parent {
            if let Some(hub) = self.slot_mut(h) {
                if let Some(c) = hub.children.get_mut(hub_port as usize - 1) {
                    *c = Some(slot_id);
                }
            }
        }
        Ok(in_phys)
    }

    fn setup_device(&mut self, id: SlotId, in_phys: u64) -> Result<(), Errno> {
        self.step = "address-device";
        self.last_cc = 0;
        self.command_ok(in_phys, 0, (CMD_ADDRESS_DEVICE << 10) | (id as u32) << 24)?;
        if core::mem::take(&mut self.inject) {
            self.step = "failfirst-test-hook";
            return Err(EIO);
        }
        // USB 2.0 9.2.6.3: the device may need 2 ms after SET_ADDRESS before it answers at the new
        // address.  Only retries pay for the margin, so the first attempt (boot) is as fast as before.
        if self.retrying {
            delay_ms(10);
        }
        self.ctl_timeout = ENUM_XFER_TIMEOUT_MS;
        // First 8 bytes of the device descriptor tell the real EP0 packet size.
        self.step = "get-descriptor-8";
        let mut d8 = [0u8; 8];
        let mut got = Err(EIO);
        for _ in 0..3 {
            self.last_cc = 0;
            got = self.control(id, 0x80, 6, 0x0100, 0, &mut d8);
            if got.is_ok() {
                break;
            }
            delay_ms(5);
        }
        if got? < 8 {
            return Err(EIO);
        }
        let speed = self.slot(id).ok_or(ENODEV)?.speed;
        let mps0 = if speed >= 4 { 1u16 << d8[7].min(15) } else { d8[7] as u16 };
        if speed < 4 && !matches!(mps0, 8 | 16 | 32 | 64) {
            return Err(EIO);
        }
        let cur = self.slot(id).ok_or(ENODEV)?.eps[1].mps;
        if mps0 != cur {
            self.step = "evaluate-context";
            let cs = self.ctx_size;
            let s = self.slot_mut(id).ok_or(ENODEV)?;
            s.eps[1].mps = mps0;
            let ctx = s.in_ctx.phys();
            s.in_ctx.write32(0, 0);
            s.in_ctx.write32(4, 0b10);
            Self::write_ep_ctx(cs, &s.in_ctx, 1, &s.eps[1]);
            self.command_ok(ctx, 0, (CMD_EVALUATE << 10) | (id as u32) << 24)?;
        }
        let mut dev = [0u8; 18];
        self.step = "get-descriptor-18";
        if self.control(id, 0x80, 6, 0x0100, 0, &mut dev)? < 18 {
            return Err(EIO);
        }
        // Configuration descriptors: devices with several configurations get the one with the
        // best driver support (QEMU's usb-net offers RNDIS and ECM; Linux would also pick by class).
        self.step = "get-config";
        let mut best: Option<(u32, DevInfo)> = None;
        for index in 0..dev[17].clamp(1, 4) as u16 {
            let Some(cfg) = self.read_config(id, index) else { continue };
            let Some(parsed) = DevInfo::parse(&dev, &cfg) else { continue };
            let score = super::config_score(&parsed);
            if best.as_ref().is_none_or(|b| score > b.0) {
                best = Some((score, parsed));
            }
        }
        let mut info = best.ok_or(EIO)?.1;
        info.product = self.read_string(id, dev[15]);
        info.manufacturer = self.read_string(id, dev[14]);
        info.serial = self.read_string(id, dev[16]);
        {
            let s = self.slot_mut(id).ok_or(ENODEV)?;
            s.info = info;
        }
        self.step = "configure-endpoints";
        self.configure(id)?;
        self.step = "set-configuration";
        let cfg_value = self.slot(id).ok_or(ENODEV)?.info.config_value;
        self.control(id, 0x00, 9, cfg_value as u16, 0, &mut [])?;
        super::bind_drivers(self, id);
        Ok(())
    }

    /// Raw configuration descriptor number `index` (with its interfaces and endpoints).
    fn read_config(&mut self, id: SlotId, index: u16) -> Option<Vec<u8>> {
        let mut head = [0u8; 9];
        if self.control(id, 0x80, 6, 0x0200 | index, 0, &mut head).ok()? < 9 || head[1] != 2 {
            return None;
        }
        let total = (u16::from_le_bytes([head[2], head[3]]) as usize).clamp(9, 4096);
        let mut cfg = alloc::vec![0u8; total];
        let n = self.control(id, 0x80, 6, 0x0200 | index, 0, &mut cfg).ok()?;
        cfg.truncate(n);
        Some(cfg)
    }

    pub fn read_string(&mut self, id: SlotId, index: u8) -> alloc::string::String {
        if index == 0 {
            return alloc::string::String::new();
        }
        let mut buf = [0u8; 128];
        let Ok(n) = self.control(id, 0x80, 6, 0x0300 | index as u16, 0x0409, &mut buf) else { return alloc::string::String::new() };
        if n < 2 || buf[1] != 3 {
            return alloc::string::String::new();
        }
        let len = (buf[0] as usize).min(n);
        let mut out = alloc::string::String::new();
        for c in buf[2..len.max(2)].chunks_exact(2) {
            let u = u16::from_le_bytes([c[0], c[1]]);
            out.push(char::from_u32(u as u32).filter(|c| !c.is_control()).unwrap_or('?'));
        }
        out
    }

    /// Endpoint context parameters (dci, type, max packet, interval, burst) for the endpoints of `ifaces`.
    fn ep_specs<'a>(speed: u8, ifaces: impl Iterator<Item = &'a super::IfaceInfo>) -> Vec<(usize, u8, u16, u8, u8)> {
        let mut specs: Vec<(usize, u8, u16, u8, u8)> = Vec::new();
        for i in ifaces {
            for e in &i.eps {
                let dci = dci_of(e.addr);
                if !(2..32).contains(&dci) || specs.iter().any(|s| s.0 == dci) {
                    continue;
                }
                let (is_in, ty) = (e.addr & 0x80 != 0, e.attrs & 3);
                let ctx_ty = match (ty, is_in) {
                    (0, _) => continue,
                    (1, false) => 1,
                    (1, true) => 5,
                    (2, false) => 2,
                    (2, true) => 6,
                    (_, false) => 3,
                    (_, true) => 7,
                };
                let interval = if matches!(ty, 1 | 3) {
                    let b = e.interval.max(1) as u32;
                    if speed >= 3 { (b - 1).min(15) as u8 } else if ty == 3 { (32 - (b * 8).leading_zeros() - 1).clamp(3, 10) as u8 } else { (b + 2).min(18) as u8 }
                } else {
                    0
                };
                specs.push((dci, ctx_ty, e.mps, interval, e.max_burst));
            }
        }
        specs
    }

    /// Configure Endpoint: drop the endpoints in `drops`, then add `specs` (fresh rings).  A dci may be
    /// in both (alternate setting change).  The slot's `eps` are updated only when the command worked.
    fn apply_eps(&mut self, id: SlotId, drops: &[usize], specs: &[(usize, u8, u16, u8, u8)]) -> Result<(), Errno> {
        if drops.is_empty() && specs.is_empty() {
            return Ok(());
        }
        let mut rings = Vec::new();
        for _ in specs {
            rings.push(Ring::new()?);
        }
        let cs = self.ctx_size;
        let in_phys;
        let mut old_eps: Vec<Ep> = Vec::new();
        {
            let s = self.slot_mut(id).ok_or(ENODEV)?;
            // Build the new endpoint table on the side; the old one stays valid if the command fails.
            let mut keep: Vec<bool> = (0..32).map(|d| s.eps[d].ring.is_some() && !drops.contains(&d)).collect();
            for spec in specs {
                keep[spec.0] = true;
            }
            let max_dci = (1..32).rev().find(|&d| keep[d]).unwrap_or(1);
            let mut drop_mask = 0u32;
            for &d in drops {
                if (2..32).contains(&d) {
                    drop_mask |= 1 << d;
                }
            }
            let mut add = 1u32;
            for spec in specs {
                add |= 1 << spec.0;
            }
            // Contexts of the new endpoints are written from temporary Ep values.
            let mut fresh: Vec<(usize, Ep)> = Vec::new();
            for (spec, ring) in specs.iter().zip(rings) {
                fresh.push((spec.0, Ep { ring: Some(ring), ty: spec.1, mps: spec.2, interval: spec.3, max_burst: spec.4, ..Ep::default() }));
            }
            s.in_ctx.write32(0, drop_mask);
            s.in_ctx.write32(4, add);
            Self::write_slot_ctx(cs, s, &s.in_ctx, max_dci as u32);
            for (d, ep) in &fresh {
                Self::write_ep_ctx(cs, &s.in_ctx, *d, ep);
            }
            in_phys = s.in_ctx.phys();
            // Rings are committed before the command so that events for them find their endpoint;
            // on failure they are removed again below.
            for &d in drops {
                if (2..32).contains(&d) {
                    old_eps.push(core::mem::take(&mut s.eps[d]));
                }
            }
            for (d, ep) in fresh {
                old_eps.push(core::mem::replace(&mut s.eps[d], ep));
            }
        }
        let r = self.command_ok(in_phys, 0, (CMD_CONFIGURE_EP << 10) | (id as u32) << 24);
        if r.is_ok() {
            drop(old_eps);
        } else {
            // The controller may hold the rings in an unknown state: never reuse that memory.
            core::mem::forget(old_eps);
            if let Some(s) = self.slot_mut(id) {
                for spec in specs {
                    if let Some(ring) = s.eps[spec.0].ring.take() {
                        core::mem::forget(ring);
                    }
                }
            }
        }
        r.map(|_| ())
    }

    /// Configure Endpoint for every endpoint of alternate setting 0 of every interface.
    fn configure(&mut self, id: SlotId) -> Result<(), Errno> {
        let (speed, ifaces) = {
            let s = self.slot(id).ok_or(ENODEV)?;
            (s.speed, s.info.interfaces.clone())
        };
        let specs = Self::ep_specs(speed, ifaces.iter().filter(|i| i.alt == 0));
        self.apply_eps(id, &[], &specs)
    }

    /// Currently selected alternate setting of an interface (0 until `set_interface`).
    pub fn current_alt(&self, id: SlotId, iface: u8) -> u8 {
        self.slot(id).and_then(|s| s.alts.iter().find(|a| a.0 == iface)).map_or(0, |a| a.1)
    }

    /// SET_INTERFACE: reconfigure the controller's endpoints for the new alternate setting first
    /// (the bandwidth is claimed before the device switches), then tell the device.  The class
    /// driver must have stopped its transfers on the old alternate setting's endpoints.
    pub fn set_interface(&mut self, id: SlotId, iface: u8, alt: u8) -> Result<(), Errno> {
        let (speed, infos, cur) = {
            let s = self.slot(id).ok_or(ENODEV)?;
            (s.speed, s.info.interfaces.clone(), self.current_alt(id, iface))
        };
        let new = infos.iter().find(|i| i.number == iface && i.alt == alt).ok_or(EINVAL)?;
        let old = infos.iter().find(|i| i.number == iface && i.alt == cur);
        let drops: Vec<usize> = old.map(|o| o.eps.iter().map(|e| dci_of(e.addr)).filter(|d| (2..32).contains(d)).collect()).unwrap_or_default();
        let specs = Self::ep_specs(speed, core::iter::once(new));
        // Endpoints another interface uses must not be dropped by accident.
        if specs.iter().any(|sp| infos.iter().any(|i| i.number != iface && i.alt == self.current_alt(id, i.number) && i.eps.iter().any(|e| dci_of(e.addr) == sp.0))) {
            return Err(EBUSY);
        }
        self.apply_eps(id, &drops, &specs)?;
        self.control(id, 0x01, 11, alt as u16, iface as u16, &mut [])?;
        let s = self.slot_mut(id).ok_or(ENODEV)?;
        match s.alts.iter_mut().find(|a| a.0 == iface) {
            Some(a) => a.1 = alt,
            None => s.alts.push((iface, alt)),
        }
        Ok(())
    }

    /// Tell the controller this device is a hub with `ports` ports (Evaluate Context).
    pub fn set_hub_info(&mut self, id: SlotId, ports: u8, think: u8) -> Result<(), Errno> {
        let cs = self.ctx_size;
        let s = self.slot_mut(id).ok_or(ENODEV)?;
        s.hub_ports = ports;
        s.hub_tt_think = think;
        s.children = alloc::vec![None; ports as usize];
        let in_phys = s.in_ctx.phys();
        s.in_ctx.write32(0, 0);
        s.in_ctx.write32(4, 1);
        let entries = s.eps.iter().rposition(|e| e.ring.is_some()).unwrap_or(1) as u32;
        Self::write_slot_ctx(cs, s, &s.in_ctx, entries);
        self.command_ok(in_phys, 0, (CMD_EVALUATE << 10) | (id as u32) << 24).map(|_| ())
    }

    /// Remove a device and everything below it.
    pub fn remove_device(&mut self, id: SlotId) {
        let Some(children) = self.slot(id).map(|s| s.children.clone()) else { return };
        for c in children.into_iter().flatten() {
            self.remove_device(c);
        }
        let Some(mut slot) = self.slots[id as usize].take() else { return };
        if let Some(p) = slot.parent {
            if let Some(hub) = self.slot_mut(p) {
                for c in hub.children.iter_mut() {
                    if *c == Some(id) {
                        *c = None;
                    }
                }
            }
        }
        for c in &slot.classes {
            c.removed();
        }
        slot.classes.clear();
        let ok = self.command(0, 0, (CMD_DISABLE_SLOT << 10) | (id as u32) << 24).is_ok_and(|(cc, _)| cc == CC_SUCCESS);
        self.dcbaa.write64(id as usize * 8, 0);
        if !ok || self.dead {
            // The controller may still hold these rings; never reuse the memory.
            core::mem::forget(slot);
        }
        println!("{}: device on slot {} removed", self.name, id);
    }

    pub fn bounce_phys(&self) -> u64 {
        self.bounce.phys()
    }
}

/// Busy-wait `ms` milliseconds (interrupts are off, so no timer to sleep on).
pub fn delay_ms(ms: u64) {
    let mut d = Deadline::after_ms(ms);
    while !d.expired() {
        core::hint::spin_loop();
    }
}

pub fn dci(ep_addr: u8) -> usize {
    dci_of(ep_addr)
}
