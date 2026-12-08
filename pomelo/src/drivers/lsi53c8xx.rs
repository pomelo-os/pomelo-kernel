// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! LSI/Symbios 53C8xx SCSI host adapters (53C810, 53C895A): the "SYM53C8xx" family that QEMU/Bochs (`lsi53c895a`) and a few
//! older hypervisors emulate.  NOT covered: the LSI53C1030 ("LsiLogic" of VirtualBox, "LSI Logic Parallel" of VMware) and the
//! SAS1068 ("LsiLogic SAS" of VMware/VirtualBox) are different chips (MPT Fusion interface, PCI 1000:0030 / 1000:0054) and have
//! no driver here.
//!
//! The chip is driven by SCRIPTS, a small program in host memory that the chip's own processor executes.  The driver keeps
//! one tiny script per bus phase (select + identify + command; data move; status; message in; acknowledge; complete) and,
//! after each one stops with an `INT`, looks at the bus phase (SSTAT1) to pick the next: this handles short transfers
//! (phase mismatch, remaining length from DBC), SAVE DATA POINTERS, and DISCONNECT followed by a reselection (QEMU's model
//! disconnects on every read).  Completion is polled in ISTAT / DSTAT / SIST0-1; interrupt lines stay masked.
//!
//! The chip addresses 32 bits: the DMA buffers must lie below 4 GiB (refused otherwise).  Registers are used through the
//! memory BAR (BAR1).  One command at a time, no tagged queueing, no synchronous/wide negotiation (asynchronous 8 bit).
//! Not implemented: differential/termination setup, the on-chip SCRIPTS RAM, selection of LUNs other than via IDENTIFY.
//! Tested: QEMU `lsi53c895a` (1000:0012) and `lsi53c810` (1000:0001); no real hardware.

use super::mmio::Mmio;
use super::pci::{self, Bar};
use super::scsi::{self, Dir, Host, Reply, MAX_BYTES};
use super::virtio::Dma;
use super::Deadline;
use crate::errno::*;
use alloc::boxed::Box;

const VENDOR: u16 = 0x1000;
const DEVICES: [(u16, &str); 2] = [(0x0012, "LSI 53C895A"), (0x0001, "LSI 53C810")];

const SCNTL1: u64 = 0x01;
const SCID: u64 = 0x04;
const SDID: u64 = 0x06;
const DSTAT: u64 = 0x0c;
const SSTAT1: u64 = 0x0e;
const ISTAT: u64 = 0x14;
const DBC: u64 = 0x24;
const DSP: u64 = 0x2c;
const DSPS: u64 = 0x30;
const DMODE: u64 = 0x38;
const DIEN: u64 = 0x39;
const DCNTL: u64 = 0x3b;
const SIEN0: u64 = 0x40;
const SIEN1: u64 = 0x41;
const SIST0: u64 = 0x42;
const SIST1: u64 = 0x43;
const REGS_LEN: u64 = 0x100;

const ISTAT_DIP: u8 = 1 << 0;
const ISTAT_SIP: u8 = 1 << 1;
const ISTAT_ABRT: u8 = 1 << 7;
const ISTAT_SRST: u8 = 1 << 6;
const DSTAT_IID: u8 = 1 << 0;
const DSTAT_SIR: u8 = 1 << 2;
const SIST0_MA: u8 = 1 << 7;
const SIST0_RSL: u8 = 1 << 4;
const SIST0_UDC: u8 = 1 << 2;
const SIST0_RST: u8 = 1 << 1;
const SIST1_STO: u8 = 1 << 2;

// SCRIPTS opcodes (the same encodings the Linux sym53c8xx driver uses).
const SCR_MOVE: u32 = 0x0800_0000;
const PH_COMMAND: u32 = 2 << 24;
const PH_STATUS: u32 = 3 << 24;
const PH_MSG_OUT: u32 = 6 << 24;
const PH_MSG_IN: u32 = 7 << 24;
const SCR_SEL_ATN: u32 = 0x4100_0000;
const SCR_WAIT_DISC: u32 = 0x4800_0000;
const SCR_CLR_ATN: u32 = 0x6000_0008;
const SCR_CLR_ACK: u32 = 0x6000_0040;
const SCR_INT: u32 = 0x9808_0000;

const INT_DONE: u32 = 0xa5;
const INT_FAIL: u32 = 0xee;
const INT_PHASE: u32 = 0xa6;


/// Layout of the script page.  The program: select, identify, command, then a phase dispatcher that jumps to one
/// small handler per phase and back (this is what makes disconnects, short transfers and any phase order work).
const L_SEL: usize = 0x00;
const L_FAIL: usize = 0x28;
const L_STATUS: usize = 0x40;
const L_MSGIN: usize = 0x50;
const L_COMPLETE: usize = 0x60;
const L_ACK: usize = 0x78;
const MSG: usize = 0x100;
const STATUS_AT: usize = 0x104;
const MSGIN_AT: usize = 0x105;
const CDB_AT: usize = 0x110;
const TIMEOUT_MS: u64 = 10_000;

struct Lsi {
    pci: pci::Device,
    regs: Mmio,
    script: Dma,
    data: Dma,
    dead: bool,
    /// Last events of the current command (printed when one goes wrong).
    trace: alloc::string::String,
    /// A reselection was reported together with the end of a script (both interrupts at once).
    reselected: bool,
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
        crate::mm::tlb::poll();
        core::hint::spin_loop();
    }
}

impl Lsi {
    /// Chip reset (the registers go to their defaults, any script stops).
    fn reset(&mut self) {
        self.regs.write8(ISTAT, ISTAT_SRST);
        let _ = self.regs.read8(ISTAT);
        self.regs.write8(ISTAT, 0);
        self.init_regs();
    }

    fn init_regs(&self) {
        let r = &self.regs;
        r.write8(SCID, 0x40 | 7); // host SCSI ID 7, respond to reselection (unused)
        r.write8(DMODE, 0);
        r.write8(DCNTL, 0);
        r.write8(DIEN, 0); // polled: no interrupt sources
        r.write8(SIEN0, SIST0_RSL); // only so that the chip reports reselection (the interrupt line is masked in PCI)
        r.write8(SIEN1, 0);
        // Clear anything pending.
        let _ = r.read8(DSTAT);
        let _ = r.read8(SIST0);
        let _ = r.read8(SIST1);
    }

    fn put(&self, off: usize, w0: u32, w1: u32) {
        self.script.write32(off, w0);
        self.script.write32(off + 4, w1);
    }

    fn abort(&mut self) {
        self.regs.write8(ISTAT, ISTAT_ABRT);
        let _ = wait_until(100, || self.regs.read8(ISTAT) & (ISTAT_DIP | ISTAT_SIP) != 0);
        self.reset();
    }
}

/// What stopped the SCRIPTS processor.
#[derive(Debug)]
enum Event {
    /// `INT` instruction with this code.
    Int(u32),
    /// Phase mismatch (a MOVE found another bus phase, or the target ended a transfer early).
    Mismatch,
    /// Selection time-out: nobody at that ID.
    NoTarget,
    /// The target reselected us.
    Reselected,
}

impl Lsi {
    /// Start the script at `entry` (offset in the script page) and wait for it to stop.
    fn run(&mut self, entry: usize) -> Result<Event, Errno> {
        let _ = self.regs.read8(DSTAT);
        // A reselection that came in since the last script (the target disconnects and may be back before we acknowledge
        // the DISCONNECT message) must not be lost by clearing the status.
        if self.regs.read8(SIST0) & SIST0_RSL != 0 {
            self.reselected = true;
        }
        let _ = self.regs.read8(SIST1);
        self.regs.write32(DSP, self.script.phys() as u32 + entry as u32);
        let ph = self.regs.read8(SSTAT1) & 7;
        self.trace.push_str(&alloc::format!(" run{:#x}(ph{})", entry, ph));
        let ev = self.wait_event();
        if let Ok(e) = &ev {
            self.trace.push_str(&alloc::format!("->{:?}", e));
        }
        ev
    }

    fn wait_event(&mut self) -> Result<Event, Errno> {
        let mut deadline = Deadline::after_ms(TIMEOUT_MS);
        loop {
            let istat = self.regs.read8(ISTAT);
            if istat == 0xff {
                self.dead = true;
                return Err(EIO);
            }
            if istat & (ISTAT_DIP | ISTAT_SIP) == 0 {
                if deadline.expired() {
                    println!("lsi53c8xx: time-out, trace:{}, resetting the chip", self.trace);
                    self.abort();
                    self.dead = true;
                    return Err(EIO);
                }
                crate::mm::tlb::poll();
                core::hint::spin_loop();
                continue;
            }
            // SIST first, then DSTAT (reading either clears it).
            let (sist0, sist1) = if istat & ISTAT_SIP != 0 { (self.regs.read8(SIST0), self.regs.read8(SIST1)) } else { (0, 0) };
            let dstat = if istat & ISTAT_DIP != 0 { self.regs.read8(DSTAT) } else { 0 };
            if sist1 & SIST1_STO != 0 {
                self.regs.write8(SCNTL1, 0);
                return Ok(Event::NoTarget);
            }
            if sist0 & SIST0_RSL != 0 {
                if dstat & DSTAT_SIR != 0 {
                    // The script finished and the target reselected us at the same time: report the script now.
                    self.reselected = true;
                } else {
                    return Ok(Event::Reselected);
                }
            }
            if sist0 & SIST0_MA != 0 {
                return Ok(Event::Mismatch);
            }
            if sist0 & (SIST0_UDC | SIST0_RST) != 0 || sist1 != 0 {
                println!("lsi53c8xx: unexpected SCSI event (SIST {:#04x} {:#04x}), resetting the chip", sist0, sist1);
                self.abort();
                return Err(EIO);
            }
            if dstat & DSTAT_IID != 0 {
                println!("lsi53c8xx: illegal SCRIPTS instruction at {:#x}, resetting the chip", self.regs.read32(DSP));
                self.abort();
                self.dead = true;
                return Err(EIO);
            }
            if dstat & DSTAT_SIR != 0 {
                return Ok(Event::Int(self.regs.read32(DSPS)));
            }
            println!("lsi53c8xx: DMA error (DSTAT {:#04x}), resetting the chip", dstat);
            self.abort();
            return Err(EIO);
        }
    }

    fn fail_ev(&mut self, ev: Event, why: &str) -> Result<Reply, Errno> {
        let phase = self.regs.read8(SSTAT1) & 7;
        println!("lsi53c8xx: {} (event {:?}, bus phase {}, msg {:#04x}, DBC {}) trace:{}", why, ev, phase, self.script.read8(MSGIN_AT), self.regs.read32(DBC) & 0xff_ffff, self.trace);
        self.abort();
        Err(EIO)
    }

    fn fail(&mut self, why: &str) -> Result<Reply, Errno> {
        println!("lsi53c8xx: {} (DBC {}) trace:{}, resetting the chip", why, self.regs.read32(DBC) & 0xff_ffff, self.trace);
        self.abort();
        Err(EIO)
    }
}

impl Host for Lsi {
    fn max_targets(&self) -> u32 {
        8
    }

    fn data(&self) -> &Dma {
        &self.data
    }

    fn exec(&mut self, target: u32, lun: u32, cdb: &[u8], dir: Dir, len: usize) -> Result<Reply, Errno> {
        if self.dead {
            return Err(EIO);
        }
        if cdb.is_empty() || cdb.len() > 16 || len > MAX_BYTES || target > 7 {
            return Err(EINVAL);
        }
        let s = self.script.phys() as u32;
        let a = |off: usize| s + off as u32;
        // The program is a set of small scripts, one per bus phase; the host looks at the phase after each one stops.
        self.put(L_SEL, SCR_SEL_ATN | target << 16, a(L_FAIL));
        self.put(0x08, SCR_CLR_ATN, 0);
        self.put(0x10, SCR_MOVE | PH_MSG_OUT | 1, a(MSG));
        self.put(0x18, SCR_MOVE | PH_COMMAND | cdb.len() as u32, a(CDB_AT));
        self.put(0x20, SCR_INT, INT_PHASE);
        self.put(L_FAIL, SCR_INT, INT_FAIL);
        // 0x30: data (MOVE patched per use), 0x38 INT
        self.put(0x38, SCR_INT, INT_PHASE);
        self.put(L_STATUS, SCR_MOVE | PH_STATUS | 1, a(STATUS_AT));
        self.put(0x48, SCR_INT, INT_PHASE);
        self.put(L_MSGIN, SCR_MOVE | PH_MSG_IN | 1, a(MSGIN_AT));
        self.put(0x58, SCR_INT, INT_PHASE);
        self.put(L_COMPLETE, SCR_CLR_ACK, 0);
        self.put(0x68, SCR_WAIT_DISC, 0);
        self.put(0x70, SCR_INT, INT_DONE);
        self.put(L_ACK, SCR_CLR_ACK, 0);
        self.put(0x80, SCR_INT, INT_PHASE);
        self.script.write8(MSG, 0xc0 | (lun & 7) as u8); // IDENTIFY with disconnect privilege
        self.script.write8(STATUS_AT, 0xff);
        self.script.write8(MSGIN_AT, 0xff);
        self.script.write(CDB_AT, cdb);

        match self.run(L_SEL)? {
            Event::Int(INT_PHASE) => {}
            Event::NoTarget | Event::Int(_) => {
                let mut r = Reply::good(0);
                r.status = 0xff;
                return Ok(r);
            }
            ev => return self.fail_ev(ev, "selection ended in an unexpected way"),
        }
        self.trace.clear();
        self.trace.push_str(&alloc::format!("op{:#04x} len{} {:?}:", cdb[0], len, dir));
        self.reselected = false;
        let mut done = 0usize;
        let mut status = 0xffu8;
        for _ in 0..256 {
            // The phase can lag behind the target for a moment (a command without data after one with, an I/O that
            // completes asynchronously): wait until it is one we can act on.
            let mut settle = Deadline::after_ms(2000);
            let phase = loop {
                let p = self.regs.read8(SSTAT1) & 7;
                let rest = len - done;
                let ok = match p {
                    0 | 1 => rest > 0 && p == if dir == Dir::Out { 0 } else { 1 },
                    3 | 7 => true,
                    _ => false,
                };
                if ok || settle.expired() {
                    break p;
                }
                crate::mm::tlb::poll();
                core::hint::spin_loop();
            };
            self.trace.push_str(&alloc::format!(" [ph{} done{}]", phase, done));
            match phase {
                0 | 1 => {
                    // DATA OUT / DATA IN
                    let want = if dir == Dir::Out { 0 } else { 1 };
                    let rest = len - done;
                    if phase != want || rest == 0 {
                        return self.fail("unexpected data phase");
                    }
                    self.put(0x30, SCR_MOVE | (phase as u32) << 24 | rest as u32, self.data.phys() as u32 + done as u32);
                    match self.run(0x30)? {
                        Event::Int(INT_PHASE) => done = len,
                        Event::Mismatch => {
                            let remaining = (self.regs.read32(DBC) & 0xff_ffff) as usize;
                            done += rest.saturating_sub(remaining);
                        }
                        ev => return self.fail_ev(ev, "data phase ended in an unexpected way"),
                    }
                }
                3 => {
                    match self.run(L_STATUS)? {
                        Event::Int(INT_PHASE) => {}
                        ev => return self.fail_ev(ev, "status phase ended in an unexpected way"),
                    }
                    status = self.script.read8(STATUS_AT);
                }
                7 => {
                    match self.run(L_MSGIN)? {
                        Event::Int(INT_PHASE) => {}
                        ev => return self.fail_ev(ev, "message-in phase ended in an unexpected way"),
                    }
                    match self.script.read8(MSGIN_AT) {
                        0x00 => {
                            // COMMAND COMPLETE
                            match self.run(L_COMPLETE)? {
                                Event::Int(INT_DONE) => {}
                                ev => return self.fail_ev(ev, "command complete ended in an unexpected way"),
                            }
                            if status == 0xff {
                                return self.fail("no status byte");
                            }
                            return Ok(Reply { status, sense: [0; 32], sense_len: 0, moved: done });
                        }
                        0x04 => {
                            // DISCONNECT: the target comes back (reselects) when it has the data.
                            match self.run(L_ACK)? {
                                Event::Int(INT_PHASE) => {}
                                ev => return self.fail_ev(ev, "disconnect ended in an unexpected way"),
                            }
                            if !core::mem::take(&mut self.reselected) {
                                match self.wait_event()? {
                                    Event::Reselected => {}
                                    ev => return self.fail_ev(ev, "no reselection after the disconnect"),
                                }
                            }
                            // The IDENTIFY message of the reselection.
                            match self.run(L_MSGIN)? {
                                Event::Int(INT_PHASE) => {}
                                ev => return self.fail_ev(ev, "reselection message ended in an unexpected way"),
                            }
                            match self.run(L_ACK)? {
                                Event::Int(INT_PHASE) => {}
                                ev => return self.fail_ev(ev, "reselection ended in an unexpected way"),
                            }
                        }
                        _ => {
                            // SAVE / RESTORE DATA POINTERS and anything else harmless: acknowledge.
                            match self.run(L_ACK)? {
                                Event::Int(INT_PHASE) => {}
                                ev => return self.fail_ev(ev, "message ended in an unexpected way"),
                            }
                        }
                    }
                }
                _ => return self.fail("unexpected bus phase"),
            }
        }
        self.fail("too many bus phases")
    }
}

impl Drop for Lsi {
    fn drop(&mut self) {
        self.regs.write8(ISTAT, ISTAT_SRST);
        let _ = self.regs.read8(ISTAT);
        self.regs.write8(ISTAT, 0);
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
    }
}

fn start(pci: pci::Device) -> Result<Lsi, Errno> {
    let Some(Bar::Memory { addr, size, .. }) = pci.bar(1) else { return Err(ENODEV) };
    if size < REGS_LEN {
        return Err(ENODEV);
    }
    pci.enable(true, false, true);
    // Safety: the range lies inside memory BAR 1 of this device.
    let regs = unsafe { Mmio::map(addr, REGS_LEN) }.ok_or(ENOMEM)?;
    if regs.read8(ISTAT) == 0xff {
        return Err(ENODEV);
    }
    let script = Dma::alloc(1)?;
    let data = Dma::alloc(MAX_BYTES / 4096)?;
    // 32-bit DMA only.
    if script.phys() + script.len() as u64 > 1 << 32 || data.phys() + data.len() as u64 > 1 << 32 {
        return Err(ENOMEM);
    }
    let mut lsi = Lsi { pci, regs, script, data, dead: false, trace: alloc::string::String::new(), reselected: false };
    lsi.reset();
    Ok(lsi)
}

pub fn init() {
    for pci in pci::devices() {
        let Some(&(_, model)) = DEVICES.iter().find(|(id, _)| pci.vendor == VENDOR && pci.device == *id) else { continue };
        match start(pci) {
            Ok(lsi) => {
                println!("lsi53c8xx {:02x}:{:02x}.{}: {} [{:04x}:{:04x}]", pci.bus, pci.dev, pci.func, model, pci.vendor, pci.device);
                if scsi::attach(Box::new(lsi), "lsi53c8xx") == 0 {
                    println!("lsi53c8xx {:02x}:{:02x}.{}: no disks", pci.bus, pci.dev, pci.func);
                }
            }
            Err(e) => println!("lsi53c8xx {:02x}:{:02x}.{}: cannot start the controller (errno {})", pci.bus, pci.dev, pci.func, e.0),
        }
    }
}
