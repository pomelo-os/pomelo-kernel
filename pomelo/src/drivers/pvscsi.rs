// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! VMware paravirtual SCSI (PVSCSI, PCI 15ad:07c0): the high-performance SCSI controller of VMware Workstation, Fusion and
//! ESXi.
//!
//! Registers in BAR0 (memory): a command register with a data window, and two "kick" registers.  The driver gives the device
//! three pages: the rings-state page (producer/consumer indices), a request ring (128-byte descriptors) and a completion
//! ring (32-byte descriptors).  Commands go into the request ring (flat data buffer, no scatter/gather list, sense data
//! into a driver buffer); completions are polled in the completion ring.  Interrupts and the message ring (hot-plug
//! notifications) are not used.  One command in flight.  64-bit DMA addresses.
//!
//! Tested: QEMU `pvscsi` (15ad:07c0) with `scsi-hd`; no VMware product (so the VMware-specific parts of the device model,
//! such as MSI-X vectors and the message ring, were not exercised).

use super::mmio::Mmio;
use super::pci::{self, Bar};
use super::scsi::{self, Dir, Host, Reply, MAX_BYTES};
use super::virtio::Dma;
use super::Deadline;
use crate::errno::*;
use alloc::boxed::Box;
use core::sync::atomic::{fence, Ordering};

const VENDOR: u16 = 0x15ad;
const DEVICE: u16 = 0x07c0;

const REG_COMMAND: u64 = 0x0;
const REG_COMMAND_DATA: u64 = 0x4;
const REG_COMMAND_STATUS: u64 = 0x8;
const REG_INTR_STATUS: u64 = 0x100c;
const REG_INTR_MASK: u64 = 0x2010;
const REG_KICK_RW_IO: u64 = 0x4018;
const REGS_LEN: u64 = 0x5000;

const CMD_ADAPTER_RESET: u32 = 1;
const CMD_SETUP_RINGS: u32 = 3;

const FLAG_DIR_NONE: u32 = 1 << 2;
const FLAG_DIR_TOHOST: u32 = 1 << 3;
const FLAG_DIR_TODEVICE: u32 = 1 << 4;

const REQ_DESC: usize = 128;
const CMP_DESC: usize = 32;
const REQ_ENTRIES: u32 = (4096 / REQ_DESC) as u32;
const CMP_ENTRIES: u32 = (4096 / CMP_DESC) as u32;

// Rings-state page.
const RS_REQ_PROD: usize = 0;
const RS_REQ_CONS: usize = 4;
const RS_CMP_PROD: usize = 12;
const RS_CMP_CONS: usize = 16;

const SENSE_AT: usize = 0;
const SENSE_LEN: usize = 96;
const BTSTAT_SUCCESS: u16 = 0;
const BTSTAT_SELTIMEO: u16 = 0x11;
const TIMEOUT_MS: u64 = 10_000;
const DEBUG: bool = false;

struct Pvscsi {
    pci: pci::Device,
    regs: Mmio,
    state: Dma,
    req: Dma,
    cmp: Dma,
    sense: Dma,
    data: Dma,
    /// Free-running producer / consumer positions we maintain (the device keeps its own in the state page).
    prod: u32,
    cons: u32,
    tag: u64,
    dead: bool,
}

impl Pvscsi {
    fn command(&self, cmd: u32, data: &[u32]) {
        self.regs.write32(REG_COMMAND, cmd);
        for &w in data {
            self.regs.write32(REG_COMMAND_DATA, w);
        }
    }
}

impl Host for Pvscsi {
    fn max_targets(&self) -> u32 {
        16
    }

    fn data(&self) -> &Dma {
        &self.data
    }

    fn exec(&mut self, target: u32, lun: u32, cdb: &[u8], dir: Dir, len: usize) -> Result<Reply, Errno> {
        if self.dead {
            return Err(EIO);
        }
        if cdb.is_empty() || cdb.len() > 16 || len > MAX_BYTES || target > 255 || lun > 255 {
            return Err(EINVAL);
        }
        // Ring full cannot happen with one command in flight, but never trust the position blindly.
        let slot = (self.prod % REQ_ENTRIES) as usize * REQ_DESC;
        let r = &self.req;
        for i in (0..REQ_DESC).step_by(8) {
            r.write64(slot + i, 0);
        }
        self.tag += 1;
        r.write64(slot, self.tag); // context
        r.write64(slot + 8, self.data.phys());
        r.write64(slot + 16, len as u64);
        r.write64(slot + 24, self.sense.phys() + SENSE_AT as u64);
        r.write32(slot + 32, SENSE_LEN as u32);
        let flags = match dir {
            Dir::In if len > 0 => FLAG_DIR_TOHOST,
            Dir::Out if len > 0 => FLAG_DIR_TODEVICE,
            _ => FLAG_DIR_NONE,
        };
        r.write32(slot + 36, flags);
        r.write(slot + 40, cdb);
        r.write8(slot + 56, cdb.len() as u8);
        r.write8(slot + 58, lun as u8); // lun[1]
        r.write8(slot + 66, 0); // bus
        r.write8(slot + 67, target as u8);
        self.prod = self.prod.wrapping_add(1);
        fence(Ordering::SeqCst);
        self.state.write32(RS_REQ_PROD, self.prod);
        fence(Ordering::SeqCst);
        self.regs.write32(REG_KICK_RW_IO, 0);

        let mut d = Deadline::after_ms(TIMEOUT_MS);
        loop {
            fence(Ordering::SeqCst);
            if self.state.read32(RS_CMP_PROD) != self.cons {
                break;
            }
            if d.expired() {
                println!("pvscsi: time-out (target {}, opcode {:#04x}), resetting the adapter", target, cdb[0]);
                self.dead = true;
                self.regs.write32(REG_COMMAND, CMD_ADAPTER_RESET);
                return Err(EIO);
            }
            crate::mm::tlb::poll();
            core::hint::spin_loop();
        }
        let cslot = (self.cons % CMP_ENTRIES) as usize * CMP_DESC;
        let mut c = [0u8; 24];
        self.cmp.read(cslot, &mut c);
        let ctx = u64::from_le_bytes(c[0..8].try_into().unwrap());
        let moved = u64::from_le_bytes(c[8..16].try_into().unwrap()) as usize;
        let sense_len = u32::from_le_bytes(c[16..20].try_into().unwrap()) as usize;
        let host_status = u16::from_le_bytes([c[20], c[21]]);
        let scsi_status = u16::from_le_bytes([c[22], c[23]]) as u8;
        self.cons = self.cons.wrapping_add(1);
        self.state.write32(RS_CMP_CONS, self.cons);
        if ctx != self.tag {
            println!("pvscsi: unexpected completion {:#x} (waiting for {:#x}), resetting the adapter", ctx, self.tag);
            self.dead = true;
            self.regs.write32(REG_COMMAND, CMD_ADAPTER_RESET);
            return Err(EIO);
        }
        if DEBUG {
            println!("pvscsi: t{} op {:#04x} len {} -> host {:#x} scsi {:#x} moved {} sense {}", target, cdb[0], len, host_status, scsi_status, moved, sense_len);
        }
        let _ = moved; // the device does not report the transferred length reliably (QEMU leaves 0): assume all
        let mut reply = Reply::good(len);
        if host_status == BTSTAT_SELTIMEO {
            reply.status = 0xff;
            reply.moved = 0;
            return Ok(reply);
        }
        if host_status != BTSTAT_SUCCESS {
            // Data over/underrun and the like: the SCSI status below still tells what the target said.
            if scsi_status == 0 && host_status != 0x12 {
                reply.status = 0xff;
                reply.moved = 0;
                return Ok(reply);
            }
        }
        reply.status = scsi_status;
        let n = sense_len.min(SENSE_LEN).min(32);
        if n > 0 {
            let mut s = [0u8; 32];
            self.sense.read(SENSE_AT, &mut s[..n]);
            reply.sense = s;
            reply.sense_len = n;
        }
        Ok(reply)
    }
}

impl Drop for Pvscsi {
    fn drop(&mut self) {
        self.regs.write32(REG_COMMAND, CMD_ADAPTER_RESET);
        // The device is told to forget the rings; give it a moment before the pages go back.
        let mut d = Deadline::after_ms(100);
        while self.regs.read32(REG_COMMAND_STATUS) == u32::MAX && !d.expired() {}
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
        if d.expired() {
            // The device did not acknowledge the reset: it may still DMA into the rings and buffers, so never give them back.
            for m in [&mut self.state, &mut self.req, &mut self.cmp, &mut self.sense, &mut self.data] {
                core::mem::replace(m, Dma::empty()).leak();
            }
        }
    }
}

fn start(pci: pci::Device) -> Result<Pvscsi, Errno> {
    let Some(Bar::Memory { addr, size, .. }) = pci.bar(0) else { return Err(ENODEV) };
    if size < REGS_LEN {
        return Err(ENODEV);
    }
    pci.enable(true, false, true);
    // Safety: the range lies inside memory BAR 0 of this device.
    let regs = unsafe { Mmio::map(addr, REGS_LEN) }.ok_or(ENOMEM)?;
    if regs.read32(REG_COMMAND_STATUS) == u32::MAX && regs.read32(REG_INTR_STATUS) == u32::MAX {
        return Err(ENODEV);
    }
    let (state, req, cmp, sense) = (Dma::alloc(1)?, Dma::alloc(1)?, Dma::alloc(1)?, Dma::alloc(1)?);
    let data = Dma::alloc(MAX_BYTES / 4096)?;
    let mut p = Pvscsi { pci, regs, state, req, cmp, sense, data, prod: 0, cons: 0, tag: 0x5043_0000, dead: false };
    p.regs.write32(REG_COMMAND, CMD_ADAPTER_RESET);
    p.regs.write32(REG_INTR_MASK, 0);
    // struct PVSCSICmdDescSetupRings { u32 reqRingNumPages, cmpRingNumPages; u64 ringsStatePPN, reqRingPPNs[32], cmpRingPPNs[32]; }
    let mut desc = [0u32; 2 + 2 + 64 + 64];
    desc[0] = 1;
    desc[1] = 1;
    let ppn = |pa: u64| pa >> 12;
    desc[2] = ppn(p.state.phys()) as u32;
    desc[3] = (ppn(p.state.phys()) >> 32) as u32;
    desc[4] = ppn(p.req.phys()) as u32;
    desc[5] = (ppn(p.req.phys()) >> 32) as u32;
    desc[4 + 64] = ppn(p.cmp.phys()) as u32;
    desc[5 + 64] = (ppn(p.cmp.phys()) >> 32) as u32;
    p.command(CMD_SETUP_RINGS, &desc);
    Ok(p)
}

pub fn init() {
    for pci in pci::devices() {
        if pci.vendor != VENDOR || pci.device != DEVICE {
            continue;
        }
        match start(pci) {
            Ok(p) => {
                println!("pvscsi {:02x}:{:02x}.{}: VMware paravirtual SCSI [{:04x}:{:04x}]", pci.bus, pci.dev, pci.func, pci.vendor, pci.device);
                if scsi::attach(Box::new(p), "pvscsi") == 0 {
                    println!("pvscsi {:02x}:{:02x}.{}: no disks", pci.bus, pci.dev, pci.func);
                }
            }
            Err(e) => println!("pvscsi {:02x}:{:02x}.{}: cannot start the controller (errno {})", pci.bus, pci.dev, pci.func, e.0),
        }
    }
}
