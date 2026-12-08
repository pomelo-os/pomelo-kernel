// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! VMware vmxnet3: a polled paravirtual NIC.
//!
//! Device revision 1, UPT version 1, one transmit and one receive queue, no
//! offloads, no interrupts (the "disable all" control flag stays set), no
//! multi-buffer packets: receive buffers are 2 KiB "head" buffers, which hold
//! any frame the stack handles.  A second receive ring (body buffers) is set up
//! because the device interface requires two, but it only ever sees traffic
//! the device splits across buffers, which cannot happen at this MTU; such
//! packets are dropped.
//!
//! The command/ring/descriptor formats follow what the Linux vmxnet3 driver
//! programs.  Tested against QEMU's vmxnet3 model; VMware itself has not been
//! tried (UNTESTED on a real hypervisor).
//!
//! Rings use generation bits: the device owns a descriptor whose phase bit equals
//! the ring's current generation, which flips on every wrap.

use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci::{self, Bar};
use super::virtio::{Dma, Mmio};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

const VENDOR_VMWARE: u16 = 0x15ad;
const DEVICE_VMXNET3: u16 = 0x07b0;

// BAR1 (device control) registers.
const REG_VRRS: u64 = 0x00;
const REG_UVRS: u64 = 0x08;
const REG_DSAL: u64 = 0x10;
const REG_DSAH: u64 = 0x18;
const REG_CMD: u64 = 0x20;
const REG_MACL: u64 = 0x28;
const REG_MACH: u64 = 0x30;
// BAR0 (pass-through) registers.
const REG_IMR: u64 = 0x000;
const REG_TXPROD: u64 = 0x600;
const REG_RXPROD: u64 = 0x800;
const REG_RXPROD2: u64 = 0xa00;

const CMD_ACTIVATE: u32 = 0xcafe_0000;
const CMD_QUIESCE: u32 = 0xcafe_0001;
const CMD_RESET: u32 = 0xcafe_0002;
const CMD_GET_LINK: u32 = 0xf00d_0002;

const MAGIC: u32 = 0xbabe_fee1;
const RXM_UCAST: u32 = 1;
const RXM_BCAST: u32 = 4;
const IC_DISABLE_ALL: u32 = 1;
const GEN_INIT: u32 = 1;

const TX_RING: usize = 64;
const RX0_RING: usize = 64;
const RX1_RING: usize = 32;
const RXC_RING: usize = RX0_RING + RX1_RING;
const BUF: usize = 2048;
const DESC: usize = 16;

// Layout of the driver-shared page (offsets fixed by the device interface).
const SH_MAGIC: usize = 0;
const SH_DRIVER_VERSION: usize = 8;
const SH_GOS: usize = 12;
const SH_REV_SUPPORT: usize = 16;
const SH_UPT_SUPPORT: usize = 20;
const SH_DD_PA: usize = 32;
const SH_QUEUE_DESC_PA: usize = 40;
const SH_DD_LEN: usize = 48;
const SH_QUEUE_DESC_LEN: usize = 52;
const SH_MTU: usize = 56;
const SH_NUM_TXQ: usize = 62;
const SH_NUM_RXQ: usize = 63;
const SH_INTR_AUTOMASK: usize = 80;
const SH_INTR_NUM: usize = 81;
const SH_INTR_EVENT_IDX: usize = 82;
const SH_INTR_CTRL: usize = 108;
const SH_RX_MODE: usize = 120;
const SH_VF_TABLE: usize = 136;
/// Sizes of the queue descriptors (128-byte aligned structures).
const QDESC: usize = 256;
// Fields inside a queue descriptor's `conf` (which starts at +16).
const QC: usize = 16;

/// Where things live inside `Vmxnet::ring` (one page each unless stated).
const PAGE0_SHARED: usize = 0;
const PAGE0_QDESC: usize = 1024; // tx queue desc, then rx queue desc
const PAGE1_TX: usize = 4096;
const PAGE1_TXC: usize = 4096 + 1024;
const PAGE1_RX0: usize = 4096 + 2048;
const PAGE1_RX1: usize = 4096 + 3072;
const PAGE2_RXC: usize = 8192;
const PAGES: usize = 4; // page 3: driver data (opaque to the device)

struct Ring {
    base: usize, // byte offset in the ring Dma
    size: usize,
    next: usize, // fill index (next2fill / next2proc)
    phase: u32,
}

impl Ring {
    fn new(base: usize, size: usize) -> Ring {
        Ring { base, size, next: 0, phase: GEN_INIT }
    }
    fn at(&self, i: usize) -> usize {
        self.base + i * DESC
    }
    fn advance(&mut self) {
        self.next += 1;
        if self.next == self.size {
            self.next = 0;
            self.phase ^= 1;
        }
    }
}

struct Inner {
    bar0: Mmio,
    bar1: Mmio,
    mem: Dma,
    txbuf: Dma,
    rxbuf0: Dma,
    rxbuf1: Dma,
    tx: Ring,
    txc: Ring,
    tx_comp: usize, // next2comp: oldest unreclaimed tx descriptor
    rx: [Ring; 2],
    rxc: Ring,
    /// Receive descriptors currently owned by the device.
    posted: [Vec<bool>; 2],
    /// Inside a multi-buffer packet that is being discarded.
    discarding: bool,
    stats: NicStats,
    quiet: bool,
    dead: bool,
}

pub struct Vmxnet3 {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<Inner>,
}

/// Issue a command and read its result (commands without a result must not be read back).
fn cmd(bar1: &Mmio, command: u32) -> u32 {
    bar1.write32(REG_CMD, command);
    bar1.read32(REG_CMD)
}

fn cmd_noreply(bar1: &Mmio, command: u32) {
    bar1.write32(REG_CMD, command);
}

impl Inner {
    fn w32(&self, off: usize, v: u32) {
        self.mem.write32(off, v);
    }
    fn w64(&self, off: usize, v: u64) {
        self.mem.write64(off, v);
    }

    /// Arm the next free descriptor of receive ring `r` with its own buffer.
    /// False if that descriptor is still owned by the device (it misbehaves).
    fn arm_rx(&mut self, r: usize) -> bool {
        let i = self.rx[r].next;
        if self.posted[r][i] {
            return false;
        }
        let (buf, btype) = if r == 0 { (&self.rxbuf0, 0u32) } else { (&self.rxbuf1, 1u32) };
        let addr = buf.phys() + (i * BUF) as u64;
        let at = self.rx[r].at(i);
        let phase = self.rx[r].phase;
        self.mem.write64(at, addr);
        self.mem.write32(at + 12, 0);
        // Hand the descriptor over only after address and length are visible.
        self.mem.write32(at + 8, (!phase & 1) << 31 | btype << 14 | BUF as u32);
        fence(Ordering::Release);
        self.mem.write32(at + 8, phase << 31 | btype << 14 | BUF as u32);
        self.posted[r][i] = true;
        self.rx[r].advance();
        true
    }

    fn ring_rx(&self, r: usize) {
        let reg = if r == 0 { REG_RXPROD } else { REG_RXPROD2 };
        self.bar0.write32(reg, self.rx[r].next as u32);
    }

    /// Reclaim transmit descriptors the device reports as sent.
    fn reclaim(&mut self) {
        for _ in 0..TX_RING {
            let at = self.txc.at(self.txc.next);
            let d3 = self.mem.read32(at + 12);
            if d3 >> 31 != self.txc.phase {
                return;
            }
            fence(Ordering::Acquire);
            // The index is the device's word: only accept what is in flight.
            let idx = (self.mem.read32(at) & 0xfff) as usize;
            let in_flight = (self.tx.next + TX_RING - self.tx_comp) % TX_RING;
            let done = (idx + TX_RING - self.tx_comp) % TX_RING;
            if idx < TX_RING && done < in_flight {
                self.tx_comp = (idx + 1) % TX_RING;
            }
            self.txc.advance();
        }
    }

    fn stop(&mut self) {
        if self.quiet {
            return;
        }
        self.quiet = true;
        cmd_noreply(&self.bar1, CMD_QUIESCE);
        cmd_noreply(&self.bar1, CMD_RESET);
        self.bar1.write32(REG_DSAL, 0);
        self.bar1.write32(REG_DSAH, 0);
        // The reset command is synchronous: when it returns, no DMA is in progress.
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Nic for Vmxnet3 {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&self) -> bool {
        let i = self.inner.lock();
        cmd(&i.bar1, CMD_GET_LINK) & 1 != 0
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return false;
        }
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        i.reclaim();
        let slot = i.tx.next;
        if (slot + 1) % TX_RING == i.tx_comp {
            i.stats.tx_dropped += 1;
            return false;
        }
        i.txbuf.write(slot * BUF, frame);
        let at = i.tx.at(slot);
        let phase = i.tx.phase;
        let pa = i.txbuf.phys() + (slot * BUF) as u64;
        i.mem.write64(at, pa);
        // dword 3: end-of-packet and completion request (bits 12, 13).
        i.mem.write32(at + 12, 1 << 12 | 1 << 13);
        fence(Ordering::Release);
        // dword 2: length, and the generation bit (14) that gives the descriptor to the device.
        i.mem.write32(at + 8, frame.len() as u32 | phase << 14);
        fence(Ordering::Release);
        i.tx.advance();
        let next = i.tx.next as u32;
        i.bar0.write32(REG_TXPROD, next);
        i.stats.tx_frames += 1;
        i.stats.tx_bytes += frame.len() as u64;
        true
    }

    fn receive(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        for _ in 0..RXC_RING {
            let at = i.rxc.at(i.rxc.next);
            let d3 = i.mem.read32(at + 12);
            if d3 >> 31 != i.rxc.phase {
                return false;
            }
            fence(Ordering::Acquire);
            let d0 = i.mem.read32(at);
            let d2 = i.mem.read32(at + 8);
            let idx = (d0 & 0xfff) as usize;
            let eop = d0 >> 14 & 1 != 0;
            let sop = d0 >> 15 & 1 != 0;
            let qid = (d0 >> 16 & 0x3ff) as usize; // 0: head ring, 1: body ring
            let len = (d2 & 0x3fff) as usize;
            let err = d2 >> 14 & 1 != 0;
            i.rxc.advance();

            let r = if qid == 1 { 1 } else { 0 };
            let size = if r == 0 { RX0_RING } else { RX1_RING };
            let valid = qid <= 1 && idx < size && i.posted[r][idx];
            if !valid {
                // A completion for something never posted: the device is confused.
                i.dead = true;
                return false;
            }
            i.posted[r][idx] = false;
            let good = r == 0 && sop && eop && !err && !i.discarding && (14..=MAX_FRAME).contains(&len);
            if good {
                out.resize(len, 0);
                i.rxbuf0.read(idx * BUF, out);
                i.stats.rx_frames += 1;
                i.stats.rx_bytes += len as u64;
            } else {
                i.stats.rx_dropped += 1;
            }
            // A packet spread over several buffers: drop all its pieces.
            if r == 0 && sop && !eop || (r == 1 && !eop) {
                i.discarding = true;
            } else if eop {
                i.discarding = false;
            }
            if !i.arm_rx(r) {
                i.dead = true;
                return false;
            }
            i.ring_rx(r);
            if good {
                return true;
            }
        }
        false
    }

    fn stats(&self) -> NicStats {
        self.inner.lock().stats
    }
}

fn start(dev: pci::Device) -> Result<Vmxnet3, Errno> {
    let (Some(Bar::Memory { addr: a0, size: s0, .. }), Some(Bar::Memory { addr: a1, size: s1, .. })) = (dev.bar(0), dev.bar(1)) else {
        return Err(ENODEV);
    };
    if s0 < 4096 || s1 < 4096 {
        return Err(ENODEV);
    }
    dev.enable(true, false, true);
    // Safety: both ranges are inside memory BARs of this device.
    let (bar0, bar1) = unsafe { (Mmio::map_bar(a0, 4096)?, Mmio::map_bar(a1, 4096)?) };

    // Revision 1 and UPT 1 are the baseline every device implements.
    let (vrrs, uvrs) = (bar1.read32(REG_VRRS), bar1.read32(REG_UVRS));
    if vrrs == !0 || vrrs & 1 == 0 || uvrs & 1 == 0 {
        return Err(ENODEV);
    }
    bar1.write32(REG_VRRS, 1);
    bar1.write32(REG_UVRS, 1);
    // Start from a known state, whatever firmware did.
    cmd_noreply(&bar1, CMD_RESET);

    let mem = Dma::alloc(PAGES)?;
    let txbuf = Dma::alloc(TX_RING * BUF / 4096)?;
    let rxbuf0 = Dma::alloc(RX0_RING * BUF / 4096)?;
    let rxbuf1 = Dma::alloc(RX1_RING * BUF / 4096)?;
    let mut inner = Inner {
        bar0,
        bar1,
        mem,
        txbuf,
        rxbuf0,
        rxbuf1,
        tx: Ring::new(PAGE1_TX, TX_RING),
        txc: Ring::new(PAGE1_TXC, TX_RING),
        tx_comp: 0,
        rx: [Ring::new(PAGE1_RX0, RX0_RING), Ring::new(PAGE1_RX1, RX1_RING)],
        rxc: Ring::new(PAGE2_RXC, RXC_RING),
        posted: [alloc::vec![false; RX0_RING], alloc::vec![false; RX1_RING]],
        discarding: false,
        stats: NicStats::default(),
        quiet: false,
        dead: false,
    };

    // Receive buffers: all but one descriptor of each ring.
    for _ in 0..RX0_RING - 1 {
        inner.arm_rx(0);
    }
    for _ in 0..RX1_RING - 1 {
        inner.arm_rx(1);
    }

    // The driver-shared page: everything the device reads at activation.
    let base = inner.mem.phys();
    let m = &inner;
    m.w32(PAGE0_SHARED + SH_MAGIC, MAGIC);
    m.w32(PAGE0_SHARED + SH_DRIVER_VERSION, 0x0109_0000);
    m.w32(PAGE0_SHARED + SH_GOS, 2 | 1 << 2); // 64-bit Linux guest
    m.w32(PAGE0_SHARED + SH_REV_SUPPORT, 1);
    m.w32(PAGE0_SHARED + SH_UPT_SUPPORT, 1);
    m.w64(PAGE0_SHARED + SH_DD_PA, base + 3 * 4096);
    m.w32(PAGE0_SHARED + SH_DD_LEN, 4096);
    m.w64(PAGE0_SHARED + SH_QUEUE_DESC_PA, base + PAGE0_QDESC as u64);
    m.w32(PAGE0_SHARED + SH_QUEUE_DESC_LEN, 2 * QDESC as u32);
    m.w32(PAGE0_SHARED + SH_MTU, 1500);
    m.mem.write8(PAGE0_SHARED + SH_NUM_TXQ, 1);
    m.mem.write8(PAGE0_SHARED + SH_NUM_RXQ, 1);
    m.mem.write8(PAGE0_SHARED + SH_INTR_AUTOMASK, 1);
    m.mem.write8(PAGE0_SHARED + SH_INTR_NUM, 1);
    m.mem.write8(PAGE0_SHARED + SH_INTR_EVENT_IDX, 0);
    m.w32(PAGE0_SHARED + SH_INTR_CTRL, IC_DISABLE_ALL);
    m.w32(PAGE0_SHARED + SH_RX_MODE, RXM_UCAST | RXM_BCAST);
    m.w32(PAGE0_SHARED + SH_VF_TABLE, 1); // VLAN 0 (untagged traffic) passes the filter
    // Transmit queue description.
    let tq = PAGE0_QDESC + QC;
    m.w64(tq, base + PAGE1_TX as u64);
    m.w64(tq + 8, 0); // no data ring
    m.w64(tq + 16, base + PAGE1_TXC as u64);
    m.w64(tq + 24, !0);
    m.w32(tq + 40, TX_RING as u32);
    m.w32(tq + 44, 0);
    m.w32(tq + 48, TX_RING as u32);
    m.w32(tq + 52, 0);
    // Receive queue description.
    let rq = PAGE0_QDESC + QDESC + QC;
    m.w64(rq, base + PAGE1_RX0 as u64);
    m.w64(rq + 8, base + PAGE1_RX1 as u64);
    m.w64(rq + 16, base + PAGE2_RXC as u64);
    m.w64(rq + 24, !0);
    m.w32(rq + 40, RX0_RING as u32);
    m.w32(rq + 44, RX1_RING as u32);
    m.w32(rq + 48, RXC_RING as u32);
    m.w32(rq + 52, 0);

    fence(Ordering::Release);
    inner.bar1.write32(REG_DSAL, base as u32);
    inner.bar1.write32(REG_DSAH, (base >> 32) as u32);
    if cmd(&inner.bar1, CMD_ACTIVATE) != 0 {
        inner.bar1.write32(REG_DSAL, 0);
        inner.bar1.write32(REG_DSAH, 0);
        return Err(EIO);
    }
    // Interrupts stay masked; give the device its receive buffers.
    inner.bar0.write32(REG_IMR, 1);
    inner.ring_rx(0);
    inner.ring_rx(1);
    // The receive mode and VLAN table were read from the shared page at activation;
    // the UPDATE_* commands are only needed when they change later.

    let (lo, hi) = (inner.bar1.read32(REG_MACL), inner.bar1.read32(REG_MACH));
    let mac = [lo as u8, (lo >> 8) as u8, (lo >> 16) as u8, (lo >> 24) as u8, hi as u8, (hi >> 8) as u8];
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return Err(ENODEV);
    }
    Ok(Vmxnet3 { name: net::next_name(), mac, inner: Spinlock::new(inner) })
}

pub fn init() {
    for dev in pci::devices() {
        if dev.vendor != VENDOR_VMWARE || dev.device != DEVICE_VMXNET3 {
            continue;
        }
        match start(dev) {
            Ok(nic) => {
                let m = nic.mac;
                println!("{}: vmxnet3, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", nic.name, m[0], m[1], m[2], m[3], m[4], m[5]);
                net::register(Arc::new(nic));
            }
            Err(e) => println!("vmxnet3 {:02x}:{:02x}.{}: cannot start the device (errno {})", dev.bus, dev.dev, dev.func, e.0),
        }
    }
}
