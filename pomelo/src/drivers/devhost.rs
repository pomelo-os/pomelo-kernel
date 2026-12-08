// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Driver-host interface: hand one PCI function to an isolated user-space process.
//!
//! The process opens `/dev/drvhost`, binds a function by its bus/device/function
//! number and then drives the device from user space with the Linux driver code
//! it carries (see docs/driver-host.md).  Everything the process can do to the
//! machine goes through this file:
//!
//! * **Registers**: memory BARs are mapped into the process uncached.  The
//!   mapping pins the binding, so a function is never handed to a second
//!   process while an old mapping can still reach it.
//! * **DMA**: buffers are allocated here, mapped into the device's *private*
//!   VT-d domain at an I/O address chosen here (stable for the buffer's
//!   lifetime, unrelated to its physical address) and mapped into the process
//!   as ordinary cached memory.  The device cannot reach anything else; binding
//!   is refused when there is no IOMMU.
//! * **Configuration space**: readable; writes only to a short list of
//!   registers (command, cache line, PM/PCIe control).  BARs, MSI and
//!   capabilities that could point the device at memory or inject interrupts
//!   are off limits.
//! * **Interrupts**: INTx only (MSI would need interrupt remapping).  The
//!   file is readable (`poll`) while the function asserts its interrupt line;
//!   the host runs its handler, which clears the cause in the device.
//! * **Clean-up** (last close of the file *and* last mapping gone, so on any
//!   exit or kill of the process): bus mastering off, function-level reset when
//!   the function has one, private domain destroyed, buffers freed.
//! * **NIC**: [`NicRing`] is a pair of shared-memory rings through which the host
//!   offers its network interface to the kernel's protocol stack as a [`Nic`].
//!
//! Everything the process or the device writes is treated as hostile.

use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci::{self, Bar};
use super::{Deadline, iommu};
use crate::errno::*;
use crate::fs::{FileObject, POLLERR, POLLHUP, POLLIN, notify};
use crate::mm::paging::{PAGE_SIZE, phys_to_virt};
use crate::mm::phys;
use crate::sync::Spinlock;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// --- ioctl numbers (arguments: 8 x u64, in/out, see syscall/devhost.rs) ----
pub const DH_BIND: u32 = 0xd001; // a0 = bdf -> a1 = ids, a2 = class, a3 = revision
pub const DH_BAR_INFO: u32 = 0xd002; // a0 = index -> a1 = kind (0 none, 1 mem, 2 io), a2 = size, a3 = mmap offset, a4 = io port
pub const DH_CFG_READ: u32 = 0xd003; // a0 = offset, a1 = size -> a2 = value
pub const DH_CFG_WRITE: u32 = 0xd004; // a0 = offset, a1 = size, a2 = value
pub const DH_DMA_ALLOC: u32 = 0xd005; // a0 = bytes -> a1 = handle, a2 = iova, a3 = mmap offset
pub const DH_DMA_FREE: u32 = 0xd006; // a0 = handle
pub const DH_RESET: u32 = 0xd007; // function-level reset (if the function has one) -> a0 = 1 if done
pub const DH_IO: u32 = 0xd008; // a0 = bar, a1 = offset, a2 = size, a3 = write?, a4 = value -> a4
pub const DH_NIC_REGISTER: u32 = 0xd009; // a0 = mac (6 bytes, LE) -> a1 = mmap offset, a2 = bytes
pub const DH_NIC_UNREGISTER: u32 = 0xd00a;
pub const DH_FAULTS: u32 = 0xd00b; // -> a0 = blocked DMA accesses by this device so far
pub const DH_MSI_ENABLE: u32 = 0xd00d; // -> a0 = vector; the KERNEL programs the function's MSI capability (the host cannot)
pub const DH_MSI_ACK: u32 = 0xd00e; // -> a0 = number of MSIs since the last ack
pub const DH_INFO: u32 = 0xd010; // -> a0 = flags (1 MSI, 2 MSI-X, 4 PCIe, 8 FLR, 16 removed), a1 = MSI-X table size, a2/a3 = table BAR/offset, a4/a5 = PBA BAR/offset, a6 = BAR bytes the host may not map (see below)
pub const DH_MSIX_ENABLE: u32 = 0xd011; // a0 = vectors wanted -> a0 = vectors granted; the KERNEL programs the MSI-X table (the host cannot reach it)
pub const DH_MSIX_ACK: u32 = 0xd012; // a0 = vector -> a1 = interrupts since the last ack (read and clear, like an eventfd); a0 = ~0 -> a1 = bitmask of vectors with a count
pub const DH_MSIX_MASK: u32 = 0xd013; // a0 = vector, a1 = masked? (the kernel writes the vector-control bit)
pub const DH_MSIX_DISABLE: u32 = 0xd014;
pub const DH_BAR_RW: u32 = 0xd015; // a0 = bar, a1 = offset, a2 = size, a3 = write?, a4 = value -> a4: kernel-mediated register access for memory BARs (not the MSI-X table)
pub const DH_DBG_PHYS: u32 = 0xd00c; // self-test only: a0 = handle -> a1 = physical address

const OFF_KIND_SHIFT: u32 = 40;
const OFF_DMA: u64 = 8 << OFF_KIND_SHIFT;
const OFF_RING: u64 = 9 << OFF_KIND_SHIFT;

/// I/O address window handed to devices (below the interrupt range at 0xfee00000).
const IOVA_BASE: u64 = 0x4000_0000;
const IOVA_END: u64 = 0xb000_0000;
const MAX_DMA_ALLOC: usize = 4 << 20;
const MAX_DMA_TOTAL: usize = 128 << 20;
const MAX_BUFS: usize = 1024;
/// A second window above 4 GiB for devices that really use 64-bit DMA addresses (`DMA_HIGH`).
const IOVA_HIGH_BASE: u64 = 0x1_0000_0000;
const IOVA_HIGH_END: u64 = 0x1_4000_0000;
/// `DH_DMA_ALLOC` a1 flag: put the buffer's I/O address above 4 GiB.
pub const DMA_HIGH: u64 = 1;
/// Largest memory BAR a host may map or access (a 64-bit prefetchable VRAM BAR is not for Wi-Fi).
const MAX_BAR_MAP: u64 = 1 << 32;
/// Vectors one binding can have (the kernel's MSI pool holds 32 and is shared with kernel drivers).
pub const MSIX_MAX: usize = 16;

/// Enabled with `devhost.selftest` on the kernel command line.
static SELFTEST: AtomicBool = AtomicBool::new(false);

/// Parse `devhost.reserve=00:04.0,00:05.0` and hide those functions from the in-kernel drivers.
/// Must run after `pci::scan` is not required (reservation is by address) but before drivers start.
pub fn reserve_from_arg(arg: Option<&str>) {
    for item in arg.unwrap_or("").split(',').filter(|s| !s.is_empty()) {
        let parse = |s: &str| u8::from_str_radix(s, 16).ok();
        let mut it = item.split(|c| c == ':' || c == '.');
        if let (Some(b), Some(d), Some(f)) = (it.next().and_then(parse), it.next().and_then(parse), it.next().and_then(parse)) {
            pci::reserve(b, d & 0x1f, f & 7);
            println!("devhost: {:02x}:{:02x}.{} reserved for a driver host", b, d, f);
        }
    }
}

pub fn set_selftest(on: bool) {
    SELFTEST.store(on, Ordering::Relaxed);
}

// --- MSI ---------------------------------------------------------------------------------
// Without interrupt remapping a device that can write to the interrupt window can raise ANY
// vector.  Therefore the host never writes the MSI capability: the kernel programs it with a
// vector the kernel owns whose handler only counts and wakes pollers.  MSI-X cannot be offered
// the same way (its table lives in a BAR the host maps), so it stays refused until interrupt
// remapping exists.
const MSI_SLOTS: usize = 4;
static MSI_COUNT: [AtomicU32; MSI_SLOTS] = [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];
static MSI_VECTOR: [AtomicU32; MSI_SLOTS] = [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];
static MSI_BUSY: [AtomicBool; MSI_SLOTS] = [AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false)];

fn msi_fire(slot: usize) {
    MSI_COUNT[slot].fetch_add(1, Ordering::Relaxed);
    notify();
}
fn msi0() { msi_fire(0) }
fn msi1() { msi_fire(1) }
fn msi2() { msi_fire(2) }
fn msi3() { msi_fire(3) }

/// Claim a slot and its vector (vectors are allocated once and reused).
fn msi_claim() -> Option<(usize, u8)> {
    let slot = (0..MSI_SLOTS).find(|i| MSI_BUSY[*i].compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok())?;
    let vector = match MSI_VECTOR[slot].load(Ordering::Relaxed) {
        0 => {
            let h: fn() = [msi0 as fn(), msi1, msi2, msi3][slot];
            match crate::arch::apic::alloc_vector(h) {
                Some(v) => {
                    MSI_VECTOR[slot].store(v as u32, Ordering::Relaxed);
                    v
                }
                None => {
                    MSI_BUSY[slot].store(false, Ordering::Release);
                    return None;
                }
            }
        }
        v => v as u8,
    };
    MSI_COUNT[slot].store(0, Ordering::Relaxed);
    Some((slot, vector))
}

// --- MSI-X ---------------------------------------------------------------------------------
// The MSI-X table lives in a BAR.  The host never maps the pages that hold it (`mmap_region`
// refuses) and cannot write the capability (not whitelisted): the KERNEL programs every entry with
// a vector it owns (`pci::msi::enable_msix`), whose handler only bumps a counter and wakes pollers.
// A counter per vector is the "eventfd" of that vector: `DH_MSIX_ACK` reads and clears it.
const XSLOTS: usize = 64;
static X_COUNT: [AtomicU64; XSLOTS] = [const { AtomicU64::new(0) }; XSLOTS];
static X_USED: Spinlock<u64> = Spinlock::new(0);

fn x_fire(ctx: usize) {
    if let Some(c) = X_COUNT.get(ctx) {
        c.fetch_add(1, Ordering::Relaxed);
        notify();
    }
}

fn x_alloc(n: usize) -> Option<Vec<usize>> {
    let mut used = X_USED.lock();
    let ids: Vec<usize> = (0..XSLOTS).filter(|i| *used & (1 << i) == 0).take(n).collect();
    if ids.len() != n {
        return None;
    }
    for &i in &ids {
        *used |= 1 << i;
        X_COUNT[i].store(0, Ordering::Relaxed);
    }
    Some(ids)
}

fn x_free(ids: &[usize]) {
    let mut used = X_USED.lock();
    for &i in ids {
        *used &= !(1 << i);
    }
}

/// An enabled MSI-X configuration of one binding.
struct MsixState {
    vecs: pci::msi::MsiVectors,
    /// Global counter slot per vector index.
    ids: Vec<usize>,
    /// Vectors the host masked (kept so a reset can put the state back).
    masked: u32,
}

impl MsixState {
    fn start(vecs: &mut pci::msi::MsiVectors, ids: &[usize], masked: u32) {
        for (i, id) in ids.iter().enumerate() {
            let _ = vecs.register(i, x_fire, *id);
        }
        vecs.start();
        for i in 0..ids.len() {
            if masked & (1 << i) != 0 {
                vecs.set_masked(i, true);
            }
        }
    }
}

/// Functions currently bound (bus, dev, func) and the live bindings.
static ACTIVE: Spinlock<Vec<(u8, u8, u8, Weak<DevCore>)>> = Spinlock::new(Vec::new());

// ---------------------------------------------------------------------------
// The binding.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct BarInfo {
    kind: u8,
    size: u64,
    addr: u64,
    port: u32,
}

/// One bound function.  Dropping it (the last reference: the open file and
/// every mapping are gone) resets the function and destroys its domain.
pub struct DevCore {
    dev: pci::Device,
    domain: u16,
    bars: [BarInfo; 6],
    /// Allocated I/O address ranges `(start, len)`, sorted.
    iova: Spinlock<Vec<(u64, u64)>>,
    dma_bytes: AtomicU64,
    /// Offset of the PCIe capability if the function supports FLR.
    flr_cap: Option<u8>,
    saved_cfg: [u32; 16],
    /// (MSI capability offset, slot) once `DH_MSI_ENABLE` succeeded.
    msi: Spinlock<Option<(u8, usize)>>,
    msix: Spinlock<Option<MsixState>>,
    /// The function vanished from the bus (surprise removal): every access fails from then on.
    removed: AtomicBool,
    /// Last command-register value the host asked for (restored after a power-state or reset round trip).
    cmd_shadow: AtomicU32,
}

impl DevCore {
    fn msi_pending(&self) -> bool {
        self.msi.lock().is_some_and(|(_, slot)| MSI_COUNT[slot].load(Ordering::Relaxed) != 0)
    }

    fn msi_off(&self) {
        if let Some((cap, slot)) = self.msi.lock().take() {
            let ctl = self.dev.read16(cap + 2);
            self.dev.write32(cap, ((ctl & !1) as u32) << 16 | self.dev.read16(cap) as u32); // enable bit off
            MSI_BUSY[slot].store(false, Ordering::Release);
        }
    }

    fn msix_pending(&self) -> bool {
        self.msix.lock().as_ref().is_some_and(|m| m.ids.iter().any(|&i| X_COUNT[i].load(Ordering::Relaxed) != 0))
    }

    fn msix_off(&self) {
        if let Some(mut m) = self.msix.lock().take() {
            m.vecs.disable();
            x_free(&m.ids);
        }
    }

    /// Has the function disappeared (hot-unplug, dead link)?  Sticky.
    fn gone(&self) -> bool {
        if self.removed.load(Ordering::Relaxed) {
            return true;
        }
        if self.dev.cfg_read32(0) == 0xffff_ffff {
            if !self.removed.swap(true, Ordering::Relaxed) {
                println!("devhost: {:02x}:{:02x}.{} is gone from the bus (hot-unplug): access revoked", self.dev.bus, self.dev.dev, self.dev.func);
                // The device cannot DMA any more; the vectors go back to the pool now.
                self.msi_off_quiet();
                self.msix_off();
            }
            return true;
        }
        false
    }

    /// MSI bookkeeping without touching the (absent) function.
    fn msi_off_quiet(&self) {
        if let Some((_, slot)) = self.msi.lock().take() {
            MSI_BUSY[slot].store(false, Ordering::Release);
        }
    }

    /// After a reset or a D3hot -> D0 round trip that cleared the function's state: put back what the
    /// KERNEL owns (BARs, MSI-X table and enable) and what the host had asked for (command register).
    fn restore_state(&self) {
        for (i, v) in self.saved_cfg.iter().enumerate().skip(4) {
            self.dev.write32(i as u8 * 4, *v);
        }
        self.dev.write32(pci::CFG_COMMAND, self.cmd_shadow.load(Ordering::Relaxed) & 0x0557);
        let mut g = self.msix.lock();
        if let Some(old) = g.take() {
            let MsixState { vecs, ids, masked } = old;
            drop(vecs); // disables and gives the pool slots back before the new programming
            match pci::msi::enable_msix(&self.dev, ids.len() as u16) {
                Ok(mut v) => {
                    MsixState::start(&mut v, &ids, masked);
                    *g = Some(MsixState { vecs: v, ids, masked });
                }
                Err(_) => x_free(&ids),
            }
        }
    }

    fn pcie_cap(&self) -> Option<u8> {
        find_cap(&self.dev, 0x10)
    }

    /// The pages of a BAR that hold the MSI-X table: `(bar, offset, length)`, page aligned.  The host
    /// can neither map nor access them (the kernel owns the table).
    fn msix_forbidden(&self) -> Option<(usize, u64, u64)> {
        let x = pci::caps::msix(&self.dev)?;
        let start = x.table_off as u64 & !(PAGE_SIZE - 1);
        let end = (x.table_off as u64 + x.size as u64 * 16).next_multiple_of(PAGE_SIZE);
        Some((x.table_bir as usize, start, end - start))
    }

    fn irq_pending(&self) -> bool {
        if self.msi_pending() || self.msix_pending() {
            return true;
        }
        let cmd = self.dev.read16(pci::CFG_COMMAND);
        // Status bit 3 = interrupt status; only meaningful while INTx is not disabled.
        cmd & pci::CMD_INTX_DISABLE == 0 && self.dev.read16(pci::CFG_STATUS) & (1 << 3) != 0
    }

    /// Stop the function: no DMA, no register decoding, no interrupt line.
    fn quiesce(&self) {
        self.msi_off();
        self.msix_off();
        self.dev.set_command(pci::CMD_INTX_DISABLE, pci::CMD_BUS_MASTER | pci::CMD_MEMORY | pci::CMD_IO);
    }

    /// Function-level reset; false if the function has none.  `keep`: leave the function usable
    /// (BARs back, memory decoding on, MSI-X reprogrammed, bus master off) instead of quiet.
    fn flr_inner(&self, keep: bool) -> bool {
        let Some(cap) = self.flr_cap else { return false };
        if self.gone() {
            return false;
        }
        // No DMA and no MSI while the function resets (MSI-X state is rebuilt afterwards).
        self.dev.set_command(pci::CMD_INTX_DISABLE, pci::CMD_BUS_MASTER);
        self.msi_off();
        let ctl = self.dev.read16(cap + 8);
        self.dev.write32(cap + 8, (ctl | 1 << 15) as u32); // initiate FLR (spec: wait at least 100 ms)
        let mut wait = Deadline::after_ms(120);
        while !wait.expired() {}
        // The reset clears configuration space: put the BARs back.
        self.cmd_shadow.store((if keep { pci::CMD_INTX_DISABLE | pci::CMD_MEMORY | pci::CMD_IO } else { pci::CMD_INTX_DISABLE }) as u32, Ordering::Relaxed);
        self.restore_state();
        if !keep {
            self.quiesce();
        }
        true
    }

    fn flr(&self) -> bool {
        self.flr_inner(false)
    }

    fn alloc_iova(&self, len: u64, high: bool) -> Option<u64> {
        let mut ranges = self.iova.lock();
        let align = len.next_power_of_two().clamp(PAGE_SIZE, 1 << 16);
        let (base, limit) = if high { (IOVA_HIGH_BASE, IOVA_HIGH_END) } else { (IOVA_BASE, IOVA_END) };
        let mut at = base;
        let mut index = 0;
        for (i, (start, l)) in ranges.iter().enumerate() {
            if *start < base || *start >= limit {
                // The other window: skip, but keep the list sorted by address.
                if *start < base {
                    index = i + 1;
                }
                continue;
            }
            if at + len <= *start {
                break;
            }
            at = (start + l).next_multiple_of(align);
            index = i + 1;
        }
        if at.checked_add(len)? > limit {
            return None;
        }
        ranges.insert(index, (at, len));
        Some(at)
    }

    fn free_iova(&self, at: u64) {
        self.iova.lock().retain(|(s, _)| *s != at);
    }
}

impl Drop for DevCore {
    fn drop(&mut self) {
        // Order matters: stop the device first, then take its memory view away.
        self.quiesce();
        self.flr();
        iommu::destroy_domain(self.domain);
        let d = &self.dev;
        ACTIVE.lock().retain(|(b, dv, f, _)| (*b, *dv, *f) != (d.bus, d.dev, d.func));
        println!("devhost: {:02x}:{:02x}.{} released (DMA revoked, function quiesced{})", d.bus, d.dev, d.func, if self.flr_cap.is_some() { ", FLR" } else { "" });
    }
}

/// A DMA buffer: frames mapped in the device's domain and, on request, in the host's address space.
pub struct DmaBuf {
    core: Arc<DevCore>,
    pa: u64,
    pages: usize,
    iova: u64,
}

impl Drop for DmaBuf {
    fn drop(&mut self) {
        // Revoke the device's access before the frames can be reused.
        iommu::domain_unmap(self.core.domain, self.iova, self.pages);
        self.core.free_iova(self.iova);
        self.core.dma_bytes.fetch_sub(self.pages as u64 * PAGE_SIZE, Ordering::Relaxed);
        for i in 0..self.pages as u64 {
            phys::free_frame(self.pa + i * PAGE_SIZE);
        }
    }
}

// ---------------------------------------------------------------------------
// Network rings.
// ---------------------------------------------------------------------------

pub const RING_SLOTS: u32 = 128;
pub const RING_SLOT: usize = 2048;
const RING_MAGIC: u32 = 0x434e_4950; // "PINC"
// Header (first page) byte offsets.
const H_MAGIC: usize = 0;
const H_SLOTS: usize = 4;
const H_SLOT_SIZE: usize = 8;
const H_TX_PROD: usize = 16; // kernel -> host (published copy, written by the kernel only)
const H_TX_CONS: usize = 20; // written by the host
const H_RX_PROD: usize = 32; // written by the host
const H_RX_CONS: usize = 36; // published copy
const H_LINK: usize = 48; // written by the host
const RING_TX: usize = 4096;
const RING_RX: usize = RING_TX + RING_SLOTS as usize * RING_SLOT;
const RING_BYTES: usize = RING_RX + RING_SLOTS as usize * RING_SLOT;

/// The rings' memory.  Frames are freed with the last reference (the NIC and
/// every mapping in the host).
pub struct NicRing {
    pa: u64,
    pages: usize,
}

impl NicRing {
    /// (physical base, bytes) for mapping into the host.
    pub fn region(&self) -> (u64, u64) {
        (self.pa, self.pages as u64 * PAGE_SIZE)
    }
    fn ptr(&self, off: usize) -> *mut u8 {
        debug_assert!(off + 4 <= self.pages * PAGE_SIZE as usize);
        (phys_to_virt(self.pa) as usize + off) as *mut u8
    }
    // Safety for the accessors: offsets are constants inside the region; the
    // memory is shared with the host, hence volatile and no references.
    fn r32(&self, off: usize) -> u32 {
        unsafe { (self.ptr(off) as *const u32).read_volatile() }
    }
    fn w32(&self, off: usize, v: u32) {
        unsafe { (self.ptr(off) as *mut u32).write_volatile(v) }
    }
}

impl Drop for NicRing {
    fn drop(&mut self) {
        for i in 0..self.pages as u64 {
            phys::free_frame(self.pa + i * PAGE_SIZE);
        }
    }
}

/// The kernel's view of a driver host's network interface.
pub struct HostNic {
    name: alloc::string::String,
    mac: [u8; 6],
    pub ring: Arc<NicRing>,
    /// Administrative state; a wireless interface starts down like in Linux.
    admin: AtomicBool,
    /// Wired hosts cannot be switched; wireless ones can.
    switchable: bool,
    wireless: bool,
    /// IFLA_OPERSTATE | IFLA_LINKMODE << 8
    oper: AtomicU32,
    /// Where state changes are reported (the family host's record queue).
    events: Spinlock<Option<Weak<dyn crate::net::genl::Relay>>>,
    /// Producer/consumer counters the kernel owns (the copies in shared memory are for the host).
    tx_prod: AtomicU32,
    rx_cons: AtomicU32,
    dead: AtomicBool,
    stats: Spinlock<NicStats>,
}

impl Nic for HostNic {
    fn name(&self) -> &str {
        &self.name
    }
    fn admin_up(&self) -> bool {
        self.admin.load(Ordering::Relaxed)
    }
    fn set_admin_up(&self, up: bool) -> bool {
        if !self.switchable {
            return false;
        }
        if self.admin.swap(up, Ordering::Relaxed) != up {
            self.report();
        }
        true
    }
    fn oper_state(&self) -> (u8, u8) {
        let v = self.oper.load(Ordering::Relaxed);
        (v as u8, (v >> 8) as u8)
    }
    fn set_oper_state(&self, oper: u8, linkmode: u8) {
        self.oper.store(oper as u32 | (linkmode as u32) << 8, Ordering::Relaxed);
        self.report();
    }
    fn is_wireless(&self) -> bool {
        self.wireless
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn link_up(&self) -> bool {
        !self.dead.load(Ordering::Relaxed) && self.ring.r32(H_LINK) != 0
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        let mut st = self.stats.lock();
        if self.dead.load(Ordering::Relaxed) || !self.admin.load(Ordering::Relaxed) || frame.len() < 14 || frame.len() > MAX_FRAME {
            st.tx_dropped += 1;
            return false;
        }
        let prod = self.tx_prod.load(Ordering::Relaxed);
        let cons = self.ring.r32(H_TX_CONS);
        // The host owns `cons`; a bogus value just makes the ring look full or empty.
        if prod.wrapping_sub(cons) >= RING_SLOTS {
            st.tx_dropped += 1;
            return false;
        }
        let slot = RING_TX + (prod % RING_SLOTS) as usize * RING_SLOT;
        // Safety: the slot lies inside the ring region; `frame.len()` <= MAX_FRAME < RING_SLOT - 4.
        unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), self.ring.ptr(slot + 4), frame.len()) };
        self.ring.w32(slot, frame.len() as u32);
        core::sync::atomic::fence(Ordering::Release);
        self.tx_prod.store(prod.wrapping_add(1), Ordering::Relaxed);
        self.ring.w32(H_TX_PROD, prod.wrapping_add(1));
        st.tx_frames += 1;
        st.tx_bytes += frame.len() as u64;
        drop(st);
        notify(); // wake the host
        true
    }

    fn receive(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.dead.load(Ordering::Relaxed) {
            return false;
        }
        loop {
            let cons = self.rx_cons.load(Ordering::Relaxed);
            let prod = self.ring.r32(H_RX_PROD);
            let avail = prod.wrapping_sub(cons);
            if avail == 0 {
                return false;
            }
            core::sync::atomic::fence(Ordering::Acquire);
            let mut st = self.stats.lock();
            if avail > RING_SLOTS {
                // The host claims more frames than the ring holds: resynchronise, drop them.
                self.rx_cons.store(prod, Ordering::Relaxed);
                self.ring.w32(H_RX_CONS, prod);
                st.rx_dropped += 1;
                return false;
            }
            let slot = RING_RX + (cons % RING_SLOTS) as usize * RING_SLOT;
            let len = self.ring.r32(slot) as usize; // read once: the host may change it
            self.rx_cons.store(cons.wrapping_add(1), Ordering::Relaxed);
            self.ring.w32(H_RX_CONS, cons.wrapping_add(1));
            if !(14..=MAX_FRAME).contains(&len) {
                st.rx_dropped += 1;
                continue;
            }
            out.resize(len, 0);
            // Safety: len <= MAX_FRAME, the slot has RING_SLOT - 4 bytes of payload.
            unsafe { core::ptr::copy_nonoverlapping(self.ring.ptr(slot + 4), out.as_mut_ptr(), len) };
            st.rx_frames += 1;
            st.rx_bytes += len as u64;
            return true;
        }
    }

    fn stats(&self) -> NicStats {
        *self.stats.lock()
    }
}

/// Record kind the kernel queues for the host when an interface's state changed (see netproxy_abi.h).
pub const REC_NETDEV: u32 = 4;

impl HostNic {
    /// A new interface with its own rings.  `wireless` interfaces start administratively down.
    pub fn create(name: alloc::string::String, mac: [u8; 6], wireless: bool) -> Result<Arc<HostNic>, Errno> {
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return Err(EINVAL); // not a unicast address
        }
        let pages = RING_BYTES / PAGE_SIZE as usize;
        let pa = phys::alloc_contiguous(pages).ok_or(ENOMEM)?;
        let ring = Arc::new(NicRing { pa, pages });
        ring.w32(H_MAGIC, RING_MAGIC);
        ring.w32(H_SLOTS, RING_SLOTS);
        ring.w32(H_SLOT_SIZE, RING_SLOT as u32);
        Ok(Arc::new(HostNic {
            name,
            mac,
            ring,
            admin: AtomicBool::new(!wireless),
            switchable: wireless,
            wireless,
            oper: AtomicU32::new(0),
            events: Spinlock::new(None),
            tx_prod: AtomicU32::new(0),
            rx_cons: AtomicU32::new(0),
            dead: AtomicBool::new(false),
            stats: Spinlock::new(NicStats::default()),
        }))
    }

    pub fn set_events(&self, r: Weak<dyn crate::net::genl::Relay>) {
        *self.events.lock() = Some(r);
    }

    pub fn kill(&self) {
        self.dead.store(true, Ordering::Relaxed);
    }

    pub const fn ring_bytes() -> usize {
        RING_BYTES
    }

    /// Tell the host about the state it has to follow (admin up/down, operstate).
    fn report(&self) {
        let ev = self.events.lock().clone();
        if let Some(r) = ev.and_then(|w| w.upgrade()) {
            let (oper, mode) = self.oper_state();
            let mut rec = Vec::with_capacity(32);
            // kind, ifindex (filled by name lookup in the host through `name`), admin, oper, linkmode, -, -, name-len
            for w in [REC_NETDEV, crate::syscall::netlink::if_index(&self.name), self.admin.load(Ordering::Relaxed) as u32, oper as u32, mode as u32, 0, 0, 0] {
                rec.extend_from_slice(&w.to_le_bytes());
            }
            r.push(rec);
        }
    }

    pub fn pending_tx(&self) -> bool {
        self.ring.r32(H_TX_CONS) != self.tx_prod.load(Ordering::Relaxed)
            && self.tx_prod.load(Ordering::Relaxed).wrapping_sub(self.ring.r32(H_TX_CONS)) <= RING_SLOTS
    }
}

// ---------------------------------------------------------------------------
// The open file.
// ---------------------------------------------------------------------------

struct State {
    core: Option<Arc<DevCore>>,
    bufs: Vec<Option<Arc<DmaBuf>>>,
    nic: Option<Arc<HostNic>>,
    closed: bool,
}

pub struct DevFile {
    st: Spinlock<State>,
}

pub fn open() -> Arc<DevFile> {
    Arc::new(DevFile { st: Spinlock::new(State { core: None, bufs: Vec::new(), nic: None, closed: false }) })
}

fn find_cap(dev: &pci::Device, id: u8) -> Option<u8> {
    dev.capabilities().find(|(i, _)| *i == id).map(|(_, off)| off)
}

fn require_root() -> Result<(), Errno> {
    match crate::task::fs_cred() {
        Some(c) if c.euid != 0 => Err(EPERM),
        _ => Ok(()),
    }
}

impl DevFile {
    fn core(&self) -> Result<Arc<DevCore>, Errno> {
        let st = self.st.lock();
        if st.closed {
            return Err(ENODEV);
        }
        let core = st.core.clone().ok_or(ENODEV)?;
        if core.removed.load(Ordering::Relaxed) {
            return Err(ENODEV);
        }
        Ok(core)
    }

    /// Run one ioctl.  `a` holds the eight 64-bit arguments and results.
    pub fn ioctl(&self, req: u32, a: &mut [u64; 8]) -> Result<u64, Errno> {
        match req {
            DH_BIND => self.bind(a),
            DH_BAR_INFO => {
                let core = self.core()?;
                let i = a[0] as usize;
                let b = core.bars.get(i).ok_or(EINVAL)?;
                a[1] = b.kind as u64;
                a[2] = b.size;
                a[3] = (i as u64 + 1) << OFF_KIND_SHIFT;
                a[4] = b.port as u64;
                Ok(0)
            }
            DH_CFG_READ => {
                let core = self.core()?;
                let (off, size) = (a[0], a[1]);
                if !matches!(size, 1 | 2 | 4) || off.checked_add(size).is_none_or(|e| e > 4096) || off % size != 0 {
                    return Err(EINVAL);
                }
                // Extended configuration space (PCIe capabilities, AER, L1 substates...) reads through ECAM.
                let dword = core.dev.cfg_read32(off as u16 & !3);
                let shift = (off & 3) * 8;
                a[2] = match size {
                    1 => (dword >> shift) as u8 as u64,
                    2 => (dword >> shift) as u16 as u64,
                    _ => dword as u64,
                };
                Ok(0)
            }
            DH_CFG_WRITE => cfg_write(&*self.core()?, a[0], a[1], a[2]).map(|_| 0),
            DH_DMA_ALLOC => self.dma_alloc(a),
            DH_DMA_FREE => {
                let h = a[0] as usize;
                let mut st = self.st.lock();
                let buf = st.bufs.get_mut(h).and_then(|b| b.take()).ok_or(EINVAL)?;
                drop(st);
                // The device loses access now; the frames go when the last mapping does.
                iommu::domain_unmap(buf.core.domain, buf.iova, buf.pages);
                Ok(0)
            }
            DH_RESET => {
                let core = self.core()?;
                a[0] = core.flr_inner(true) as u64;
                Ok(0)
            }
            DH_IO => io_access(&*self.core()?, a).map(|_| 0),
            DH_NIC_REGISTER => self.nic_register(a),
            DH_NIC_UNREGISTER => {
                self.nic_unregister();
                Ok(0)
            }
            DH_FAULTS => {
                let d = self.core()?.dev;
                a[0] = iommu::fault_count(d.bus, d.dev, d.func);
                Ok(0)
            }
            DH_MSI_ENABLE => {
                let core = self.core()?;
                if core.msix.lock().is_some() {
                    return Err(EBUSY);
                }
                let mut msi = core.msi.lock();
                if msi.is_some() {
                    return Err(EBUSY);
                }
                let cap = find_cap(&core.dev, 0x05).ok_or(ENODEV)?;
                let ctl = core.dev.read16(cap + 2);
                let (slot, vector) = msi_claim().ok_or(ENOSPC)?;
                let (addr, data) = crate::arch::apic::msi_message(vector).ok_or_else(|| {
                    MSI_BUSY[slot].store(false, Ordering::Release);
                    ENODEV
                })?;
                let d = &core.dev;
                // Layout: ctl at +2; address low at +4; 64-bit: address high at +8, data at +12; 32-bit: data at +8.
                d.write32(cap + 4, addr as u32);
                if ctl & 0x80 != 0 {
                    d.write32(cap + 8, (addr >> 32) as u32);
                    d.write32(cap + 12, data);
                } else {
                    d.write32(cap + 8, data);
                }
                // One vector (multiple-message-enable 0), enabled; INTx off so the line cannot also fire.
                d.write32(cap, ((ctl & !0x70 | 1) as u32) << 16 | d.read16(cap) as u32);
                d.set_command(pci::CMD_INTX_DISABLE, 0);
                *msi = Some((cap, slot));
                a[0] = vector as u64;
                Ok(0)
            }
            DH_MSI_ACK => {
                let core = self.core()?;
                let slot = core.msi.lock().ok_or(ENODEV)?.1;
                a[0] = MSI_COUNT[slot].swap(0, Ordering::Relaxed) as u64;
                Ok(0)
            }
            DH_INFO => {
                // Works after removal too: the host asks why everything fails.
                let core = {
                    let st = self.st.lock();
                    st.core.clone().ok_or(ENODEV)?
                };
                let gone = core.gone();
                let d = &core.dev;
                let msi = find_cap(d, 0x05).is_some();
                let x = pci::caps::msix(d);
                a[0] = msi as u64 | (x.is_some() as u64) << 1 | (core.pcie_cap().is_some() as u64) << 2 | (core.flr_cap.is_some() as u64) << 3 | (gone as u64) << 4;
                if let Some(x) = x {
                    a[1] = x.size as u64;
                    a[2] = x.table_bir as u64;
                    a[3] = x.table_off as u64;
                    a[4] = x.pba_bir as u64;
                    a[5] = x.pba_off as u64;
                }
                let (start, len) = core.msix_forbidden().map_or((0, 0), |(_, s, l)| (s, l));
                a[6] = start;
                a[7] = len;
                Ok(0)
            }
            DH_MSIX_ENABLE => {
                let core = self.core()?;
                if core.msi.lock().is_some() {
                    return Err(EBUSY);
                }
                let x = pci::caps::msix(&core.dev).ok_or(ENODEV)?;
                let want = a[0] as usize;
                if want == 0 {
                    return Err(EINVAL);
                }
                let n = want.min(x.size as usize).min(MSIX_MAX);
                let mut g = core.msix.lock();
                if g.is_some() {
                    return Err(EBUSY);
                }
                let ids = x_alloc(n).ok_or(ENOSPC)?;
                let mut vecs = match pci::msi::enable_msix(&core.dev, n as u16) {
                    Ok(v) => v,
                    Err(e) => {
                        x_free(&ids);
                        return Err(match e {
                            pci::msi::Error::NoVectors => ENOSPC,
                            pci::msi::Error::BadTable => EIO,
                            pci::msi::Error::BadCount => EINVAL,
                            _ => ENODEV,
                        });
                    }
                };
                MsixState::start(&mut vecs, &ids, 0);
                *g = Some(MsixState { vecs, ids, masked: 0 });
                // INTx must not also fire.
                core.cmd_shadow.fetch_or(pci::CMD_INTX_DISABLE as u32, Ordering::Relaxed);
                a[0] = n as u64;
                Ok(0)
            }
            DH_MSIX_ACK => {
                let core = self.core()?;
                let g = core.msix.lock();
                let m = g.as_ref().ok_or(ENODEV)?;
                if a[0] == u64::MAX {
                    a[1] = m.ids.iter().enumerate().filter(|(_, id)| X_COUNT[**id].load(Ordering::Relaxed) != 0).fold(0u64, |acc, (i, _)| acc | 1 << i);
                } else {
                    let id = *m.ids.get(a[0] as usize).ok_or(EINVAL)?;
                    a[1] = X_COUNT[id].swap(0, Ordering::Relaxed);
                }
                Ok(0)
            }
            DH_MSIX_MASK => {
                let core = self.core()?;
                let mut g = core.msix.lock();
                let m = g.as_mut().ok_or(ENODEV)?;
                let v = a[0] as usize;
                if v >= m.ids.len() {
                    return Err(EINVAL);
                }
                m.vecs.set_masked(v, a[1] != 0);
                if a[1] != 0 {
                    m.masked |= 1 << v;
                } else {
                    m.masked &= !(1 << v);
                }
                Ok(0)
            }
            DH_MSIX_DISABLE => {
                let core = self.core()?;
                if core.msix.lock().is_none() {
                    return Err(ENODEV);
                }
                core.msix_off();
                Ok(0)
            }
            DH_BAR_RW => {
                let core = self.core()?;
                bar_rw(&core, a).map(|_| 0)
            }
            DH_DBG_PHYS => {
                if !SELFTEST.load(Ordering::Relaxed) {
                    return Err(ENOTTY);
                }
                let st = self.st.lock();
                let b = st.bufs.get(a[0] as usize).and_then(|b| b.as_ref()).ok_or(EINVAL)?;
                a[1] = b.pa;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    fn bind(&self, a: &mut [u64; 8]) -> Result<u64, Errno> {
        require_root()?;
        if a[0] > 0xffff {
            return Err(EINVAL);
        }
        let (bus, dev, func) = ((a[0] >> 8) as u8, ((a[0] >> 3) & 0x1f) as u8, (a[0] & 7) as u8);
        let mut st = self.st.lock();
        if st.core.is_some() {
            return Err(EBUSY);
        }
        let d = pci::lookup(bus, dev, func).ok_or(ENODEV)?;
        // Bridges route other devices' traffic; functions a kernel driver runs stay with it.
        if d.header_type != 0 || d.class == 0x06 || pci::is_claimed(bus, dev, func) {
            return Err(EBUSY);
        }
        let mut active = ACTIVE.lock();
        if active.iter().any(|(b, dv, f, w)| (*b, *dv, *f) == (bus, dev, func) && w.strong_count() > 0) {
            return Err(EBUSY);
        }
        active.retain(|(_, _, _, w)| w.strong_count() > 0);
        // Silence the function before anything else: no DMA, no decoding, no interrupt line.
        d.set_command(pci::CMD_INTX_DISABLE, pci::CMD_BUS_MASTER | pci::CMD_MEMORY | pci::CMD_IO);
        let mut bars = [BarInfo { kind: 0, size: 0, addr: 0, port: 0 }; 6];
        for (i, slot) in bars.iter_mut().enumerate() {
            match d.bar(i as u8) {
                Some(Bar::Memory { addr, size, .. }) => *slot = BarInfo { kind: 1, size, addr, port: 0 },
                Some(Bar::Io { port, size }) => *slot = BarInfo { kind: 2, size: size as u64, addr: 0, port },
                None => {}
            }
        }
        // The one thing without which nothing is safe: a private domain.
        let domain = iommu::create_domain(&d).ok_or(EOPNOTSUPP)?;
        let flr_cap = find_cap(&d, 0x10).filter(|c| d.read32(c + 4) & (1 << 28) != 0);
        let mut saved_cfg = [0u32; 16];
        for (i, v) in saved_cfg.iter_mut().enumerate() {
            *v = d.read32(i as u8 * 4);
        }
        // ASPM (L0s/L1) off on the function: Wi-Fi chips are the classic victims (lost link, hangs
        // after resume).  The host cannot turn it back on (link-control writes drop those bits).
        if let Some((before, _)) = pci::pcie_aspm_disable(&d) {
            if before & 3 != 0 {
                println!("devhost: {:02x}:{:02x}.{} ASPM {:#x} -> 0 (forced off for driver hosts)", bus, dev, func, before & 3);
            }
        }
        let core = Arc::new(DevCore {
            dev: d,
            domain,
            bars,
            iova: Spinlock::new(Vec::new()),
            dma_bytes: AtomicU64::new(0),
            flr_cap,
            saved_cfg,
            msi: Spinlock::new(None),
            msix: Spinlock::new(None),
            removed: AtomicBool::new(false),
            cmd_shadow: AtomicU32::new((pci::CMD_INTX_DISABLE | pci::CMD_MEMORY | pci::CMD_IO) as u32),
        });
        active.push((bus, dev, func, Arc::downgrade(&core)));
        // Register decoding on; bus mastering is the host's to switch on (it is confined by now).
        d.set_command(pci::CMD_MEMORY | pci::CMD_IO, 0);
        a[1] = d.vendor as u64 | (d.device as u64) << 16;
        a[2] = (d.class as u64) << 16 | (d.subclass as u64) << 8 | d.prog_if as u64;
        a[3] = d.revision as u64;
        st.core = Some(core);
        println!("devhost: {:02x}:{:02x}.{} [{:04x}:{:04x}] bound to a driver host (domain {}, FLR {})", bus, dev, func, d.vendor, d.device, domain, flr_cap.is_some());
        Ok(0)
    }

    fn dma_alloc(&self, a: &mut [u64; 8]) -> Result<u64, Errno> {
        let core = self.core()?;
        let bytes = usize::try_from(a[0]).map_err(|_| EINVAL)?;
        if bytes == 0 || bytes > MAX_DMA_ALLOC {
            return Err(EINVAL);
        }
        let pages = bytes.div_ceil(PAGE_SIZE as usize);
        if core.dma_bytes.load(Ordering::Relaxed) as usize + pages * PAGE_SIZE as usize > MAX_DMA_TOTAL {
            return Err(ENOMEM);
        }
        let mut st = self.st.lock();
        let slot = match st.bufs.iter().position(|b| b.is_none()) {
            Some(i) => i,
            None if st.bufs.len() < MAX_BUFS => {
                st.bufs.push(None);
                st.bufs.len() - 1
            }
            None => return Err(ENOMEM),
        };
        let len = pages as u64 * PAGE_SIZE;
        let pa = phys::alloc_contiguous(pages).ok_or(ENOMEM)?;
        let high = a[1] & DMA_HIGH != 0;
        let Some(iova) = core.alloc_iova(len, high) else {
            for i in 0..pages as u64 {
                phys::free_frame(pa + i * PAGE_SIZE);
            }
            return Err(ENOMEM);
        };
        if let Err(e) = iommu::domain_map(core.domain, iova, pa, pages) {
            core.free_iova(iova);
            for i in 0..pages as u64 {
                phys::free_frame(pa + i * PAGE_SIZE);
            }
            return Err(e);
        }
        core.dma_bytes.fetch_add(len, Ordering::Relaxed);
        st.bufs[slot] = Some(Arc::new(DmaBuf { core, pa, pages, iova }));
        a[1] = slot as u64;
        a[2] = iova;
        a[3] = OFF_DMA | (slot as u64) << 24;
        Ok(0)
    }

    fn nic_register(&self, a: &mut [u64; 8]) -> Result<u64, Errno> {
        let core = self.core()?;
        let mut st = self.st.lock();
        if st.nic.is_some() {
            return Err(EBUSY);
        }
        let mac = (a[0] & 0xffff_ffff_ffff).to_le_bytes();
        let mac = [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]];
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return Err(EINVAL); // not a unicast address
        }
        let nic = HostNic::create(net::next_name(), mac, false)?;
        net::register(nic.clone());
        crate::net::attach_nic(nic.clone());
        println!("devhost: {:02x}:{:02x}.{} offers {} ({:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}) to the network stack", core.dev.bus, core.dev.dev, core.dev.func, nic.name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        st.nic = Some(nic);
        a[1] = OFF_RING;
        a[2] = RING_BYTES as u64;
        Ok(0)
    }

    fn nic_unregister(&self) {
        let nic = self.st.lock().nic.take();
        if let Some(nic) = nic {
            nic.dead.store(true, Ordering::Relaxed);
            crate::net::detach_nic(&(nic.clone() as Arc<dyn Nic>));
            net::unregister(&(nic as Arc<dyn Nic>));
        }
    }

    /// What `mmap` of this file at `offset` may map (see `syscall/devhost.rs`).
    /// Returns (physical base, length, cached, keep-alive).
    pub fn mmap_region(&self, offset: u64, want: u64) -> Result<(u64, u64, bool, Arc<dyn Any + Send + Sync>), Errno> {
        let kind = offset >> OFF_KIND_SHIFT;
        let low = offset & ((1 << OFF_KIND_SHIFT) - 1);
        match kind {
            1..=6 => {
                // A BAR, or a page-aligned slice of it (large BARs: map only what the driver uses).
                let core = self.core()?;
                let idx = kind as usize - 1;
                let b = core.bars[idx];
                let size = crate::mm::paging::page_up(b.size).ok_or(EINVAL)?;
                if b.kind != 1 || low % PAGE_SIZE != 0 || low >= size {
                    return Err(EINVAL);
                }
                let len = if want == 0 { size - low } else { want };
                if len > size - low || len > MAX_BAR_MAP {
                    return Err(EINVAL);
                }
                // The MSI-X table belongs to the kernel.
                if let Some((bar, start, flen)) = core.msix_forbidden()
                    && bar == idx
                    && low < start + flen
                    && low + len > start
                {
                    return Err(EACCES);
                }
                Ok((b.addr + low, len, false, core))
            }
            8 => {
                let slot = (low >> 24) as usize;
                if low & 0xff_ffff != 0 {
                    return Err(EINVAL);
                }
                let st = self.st.lock();
                let b = st.bufs.get(slot).and_then(|b| b.clone()).ok_or(EINVAL)?;
                Ok((b.pa, b.pages as u64 * PAGE_SIZE, true, b))
            }
            9 => {
                let st = self.st.lock();
                let nic = st.nic.as_ref().ok_or(EINVAL)?;
                if low != 0 {
                    return Err(EINVAL);
                }
                Ok((nic.ring.pa, RING_BYTES as u64, true, nic.ring.clone()))
            }
            _ => Err(EINVAL),
        }
    }
}

/// Configuration-space writes a driver host may make.  Everything not listed is refused:
/// BARs, MSI/MSI-X (the kernel owns interrupt routing), the FLR trigger, link retraining and
/// speed (link control 2), L1 substates and every other extended capability.  ASPM and clock power
/// management can never be switched on (the writable masks do not contain those bits, so a write
/// stores zero in them).
fn cfg_write(core: &DevCore, off: u64, size: u64, value: u64) -> Result<(), Errno> {
    if !matches!(size, 1 | 2 | 4) || off.checked_add(size).is_none_or(|e| e > 4096) || off % size != 0 {
        return Err(EINVAL);
    }
    if off >= 256 {
        return Err(EPERM); // extended capabilities: read only
    }
    let d = &core.dev;
    let off = off as u8;
    // (offset, size, writable bit mask)
    let mut allowed: Option<u32> = None;
    let mut pm_cap = None;
    match (off, size) {
        (pci::CFG_COMMAND, 2) => {
            // I/O, memory, bus master, MWI, parity, SERR, INTx disable.
            allowed = Some(0x0457 | 1 << 8);
        }
        (0x0c, 1) | (0x0d, 1) | (0x3c, 1) => allowed = Some(0xff), // cache line, latency timer, interrupt line (no effect)
        _ => {}
    }
    if allowed.is_none() {
        for (id, cap) in d.capabilities() {
            let rel = off.wrapping_sub(cap);
            match (id, rel, size) {
                (0x01, 4, 2) => {
                    allowed = Some(0x8103); // PM control/status: power state, PME enable/status
                    pm_cap = Some(cap);
                }
                (0x10, 8, 2) => allowed = Some(0x7fff),   // PCIe device control, not "initiate FLR" (bit 15)
                (0x10, 0x10, 2) => allowed = Some(0x00c0), // link control: common clock, extended sync; NOT ASPM, clock PM, disable, retrain
                (0x10, 0x28, 2) => allowed = Some(0x041f), // device control 2: completion timeout, LTR mechanism enable
                _ => {}
            }
        }
    }
    let mask = allowed.ok_or(EPERM)?;
    let value = value as u32;
    if value & !mask != 0 && size == 2 && off == pci::CFG_COMMAND {
        return Err(EPERM); // reserved/unsupported command bits (e.g. fast back-to-back)
    }
    let value = value & mask;
    let mut pm_old = 0;
    if let Some(cap) = pm_cap {
        let new = value & 3;
        if new == 1 || new == 2 {
            return Err(EINVAL); // D1/D2 are not offered: D0 and D3hot only
        }
        pm_old = d.read16(cap + 4) & 3;
    }
    // Read-modify-write the containing dword; never write the status half of the command dword.
    let shift = (off & 3) as u32 * 8;
    let field = (if size == 4 { u32::MAX } else { (1u32 << (size * 8)) - 1 }) << shift;
    let aligned = off & !3;
    if size == 2 && shift == 0 {
        // The upper half of such dwords is often status with write-1-to-clear bits: write zeros there.
        let v = (d.read32(aligned) & 0xffff & !field) | (value << shift & field);
        d.write32(aligned, v);
    } else {
        let old = d.read32(aligned);
        d.write32(aligned, (old & !field) | (value << shift & field));
    }
    if off == pci::CFG_COMMAND {
        core.cmd_shadow.store(value & 0x0557, Ordering::Relaxed);
    }
    if let Some(cap) = pm_cap {
        // Leaving D3hot: the function needs 10 ms (PCI PM spec), and unless it advertises "no soft reset" it
        // comes back with default configuration: BARs, command register and the kernel-owned MSI-X state are put back.
        if pm_old == 3 && value & 3 == 0 {
            let mut wait = Deadline::after_ms(10);
            while !wait.expired() {}
            if d.read16(cap + 4) & (1 << 3) == 0 {
                core.restore_state();
            }
        }
    }
    Ok(())
}

/// Kernel-mediated register access to a memory BAR: for registers that share a page with the MSI-X
/// table (the host cannot map that page).  The table itself stays off limits.
fn bar_rw(core: &DevCore, a: &mut [u64; 8]) -> Result<(), Errno> {
    let idx = a[0] as usize;
    let b = *core.bars.get(idx).ok_or(EINVAL)?;
    let (off, size) = (a[1], a[2]);
    if b.kind != 1 || !matches!(size, 1 | 2 | 4 | 8) || off.checked_add(size).is_none_or(|e| e > b.size) || off % size != 0 {
        return Err(EINVAL);
    }
    if let Some(x) = pci::caps::msix(&core.dev)
        && x.table_bir as usize == idx
        && off < x.table_off as u64 + x.size as u64 * 16
        && off + size > x.table_off as u64
    {
        return Err(EPERM);
    }
    let page = (b.addr + off) & !(PAGE_SIZE - 1);
    let va = {
        let mut m = BAR_PAGES.lock();
        match m.iter().find(|(pa, _)| *pa == page) {
            Some((_, va)) => *va,
            None => {
                if m.len() >= 512 || pci::overlaps_ram(page, PAGE_SIZE) {
                    return Err(ENOMEM);
                }
                // Safety: the page lies inside a memory BAR of the bound function and not in RAM.
                let va = unsafe { crate::mm::paging::ioremap(page, PAGE_SIZE) }.ok_or(ENOMEM)?;
                m.push((page, va));
                va
            }
        }
    };
    let p = va + ((b.addr + off) & (PAGE_SIZE - 1));
    // Safety: `p .. p + size` is inside the mapped page of the BAR (alignment checked above).
    unsafe {
        if a[3] != 0 {
            match size {
                1 => (p as *mut u8).write_volatile(a[4] as u8),
                2 => (p as *mut u16).write_volatile(a[4] as u16),
                4 => (p as *mut u32).write_volatile(a[4] as u32),
                _ => (p as *mut u64).write_volatile(a[4]),
            }
        } else {
            a[4] = match size {
                1 => (p as *const u8).read_volatile() as u64,
                2 => (p as *const u16).read_volatile() as u64,
                4 => (p as *const u32).read_volatile() as u64,
                _ => (p as *const u64).read_volatile(),
            };
        }
    }
    Ok(())
}

/// Kernel mappings made for `DH_BAR_RW` (ioremap is permanent: remember them).
static BAR_PAGES: Spinlock<Vec<(u64, u64)>> = Spinlock::new(Vec::new());

/// Port I/O inside the function's own I/O BAR.
fn io_access(core: &DevCore, a: &mut [u64; 8]) -> Result<(), Errno> {
    let b = core.bars.get(a[0] as usize).ok_or(EINVAL)?;
    let (off, size) = (a[1], a[2]);
    if b.kind != 2 || !matches!(size, 1 | 2 | 4) || off.checked_add(size).is_none_or(|e| e > b.size) || off % size != 0 {
        return Err(EINVAL);
    }
    let port = (b.port as u64 + off) as u16;
    let write = a[3] != 0;
    // Safety: the port range is inside an I/O BAR of the bound function (checked above).
    unsafe {
        use crate::arch::cpu;
        match (write, size) {
            (true, 1) => cpu::outb(port, a[4] as u8),
            (true, 2) => cpu::outw(port, a[4] as u16),
            (true, _) => cpu::outl(port, a[4] as u32),
            (false, 1) => a[4] = cpu::inb(port) as u64,
            (false, 2) => a[4] = io_in16(port) as u64,
            (false, _) => a[4] = io_in32(port) as u64,
        }
    }
    Ok(())
}

unsafe fn io_in16(port: u16) -> u16 {
    let v: u16;
    unsafe { core::arch::asm!("in ax, dx", in("dx") port, out("ax") v, options(nomem, nostack, preserves_flags)) }
    v
}

unsafe fn io_in32(port: u16) -> u32 {
    let v: u32;
    unsafe { core::arch::asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)) }
    v
}

impl FileObject for DevFile {
    fn poll(&self) -> u32 {
        let st = self.st.lock();
        let Some(core) = &st.core else { return POLLERR };
        let mut ev = 0;
        if core.gone() {
            return POLLERR | POLLHUP;
        }
        if core.irq_pending() {
            ev |= POLLIN;
        }
        if st.nic.as_ref().is_some_and(|n| n.pending_tx()) {
            ev |= POLLIN;
        }
        ev
    }

    fn label(&self) -> &'static str {
        "anon_inode:[drvhost]"
    }

    fn on_close(&self) {
        // Last descriptor gone: the NIC leaves the stack and the function is quiet now,
        // even if mappings keep the binding itself (and its memory) alive a little longer.
        self.nic_unregister();
        let mut st = self.st.lock();
        st.closed = true;
        if let Some(core) = &st.core {
            core.quiesce();
        }
        // Revoke the device's view of every buffer now; the frames follow the mappings.
        for b in st.bufs.drain(..).flatten() {
            iommu::domain_unmap(b.core.domain, b.iova, b.pages);
        }
        st.core = None;
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Timer tick / idle loop: wake pollers when a bound function asserts its interrupt line.
pub fn on_tick() {
    super::netproxy::on_tick();
    let active = ACTIVE.lock();
    let mut any = false;
    for (_, _, _, w) in active.iter() {
        if let Some(core) = w.upgrade() {
            any |= core.gone() || core.irq_pending();
        }
    }
    drop(active);
    if any {
        notify();
    }
}

/// Shutdown: every host must be gone; nothing to do but verify.
pub fn shutdown() {
    let n = ACTIVE.lock().iter().filter(|(_, _, _, w)| w.strong_count() > 0).count();
    if n > 0 {
        println!("devhost: {} binding(s) still alive at shutdown", n);
    }
    *ACTIVE.lock() = Vec::new();
    *BAR_PAGES.lock() = Vec::new();
}
