// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! NVMe: PCI Express solid-state disks (NVM Express 1.x/2.x, PCI class 01:08:02).
//!
//! Synchronous and polled, like virtio-blk: one command is in flight at a
//! time and the caller spins until the controller posts its completion.  The
//! controller's interrupts are masked (INTMS, INTx disabled) unless the boot
//! argument `nvme.msi=1` asks for MSI-X/MSI vectors; even then completions are
//! found by polling (the vector only feeds a counter), so a lost interrupt
//! cannot hang I/O.
//!
//! Each controller gets the admin queue pair and exactly one I/O queue pair.
//! Data is bounced through a physically contiguous DMA buffer owned by the
//! controller: callers' buffers live on the kernel heap, which is not
//! physically contiguous.  The PRPs are built by `Controller::build_prps`,
//! including PRP lists that span several pages (chained through their last
//! entry) for transfers larger than the default 128 KiB buffer
//! (`nvme.bounce=<KiB>`).
//!
//! Every usable namespace becomes a [`BlockDevice`] named `nvme<c>n<nsid>`.
//! The block layer is byte addressed, so 512-byte, 4096-byte ("4Kn") and
//! other power-of-two logical block sizes up to a page need no translation
//! beyond the read-modify-write of partial blocks done here; capacities are
//! reported in 512-byte sectors.  Namespaces formatted with metadata, of
//! zero size, or visible through another controller too (same NGUID/EUI-64)
//! are skipped.
//!
//! The controller is not trusted: register fields, identify data, completion
//! entries and status codes are validated before use and every wait has a
//! time-out.  A command that times out, a completion that does not fit, or a
//! controller that sets CSTS.CFS makes the driver reset the controller and
//! bring it up again once (the failed command is then repeated once); a
//! second failure, or a device that reads as all ones (surprise removal),
//! takes it out of service for good and its namespaces fail with `EIO`.
//! Failed commands are retried a few times when the status allows it (DNR
//! clear), honouring the controller's command retry delay.
//!
//! Also implemented: Flush (when the volatile write cache is present),
//! Dataset Management deallocate and Write Zeroes (`BlockDevice::discard` and
//! `write_zeroes`), the Host Memory Buffer for DRAM-less controllers, an
//! orderly shutdown (CC.SHN) at poweroff, `/proc/nvme`, and a self-test
//! against a software model of a controller (`nvme.selftest=1`).
//!
//! Not implemented: more than one I/O queue, queue depth above one command,
//! completion interrupts, SGLs, power states, namespace hot-plug (the
//! namespace list is read once), protection information, metadata and I/O
//! command sets other than NVM.

use super::block::{self, BlockDevice, SECTOR_SIZE};
use super::pci::{self, Bar};
use super::virtio::Dma;
use super::{Deadline, EIO};
use crate::errno::*;
use crate::mm::paging::{self, PAGE_SIZE};
use crate::sync::Spinlock;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[path = "nvme_model.rs"]
mod model;

// --- controller registers (offsets into BAR0) -------------------------------
const REG_CAP: u64 = 0x00;
const REG_VS: u64 = 0x08;
const REG_INTMS: u64 = 0x0c;
const REG_INTMC: u64 = 0x10;
const REG_CC: u64 = 0x14;
const REG_CSTS: u64 = 0x1c;
const REG_AQA: u64 = 0x24;
const REG_ASQ: u64 = 0x28;
const REG_ACQ: u64 = 0x30;
/// Doorbells start here; their spacing is `4 << CAP.DSTRD`.
const REG_DOORBELLS: u64 = 0x1000;

const CC_EN: u32 = 1 << 0;
const CC_MPS_SHIFT: u32 = 7;
const CC_SHN_MASK: u32 = 3 << 14;
const CC_SHN_NORMAL: u32 = 1 << 14;
/// I/O submission entries are 2^6 = 64 bytes, completion entries 2^4 = 16.
const CC_IOSQES: u32 = 6 << 16;
const CC_IOCQES: u32 = 4 << 20;

const CSTS_RDY: u32 = 1 << 0;
const CSTS_CFS: u32 = 1 << 1;
const CSTS_SHST_MASK: u32 = 3 << 2;
const CSTS_SHST_COMPLETE: u32 = 2 << 2;

// --- commands -----------------------------------------------------------------
const ADMIN_DELETE_SQ: u8 = 0x00;
const ADMIN_CREATE_SQ: u8 = 0x01;
const ADMIN_DELETE_CQ: u8 = 0x04;
const ADMIN_CREATE_CQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;
const ADMIN_SET_FEATURES: u8 = 0x09;
const NVM_FLUSH: u8 = 0x00;
const NVM_WRITE: u8 = 0x01;
const NVM_READ: u8 = 0x02;
const NVM_WRITE_ZEROES: u8 = 0x08;
const NVM_DATASET_MGMT: u8 = 0x09;

const IDENTIFY_NAMESPACE: u32 = 0;
const IDENTIFY_CONTROLLER: u32 = 1;
const IDENTIFY_ACTIVE_NS_LIST: u32 = 2;
const FEATURE_NUMBER_OF_QUEUES: u32 = 0x07;
const FEATURE_HOST_MEMORY_BUFFER: u32 = 0x0d;

/// ONCS bits: optional NVM command support.
const ONCS_DATASET_MGMT: u16 = 1 << 2;
const ONCS_WRITE_ZEROES: u16 = 1 << 3;

/// Generic command status "Namespace is Write Protected" (SCT 0, SC 0x20).
const STATUS_WRITE_PROTECTED: u16 = 0x20;
/// Media error "Attempted Write to Read Only Range" (SCT 2, SC 0x82).
const STATUS_READ_ONLY_RANGE: u16 = 0x282;

const SQ_ENTRY: usize = 64;
const CQ_ENTRY: usize = 16;
const PAGE: usize = PAGE_SIZE as usize;

/// Entries in the admin queues.  One command is in flight at a time, so the
/// depth only has to satisfy the specification's minimum of two.
const ADMIN_DEPTH: u16 = 16;
/// Upper bound for the I/O queue depth (one page of submission entries); the
/// controller's CAP.MQES may lower it.
const MAX_IO_DEPTH: u16 = 64;
const ADMIN_QID: u16 = 0;
const IO_QID: u16 = 1;

/// Default bounce buffer size, and with it the largest transfer per command
/// (128 KiB, as for virtio-blk); the controller's MDTS may lower it.
const BOUNCE_PAGES: usize = 32;
/// Namespaces registered per controller; more are reported and ignored.
const MAX_NAMESPACES: usize = 32;
/// Controllers started; more are reported and ignored.
const MAX_CONTROLLERS: usize = 8;

/// Time allowed for one command.  A healthy controller answers within
/// milliseconds; the kernel cannot do anything else while it waits (interrupts
/// are off), so this is shorter than the 30 s other systems use.  Flush,
/// Dataset Management and Write Zeroes get three times as long.
const COMMAND_TIMEOUT_MS: u64 = 10_000;
/// Time allowed for the shutdown notification when the controller does not
/// say how long it needs (RTD3E = 0), and the upper bound when it does.
const SHUTDOWN_DEFAULT_MS: u64 = 5_000;
const SHUTDOWN_MAX_MS: u64 = 30_000;
/// Failed commands reported on the console before going quiet.
const MAX_LOGGED_ERRORS: u64 = 16;
/// Retries of a command that failed with a status that does not say "do not retry".
const MAX_RETRIES: u32 = 3;
/// Successful commands after a controller reset that restore the one-reset budget.
const RESET_BUDGET_REFILL: u64 = 2000;
/// Host Memory Buffer: default cap on what is handed to the controller.
const HMB_DEFAULT_CAP_MIB: u64 = 32;
/// One Dataset Management range covers at most this many blocks.
const DSM_RANGE_BLOCKS: u64 = 1 << 16;

static VERBOSE: AtomicBool = AtomicBool::new(false);
static MSI_WANTED: AtomicBool = AtomicBool::new(false);
static BOUNCE_KIB: AtomicU64 = AtomicU64::new(0);
static HMB_CAP_MIB: AtomicU64 = AtomicU64::new(HMB_DEFAULT_CAP_MIB);
/// Interrupts seen per controller index (only with `nvme.msi=1`).
static IRQS: [AtomicU64; MAX_CONTROLLERS] = [const { AtomicU64::new(0) }; MAX_CONTROLLERS];

fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Register access.
// ---------------------------------------------------------------------------

/// The mapped part of BAR0 (or, for the self-test, a software model).
struct Regs {
    base: u64,
    len: u64,
    model: Option<Arc<model::Model>>,
}

impl Regs {
    /// All offsets are constants or doorbell offsets that `probe` checked
    /// against `len` before the first use, so a failure here is a driver bug.
    fn at(&self, offset: u64, size: u64) -> u64 {
        assert!(
            offset % size == 0 && offset.checked_add(size).is_some_and(|end| end <= self.len),
            "nvme: register access at {offset:#x} outside the mapped block"
        );
        self.base + offset
    }

    fn read32(&self, offset: u64) -> u32 {
        let addr = self.at(offset, 4);
        if let Some(m) = &self.model {
            return m.read32(offset);
        }
        // Safety (here and below): `at` proved that the access lies inside a
        // mapping created by `ioremap`, which stays valid forever, and that it
        // is aligned.
        unsafe { (addr as *const u32).read_volatile() }
    }

    fn write32(&self, offset: u64, value: u32) {
        let addr = self.at(offset, 4);
        if let Some(m) = &self.model {
            return m.write32(offset, value);
        }
        unsafe { (addr as *mut u32).write_volatile(value) }
    }

    /// 64-bit registers are accessed as two dwords, low half first, which
    /// every controller must support (and which works through bridges and
    /// BARs that only take 32-bit accesses).  No 64-bit MMIO access is ever
    /// made.
    fn read64(&self, offset: u64) -> u64 {
        self.read32(offset) as u64 | (self.read32(offset + 4) as u64) << 32
    }

    fn write64(&self, offset: u64, value: u64) {
        self.write32(offset, value as u32);
        self.write32(offset + 4, (value >> 32) as u32);
    }

    /// Poll CSTS until `(CSTS & mask) == want`.  False on time-out, when the
    /// register reads as all ones (device gone), or when the controller
    /// reports a fatal error while it is supposed to come up.
    fn wait_status(&self, mask: u32, want: u32, timeout_ms: u64) -> bool {
        let mut deadline = Deadline::after_ms(timeout_ms);
        loop {
            let csts = self.read32(REG_CSTS);
            if csts == u32::MAX {
                return false;
            }
            if csts & mask == want {
                return true;
            }
            if want & CSTS_RDY != 0 && csts & CSTS_CFS != 0 {
                return false;
            }
            if deadline.expired() {
                return false;
            }
            core::hint::spin_loop();
        }
    }
}

// ---------------------------------------------------------------------------
// Queues and commands.
// ---------------------------------------------------------------------------

/// A submission queue entry, in the layout of the specification.
#[derive(Clone)]
struct Command {
    opcode: u8,
    nsid: u32,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
    /// Flush and deallocate may take much longer than a read.
    slow: bool,
}

impl Command {
    fn new(opcode: u8) -> Command {
        Command { opcode, nsid: 0, prp1: 0, prp2: 0, cdw10: 0, cdw11: 0, cdw12: 0, cdw13: 0, cdw14: 0, cdw15: 0, slow: false }
    }

    fn encode(&self, cid: u16) -> [u8; SQ_ENTRY] {
        let mut e = [0u8; SQ_ENTRY];
        // Byte 1 stays 0: no fused operation, PRPs (not SGLs) for the data.
        e[0] = self.opcode;
        e[2..4].copy_from_slice(&cid.to_le_bytes());
        e[4..8].copy_from_slice(&self.nsid.to_le_bytes());
        e[24..32].copy_from_slice(&self.prp1.to_le_bytes());
        e[32..40].copy_from_slice(&self.prp2.to_le_bytes());
        e[40..44].copy_from_slice(&self.cdw10.to_le_bytes());
        e[44..48].copy_from_slice(&self.cdw11.to_le_bytes());
        e[48..52].copy_from_slice(&self.cdw12.to_le_bytes());
        e[52..56].copy_from_slice(&self.cdw13.to_le_bytes());
        e[56..60].copy_from_slice(&self.cdw14.to_le_bytes());
        e[60..64].copy_from_slice(&self.cdw15.to_le_bytes());
        e
    }
}

/// Why a command did not succeed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Failure {
    /// The controller completed the command with this status (the 15 bits
    /// above the phase tag: SC in bits 0..8, SCT 8..11, CRD 11..13, More 13,
    /// DNR 14; never zero in the low 11 bits).
    Status(u16),
    /// The controller is out of service (it was already, or this command
    /// took it down).
    Dead,
    /// The command was lost because the controller had to be reset; it is
    /// running again and the command may be sent once more.
    Reset,
}

impl Failure {
    fn errno(self) -> Errno {
        match self {
            Failure::Status(s) if matches!(s & 0x7ff, STATUS_WRITE_PROTECTED | STATUS_READ_ONLY_RANGE) => EROFS,
            _ => EIO,
        }
    }
}

/// Whether a failed command is worth sending again.
fn retryable(status: u16) -> bool {
    let (sct, sc) = ((status >> 8) & 7, status & 0xff);
    if status & (1 << 14) != 0 {
        return false; // do not retry
    }
    match sct {
        // Invalid opcode/field/namespace, LBA out of range, capacity exceeded, write protected: the same
        // command fails the same way.
        0 => !matches!(sc, 0x01 | 0x02 | 0x0b | 0x0c | 0x20 | 0x80 | 0x81),
        1 => false, // command specific
        _ => true,  // media errors, path errors, vendor specific
    }
}

/// A submission/completion queue pair.
struct Queue {
    id: u16,
    depth: u16,
    sq: Dma,
    cq: Dma,
    /// Next submission slot to fill.
    tail: u16,
    /// Next completion slot to look at.
    head: u16,
    /// Value of the phase bit that marks the entry at `head` as new.
    phase: bool,
}

impl Queue {
    fn new(id: u16, depth: u16) -> Result<Queue, Errno> {
        let pages = |bytes: usize| bytes.div_ceil(PAGE);
        let q = Queue {
            id,
            depth,
            sq: Dma::alloc(pages(depth as usize * SQ_ENTRY))?,
            cq: Dma::alloc(pages(depth as usize * CQ_ENTRY))?,
            tail: 0,
            head: 0,
            // Completion queues start out zeroed, so the first pass of the
            // controller is recognised by phase bit 1.
            phase: true,
        };
        q.cq_zero();
        Ok(q)
    }

    fn cq_zero(&self) {
        let zeros = [0u8; PAGE];
        for p in 0..self.cq.len() / PAGE {
            self.cq.write(p * PAGE, &zeros);
        }
    }

    /// Back to the state after creation (after a controller reset).
    fn reset(&mut self) {
        self.tail = 0;
        self.head = 0;
        self.phase = true;
        self.cq_zero();
    }

    fn leak(self) {
        self.sq.leak();
        self.cq.leak();
    }

    /// Placeholder that owns nothing (for a controller that was shut down).
    fn empty() -> Queue {
        Queue { id: 0, depth: 1, sq: Dma::empty(), cq: Dma::empty(), tail: 0, head: 0, phase: true }
    }
}

/// What can go wrong at the transport level (as opposed to a command status).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fatal {
    Timeout,
    ControllerFailed,
    /// A completion for a command that was never sent, or a malformed entry.
    BadCompletion,
    /// Registers read as all ones: the device is gone.
    Gone,
}

/// Submit one command on `queue` and wait for its completion.
/// Returns `(dword 0, status without the phase bit)`.
fn execute(regs: &Regs, dstrd: u32, queue: &mut Queue, cid: u16, cmd: &Command, timeout_ms: u64) -> Result<(u32, u16), Fatal> {
    let doorbell = |completion: bool| REG_DOORBELLS + (2 * queue.id as u64 + completion as u64) * (4u64 << dstrd);
    queue.sq.write(queue.tail as usize * SQ_ENTRY, &cmd.encode(cid));
    core::sync::atomic::fence(Ordering::SeqCst);
    queue.tail = (queue.tail + 1) % queue.depth;
    regs.write32(doorbell(false), queue.tail as u32);

    let entry = queue.head as usize * CQ_ENTRY;
    let mut deadline = Deadline::after_ms(timeout_ms);
    let mut polls = 0u32;
    let status = loop {
        // The status word is written last by the controller; once its phase
        // bit flips, the rest of the entry is stable.
        let status = queue.cq.read16(entry + 14);
        if (status & 1 != 0) == queue.phase {
            break status;
        }
        // Reading a register is far more expensive than looking at memory
        // (under virtualisation it traps), so the fatal-status check runs
        // only now and then.
        polls = polls.wrapping_add(1);
        if polls % 2048 == 0 {
            // This wait is bounded by `timeout_ms` (30 s for a flush), which can exceed the big-lock watchdog (2^36 cycles,
            // 26 s at 2.6 GHz): `Deadline::after_ms` counted only the start of the wait, so a flush that took 27..30 s on a
            // stalled host panicked the CPU waiting for the lock instead of reaching the time-out below.  Tell the watchdog
            // that the owner is still inside a bounded device wait (see `bkl::lock`; it extends at most 16 times).
            crate::sync::bkl::PROGRESS.fetch_add(1, Ordering::Relaxed);
            let csts = regs.read32(REG_CSTS);
            if csts == u32::MAX {
                return Err(Fatal::Gone);
            }
            if csts & CSTS_CFS != 0 {
                return Err(Fatal::ControllerFailed);
            }
        }
        if deadline.expired() {
            let csts = regs.read32(REG_CSTS);
            return Err(if csts == u32::MAX {
                Fatal::Gone
            } else if csts & CSTS_CFS != 0 {
                Fatal::ControllerFailed
            } else {
                Fatal::Timeout
            });
        }
        core::hint::spin_loop();
    };
    let dw0 = queue.cq.read32(entry);
    let sq_head = queue.cq.read16(entry + 8);
    let sq_id = queue.cq.read16(entry + 10);
    let done_cid = queue.cq.read16(entry + 12);

    queue.head += 1;
    if queue.head == queue.depth {
        queue.head = 0;
        queue.phase = !queue.phase;
    }
    regs.write32(doorbell(true), queue.head as u32);

    // Exactly one command is outstanding, so anything else in the entry
    // means the controller and the driver disagree about the queue state.
    if done_cid != cid || sq_id != queue.id || sq_head >= queue.depth {
        return Err(Fatal::BadCompletion);
    }
    Ok((dw0, status >> 1))
}

// ---------------------------------------------------------------------------
// Controller.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Stats {
    requests: u64,
    errors: u64,
    retries: u64,
    timeouts: u64,
    resets: u64,
    discards: u64,
    flushes: u64,
}

/// What Identify Controller said (for `/proc/nvme` and the boot log).
#[derive(Default, Clone)]
struct Info {
    model: String,
    serial_tail: String,
    firmware: String,
    mdts: u8,
    vwc: bool,
    oncs: u16,
    nn: u32,
    hmpre: u32,
    hmmin: u32,
    hmminds: u32,
    hmmaxd: u32,
    crdt: [u16; 3],
}

/// One namespace as the controller reported it (for `/proc/nvme`).
#[derive(Clone)]
struct NsInfo {
    nsid: u32,
    blocks: u64,
    shift: u32,
    note: &'static str,
}

/// Host memory lent to the controller (HMB).
struct HostMemory {
    chunks: Vec<Dma>,
    list: Dma,
    entries: u32,
    pages: u64,
}

struct Controller {
    index: usize,
    regs: Regs,
    /// The PCI function (`None` for the software model of the self-test).
    pci: Option<pci::Device>,
    version: u32,
    cap: u64,
    /// CAP.DSTRD: doorbell registers are `4 << dstrd` bytes apart.
    dstrd: u32,
    /// CAP.TO in milliseconds: how long enable/disable may take.
    ready_ms: u64,
    shutdown_ms: u64,
    cmd_timeout_ms: u64,
    admin: Queue,
    /// `None` until the I/O queues were created on the controller.
    io: Option<Queue>,
    /// Data area of the command in flight.
    bounce: Dma,
    /// PRP list(s) for transfers of more than two pages.
    prp_list: Dma,
    /// Largest transfer per command in bytes (a multiple of the page size).
    max_transfer: usize,
    next_cid: u16,
    /// Set after a failure that took the controller out of service, and at
    /// shutdown.  The DMA buffers are gone then; every entry point checks
    /// this first.
    dead: bool,
    /// The device was removed (all ones in every register).
    gone: bool,
    /// Bring-up is running: a transport failure is reported, not recovered.
    booting: bool,
    /// Bring-up completed and the controller has not failed since.
    ready: bool,
    resets_left: u32,
    ok_since_reset: u64,
    stats: Stats,
    info: Info,
    namespaces: Vec<NsInfo>,
    /// Namespaces written to since start-up: flushed at shutdown.
    dirty: Vec<u32>,
    hmb: Option<HostMemory>,
    msi: Option<pci::msi::MsiVectors>,
}

fn msi_interrupt(ctx: usize) {
    if let Some(c) = IRQS.get(ctx) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

impl Controller {
    /// Read and check CAP, allocate the queues and buffers.  The controller
    /// is not touched otherwise: `bring_up` follows.
    fn probe(index: usize, regs: Regs, pci: Option<pci::Device>) -> Result<Controller, Errno> {
        let cap = regs.read64(REG_CAP);
        let version = regs.read32(REG_VS);
        if cap == u64::MAX || version == u32::MAX {
            println!("nvme{}: registers read as all ones", index);
            return Err(ENODEV);
        }
        let mqes = (cap & 0xffff) as u32; // zero-based
        let timeout_units = (cap >> 24) & 0xff; // 500 ms each
        let dstrd = ((cap >> 32) & 0xf) as u32;
        let css = (cap >> 37) & 0xff;
        // CSS bit 0: NVM command set.  The top bit only says that CC.CSS may also select "admin commands only"
        // (QEMU sets it together with bit 0), so it is no reason to refuse.
        let nvm_command_set = css & 1 != 0;
        let mpsmin = (cap >> 48) & 0xf;
        let mpsmax = (cap >> 52) & 0xf;
        let host_mps = (PAGE.trailing_zeros() - 12) as u64;
        if version >> 16 == 0 || !nvm_command_set || mqes == 0 {
            println!(
                "nvme{}: unsupported controller (version {:#x}, capabilities {:#x}): need NVMe 1.0 or later and the NVM command set",
                index, version, cap
            );
            return Err(ENODEV);
        }
        if host_mps < mpsmin || host_mps > mpsmax {
            println!(
                "nvme{}: controller supports memory pages of {} to {} KiB only, the host uses {} KiB: not usable",
                index,
                4u64 << mpsmin,
                4u64 << mpsmax,
                PAGE / 1024
            );
            return Err(ENODEV);
        }
        // Doorbells of queues 0 and 1 (submission and completion each).
        if regs.len < REG_DOORBELLS + 4 * (4u64 << dstrd) {
            println!("nvme{}: register BAR too small ({:#x} bytes) for its doorbell stride", index, regs.len);
            return Err(ENODEV);
        }
        // CAP.TO = 0 is not a promise of instant readiness; allow one unit.
        let ready_ms = timeout_units.max(1) * 500;
        let admin_depth = ADMIN_DEPTH.min((mqes + 1).min(u16::MAX as u32) as u16).max(2);
        let io_depth = MAX_IO_DEPTH.min((mqes + 1).min(u16::MAX as u32) as u16).max(2);
        let bounce_pages = match BOUNCE_KIB.load(Ordering::Relaxed) {
            0 => BOUNCE_PAGES,
            kib => (kib as usize).div_ceil(4).clamp(1, 2048),
        };
        // One 8-byte entry per data page, 511 per list page (the last entry
        // of a full list page chains to the next).
        let list_pages = bounce_pages.div_ceil(511) + 1;
        if verbose() {
            println!(
                "nvme{}: CAP {:#x} (MQES {}, TO {} ms, DSTRD {}, CSS {:#x}, NSSRS {}, MPS {}..{}) VS {:#x}",
                index,
                cap,
                mqes + 1,
                ready_ms,
                dstrd,
                css,
                (cap >> 36) & 1,
                mpsmin,
                mpsmax,
                version
            );
        }
        let ctrl = Controller {
            index,
            regs,
            pci,
            version,
            cap,
            dstrd,
            ready_ms,
            shutdown_ms: SHUTDOWN_DEFAULT_MS,
            cmd_timeout_ms: COMMAND_TIMEOUT_MS,
            admin: Queue::new(ADMIN_QID, admin_depth)?,
            io: Some(Queue::new(IO_QID, io_depth)?),
            bounce: Dma::alloc(bounce_pages)?,
            prp_list: Dma::alloc(list_pages)?,
            max_transfer: PAGE,
            next_cid: 0,
            dead: false,
            gone: false,
            booting: false,
            ready: false,
            resets_left: 1,
            ok_since_reset: 0,
            stats: Stats::default(),
            info: Info::default(),
            namespaces: Vec::new(),
            dirty: Vec::new(),
            hmb: None,
            msi: None,
        };
        Ok(ctrl)
    }

    /// Is the device gone (as opposed to just not answering)?
    fn removed(&self) -> bool {
        if self.regs.read32(REG_CSTS) != u32::MAX {
            return false;
        }
        match &self.pci {
            // Config space reads as all ones too: the function is really gone.
            Some(dev) => dev.cfg_read32(0) == u32::MAX,
            None => true,
        }
    }

    /// Clear CC.EN and wait for the controller to stop.  After this returns
    /// true the controller no longer touches any queue or data memory.
    fn disable(&mut self) -> bool {
        let cc = self.regs.read32(REG_CC);
        if cc == u32::MAX {
            return self.removed() && {
                self.gone = true;
                true
            };
        }
        self.regs.write32(REG_CC, cc & !CC_EN & !CC_SHN_MASK);
        if self.regs.wait_status(CSTS_RDY, 0, self.ready_ms) {
            return true;
        }
        if self.removed() {
            self.gone = true;
            return true;
        }
        false
    }

    /// Take the controller out of service and release its memory.  If it
    /// cannot be stopped, the memory is leaked instead: it might still be
    /// written to.
    fn kill(&mut self) {
        self.dead = true;
        self.ready = false;
        let stopped = self.disable();
        if let Some(mut msi) = self.msi.take() {
            msi.disable();
        }
        let admin = core::mem::replace(&mut self.admin, Queue::empty());
        let io = self.io.take();
        let bounce = core::mem::replace(&mut self.bounce, Dma::empty());
        let prp_list = core::mem::replace(&mut self.prp_list, Dma::empty());
        let hmb = self.hmb.take();
        self.dirty = Vec::new();
        if !stopped {
            println!("nvme{}: controller does not stop, leaking its DMA memory", self.index);
            admin.leak();
            if let Some(io) = io {
                io.leak();
            }
            bounce.leak();
            prp_list.leak();
            if let Some(h) = hmb {
                for c in h.chunks {
                    c.leak();
                }
                h.list.leak();
            }
        }
    }

    /// Bring the controller from whatever state it is in to "I/O queue
    /// created, namespaces identifiable".  Used at start-up and again after a
    /// controller reset.
    fn bring_up(&mut self) -> Result<(), Errno> {
        self.ready = false;
        self.booting = true;
        let result = self.bring_up_inner();
        self.booting = false;
        self.ready = result.is_ok();
        result
    }

    fn bring_up_inner(&mut self) -> Result<(), Errno> {
        let index = self.index;
        if let Some(dev) = self.pci {
            dev.enable(true, false, true); // memory space, bus master, INTx masked
            let command = dev.cfg_read16(4);
            if command == u16::MAX || command & 0x406 != 0x406 {
                println!("nvme{}: PCI command register is {:#06x} (memory/bus-master/INTx-disable not all set)", index, command);
                return Err(ENODEV);
            }
        }
        // Reset first: whatever the firmware left configured (queues,
        // interrupt settings, a fatal status) is forgotten by the controller.
        if !self.disable() {
            println!("nvme{}: controller does not leave the ready state (status {:#x})", index, self.regs.read32(REG_CSTS));
            return Err(if self.gone { ENODEV } else { ETIMEDOUT });
        }
        self.admin.reset();
        if let Some(io) = self.io.as_mut() {
            io.reset();
        }
        self.next_cid = 0;
        // Interrupts: masked, except the one vector asked for with nvme.msi=1.
        self.regs.write32(REG_INTMS, u32::MAX);
        if MSI_WANTED.load(Ordering::Relaxed) && self.msi.is_none() && self.pci.is_some() {
            self.setup_msi();
        }
        let depth_field = self.admin.depth as u32 - 1;
        self.regs.write32(REG_AQA, depth_field << 16 | depth_field);
        self.regs.write64(REG_ASQ, self.admin.sq.phys());
        self.regs.write64(REG_ACQ, self.admin.cq.phys());
        // NVM command set (CSS 0), the host's memory page size, round-robin
        // arbitration, no shutdown notification, standard entry sizes.
        let mps = (PAGE.trailing_zeros() - 12) << CC_MPS_SHIFT;
        self.regs.write32(REG_CC, CC_IOSQES | CC_IOCQES | mps | CC_EN);
        if !self.regs.wait_status(CSTS_RDY, CSTS_RDY, self.ready_ms) {
            println!(
                "nvme{}: controller not ready after {} ms (status {:#x})",
                index,
                self.ready_ms,
                self.regs.read32(REG_CSTS)
            );
            return Err(ETIMEDOUT);
        }
        if let Some(msi) = &self.msi {
            if msi.kind() == pci::msi::Kind::Msi {
                self.regs.write32(REG_INTMC, 1);
            }
        }

        let failed = |what: &str, f: Failure| {
            if let Failure::Status(code) = f {
                println!("nvme{}: {} failed (status {:#x})", index, what, code);
            }
            EIO
        };
        self.identify(IDENTIFY_CONTROLLER, 0).map_err(|f| failed("identify controller", f))?;
        self.parse_identify_controller()?;

        // Host memory buffer before the queues, as drives without DRAM want.
        self.setup_hmb();

        // Ask for one I/O queue pair (the counts are zero-based).  The answer
        // is how many the controller allocated, at least one of each.
        let mut cmd = Command::new(ADMIN_SET_FEATURES);
        cmd.cdw10 = FEATURE_NUMBER_OF_QUEUES;
        cmd.cdw11 = 0;
        self.command(false, &cmd).map_err(|f| failed("set number of queues", f))?;

        let (io_depth, cq_phys, sq_phys) = {
            let io = self.io.as_ref().ok_or(ENODEV)?;
            (io.depth, io.cq.phys(), io.sq.phys())
        };
        let size_and_id = (io_depth as u32 - 1) << 16 | IO_QID as u32;
        let mut cmd = Command::new(ADMIN_CREATE_CQ);
        cmd.prp1 = cq_phys;
        cmd.cdw10 = size_and_id;
        // Physically contiguous; interrupt enabled on vector 0 if MSI is set up, else disabled.
        cmd.cdw11 = 1 | if self.msi.is_some() { 2 } else { 0 };
        self.command(false, &cmd).map_err(|f| failed("create I/O completion queue", f))?;
        let mut cmd = Command::new(ADMIN_CREATE_SQ);
        cmd.prp1 = sq_phys;
        cmd.cdw10 = size_and_id;
        cmd.cdw11 = (IO_QID as u32) << 16 | 1; // completions to queue 1, physically contiguous
        self.command(false, &cmd).map_err(|f| failed("create I/O submission queue", f))?;
        Ok(())
    }

    fn setup_msi(&mut self) {
        let Some(dev) = self.pci else { return };
        match pci::msi::enable_any(&dev, 1) {
            Ok(mut v) => {
                if v.register(0, msi_interrupt, self.index).is_ok() {
                    v.start();
                    println!("nvme{}: {:?} interrupt on vector {:?} (completions are still polled)", self.index, v.kind(), v.vector(0));
                    self.msi = Some(v);
                } else {
                    v.disable();
                }
            }
            Err(e) => println!("nvme{}: no MSI/MSI-X ({:?}), polling only", self.index, e),
        }
    }

    fn parse_identify_controller(&mut self) -> Result<(), Errno> {
        let index = self.index;
        let b = &self.bounce;
        let serial = IdString::from_dma(b, 4, 20);
        let model = IdString::from_dma(b, 24, 40);
        let firmware = IdString::from_dma(b, 64, 8);
        let mdts = b.read8(77);
        let rtd3e_us = b.read32(88);
        let controller_type = b.read8(111);
        let sqes = b.read8(512);
        let cqes = b.read8(513);
        let nn = b.read32(516);
        let oncs = b.read16(520);
        let vwc = b.read8(525) & 1 != 0;
        let hmpre = b.read32(272);
        let hmmin = b.read32(276);
        let hmminds = b.read32(280);
        let hmmaxd = b.read16(284) as u32;
        let crdt = [b.read16(128), b.read16(130), b.read16(132)];
        // The entry sizes programmed into CC must be within what the controller supports.
        if (sqes & 0xf) > 6 || (sqes >> 4) < 6 || (cqes & 0xf) > 4 || (cqes >> 4) < 4 {
            println!("nvme{}: entry sizes unsupported (SQES {:#04x}, CQES {:#04x})", index, sqes, cqes);
            return Err(ENODEV);
        }
        // 0 = not reported (before NVMe 1.4), 1 = I/O controller.
        if controller_type > 1 {
            println!("nvme{}: not an I/O controller (type {}), ignored", index, controller_type);
            return Err(ENODEV);
        }
        // Maximum data transfer size: 2^MDTS minimum-size (4 KiB) pages, 0 = no limit.
        let bounce_pages = self.bounce.len() / PAGE;
        let limit_pages = if mdts == 0 || mdts >= 20 { bounce_pages } else { bounce_pages.min(1usize << mdts) };
        self.max_transfer = limit_pages * PAGE;
        if rtd3e_us != 0 {
            self.shutdown_ms = (rtd3e_us as u64).div_ceil(1000).clamp(1000, SHUTDOWN_MAX_MS);
        }
        let first = self.info.model.is_empty();
        let serial_s = serial.as_str();
        let tail = if serial_s.len() > 4 { &serial_s[serial_s.len() - 4..] } else { serial_s };
        self.info = Info {
            model: String::from(model.as_str()),
            serial_tail: String::from(tail),
            firmware: String::from(firmware.as_str()),
            mdts,
            vwc,
            oncs,
            nn,
            hmpre,
            hmmin,
            hmminds,
            hmmaxd,
            crdt,
        };
        if first {
            let dev = self.pci;
            println!(
                "nvme{}: {}NVMe {}.{}.{}, model \"{}\", serial ****{}, firmware \"{}\", MDTS {} (max transfer {} KiB), VWC {}, queues 1 x depth {}, NN {}, ONCS {:#x}",
                index,
                match dev {
                    Some(d) => format!("pci {:02x}:{:02x}.{} ", d.bus, d.dev, d.func),
                    None => String::new(),
                },
                self.version >> 16,
                (self.version >> 8) & 0xff,
                self.version & 0xff,
                self.info.model,
                self.info.serial_tail,
                self.info.firmware,
                mdts,
                self.max_transfer / 1024,
                if vwc { "yes" } else { "no" },
                self.io.as_ref().map_or(0, |q| q.depth),
                nn,
                oncs
            );
        }
        Ok(())
    }

    /// Give the controller the host memory it asks for (DRAM-less SSDs).
    /// Failure is not fatal: such controllers work, only slower, without it
    /// (and one that insists simply fails its commands, which is reported).
    fn setup_hmb(&mut self) {
        let (hmpre, hmmin) = (self.info.hmpre as u64, self.info.hmmin as u64); // units of 4 KiB
        if hmpre == 0 {
            return;
        }
        let cap_pages = HMB_CAP_MIB.load(Ordering::Relaxed) * 256;
        // Wanted: the preferred size, limited by our cap, but never below the minimum.
        let want = hmpre.min(cap_pages).max(hmmin);
        if cap_pages == 0 && hmmin == 0 {
            return; // nvme.hmb=0
        }
        if self.hmb.is_none() {
            self.hmb = self.alloc_hmb(want, hmmin);
        }
        let Some(h) = &self.hmb else {
            println!("nvme{}: host memory buffer wanted ({} KiB, minimum {} KiB) but not available", self.index, want * 4, hmmin * 4);
            return;
        };
        let mut cmd = Command::new(ADMIN_SET_FEATURES);
        cmd.cdw10 = FEATURE_HOST_MEMORY_BUFFER;
        cmd.cdw11 = 1; // enable host memory buffer, not a memory return
        cmd.cdw12 = h.pages as u32;
        cmd.cdw13 = h.list.phys() as u32;
        cmd.cdw14 = (h.list.phys() >> 32) as u32;
        cmd.cdw15 = h.entries;
        let (pages, entries) = (h.pages, h.entries);
        match self.command(false, &cmd) {
            Ok(_) => println!("nvme{}: host memory buffer enabled: {} KiB in {} chunk(s)", self.index, pages * 4, entries),
            Err(f) => {
                println!("nvme{}: host memory buffer refused ({:?}), carrying on without it", self.index, f);
                // Only after a status can we be sure the controller does not use the memory; after a
                // transport failure `kill` frees (or leaks) it once the controller is stopped.
                if matches!(f, Failure::Status(_)) {
                    self.hmb = None;
                }
            }
        }
    }

    fn alloc_hmb(&self, want_pages: u64, min_pages: u64) -> Option<HostMemory> {
        let maxd = if self.info.hmmaxd == 0 { 256 } else { self.info.hmmaxd.min(4096) } as u64;
        let min_chunk = (self.info.hmminds as u64).max(1);
        // Try big chunks first (fewer descriptors), then smaller ones.
        for chunk_pages in [512u64, 128, 32, 8] {
            let chunk_pages = chunk_pages.max(min_chunk);
            let n = want_pages.div_ceil(chunk_pages);
            if n > maxd || n * 16 > PAGE as u64 * 8 {
                continue;
            }
            let mut chunks: Vec<Dma> = Vec::new();
            let mut total = 0u64;
            while total < want_pages {
                let this = chunk_pages.min(want_pages - total).max(min_chunk);
                match Dma::alloc(this as usize) {
                    Ok(c) => {
                        total += this;
                        chunks.push(c);
                    }
                    Err(_) => break,
                }
            }
            if total < want_pages.max(min_pages) {
                continue; // dropping `chunks` frees them
            }
            let list = Dma::alloc((chunks.len() * 16).div_ceil(PAGE)).ok()?;
            let zeros = [0u8; PAGE];
            for p in 0..list.len() / PAGE {
                list.write(p * PAGE, &zeros);
            }
            for (i, c) in chunks.iter().enumerate() {
                list.write64(i * 16, c.phys());
                list.write32(i * 16 + 8, (c.len() / PAGE) as u32);
            }
            return Some(HostMemory { entries: chunks.len() as u32, pages: total, chunks, list });
        }
        None
    }

    /// Run one command to completion on the admin (`io == false`) or the I/O
    /// queue.  Returns dword 0 of the completion entry.  A transport failure
    /// resets the controller (once) and reports `Failure::Reset`.
    fn command(&mut self, io: bool, cmd: &Command) -> Result<u32, Failure> {
        if self.dead {
            return Err(Failure::Dead);
        }
        let queue = if io {
            match self.io.as_mut() {
                Some(queue) => queue,
                None => return Err(Failure::Dead),
            }
        } else {
            &mut self.admin
        };
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        self.stats.requests += 1;
        let timeout = if cmd.slow { self.cmd_timeout_ms * 3 } else { self.cmd_timeout_ms };
        match execute(&self.regs, self.dstrd, queue, cid, cmd, timeout) {
            Ok((dw0, status)) => match status & 0x7ff {
                0 => {
                    self.ok_since_reset += 1;
                    if self.resets_left == 0 && self.ok_since_reset >= RESET_BUDGET_REFILL {
                        self.resets_left = 1;
                    }
                    Ok(dw0)
                }
                _ => Err(Failure::Status(status)),
            },
            Err(fatal) => self.transport_failure(fatal, cmd.opcode, io),
        }
    }

    fn transport_failure(&mut self, fatal: Fatal, opcode: u8, io: bool) -> Result<u32, Failure> {
        println!(
            "nvme{}: {} (opcode {:#04x} on queue {}){}",
            self.index,
            match fatal {
                Fatal::Timeout => "command time-out",
                Fatal::ControllerFailed => "controller reports a fatal error",
                Fatal::BadCompletion => "unexpected completion entry",
                Fatal::Gone => "device removed (registers read as all ones)",
            },
            opcode,
            if io { IO_QID } else { ADMIN_QID },
            if self.booting { "" } else { ", resetting the controller" }
        );
        if fatal == Fatal::Timeout {
            self.stats.timeouts += 1;
        }
        if self.booting {
            return Err(Failure::Dead); // the bring-up code decides
        }
        if fatal == Fatal::Gone {
            self.gone = true;
            self.kill();
            return Err(Failure::Dead);
        }
        if self.resets_left == 0 {
            println!("nvme{}: second failure, giving up on the controller", self.index);
            self.kill();
            return Err(Failure::Dead);
        }
        self.resets_left -= 1;
        self.ok_since_reset = 0;
        self.stats.resets += 1;
        // The controller may still be writing to the old queues until it is disabled; `bring_up` disables it first and
        // only then reuses the memory.  If it cannot be disabled `kill` leaks the memory.
        match self.bring_up() {
            Ok(()) => {
                println!("nvme{}: controller reset, running again", self.index);
                Err(Failure::Reset)
            }
            Err(e) => {
                println!("nvme{}: re-initialisation failed (errno {}), giving up on the controller", self.index, e.0);
                self.kill();
                Err(Failure::Dead)
            }
        }
    }

    /// An I/O command with retries: transient statuses a few times, a command
    /// lost to a controller reset once.
    fn io_command(&mut self, cmd: &Command) -> Result<u32, Failure> {
        let mut tries = 0;
        let mut after_reset = false;
        loop {
            match self.command(true, cmd) {
                Ok(v) => return Ok(v),
                Err(Failure::Reset) if !after_reset => {
                    after_reset = true;
                    self.stats.retries += 1;
                }
                Err(Failure::Status(s)) if tries < MAX_RETRIES && retryable(s) => {
                    tries += 1;
                    self.stats.retries += 1;
                    // Command Retry Delay: 0 = none, 1..=3 select CRDT1..3 (100 ms units).
                    let crd = ((s >> 11) & 3) as usize;
                    if crd != 0 {
                        let ms = (self.info.crdt[crd - 1] as u64 * 100).min(2000);
                        let mut d = Deadline::after_ms(ms.max(1));
                        while !d.expired() {
                            core::hint::spin_loop();
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Identify (`cns` selects the structure): 4096 bytes into the start of
    /// the bounce buffer.
    fn identify(&mut self, cns: u32, nsid: u32) -> Result<(), Failure> {
        if self.dead {
            return Err(Failure::Dead);
        }
        // Start from zeros so that a controller returning less than a page
        // cannot make stale data look like identify fields.
        self.bounce.write(0, &[0u8; PAGE]);
        let mut cmd = Command::new(ADMIN_IDENTIFY);
        cmd.nsid = nsid;
        cmd.prp1 = self.bounce.phys();
        cmd.cdw10 = cns;
        self.command(false, &cmd).map(|_| ())
    }

    /// Fill in PRP1/PRP2 for `len` bytes at byte `offset` of the bounce
    /// buffer.  PRP1 may point into a page; everything after it is
    /// page-aligned.  The bounce buffer is contiguous, so the pages simply
    /// follow each other.  More than two pages need a PRP list; a list page
    /// holds 512 entries and, when the transfer needs more, its last entry
    /// points to the next list page instead of to data.
    fn build_prps(&mut self, cmd: &mut Command, offset: usize, len: usize) -> Result<(), Errno> {
        let start = self.bounce.phys() + offset as u64;
        let in_first_page = PAGE - offset % PAGE;
        cmd.prp1 = start;
        cmd.prp2 = 0;
        if len <= in_first_page {
            return Ok(());
        }
        let next = start + in_first_page as u64;
        let pages = (len - in_first_page).div_ceil(PAGE);
        if pages == 1 {
            cmd.prp2 = next;
            return Ok(());
        }
        let per_page = PAGE / 8;
        // Entries needed in total, including chain pointers.
        let list_pages = if pages <= per_page { 1 } else { 1 + (pages - per_page).div_ceil(per_page - 1) };
        if list_pages * PAGE > self.prp_list.len() {
            return Err(EINVAL);
        }
        let base = self.prp_list.phys();
        let (mut remaining, mut data, mut page) = (pages, next, 0usize);
        loop {
            if remaining <= per_page {
                for i in 0..remaining {
                    self.prp_list.write64((page * per_page + i) * 8, data + (i * PAGE) as u64);
                }
                break;
            }
            for i in 0..per_page - 1 {
                self.prp_list.write64((page * per_page + i) * 8, data + (i * PAGE) as u64);
            }
            self.prp_list.write64((page * per_page + per_page - 1) * 8, base + ((page + 1) * PAGE) as u64);
            data += ((per_page - 1) * PAGE) as u64;
            remaining -= per_page - 1;
            page += 1;
        }
        cmd.prp2 = base;
        Ok(())
    }

    fn log_failure(&mut self, what: &str, nsid: u32, lba: u64, blocks: usize, failure: Failure) {
        // A failed command does not necessarily take the controller down
        // (the next one, elsewhere on the disk, may well succeed), but a
        // program retrying a bad block must not flood the console.
        self.stats.errors += 1;
        if self.stats.errors <= MAX_LOGGED_ERRORS {
            match failure {
                Failure::Status(s) => println!(
                    "nvme{}n{}: {} of {} blocks at {} failed (status type {:#x}, code {:#04x}{})",
                    self.index,
                    nsid,
                    what,
                    blocks,
                    lba,
                    (s >> 8) & 7,
                    s & 0xff,
                    if s & (1 << 14) != 0 { ", do not retry" } else { "" }
                ),
                _ => println!("nvme{}n{}: {} of {} blocks at {} failed: controller out of service", self.index, nsid, what, blocks, lba),
            }
        }
    }

    /// Read or write `blocks` logical blocks of `1 << shift` bytes starting
    /// at `lba`, from/to the bounce buffer at byte `offset`.
    fn transfer(&mut self, opcode: u8, nsid: u32, lba: u64, blocks: usize, shift: u32, offset: usize) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        let len = blocks << shift;
        // Callers derive these from `max_transfer`; checked all the same,
        // because the consequence of a mistake would be DMA outside the buffer.
        if blocks == 0
            || blocks > 0x1_0000
            || len > self.max_transfer
            || offset % 4 != 0
            || offset.checked_add(len).is_none_or(|end| end > self.bounce.len())
        {
            return Err(EINVAL);
        }
        let mut cmd = Command::new(opcode);
        cmd.nsid = nsid;
        cmd.cdw10 = lba as u32;
        cmd.cdw11 = (lba >> 32) as u32;
        cmd.cdw12 = (blocks - 1) as u32; // zero-based; all other bits (FUA, protection) off
        self.build_prps(&mut cmd, offset, len)?;
        match self.io_command(&cmd) {
            Ok(_) => Ok(()),
            Err(failure) => {
                self.log_failure(if opcode == NVM_READ { "read" } else { "write" }, nsid, lba, blocks, failure);
                Err(failure.errno())
            }
        }
    }

    fn flush(&mut self, nsid: u32) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        if !self.info.vwc {
            return Ok(()); // no volatile write cache: written data is durable
        }
        let mut cmd = Command::new(NVM_FLUSH);
        cmd.nsid = nsid;
        cmd.slow = true;
        self.stats.flushes += 1;
        match self.io_command(&cmd) {
            Ok(_) => Ok(()),
            Err(f) => {
                self.log_failure("flush", nsid, 0, 0, f);
                Err(f.errno())
            }
        }
    }

    /// Deallocate `blocks` logical blocks from `lba`.
    fn deallocate(&mut self, nsid: u32, lba: u64, blocks: u64) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        if self.info.oncs & ONCS_DATASET_MGMT == 0 {
            return Err(EOPNOTSUPP);
        }
        let (mut lba, mut left) = (lba, blocks);
        while left > 0 {
            // Up to 256 ranges of at most DSM_RANGE_BLOCKS blocks per command.
            let mut ranges = 0usize;
            while left > 0 && ranges < 256 {
                let n = left.min(DSM_RANGE_BLOCKS);
                self.bounce.write32(ranges * 16, 0);
                self.bounce.write32(ranges * 16 + 4, n as u32);
                self.bounce.write64(ranges * 16 + 8, lba);
                lba += n;
                left -= n;
                ranges += 1;
            }
            let mut cmd = Command::new(NVM_DATASET_MGMT);
            cmd.nsid = nsid;
            cmd.prp1 = self.bounce.phys();
            cmd.cdw10 = ranges as u32 - 1;
            cmd.cdw11 = 1 << 2; // attribute: deallocate
            cmd.slow = true;
            self.stats.discards += 1;
            if let Err(f) = self.io_command(&cmd) {
                self.log_failure("deallocate", nsid, lba, ranges, f);
                return Err(f.errno());
            }
        }
        Ok(())
    }

    fn write_zeroes(&mut self, nsid: u32, lba: u64, blocks: u64, shift: u32) -> Result<(), Errno> {
        if self.dead {
            return Err(EIO);
        }
        if self.info.oncs & ONCS_WRITE_ZEROES == 0 {
            return Err(EOPNOTSUPP);
        }
        let per_command = ((self.max_transfer >> shift) as u64).clamp(1, 0x1_0000);
        let (mut lba, mut left) = (lba, blocks);
        while left > 0 {
            let n = left.min(per_command);
            let mut cmd = Command::new(NVM_WRITE_ZEROES);
            cmd.nsid = nsid;
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = (n - 1) as u32;
            cmd.slow = true;
            if let Err(f) = self.io_command(&cmd) {
                self.log_failure("write zeroes", nsid, lba, n as usize, f);
                return Err(f.errno());
            }
            lba += n;
            left -= n;
        }
        Ok(())
    }

    fn mark_dirty(&mut self, nsid: u32) {
        if !self.dirty.contains(&nsid) {
            self.dirty.push(nsid);
        }
    }

    /// Orderly stop: flush what was written, give the host memory back,
    /// delete the I/O queues, send the shutdown notification, disable,
    /// release all memory.
    fn shutdown(&mut self) {
        if self.dead {
            return;
        }
        if !self.ready {
            // Start-up failed half way: nothing to save, and commands would
            // only provoke time-outs.
            self.kill();
            return;
        }
        for nsid in core::mem::take(&mut self.dirty) {
            if let Err(e) = self.flush(nsid) {
                println!("nvme{}n{}: flush failed (errno {})", self.index, nsid, e.0);
            }
        }
        if self.hmb.is_some() && !self.dead {
            let mut cmd = Command::new(ADMIN_SET_FEATURES);
            cmd.cdw10 = FEATURE_HOST_MEMORY_BUFFER;
            cmd.cdw11 = 0; // disable; the controller stops using the memory
            let _ = self.command(false, &cmd);
        }
        if self.io.is_some() && !self.dead {
            // The submission queue goes first: a completion queue cannot be
            // deleted while a submission queue still refers to it.
            for opcode in [ADMIN_DELETE_SQ, ADMIN_DELETE_CQ] {
                let mut cmd = Command::new(opcode);
                cmd.cdw10 = IO_QID as u32;
                if let Err(Failure::Status(code)) = self.command(false, &cmd) {
                    println!("nvme{}: deleting an I/O queue failed (status {:#x})", self.index, code);
                }
            }
        }
        if self.dead {
            return; // one of the commands above took the controller down
        }
        let csts = self.regs.read32(REG_CSTS);
        if csts != u32::MAX && csts & CSTS_CFS == 0 && csts & CSTS_RDY != 0 {
            let cc = self.regs.read32(REG_CC);
            self.regs.write32(REG_CC, (cc & !CC_SHN_MASK) | CC_SHN_NORMAL);
            if self.regs.wait_status(CSTS_SHST_MASK, CSTS_SHST_COMPLETE, self.shutdown_ms) {
                if verbose() {
                    println!(
                        "nvme{}: shutdown complete ({} requests, {} errors, {} resets, {} interrupts)",
                        self.index,
                        self.stats.requests,
                        self.stats.errors,
                        self.stats.resets,
                        IRQS[self.index.min(MAX_CONTROLLERS - 1)].load(Ordering::Relaxed)
                    );
                }
            } else {
                println!("nvme{}: shutdown notification not acknowledged", self.index);
            }
        }
        self.kill();
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        // Quiesce the controller before its queues and buffers are freed.
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Namespaces.
// ---------------------------------------------------------------------------

/// One namespace: what the rest of the kernel sees as a disk.
pub struct Namespace {
    ctrl: Arc<Spinlock<Controller>>,
    name: String,
    nsid: u32,
    /// log2 of the logical block size (9 or 12).
    shift: u32,
    /// Size in bytes (checked at start-up to fit in `u64`).
    bytes: u64,
    read_only: bool,
}

impl Namespace {
    fn block_size(&self) -> usize {
        1 << self.shift
    }

    /// `EINVAL` unless `[offset, offset + len)` lies inside the namespace.
    fn check_range(&self, offset: u64, len: usize) -> Result<(), Errno> {
        match offset.checked_add(len as u64) {
            Some(end) if end <= self.bytes => Ok(()),
            _ => Err(EINVAL),
        }
    }
}

impl BlockDevice for Namespace {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        self.bytes / SECTOR_SIZE as u64
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.check_range(offset, buf.len())?;
        let mut ctrl = self.ctrl.lock();
        // A controller taken out of service has no bounce buffer any more.
        if ctrl.dead {
            return Err(EIO);
        }
        let block = self.block_size();
        let mut done = 0usize;
        while done < buf.len() {
            // Re-read each round: a reset in between may change the limit.
            let max_blocks = (ctrl.max_transfer >> self.shift).max(1);
            let at = offset + done as u64;
            let lba = at >> self.shift;
            let skip = (at & (block as u64 - 1)) as usize;
            let want = buf.len() - done;
            let blocks = want.saturating_add(skip).div_ceil(block).min(max_blocks);
            ctrl.transfer(NVM_READ, self.nsid, lba, blocks, self.shift, 0)?;
            let n = ((blocks << self.shift) - skip).min(want);
            ctrl.bounce.read(skip, &mut buf[done..done + n]);
            done += n;
        }
        Ok(())
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        if self.read_only {
            return Err(EROFS);
        }
        self.check_range(offset, buf.len())?;
        let mut ctrl = self.ctrl.lock();
        if ctrl.dead {
            return Err(EIO);
        }
        let block = self.block_size();
        let mut done = 0usize;
        while done < buf.len() {
            let max_blocks = (ctrl.max_transfer >> self.shift).max(1);
            let at = offset + done as u64;
            let lba = at >> self.shift;
            let skip = (at & (block as u64 - 1)) as usize;
            let want = buf.len() - done;
            let blocks = want.saturating_add(skip).div_ceil(block).min(max_blocks);
            let n = ((blocks << self.shift) - skip).min(want);
            // Blocks only partly covered by the caller's data are read first
            // so that their other bytes are written back unchanged.  Only the
            // first and the last block of a chunk can be partial.
            let last = blocks - 1;
            let head_partial = skip != 0;
            let tail_partial = (skip + n) % block != 0;
            if head_partial {
                ctrl.transfer(NVM_READ, self.nsid, lba, 1, self.shift, 0)?;
            }
            if tail_partial && !(head_partial && last == 0) {
                ctrl.transfer(NVM_READ, self.nsid, lba + last as u64, 1, self.shift, last << self.shift)?;
            }
            ctrl.bounce.write(skip, &buf[done..done + n]);
            ctrl.transfer(NVM_WRITE, self.nsid, lba, blocks, self.shift, 0)?;
            ctrl.mark_dirty(self.nsid);
            done += n;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), Errno> {
        if self.read_only {
            return Ok(());
        }
        let mut ctrl = self.ctrl.lock();
        ctrl.flush(self.nsid)
    }

    fn discard(&self, offset: u64, len: u64) -> Result<(), Errno> {
        if self.read_only {
            return Err(EROFS);
        }
        let end = offset.checked_add(len).ok_or(EINVAL)?;
        if end > self.bytes {
            return Err(EINVAL);
        }
        // Only blocks entirely inside the range may be deallocated.
        let mask = self.block_size() as u64 - 1;
        let first = offset.checked_add(mask).ok_or(EINVAL)? & !mask;
        let last = end & !mask;
        if first >= last {
            return Ok(());
        }
        let mut ctrl = self.ctrl.lock();
        ctrl.deallocate(self.nsid, first >> self.shift, (last - first) >> self.shift)?;
        ctrl.mark_dirty(self.nsid);
        Ok(())
    }

    fn write_zeroes(&self, offset: u64, len: u64) -> Result<(), Errno> {
        if self.read_only {
            return Err(EROFS);
        }
        let end = offset.checked_add(len).ok_or(EINVAL)?;
        if end > self.bytes {
            return Err(EINVAL);
        }
        let mask = self.block_size() as u64 - 1;
        let first = (offset + mask) & !mask;
        let last = end & !mask;
        let supported = self.ctrl.lock().info.oncs & ONCS_WRITE_ZEROES != 0;
        if !supported || first >= last {
            // Partial blocks only, or no command: write zeros.
            let zeros = alloc::vec![0u8; 64 * 1024];
            let mut at = offset;
            while at < end {
                let n = (end - at).min(zeros.len() as u64) as usize;
                self.write(at, &zeros[..n])?;
                at += n as u64;
            }
            return Ok(());
        }
        // Ragged ends by writing, the whole blocks in between with the command.
        let zeros = alloc::vec![0u8; self.block_size()];
        if first > offset {
            self.write(offset, &zeros[..(first - offset) as usize])?;
        }
        if end > last {
            self.write(last, &zeros[..(end - last) as usize])?;
        }
        let mut ctrl = self.ctrl.lock();
        ctrl.write_zeroes(self.nsid, first >> self.shift, (last - first) >> self.shift, self.shift)?;
        ctrl.mark_dirty(self.nsid);
        Ok(())
    }

    fn requests(&self) -> u64 {
        self.ctrl.lock().stats.requests
    }
}

// ---------------------------------------------------------------------------
// Start-up.
// ---------------------------------------------------------------------------

/// Running controllers, for `shutdown`.
static CONTROLLERS: Spinlock<Vec<Arc<Spinlock<Controller>>>> = Spinlock::new(Vec::new());

/// An identify string: printable ASCII only, trailing padding removed.
struct IdString {
    bytes: [u8; 40],
    len: usize,
}

impl IdString {
    fn from_dma(dma: &Dma, offset: usize, len: usize) -> IdString {
        let mut bytes = [0u8; 40];
        let len = len.min(bytes.len());
        dma.read(offset, &mut bytes[..len]);
        for b in bytes[..len].iter_mut() {
            // The text comes from the device and goes to the console: no
            // control characters, no escape sequences, no quotes.
            if !(0x20..0x7f).contains(b) || *b == b'"' {
                *b = b'?';
            }
        }
        let mut len = len;
        while len > 0 && bytes[len - 1] == b' ' {
            len -= 1;
        }
        // Leading padding too (some drives right-justify the serial number).
        let lead = bytes[..len].iter().take_while(|&&b| b == b' ').count();
        bytes.copy_within(lead..len, 0);
        IdString { bytes, len: len - lead }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("?")
    }
}

fn read64(dma: &Dma, offset: usize) -> u64 {
    dma.read32(offset) as u64 | (dma.read32(offset + 4) as u64) << 32
}

/// Bring up the controller behind `dev`.  On failure everything allocated
/// here is released again (after the controller was disabled).
fn start(index: usize, dev: pci::Device) -> Result<Controller, Errno> {
    let Some(Bar::Memory { addr, size, .. }) = dev.bar(0) else {
        println!("nvme{}: no usable register BAR", index);
        return Err(ENODEV);
    };
    if pci::overlaps_ram(addr, size) {
        println!("nvme{}: register BAR overlaps RAM, ignored", index);
        return Err(ENODEV);
    }
    dev.enable(true, false, true);

    // One mapping for the fixed registers and the doorbells.  Where the
    // doorbells are is only known after reading CAP, so map what the largest
    // stride could need for two queue pairs (or the whole BAR if smaller)
    // and check the real requirement against that.
    if size < REG_DOORBELLS + 16 {
        println!("nvme{}: register BAR too small ({:#x} bytes)", index, size);
        return Err(ENODEV);
    }
    let mapped = size.min(REG_DOORBELLS + 4 * (4u64 << 15));
    // Safety: the range lies inside a memory BAR of this PCI device.
    let regs = Regs { base: unsafe { paging::ioremap(addr, mapped) }.ok_or(ENOMEM)?, len: mapped, model: None };
    let mut ctrl = Controller::probe(index, regs, Some(dev))?;
    ctrl.bring_up_retrying()?;
    Ok(ctrl)
}

impl Controller {
    /// Bring-up with one more attempt (a reset in between) when the first
    /// one fails for a reason other than the device being absent.
    fn bring_up_retrying(&mut self) -> Result<(), Errno> {
        match self.bring_up() {
            Err(e) if e != ENODEV && !self.removed() => {
                println!("nvme{}: start-up failed (errno {}), resetting and trying once more", self.index, e.0);
                let mut d = Deadline::after_ms(100);
                while !d.expired() {
                    core::hint::spin_loop();
                }
                self.bring_up()
            }
            r => r,
        }
    }
}

/// The NSIDs to look at: the active namespace list where the controller has
/// one (NVMe 1.1 and later), otherwise 1..=NN.
fn namespace_ids(ctrl: &mut Controller) -> Vec<u32> {
    let mut ids = Vec::new();
    let mut truncated = false;
    let mut list_ok = false;
    if ctrl.version >= 0x0001_0100 {
        // Up to 1024 NSIDs per answer, in increasing order, terminated by
        // zero; the NSID field asks for those after it.
        let mut previous = 0u32;
        'pages: loop {
            if ctrl.identify(IDENTIFY_ACTIVE_NS_LIST, previous).is_err() {
                break;
            }
            list_ok = true;
            let mut seen = 0;
            for i in 0..PAGE / 4 {
                let nsid = ctrl.bounce.read32(i * 4);
                if nsid == 0 || nsid <= previous || nsid == u32::MAX {
                    if nsid != 0 {
                        break 'pages; // not increasing: do not trust the rest
                    }
                    break;
                }
                if ids.len() == MAX_NAMESPACES {
                    truncated = true;
                    break 'pages;
                }
                ids.push(nsid);
                previous = nsid;
                seen += 1;
            }
            if seen < PAGE / 4 {
                break;
            }
        }
    }
    if !list_ok && !ctrl.dead {
        // NN: the highest NSID; unused ones identify as zero-sized and are
        // dropped by `probe_namespace`.
        let nn = ctrl.info.nn;
        truncated = nn as usize > MAX_NAMESPACES;
        ids.extend(1..=nn.min(MAX_NAMESPACES as u32));
    }
    if truncated {
        println!("nvme{}: more than {} namespaces, the rest is ignored", ctrl.index, MAX_NAMESPACES);
    }
    ids
}

/// Identify namespace `nsid` and turn it into a block device if it is usable.
/// `seen` holds the NGUID/EUI-64 of namespaces already taken: the same one
/// reached through a second controller (multipath) is not registered twice.
fn probe_namespace(shared: &Arc<Spinlock<Controller>>, nsid: u32, seen: &mut Vec<[u8; 16]>) -> Option<Namespace> {
    let mut ctrl = shared.lock();
    let index = ctrl.index;
    if let Err(failure) = ctrl.identify(IDENTIFY_NAMESPACE, nsid) {
        if let Failure::Status(code) = failure {
            println!("nvme{}n{}: identify failed (status {:#x})", index, nsid, code);
        }
        return None;
    }
    let id = &ctrl.bounce;
    let blocks = read64(id, 0); // NSZE
    if blocks == 0 {
        return None; // inactive NSID (only seen when walking 1..=NN)
    }
    let format_count = id.read8(25) as usize + 1; // NLBAF is zero-based
    let flbas = id.read8(26);
    let protection = id.read8(29) & 7;
    let write_protected = id.read8(99) & 1 != 0; // NSATTR, NVMe 1.4
    let mut unique = [0u8; 16];
    id.read(104, &mut unique); // NGUID
    if unique == [0u8; 16] {
        id.read(120, &mut unique[..8]); // EUI-64
    }
    // Formats 16..63 (NVMe 2.0) are selected with two more bits of FLBAS.
    let mut format = (flbas & 0xf) as usize;
    if format_count > 16 {
        format |= ((flbas >> 5) & 3) as usize * 16;
    }
    if format >= format_count.min(64) {
        println!("nvme{}n{}: skipped (invalid LBA format index {})", index, nsid, format);
        return None;
    }
    // LBA format descriptors: 4 bytes each from offset 128; 64 of them end
    // at 384, well inside the page.
    let descriptor = id.read32(128 + format * 4);
    let metadata = descriptor & 0xffff;
    let shift = (descriptor >> 16) & 0xff;
    let skip = |ctrl: &mut Controller, why: &'static str| {
        println!("nvme{}n{}: skipped ({})", index, nsid, why);
        ctrl.namespaces.push(NsInfo { nsid, blocks, shift, note: why });
        None
    };
    if metadata != 0 || protection != 0 {
        return skip(&mut ctrl, "formatted with metadata or protection information");
    }
    if shift != 9 && shift != 12 {
        // `shift` is device data: do not compute `1 << shift` with it.
        return skip(&mut ctrl, "unsupported block size");
    }
    // Everything downstream computes byte offsets in u64.
    let Some(bytes) = blocks.checked_mul(1 << shift) else {
        return skip(&mut ctrl, "implausible size");
    };
    if unique != [0u8; 16] {
        if seen.contains(&unique) {
            return skip(&mut ctrl, "same namespace as one on another controller (multipath)");
        }
        seen.push(unique);
    }
    println!(
        "nvme{}n{}: {} blocks of {} bytes ({} MiB){}",
        index,
        nsid,
        blocks,
        1u32 << shift,
        bytes >> 20,
        if write_protected { ", write-protected" } else { "" }
    );
    ctrl.namespaces.push(NsInfo { nsid, blocks, shift, note: if write_protected { "write-protected" } else { "" } });
    Some(Namespace {
        ctrl: shared.clone(),
        name: format!("nvme{}n{}", index, nsid),
        nsid,
        shift,
        bytes,
        read_only: write_protected,
    })
}

/// Boot arguments: `nvme=off`, `nvme.verbose=1`, `nvme.msi=1`, `nvme.bounce=<KiB>`, `nvme.hmb=<MiB>`.
fn parse_args(cmdline: &str) -> bool {
    let mut enabled = true;
    for word in cmdline.split_ascii_whitespace() {
        let on = |v: &str| v != "0" && v != "off";
        match word.split_once('=') {
            Some(("nvme", "off")) | Some(("nvme", "0")) => enabled = false,
            Some(("nvme.verbose", v)) => VERBOSE.store(on(v), Ordering::Relaxed),
            Some(("nvme.msi", v)) => MSI_WANTED.store(on(v), Ordering::Relaxed),
            Some(("nvme.bounce", v)) => BOUNCE_KIB.store(v.parse().unwrap_or(0), Ordering::Relaxed),
            Some(("nvme.hmb", v)) => HMB_CAP_MIB.store(v.parse().unwrap_or(HMB_DEFAULT_CAP_MIB), Ordering::Relaxed),
            _ => match word {
                "nvme.verbose" => VERBOSE.store(true, Ordering::Relaxed),
                "nvme.msi" => MSI_WANTED.store(true, Ordering::Relaxed),
                _ => {}
            },
        }
    }
    enabled
}

/// Find and start every NVMe controller and register its namespaces.
pub fn init() {
    if !parse_args(&crate::arch::pvh::boot_cmdline()) {
        println!("nvme: disabled on the command line");
        return;
    }
    let mut index = 0;
    let mut seen: Vec<[u8; 16]> = Vec::new();
    for dev in pci::devices() {
        if (dev.class, dev.subclass, dev.prog_if) != (0x01, 0x08, 0x02) {
            continue;
        }
        if index == MAX_CONTROLLERS {
            println!("nvme: more than {} controllers, the rest is ignored", MAX_CONTROLLERS);
            break;
        }
        // Numbered by position on the bus, whether or not they start, so a
        // disk keeps its name when a neighbour fails.
        let this = index;
        index += 1;
        let ctrl = match start(this, dev) {
            Ok(ctrl) => ctrl,
            Err(e) => {
                println!("nvme{}: cannot start the controller (errno {})", this, e.0);
                continue;
            }
        };
        let shared = Arc::new(Spinlock::new(ctrl));
        let ids = namespace_ids(&mut shared.lock());
        let mut usable = 0;
        for nsid in ids {
            if let Some(ns) = probe_namespace(&shared, nsid, &mut seen) {
                block::register(Arc::new(ns));
                usable += 1;
            }
        }
        if usable == 0 {
            println!("nvme{}: no usable namespace", this);
        }
        // Kept even without namespaces: `shutdown` powers it down properly.
        CONTROLLERS.lock().push(shared);
    }
}

/// Flush and stop every controller and free its memory.  The namespaces must
/// already be gone from the block layer (`block::clear`).
pub fn shutdown() {
    let controllers = core::mem::take(&mut *CONTROLLERS.lock());
    for shared in controllers {
        let mut ctrl = shared.lock();
        if Arc::strong_count(&shared) != 1 {
            println!("nvme{}: namespaces still in use at shutdown", ctrl.index);
        }
        // Explicit rather than left to `drop`, so that the hardware is
        // stopped even if a stray reference keeps the object alive; its
        // holders get `EIO` from then on.
        ctrl.shutdown();
    }
}

/// Text of `/proc/nvme`: one block per controller.
pub fn proc_text() -> String {
    use core::fmt::Write;
    let mut s = String::new();
    for shared in CONTROLLERS.lock().iter() {
        let c = shared.lock();
        let _ = writeln!(
            s,
            "nvme{}: model \"{}\" serial ****{} firmware \"{}\" version {}.{}.{} state {}",
            c.index,
            c.info.model,
            c.info.serial_tail,
            c.info.firmware,
            c.version >> 16,
            (c.version >> 8) & 0xff,
            c.version & 0xff,
            if c.gone {
                "removed"
            } else if c.dead {
                "dead"
            } else {
                "running"
            }
        );
        let _ = writeln!(
            s,
            "  mdts {} max_transfer {} KiB vwc {} oncs {:#x} io_queues 1 depth {} polled interrupts {}",
            c.info.mdts,
            c.max_transfer / 1024,
            c.info.vwc as u8,
            c.info.oncs,
            c.io.as_ref().map_or(0, |q| q.depth),
            IRQS[c.index.min(MAX_CONTROLLERS - 1)].load(Ordering::Relaxed)
        );
        if let Some(h) = &c.hmb {
            let _ = writeln!(s, "  host_memory_buffer {} KiB in {} chunks", h.pages * 4, h.entries);
        }
        let st = &c.stats;
        let _ = writeln!(
            s,
            "  requests {} errors {} retries {} timeouts {} resets {} flushes {} discards {}",
            st.requests, st.errors, st.retries, st.timeouts, st.resets, st.flushes, st.discards
        );
        for ns in &c.namespaces {
            let _ = writeln!(s, "  nsid {} blocks {} block_size {} {}", ns.nsid, ns.blocks, 1u32 << ns.shift, ns.note);
        }
    }
    if s.is_empty() {
        s.push_str("no NVMe controllers\n");
    }
    s
}


/// `nvme.selftest=1`: run the driver against the software controller model.
pub fn model_self_test() {
    model::run();
}

// ---------------------------------------------------------------------------
// Write self-test (kernel command line: `nvme.selftest=<disk name>`).
// ---------------------------------------------------------------------------

/// Byte `offset` of the test pattern `seed`.  `tools/nvme-selftest-check.py`
/// computes the same function on the host.
fn pattern(offset: u64, seed: u64) -> u8 {
    ((offset ^ (seed << 40)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
}

/// Write `len` pattern bytes at `offset` and check, by reading back a span
/// that extends one block beyond both ends, that exactly those bytes changed.
fn self_test_region(disk: &dyn BlockDevice, offset: u64, len: usize, seed: u64) -> Result<(), &'static str> {
    const MARGIN: u64 = 4096;
    let capacity = disk.capacity_sectors() * SECTOR_SIZE as u64;
    let span_start = (offset & !(MARGIN - 1)).saturating_sub(MARGIN);
    let span_end = (offset + len as u64).next_multiple_of(MARGIN).saturating_add(MARGIN).min(capacity);
    let span = (span_end - span_start) as usize;
    let at = (offset - span_start) as usize;

    let mut expect = alloc::vec![0u8; span];
    disk.read(span_start, &mut expect).map_err(|_| "reading the old contents failed")?;
    let mut data = alloc::vec![0u8; len];
    for (i, b) in data.iter_mut().enumerate() {
        *b = pattern(offset + i as u64, seed);
    }
    expect[at..at + len].copy_from_slice(&data);
    disk.write(offset, &data).map_err(|_| "write failed")?;
    println!("nvme: self-test write offset={} len={} seed={}", offset, len, seed);

    // Read back in two pieces split at an odd place, so the read path is
    // exercised with different alignment than the write.
    let mut actual = alloc::vec![0u8; span];
    let split = (span / 3) | 1;
    let (a, b) = actual.split_at_mut(split.min(span));
    disk.read(span_start, a).map_err(|_| "read-back failed")?;
    disk.read(span_start + a.len() as u64, b).map_err(|_| "read-back failed")?;
    if actual != expect {
        return Err("read-back differs from what was written");
    }
    // And the written bytes alone, at their own (unaligned) offset.
    disk.read(offset, &mut data).map_err(|_| "read-back failed")?;
    if data[..] != expect[at..at + len] {
        return Err("unaligned read-back differs");
    }
    Ok(())
}

/// Destructive write test on the disk called `name`: writes patterns at
/// assorted offsets and lengths, reads them back and compares.  Refuses to
/// touch a disk that carries an ext2 file system.
///
/// The disk is only used through the `BlockDevice` trait, so this is also a
/// test of whatever other driver registers a writable disk.
pub fn self_test(name: &str) {
    let Some(disk) = block::devices().into_iter().find(|d| d.name() == name) else {
        println!("nvme: self-test FAILED: no disk called {}", name);
        return;
    };
    let capacity = disk.capacity_sectors() * SECTOR_SIZE as u64;
    const MIB: u64 = 1 << 20;
    if capacity < 4 * MIB {
        println!("nvme: self-test FAILED: {} is smaller than 4 MiB", name);
        return;
    }
    let mut magic = [0u8; 2];
    if disk.read(1080, &mut magic).is_err() || magic == [0x53, 0xef] {
        println!("nvme: self-test FAILED: {} is unreadable or holds an ext2 file system, not touching it", name);
        return;
    }
    let before = disk.requests();
    // (offset, length): aligned, tiny, across block and page boundaries,
    // several pages with ragged ends, larger than any single transfer (so
    // split into several commands, with and without ragged ends), the same
    // place twice, and the very end of the disk.
    let regions: [(u64, usize); 12] = [
        (0, 4096),
        (4096 + 1, 1),
        (3 * 512 - 7, 14),
        (3 * 4096 - 100, 300),
        (65536 + 5, 3 * 4096 + 123),
        (131072, 8192),
        (131072 + 512, 512),
        (MIB + 511, 300 * 1024 + 77),
        (2 * MIB, 256 * 1024),
        (3 * MIB - 1, 2),
        (2 * MIB + 4096 - 3, 131072 + 6),
        (capacity - 1000, 1000),
    ];
    let mut failures = 0;
    for (i, &(offset, len)) in regions.iter().enumerate() {
        if let Err(why) = self_test_region(&*disk, offset, len, i as u64 + 1) {
            println!("nvme: self-test FAILED at offset {} length {}: {}", offset, len, why);
            failures += 1;
        }
    }
    // Flush, Write Zeroes and Dataset Management on an area the pattern regions did not touch; the old content
    // is written back afterwards so that the host-side check of the image still holds.
    if capacity >= 12 * MIB {
        let base = 8 * MIB;
        let mut old = alloc::vec![0u8; 70_000];
        let mut mid = alloc::vec![0u8; 70_000];
        let mut ok = disk.read(base, &mut old).is_ok();
        let pat: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8 | 1).collect();
        ok &= disk.write(base, &pat).is_ok() && disk.flush().is_ok();
        ok &= disk.write_zeroes(base + 100, 40_000).is_ok() && disk.read(base, &mut mid).is_ok();
        ok &= mid[..100] == pat[..100] && mid[100..40_100].iter().all(|&b| b == 0) && mid[40_100..] == pat[40_100..];
        let discard = disk.discard(base + 512, 20_000);
        ok &= disk.read(base, &mut mid).is_ok();
        // Deallocated blocks may read back as anything; the bytes around them must not change.
        ok &= mid[..100] == pat[..100] && mid[40_100..] == pat[40_100..];
        ok &= disk.write(base, &old).is_ok() && disk.flush().is_ok();
        if ok {
            println!(
                "nvme: self-test flush, write zeroes, discard OK (discard {})",
                if discard.is_ok() { "done" } else { "unsupported" }
            );
        } else {
            println!("nvme: self-test FAILED: flush/write zeroes/discard");
            failures += 1;
        }
    }
    // Ranges that are not inside the disk must be refused, not truncated.
    let mut byte = [0u8; 2];
    let refused = [
        disk.read(capacity - 1, &mut byte).is_err(),
        disk.read(capacity, &mut byte[..1]).is_err(),
        disk.read(u64::MAX, &mut byte).is_err(),
        disk.write(capacity - 1, &byte).is_err(),
        disk.write(u64::MAX - 1, &byte).is_err(),
        // An empty range at the very end is inside the disk.
        disk.read(capacity, &mut []).is_ok(),
        disk.write(capacity, &[]).is_ok(),
    ];
    if refused.contains(&false) {
        println!("nvme: self-test FAILED: out-of-range checks {:?}", refused);
        failures += 1;
    }
    if failures == 0 {
        println!(
            "nvme: self-test PASSED on {} ({} regions, {} requests)",
            name,
            regions.len(),
            disk.requests() - before
        );
    }
}

// ---- system sleep (src/pm): appended; depends on `CONTROLLERS`, `Controller` and `Queue` above ----

/// Flush every namespace written to, so the media is consistent before the machine sleeps.
pub fn pm_suspend_all() -> Result<(), Errno> {
    let ctrls: Vec<Arc<Spinlock<Controller>>> = CONTROLLERS.lock().clone();
    for c in ctrls {
        let mut c = c.lock();
        if c.dead {
            continue;
        }
        for nsid in c.dirty.clone() {
            let mut cmd = Command::new(NVM_FLUSH);
            cmd.nsid = nsid;
            if c.command(true, &cmd).is_err() {
                return Err(EIO);
            }
        }
        c.dirty.clear();
    }
    Ok(())
}

/// After S3 the controller is back at reset values: set up the admin queue in its old memory, enable, and create
/// the I/O queue pair again.  A controller that does not come back is taken out of service.
pub fn pm_resume_all() {
    let ctrls: Vec<Arc<Spinlock<Controller>>> = CONTROLLERS.lock().clone();
    for c in ctrls {
        let mut c = c.lock();
        if c.dead {
            continue;
        }
        let ok = pm_restart(&mut c);
        if !ok {
            println!("nvme{}: did not come back after the sleep, disabling it", c.index);
            c.kill();
        }
    }
}

fn pm_restart(c: &mut Controller) -> bool {
    // After S3 the controller is at its reset values.  `bring_up` does the whole sequence again in the memory the
    // controller already owns (admin and I/O queues, bounce buffer, host memory buffer): reset, enable, identify,
    // HMB (re-enabled: a DRAM-less drive needs it), number of queues, I/O queue pair.
    match c.bring_up() {
        Ok(()) => true,
        Err(e) => {
            println!("nvme{}: re-initialisation after the sleep failed (errno {})", c.index, e.0);
            false
        }
    }
}
