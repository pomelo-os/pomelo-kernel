// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ARM Generic Interrupt Controller, architecture versions 2 and 3 (written from ARM IHI 0048B and IHI 0069).
//!
//! Phase 1 uses per-CPU interrupts only: the timer PPI and one SGI (software generated interrupt) for the
//! self-test.  Shared peripheral interrupts are left disabled.  v2: memory-mapped CPU interface.  v3: system
//! register CPU interface (ICC_*), one redistributor frame per CPU, affinity routing on.

use crate::platform::{Gic, MAX_CPUS};
use crate::sync::RacyCell;
use core::sync::atomic::{AtomicU64, Ordering};

// Distributor.
const GICD_CTLR: u64 = 0x000;
const GICD_TYPER: u64 = 0x004;
const GICD_ISENABLER: u64 = 0x100;
const GICD_IPRIORITYR: u64 = 0x400;
const GICD_SGIR: u64 = 0xf00;
const GICD_IGROUPR: u64 = 0x080;
const GICD_ICFGR: u64 = 0xc00;
const GICD_ITARGETSR: u64 = 0x800;
const GICD_IROUTER: u64 = 0x6000;
// v2 CPU interface.
const GICC_CTLR: u64 = 0x00;
const GICC_PMR: u64 = 0x04;
const GICC_IAR: u64 = 0x0c;
const GICC_EOIR: u64 = 0x10;
// v3 redistributor: RD frame, then the SGI frame 64 KiB later.
const GICR_TYPER: u64 = 0x008;
const GICR_WAKER: u64 = 0x014;
const GICR_FRAME: u64 = 0x1_0000;
const GICR_IGROUPR0: u64 = GICR_FRAME + 0x080;
const GICR_ISENABLER0: u64 = GICR_FRAME + 0x100;
const GICR_IPRIORITYR: u64 = GICR_FRAME + 0x400;

const SPURIOUS: u32 = 1020;
/// The SGI the self-test sends to its own CPU.
pub const TEST_SGI: u32 = 7;
/// SGI 1: "look at the run queue" (reschedule / wake an idle CPU).
pub const IPI_RESCHED: u32 = 1;
pub static IPI_COUNT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
const PRIORITY: u8 = 0xa0;

#[derive(Clone, Copy)]
enum State {
    None,
    /// BCM2836 local interrupt controller (Raspberry Pi 3): the "timer irq" is the line number 0..3 of CNTV*IRQ.
    Local { base: u64 },
    V2 { dist: u64, cpu: u64 },
    V3 { dist: u64, redist: [(u64, u64); crate::platform::MAX_REDIST], nredist: usize },
}

/// How `init` decides that a GICv3 device tree node can be used (boot argument `arm64.gic_probe=`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Default: the device tree says GICv3, so use the system registers; ID_AA64PFR0_EL1.GIC is only reported
    /// (hypervisors such as QEMU/HVF mask the field although ICC_* accesses work).  ICC_SRE_EL1.SRE must read back 1.
    Auto,
    /// The old behaviour: also require ID_AA64PFR0_EL1.GIC != 0.
    Id,
    /// As Auto, but go on even if ICC_SRE_EL1.SRE does not read back 1 (to see what happens next).
    Force,
}

impl Probe {
    pub fn from_args(p: &crate::platform::Platform) -> Probe {
        // Test hook: pretend the hypervisor masked ID_AA64PFR0_EL1.GIC (as QEMU/HVF does).
        MASK_PFR0.store(p.has_arg("arm64.gic_mask_pfr0") as u64, Ordering::Relaxed);
        if p.has_arg("arm64.gic_probe=id") {
            Probe::Id
        } else if p.has_arg("arm64.gic_probe=force") {
            Probe::Force
        } else {
            Probe::Auto
        }
    }
}

static MASK_PFR0: AtomicU64 = AtomicU64::new(0);
static PROBE_FORCE: AtomicU64 = AtomicU64::new(0);
/// Diagnostics for the next failure report: ID_AA64PFR0_EL1, ICC_SRE_EL1 before / after the write on the boot CPU.
static DIAG_PFR0: AtomicU64 = AtomicU64::new(0);
static DIAG_SRE_BEFORE: AtomicU64 = AtomicU64::new(u64::MAX);
static DIAG_SRE_AFTER: AtomicU64 = AtomicU64::new(u64::MAX);
static DIAG_REDIST_FALLBACK: AtomicU64 = AtomicU64::new(0);

/// One line with what the CPU reported (u64::MAX = not read).
pub fn diag() {
    let h = |v: u64| if v == u64::MAX { alloc::string::String::from("-") } else { alloc::format!("{:#x}", v) };
    let pfr0 = DIAG_PFR0.load(Ordering::Relaxed);
    crate::println!(
        "gic: ID_AA64PFR0_EL1 {:#x} (GIC field {}), ICC_SRE_EL1 before {} after {}, redistributor by index fallback: {}",
        pfr0, (pfr0 >> 24) & 0xf, h(DIAG_SRE_BEFORE.load(Ordering::Relaxed)), h(DIAG_SRE_AFTER.load(Ordering::Relaxed)),
        DIAG_REDIST_FALLBACK.load(Ordering::Relaxed) != 0
    );
}

/// Written by `init` on the boot CPU before interrupts or other CPUs exist.
static STATE: RacyCell<State> = RacyCell::new(State::None);
/// v3: this CPU's redistributor frame (virtual), found by `init_cpu`.
static REDIST: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static TIMER_IRQ: AtomicU64 = AtomicU64::new(u64::MAX);
pub static SGI_COUNT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
pub static UNEXPECTED_COUNT: AtomicU64 = AtomicU64::new(0);

fn rd(addr: u64) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn wr(addr: u64, v: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, v) }
}

fn state() -> State {
    unsafe { *STATE.get() }
}

pub fn version() -> u32 {
    match state() {
        State::None => 0,
        State::Local { .. } => 1, // not a GIC: reported as "version 1"
        State::V2 { .. } => 2,
        State::V3 { .. } => 3,
    }
}

/// Number of interrupt IDs the distributor implements.
pub fn lines() -> u32 {
    match state() {
        State::None | State::Local { .. } => 0,
        State::V2 { dist, .. } | State::V3 { dist, .. } => ((rd(dist + GICD_TYPER) & 0x1f) + 1) * 32,
    }
}

/// Map the controller and enable the distributor.  Boot CPU, once.
pub fn init(gic: &Gic, timer_irq: u32, probe: Probe) -> Result<(), &'static str> {
    let map = |r: &crate::platform::Region| crate::mm::paging::ioremap(r.start, r.len).map_err(|_| "cannot map the GIC");
    TIMER_IRQ.store(timer_irq as u64, Ordering::Relaxed);
    let st = match gic {
        Gic::Local { base } => {
            if base.len < 0x100 {
                return Err("local interrupt controller region is too small");
            }
            State::Local { base: map(base)? }
        }
        Gic::V2 { dist, cpu } => {
            if dist.len < 0x1000 || cpu.len < 0x1000 {
                return Err("GICv2 register regions are too small");
            }
            let st = State::V2 { dist: map(dist)?, cpu: map(cpu)? };
            if let State::V2 { dist, .. } = st {
                wr(dist + GICD_CTLR, 1);
            }
            st
        }
        Gic::V3 { dist, redist, nredist } => {
            if dist.len < 0x1_0000 {
                return Err("GICv3 distributor region is too small");
            }
            let mut pfr0 = crate::sysreg_read!("id_aa64pfr0_el1");
            if MASK_PFR0.load(Ordering::Relaxed) != 0 {
                pfr0 &= !(0xf << 24);
            }
            DIAG_PFR0.store(pfr0, Ordering::Relaxed);
            PROBE_FORCE.store((probe == Probe::Force) as u64, Ordering::Relaxed);
            if (pfr0 >> 24) & 0xf == 0 && probe == Probe::Id {
                return Err("the device tree has a GICv3 but the CPU has no GIC system registers (ID_AA64PFR0_EL1.GIC = 0; arm64.gic_probe=id)");
            }
            let d = map(dist)?;
            let mut rs = [(0u64, 0u64); crate::platform::MAX_REDIST];
            for i in 0..*nredist {
                rs[i] = (map(&redist[i])?, redist[i].len);
            }
            // Affinity routing (ARE; bit 4, and bit 5 where two security states exist), group 1 enabled.
            wr(d + GICD_CTLR, (1 << 4) | (1 << 5));
            wr(d + GICD_CTLR, (1 << 4) | (1 << 5) | (1 << 1));
            State::V3 { dist: d, redist: rs, nredist: *nredist }
        }
    };
    unsafe { *STATE.get() = st };
    Ok(())
}

/// Per-CPU part: CPU interface on, the timer PPI and the test SGI enabled.  Each CPU, with IRQs masked.
pub fn init_cpu() -> Result<(), &'static str> {
    let timer = TIMER_IRQ.load(Ordering::Relaxed) as u32;
    match state() {
        State::None => return Err("no GIC"),
        State::Local { base } => {
            let core = local_core();
            // Core timer interrupt control (0x40 + 4 * core): enable CNTV*IRQ; mailbox 0 interrupt (0x50 + 4 * core).
            wr(base + 0x40 + 4 * core, 1 << timer);
            wr(base + 0x50 + 4 * core, 1);
        }
        State::V2 { dist, cpu } => {
            // Interrupts 0..31 are banked per CPU in the distributor.
            for irq in (0..16).chain([timer]) {
                unsafe { core::ptr::write_volatile((dist + GICD_IPRIORITYR + irq as u64) as *mut u8, PRIORITY) };
                wr(dist + GICD_ISENABLER, 1 << irq);
            }
            wr(cpu + GICC_PMR, 0xff);
            wr(cpu + GICC_CTLR, 1);
        }
        State::V3 { redist, nredist, .. } => {
            // System register interface first (a hypervisor entered at EL1 may ignore the write when
            // ICC_SRE_EL2.Enable is clear): ICC_SRE_EL1.SRE.
            let boot_cpu = crate::cpu::cpu_id() == 0;
            let sre = crate::sysreg_read!("S3_0_C12_C12_5");
            if boot_cpu {
                DIAG_SRE_BEFORE.store(sre, Ordering::Relaxed);
            }
            if sre & 1 == 0 {
                crate::sysreg_write!("S3_0_C12_C12_5", sre | 1);
            }
            let after = crate::sysreg_read!("S3_0_C12_C12_5");
            if boot_cpu {
                DIAG_SRE_AFTER.store(after, Ordering::Relaxed);
            }
            if after & 1 == 0 && PROBE_FORCE.load(Ordering::Relaxed) == 0 {
                return Err("ICC_SRE_EL1.SRE cannot be set (ICC_SRE_EL2.Enable clear under a hypervisor? try arm64.gic_probe=force)");
            }
            // Find the redistributor whose affinity is ours.  Frames are 128 KiB (256 KiB with VLPIS).
            let aff = crate::cpu::mpidr();
            let want = ((aff >> 32 & 0xff) << 24 | (aff & 0xff_ffff)) as u32;
            let mut found = 0u64;
            let (mut idx, mut by_index) = (0usize, 0u64);
            'regions: for &(base, len) in &redist[..nredist] {
                let mut off = 0u64;
                while off + 2 * GICR_FRAME <= len {
                    let typer_lo = rd(base + off + GICR_TYPER);
                    let typer_hi = rd(base + off + GICR_TYPER + 4);
                    if typer_hi == want {
                        found = base + off;
                        break 'regions;
                    }
                    if idx == crate::cpu::cpu_id() {
                        by_index = base + off;
                    }
                    idx += 1;
                    if typer_lo & (1 << 4) != 0 {
                        break; // Last
                    }
                    off += if typer_lo & (1 << 1) != 0 { 4 * GICR_FRAME } else { 2 * GICR_FRAME };
                }
            }
            if found == 0 && by_index != 0 {
                // Affinity values in GICR_TYPER do not match MPIDR: frames are in CPU order, take ours by index.
                DIAG_REDIST_FALLBACK.store(1, Ordering::Relaxed);
                found = by_index;
            }
            if found == 0 {
                return Err("no GICv3 redistributor for this CPU");
            }
            REDIST[crate::cpu::cpu_id()].store(found, Ordering::Relaxed);
            // Wake the redistributor: clear ProcessorSleep, wait for ChildrenAsleep to clear (bounded).
            wr(found + GICR_WAKER, rd(found + GICR_WAKER) & !(1 << 1));
            let mut spins = 0u32;
            while rd(found + GICR_WAKER) & (1 << 2) != 0 {
                spins += 1;
                if spins > 10_000_000 {
                    return Err("GICv3 redistributor does not wake up");
                }
            }
            wr(found + GICR_IGROUPR0, 0xffff_ffff); // all SGIs and PPIs: group 1 (delivered as IRQ)
            for irq in (0..16).chain([timer]) {
                unsafe { core::ptr::write_volatile((found + GICR_IPRIORITYR + irq as u64) as *mut u8, PRIORITY) };
                wr(found + GICR_ISENABLER0, 1 << irq);
            }
            crate::sysreg_write!("S3_0_C4_C6_0", 0xff); // ICC_PMR_EL1
            crate::sysreg_write!("S3_0_C12_C12_3", 0); // ICC_BPR1_EL1
            crate::sysreg_write!("S3_0_C12_C12_4", 0); // ICC_CTLR_EL1: EOI also deactivates
            crate::sysreg_write!("S3_0_C12_C12_7", 1); // ICC_IGRPEN1_EL1
        }
    }
    Ok(())
}

/// Hardware core number of this CPU on the BCM2836 local interrupt controller (MPIDR Aff0).
fn local_core() -> u64 {
    crate::cpu::mpidr() & 3
}

/// Send `TEST_SGI` to the calling CPU.
pub fn send_self_sgi() {
    match state() {
        State::None => {}
        // Mailbox 0 write-set register of this core (0x80 + 16 * core): bit n = "SGI n".
        State::Local { base } => wr(base + 0x80 + 16 * local_core(), 1 << TEST_SGI),
        // TargetListFilter = 2: only the requesting CPU.
        State::V2 { dist, .. } => wr(dist + GICD_SGIR, (2 << 24) | TEST_SGI),
        State::V3 { .. } => {
            // ICC_SGI1R_EL1: Aff3 | Aff2 | INTID | Aff1 | target list (bit Aff0; Aff0 < 16 required).
            let aff = crate::cpu::mpidr();
            let v = (aff >> 32 & 0xff) << 48
                | (aff >> 16 & 0xff) << 32
                | (TEST_SGI as u64) << 24
                | (aff >> 8 & 0xff) << 16
                | 1 << (aff & 0xf);
            crate::sysreg_write!("S3_0_C12_C11_5", v);
        }
    }
}

/// IRQ exception: acknowledge, dispatch, end of interrupt, until nothing is pending.
pub fn handle_irq() {
    let st = state();
    let timer = TIMER_IRQ.load(Ordering::Relaxed) as u32;
    if let State::Local { base } = st {
        // Interrupt source register (0x60 + 4 * core): bit CNTV = timer, bit 4 = mailbox 0.  Mailbox 0 carries one bit
        // per SGI number; read-and-clear register at 0xc0 + 16 * core.
        let core = local_core();
        loop {
            let src = rd(base + 0x60 + 4 * core);
            if src & (1 << timer) != 0 {
                crate::timer::tick();
                crate::sched::tick_hook();
            } else if src & (1 << 4) != 0 {
                let mb = base + 0xc0 + 16 * core;
                let bits = rd(mb);
                wr(mb, bits);
                if bits & (1 << TEST_SGI) != 0 {
                    SGI_COUNT[crate::cpu::cpu_id()].fetch_add(1, Ordering::Relaxed);
                }
                if bits & (1 << IPI_RESCHED) != 0 {
                    IPI_COUNT[crate::cpu::cpu_id()].fetch_add(1, Ordering::Relaxed);
                    crate::sched::ipi_hook();
                }
                if bits & !((1 << TEST_SGI) | (1 << IPI_RESCHED)) != 0 {
                    UNEXPECTED_COUNT.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                if src & !((1 << timer) | (1 << 4)) != 0 {
                    UNEXPECTED_COUNT.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        }
    }
    loop {
        let (raw, id) = match st {
            State::None | State::Local { .. } => return,
            State::V2 { cpu, .. } => {
                let raw = rd(cpu + GICC_IAR);
                (raw, raw & 0x3ff)
            }
            State::V3 { .. } => {
                let raw = crate::sysreg_read!("S3_0_C12_C12_0") as u32; // ICC_IAR1_EL1
                (raw, raw & 0xff_ffff)
            }
        };
        if id >= SPURIOUS {
            return; // 1023: nothing (more) is pending
        }
        if id == timer {
            crate::timer::tick();
            crate::sched::tick_hook();
        } else if id == TEST_SGI {
            SGI_COUNT[crate::cpu::cpu_id()].fetch_add(1, Ordering::Relaxed);
        } else if id == crate::drivers::gps::irq_id() && id != 0 {
            crate::drivers::gps::irq();
        } else if (48..48 + 32).contains(&id) {
            // virtio-mmio slot `id - 48` (enable_spi was called for the input devices only)
            crate::drivers::input::irq(id - 48);
        } else if id == crate::drivers::ir_gpio::irq_id() {
            crate::drivers::ir_gpio::irq();
        } else if crate::i2c::is_irq(id) {
            crate::i2c::irq(id);
        } else if id == IPI_RESCHED {
            // Wake-up / reschedule request from another CPU: the exception return does the work.
            IPI_COUNT[crate::cpu::cpu_id()].fetch_add(1, Ordering::Relaxed);
            crate::sched::ipi_hook();
        } else {
            UNEXPECTED_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        match st {
            State::V2 { cpu, .. } => wr(cpu + GICC_EOIR, raw),
            State::V3 { .. } => crate::sysreg_write!("S3_0_C12_C12_1", raw as u64), // ICC_EOIR1_EL1
            State::None | State::Local { .. } => {}
        }
    }
}

/// Enable shared peripheral interrupt `id` (32..1019), edge-triggered, routed to the boot CPU (v2/v3 only; the BCM local controller has no SPIs).
/// Returns false when there is no distributor to program.
pub fn enable_spi(id: u32) -> bool {
    if !(32..1020).contains(&id) {
        return false;
    }
    let (n, bit) = ((id / 32) as u64, 1u32 << (id % 32));
    match state() {
        State::None | State::Local { .. } => false,
        State::V2 { dist, .. } => {
            unsafe {
                core::ptr::write_volatile((dist + GICD_IPRIORITYR + id as u64) as *mut u8, PRIORITY);
                core::ptr::write_volatile((dist + GICD_ITARGETSR + id as u64) as *mut u8, 1 << crate::cpu::cpu_id());
            }
            let c = rd(dist + GICD_ICFGR + (id as u64 / 16) * 4);
            wr(dist + GICD_ICFGR + (id as u64 / 16) * 4, c | (2 << ((id % 16) * 2)));
            wr(dist + GICD_ISENABLER + n * 4, bit);
            true
        }
        State::V3 { dist, .. } => {
            let g = rd(dist + GICD_IGROUPR + n * 4);
            wr(dist + GICD_IGROUPR + n * 4, g | bit);
            unsafe { core::ptr::write_volatile((dist + GICD_IPRIORITYR + id as u64) as *mut u8, PRIORITY) };
            let c = rd(dist + GICD_ICFGR + (id as u64 / 16) * 4);
            wr(dist + GICD_ICFGR + (id as u64 / 16) * 4, c | (2 << ((id % 16) * 2)));
            let aff = crate::cpu::mpidr();
            wr(dist + GICD_IROUTER + id as u64 * 8, (aff & 0xff_ffff) as u32);
            wr(dist + GICD_IROUTER + id as u64 * 8 + 4, ((aff >> 32) & 0xff) as u32);
            wr(dist + GICD_ISENABLER + n * 4, bit);
            true
        }
    }
}

/// Send the reschedule SGI to CPU `cpu` (index in the boot order).
pub fn send_ipi(cpu: usize) {
    match state() {
        State::None => {}
        State::Local { base } => {
            let core = crate::smp::MPIDR[cpu].load(Ordering::Relaxed) & 3;
            wr(base + 0x80 + 16 * core, 1 << IPI_RESCHED);
        }
        State::V2 { dist, .. } => wr(dist + GICD_SGIR, (1 << (16 + cpu)) | IPI_RESCHED),
        State::V3 { .. } => {
            let aff = crate::smp::MPIDR[cpu].load(Ordering::Relaxed);
            let v = (aff >> 32 & 0xff) << 48
                | (aff >> 16 & 0xff) << 32
                | (IPI_RESCHED as u64) << 24
                | (aff >> 8 & 0xff) << 16
                | 1 << (aff & 0xf);
            crate::sysreg_write!("S3_0_C12_C11_5", v);
        }
    }
}
