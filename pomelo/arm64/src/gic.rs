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
const PRIORITY: u8 = 0xa0;

#[derive(Clone, Copy)]
enum State {
    None,
    V2 { dist: u64, cpu: u64 },
    V3 { dist: u64, redist: [(u64, u64); crate::platform::MAX_REDIST], nredist: usize },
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
        State::V2 { .. } => 2,
        State::V3 { .. } => 3,
    }
}

/// Number of interrupt IDs the distributor implements.
pub fn lines() -> u32 {
    match state() {
        State::None => 0,
        State::V2 { dist, .. } | State::V3 { dist, .. } => ((rd(dist + GICD_TYPER) & 0x1f) + 1) * 32,
    }
}

/// Map the controller and enable the distributor.  Boot CPU, once.
pub fn init(gic: &Gic, timer_irq: u32) -> Result<(), &'static str> {
    let map = |r: &crate::platform::Region| crate::mm::paging::ioremap(r.start, r.len).map_err(|_| "cannot map the GIC");
    TIMER_IRQ.store(timer_irq as u64, Ordering::Relaxed);
    let st = match gic {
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
            if (crate::sysreg_read!("id_aa64pfr0_el1") >> 24) & 0xf == 0 {
                return Err("the device tree has a GICv3 but the CPU has no GIC system registers");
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
        State::V2 { dist, cpu } => {
            // Interrupts 0..31 are banked per CPU in the distributor.
            for irq in [timer, TEST_SGI] {
                unsafe { core::ptr::write_volatile((dist + GICD_IPRIORITYR + irq as u64) as *mut u8, PRIORITY) };
                wr(dist + GICD_ISENABLER, 1 << irq);
            }
            wr(cpu + GICC_PMR, 0xff);
            wr(cpu + GICC_CTLR, 1);
        }
        State::V3 { redist, nredist, .. } => {
            // Find the redistributor whose affinity is ours.  Frames are 128 KiB (256 KiB with VLPIS).
            let aff = crate::cpu::mpidr();
            let want = ((aff >> 32 & 0xff) << 24 | (aff & 0xff_ffff)) as u32;
            let mut found = 0u64;
            'regions: for &(base, len) in &redist[..nredist] {
                let mut off = 0u64;
                while off + 2 * GICR_FRAME <= len {
                    let typer_lo = rd(base + off + GICR_TYPER);
                    let typer_hi = rd(base + off + GICR_TYPER + 4);
                    if typer_hi == want {
                        found = base + off;
                        break 'regions;
                    }
                    if typer_lo & (1 << 4) != 0 {
                        break; // Last
                    }
                    off += if typer_lo & (1 << 1) != 0 { 4 * GICR_FRAME } else { 2 * GICR_FRAME };
                }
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
            for irq in [timer, TEST_SGI] {
                unsafe { core::ptr::write_volatile((found + GICR_IPRIORITYR + irq as u64) as *mut u8, PRIORITY) };
                wr(found + GICR_ISENABLER0, 1 << irq);
            }
            // System register interface: ICC_SRE_EL1.SRE, priority mask, group 1 enable.
            let sre = crate::sysreg_read!("S3_0_C12_C12_5");
            crate::sysreg_write!("S3_0_C12_C12_5", sre | 1);
            if crate::sysreg_read!("S3_0_C12_C12_5") & 1 == 0 {
                return Err("ICC_SRE_EL1.SRE cannot be set");
            }
            crate::sysreg_write!("S3_0_C4_C6_0", 0xff); // ICC_PMR_EL1
            crate::sysreg_write!("S3_0_C12_C12_3", 0); // ICC_BPR1_EL1
            crate::sysreg_write!("S3_0_C12_C12_4", 0); // ICC_CTLR_EL1: EOI also deactivates
            crate::sysreg_write!("S3_0_C12_C12_7", 1); // ICC_IGRPEN1_EL1
        }
    }
    Ok(())
}

/// Send `TEST_SGI` to the calling CPU.
pub fn send_self_sgi() {
    match state() {
        State::None => {}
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
    loop {
        let (raw, id) = match st {
            State::None => return,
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
        } else if id == TEST_SGI {
            SGI_COUNT[crate::cpu::cpu_id()].fetch_add(1, Ordering::Relaxed);
        } else {
            UNEXPECTED_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        match st {
            State::V2 { cpu, .. } => wr(cpu + GICC_EOIR, raw),
            State::V3 { .. } => crate::sysreg_write!("S3_0_C12_C12_1", raw as u64), // ICC_EOIR1_EL1
            State::None => {}
        }
    }
}
