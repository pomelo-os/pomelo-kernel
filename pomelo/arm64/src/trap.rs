// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! EL1 exception handling: interrupts go to the GIC driver, synchronous exceptions are either expected by a
//! fault probe (self-test) or fatal, with a register dump.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// What boot.S `trap_common` pushes (288 bytes).
#[repr(C)]
pub struct TrapFrame {
    pub regs: [u64; 31],
    pub elr: u64,
    pub spsr: u64,
    pub esr: u64,
    pub far: u64,
    _pad: u64,
}

const KINDS: [&str; 16] = [
    "sync (EL1t)", "irq (EL1t)", "fiq (EL1t)", "serror (EL1t)",
    "sync (EL1h)", "irq (EL1h)", "fiq (EL1h)", "serror (EL1h)",
    "sync (EL0, 64-bit)", "irq (EL0, 64-bit)", "fiq (EL0, 64-bit)", "serror (EL0, 64-bit)",
    "sync (EL0, 32-bit)", "irq (EL0, 32-bit)", "fiq (EL0, 32-bit)", "serror (EL0, 32-bit)",
];

/// ESR_EL1.EC, the classes that can occur without user mode.
pub fn class_name(ec: u64) -> &'static str {
    match ec {
        0x00 => "unknown reason",
        0x01 => "trapped WFI/WFE",
        0x07 => "FP/SIMD access trapped",
        0x0e => "illegal execution state",
        0x15 => "SVC",
        0x18 => "trapped system register access",
        0x20 => "instruction abort from EL0",
        0x21 => "instruction abort",
        0x22 => "PC alignment fault",
        0x24 => "data abort from EL0",
        0x25 => "data abort",
        0x26 => "SP alignment fault",
        0x2f => "SError",
        0x3c => "BRK instruction",
        _ => "other",
    }
}

/// Fault status code of an abort (ESR bits 5:0).
pub fn fault_name(fsc: u64) -> &'static str {
    match fsc & 0x3c {
        0x00 => "address size fault",
        0x04 => "translation fault",
        0x08 => "access flag fault",
        0x0c => "permission fault",
        _ => match fsc {
            0x10 => "synchronous external abort",
            0x21 => "alignment fault",
            0x30 => "TLB conflict abort",
            _ => "other fault",
        },
    }
}

/// One fault that a probe (boot.S `probe_*`) announced: where to continue, and what was seen.
/// Only the boot CPU's self-test uses it, with interrupts on but never from interrupt context.
static RECOVER: AtomicU64 = AtomicU64::new(0);
static SHOW: AtomicBool = AtomicBool::new(false);
pub static LAST_ESR: AtomicU64 = AtomicU64::new(0);
pub static LAST_FAR: AtomicU64 = AtomicU64::new(0);
pub static LAST_ELR: AtomicU64 = AtomicU64::new(0);

/// The next synchronous exception is expected: record it and continue at `recover` (`show`: print the dump).
pub fn expect_fault(recover: u64, show: bool) {
    LAST_ESR.store(0, Ordering::Relaxed);
    SHOW.store(show, Ordering::Relaxed);
    RECOVER.store(recover, Ordering::Release);
}

/// Withdraw `expect_fault` (the access did not fault).
pub fn expect_none() {
    RECOVER.store(0, Ordering::Release);
}

fn dump(f: &TrapFrame, kind: usize, sp: u64) {
    let ec = (f.esr >> 26) & 0x3f;
    crate::println!("exception: {} on cpu {}: {} (EC {:#04x})", KINDS[kind & 15], crate::cpu::cpu_id(), class_name(ec), ec);
    crate::println!("  ESR {:#010x}  FAR {:#018x}  ELR {:#018x}  SPSR {:#010x}", f.esr, f.far, f.elr, f.spsr);
    if matches!(ec, 0x20 | 0x21 | 0x24 | 0x25) {
        let what = if ec <= 0x21 { "execute" } else if f.esr & (1 << 6) != 0 { "write" } else { "read" };
        crate::println!("  {} at {:#018x}: {}, level {}", what, f.far, fault_name(f.esr & 0x3f), f.esr & 3);
    }
    for (i, r) in f.regs.chunks(4).enumerate() {
        match r {
            [a, b, c, d] => crate::println!(
                "  x{:<2} {:016x}  x{:<2} {:016x}  x{:<2} {:016x}  x{:<2} {:016x}",
                i * 4, a, i * 4 + 1, b, i * 4 + 2, c, i * 4 + 3, d
            ),
            [a, b, c] => crate::println!(
                "  x{:<2} {:016x}  x{:<2} {:016x}  x{:<2} {:016x}  sp  {:016x}",
                i * 4, a, i * 4 + 1, b, i * 4 + 2, c, sp
            ),
            _ => {}
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn arm64_trap(frame: &mut TrapFrame, kind: usize) {
    if kind == 5 {
        crate::gic::handle_irq();
        return;
    }
    let sp = frame as *const TrapFrame as u64 + core::mem::size_of::<TrapFrame>() as u64;
    if kind == 4 {
        let recover = RECOVER.swap(0, Ordering::AcqRel);
        if recover != 0 {
            LAST_ESR.store(frame.esr, Ordering::Relaxed);
            LAST_FAR.store(frame.far, Ordering::Relaxed);
            LAST_ELR.store(frame.elr, Ordering::Relaxed);
            if SHOW.load(Ordering::Relaxed) {
                dump(frame, kind, sp);
                crate::println!("  (expected by the self-test: continuing at {:#x})", recover);
            }
            frame.elr = recover;
            return;
        }
    }
    // Fatal.  The console lock may be held by the code that faulted.
    unsafe { crate::console::force_unlock() };
    dump(frame, kind, sp);
    panic!("unhandled exception");
}
