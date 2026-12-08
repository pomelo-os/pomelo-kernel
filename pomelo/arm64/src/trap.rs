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
    /// SP_EL0 (the user stack pointer; unused for EL1 exceptions).
    pub sp: u64,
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
        0x0d => "BTI violation",
        0x0e => "illegal execution state",
        0x1c => "pointer authentication failure (FPAC)",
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

unsafe extern "C" {
    /// Return to user mode through `frame`, which must be at the top of the current kernel stack.
    pub fn enter_user(frame: *mut TrapFrame) -> !;
}

/// Last stop before `eret` to EL0: run deferred work (reschedule, group exit, signals, syscall restart).
pub fn ret_to_user(frame: &mut TrapFrame) {
    use crate::sched;
    use core::sync::atomic::Ordering;
    let me = sched::cur();
    me.last_pc.store(frame.elr, Ordering::Relaxed);
    me.last_fp.store(frame.regs[29], Ordering::Relaxed);
    me.last_lr.store(frame.regs[30], Ordering::Relaxed);
    loop {
        if me.proc.exiting.load(Ordering::Acquire) {
            crate::task::do_exit(me.proc.exit_status.load(Ordering::Relaxed), false);
        }
        if sched::percpu().need_resched.load(Ordering::Relaxed) {
            sched::schedule();
            continue;
        }
        break;
    }
    if me.signal_pending() {
        crate::signal::deliver(frame);
    }
    // A system call that was interrupted but no handler took over: run it again.
    if me.in_syscall.swap(false, Ordering::AcqRel) {
        frame.elr -= 4;
        frame.regs[0] = me.syscall_x0.load(Ordering::Relaxed);
    }
    if me.has_saved_mask.swap(false, Ordering::AcqRel) {
        me.sig_blocked.store(me.saved_mask.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

pub static LOG_FAULTS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Synchronous exception from EL0.  Kept out of line: inlined into arm64_trap it would give every kind of exception the frame of the
/// largest fault path (about 28 more instructions on each system call).
#[inline(never)]
fn user_sync(frame: &mut TrapFrame) {
    use crate::signal::*;
    let ec = (frame.esr >> 26) & 0x3f;
    let me = crate::sched::cur();
    match ec {
        0x15 => crate::syscall::dispatch(frame),
        0x20 | 0x24 => {
            let fsc = frame.esr & 0x3f;
            let acc = if ec == 0x20 {
                crate::mm::uvm::Access::Exec
            } else if frame.esr & (1 << 6) != 0 {
                crate::mm::uvm::Access::Write
            } else {
                crate::mm::uvm::Access::Read
            };
            let mm = me.proc.mm();
            if LOG_FAULTS.load(core::sync::atomic::Ordering::Relaxed) {
                crate::println!("fault: pid {} ESR {:#x} FAR {:#x} ELR {:#x}", me.proc.pid, frame.esr, frame.far, frame.elr);
            }
            let fixable = matches!(fsc & 0x3c, 0x04 | 0x08 | 0x0c);
            let fr = if fixable { mm.fault(frame.far, acc) } else { Err(crate::errno::EFAULT) };
            if fr.is_ok() {
                return;
            }
            if fr == Err(crate::errno::ENOMEM) {
                // No frame left for user memory: kill the biggest process (maybe this one); retry the access if it was another.
                if crate::hardening::oom_fault(me) {
                    return;
                }
                return; // this process has SIGKILL pending: it dies on the way back to user mode
            }
            if fsc == 0x21 {
                force_sig(me, SIGBUS, SigInfo::fault(BUS_ADRALN, frame.far));
            } else if !fixable {
                force_sig(me, SIGBUS, SigInfo::fault(2, frame.far));
            } else {
                let code = if mm.find(frame.far).is_some() { SEGV_ACCERR } else { SEGV_MAPERR };
                fault_report("SIGSEGV", me, frame);
                force_sig(me, SIGSEGV, SigInfo::fault(code, frame.far));
            }
        }
        0x18 if frame.esr & 1 == 1 && emulate_idreg(frame) => {}
        0x22 | 0x26 => force_sig(me, SIGBUS, SigInfo::fault(BUS_ADRALN, frame.far)),
        0x2c | 0x28 => force_sig(me, SIGFPE, SigInfo::fault(0, frame.elr)),
        0x30..=0x35 | 0x3c => force_sig(me, SIGTRAP, SigInfo::fault(1, frame.elr)),
        _ => {
            crate::println!("SIGILL: pid {} ESR {:#x} (EC {:#x}) ELR {:#x}", me.proc.pid, frame.esr, ec, frame.elr);
            force_sig(me, SIGILL, SigInfo::fault(1, frame.elr))
        }
    }
}

/// A synchronous fault in user code: the signal cannot be blocked or ignored (a handler may still catch it).
fn force_sig(me: &crate::task::Task, sig: u32, mut info: crate::signal::SigInfo) {
    use core::sync::atomic::Ordering;
    me.sig_blocked.fetch_and(!(1u64 << (sig - 1)), Ordering::Relaxed);
    let sh = me.proc.sighand();
    {
        let mut a = sh.actions.lock();
        if a[sig as usize - 1].handler == crate::signal::SIG_IGN {
            a[sig as usize - 1] = Default::default();
        }
    }
    info.signo = sig as i32;
    me.sig_pending.fetch_or(1u64 << (sig - 1), Ordering::AcqRel);
    let mut q = me.sig_info.lock();
    q.retain(|(s, _)| *s != sig);
    q.push((sig, info));
}

#[unsafe(no_mangle)]
extern "C" fn arm64_trap(frame: &mut TrapFrame, kind: usize) {
    if kind == 5 {
        crate::gic::handle_irq();
        return;
    }
    if kind == 9 {
        crate::gic::handle_irq();
        ret_to_user(frame);
        return;
    }
    if kind == 8 {
        user_sync(frame);
        ret_to_user(frame);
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
    crate::kprot::explain(frame.esr);
    if matches!((frame.esr >> 26) & 0x3f, 0x24 | 0x25) && crate::mm::kstack::is_guard(frame.far) {
        // The stack pointer was still on its stack (a pointer into the stack, not a push, ran off the end).
        crate::mm::kstack::guard_hit(frame.far, frame.elr);
    }
    panic!("unhandled exception");
}

/// EL0 `mrs xN, <ID register>` (trapped, EC 0x18): what Linux does for the CPU ID registers: the value with the features this kernel does not
/// support for user space (SVE, SME, pointer authentication, BTI, MTE) hidden; unknown registers of the ID group read as zero.  Libraries that probe
/// the CPU themselves (libhwy, ...) rely on it.
fn emulate_idreg(frame: &mut TrapFrame) -> bool {
    let iss = frame.esr & 0x1ff_ffff;
    let (op0, op2, op1, crn, crm) = ((iss >> 20) & 3, (iss >> 17) & 7, (iss >> 14) & 7, (iss >> 10) & 0xf, (iss >> 1) & 0xf);
    let rt = ((iss >> 5) & 0x1f) as usize;
    let v = match (op0, op1, crn, crm, op2) {
        (3, 0, 0, 0, 0) | (3, 0, 0, 0, 5) => crate::cpu::midr(),
        (3, 0, 0, 0, 6) => 0,
        (3, 3, 0, 0, 1) => crate::sysreg_read!("ctr_el0"),   // cache geometry (memcpy/JIT cache maintenance size)
        (3, 3, 0, 0, 7) => 0x10,                              // DCZID_EL0: DC ZVA prohibited (DZP)
        (3, 3, 0, 0, 1) => crate::sysreg_read!("ctr_el0"),   // cache line sizes: libgcc's __clear_cache, JavaScriptCore's JIT
        (3, 3, 0, 0, 7) => crate::sysreg_read!("dczid_el0"),
        (3, 0, 0, 4..=7, _) => {
            let id = |i: usize| { let v = crate::cpu::IDREGS[i].load(core::sync::atomic::Ordering::Relaxed); if v == u64::MAX { 0 } else { v } };
            match (crm, op2) {
                (4, 0) => id(0) & !(0xfu64 << 32) & !(0xfu64 << 40) & !(0xfu64 << 44) & !(0xfu64 << 48) & !(0xfu64 << 56), // SVE, RAS, GIC, AMU/MPAM stay hidden
                (4, 1) => id(1) & !(0xfu64 << 24) & !(0xfu64 << 8) & !0xfu64,                                              // SME, MTE, BTI
                (6, 0) => id(2),
                (6, 1) => id(3) & !(0xffu64 << 4) & !(0xffu64 << 24),                                                     // pointer authentication
                (6, 2) => id(4) & !(0xffu64 << 8),
                (7, 0) => id(5),
                (7, 1) => id(6),
                (7, 2) => id(7),
                _ => 0,
            }
        }
        _ => return false,
    };
    if rt < 31 {
        frame.regs[rt] = v;
    }
    frame.elr += 4;
    true
}

/// A fatal user fault in the log: the registers, then the call chain (frame pointers) as `library+offset` from the process's memory map.
fn fault_report(what: &str, me: &crate::task::Task, frame: &TrapFrame) {
    use alloc::string::String;
    use alloc::vec::Vec;
    let maps = me.proc.mm().maps();
    let resolve = |a: u64| -> String {
        for l in maps.lines() {
            let mut it = l.split_whitespace();
            let (Some(range), Some(_perm), Some(off)) = (it.next(), it.next(), it.next()) else { continue };
            let name = l.split_whitespace().nth(5).unwrap_or("?");
            if let Some((lo, hi)) = range.split_once('-') {
                if let (Ok(lo), Ok(hi), Ok(off)) = (u64::from_str_radix(lo, 16), u64::from_str_radix(hi, 16), u64::from_str_radix(off, 16)) {
                    if a >= lo && a < hi {
                        return alloc::format!("{}+{:#x}", name, a - lo + off);
                    }
                }
            }
        }
        alloc::format!("{:#x}", a)
    };
    crate::println!("{}: pid {} tid {} FAR {:#x} ESR {:#x} SP {:#x}", what, me.proc.pid, me.tid, frame.far, frame.esr, frame.sp);
    let mut chain: Vec<u64> = alloc::vec![frame.elr, frame.regs[30]];
    let mut fp = frame.regs[29];
    for _ in 0..24 {
        let mut b = [0u8; 16];
        if fp == 0 || fp & 7 != 0 || me.proc.mm().read(fp, &mut b).is_err() {
            break;
        }
        chain.push(u64::from_le_bytes(b[8..16].try_into().unwrap()));
        let nfp = u64::from_le_bytes(b[0..8].try_into().unwrap());
        if nfp <= fp {
            break;
        }
        fp = nfp;
    }
    for (i, a) in chain.iter().enumerate() {
        crate::println!("  #{} {}", i, resolve(*a));
    }
}
