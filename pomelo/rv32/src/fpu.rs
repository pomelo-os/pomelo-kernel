// SPDX-License-Identifier: GPL-2.0-only
//! F-extension support (ESP32-P4 class, riscv32imafc): per-task FP state with lazy enabling and dirty tracking.
//!
//! * The kernel itself never uses FP and runs with `mstatus.FS = Off`.  A user task starts every time slice with FS = Off in the
//!   `mstatus` of its trap frame (`before_return`), so its first FP instruction takes an illegal-instruction trap.
//! * `handle_illegal` recognises such a trap (F-class opcode, FS Off), allocates the task's 33-word save area on first use, loads
//!   the task's registers (zeros for a new task), sets FS = Clean and lets the instruction run again.  `Task::fp_active` says
//!   "the FPU holds this task's registers".
//! * `switch_out` (from `schedule()`) saves the registers only if `mstatus.FS` is Dirty (hardware sets it on any FP write); a task that
//!   used FP but did not modify it since the last restore costs no save.  Tasks that never touch FP never allocate or pay anything.
//! * Saving at every switch-out (rather than keeping the registers in the FPU of "the last user") makes the scheme SMP-safe: a task can
//!   resume on the other hart without an IPI to fetch its registers.  The price is one trap + restore per slice for FP tasks.
//! On targets without F everything here is a no-op and `handle_illegal` returns false.  Verified in QEMU only (`-cpu rv32,f=true`).
use crate::task::Task;
use crate::trap::TrapFrame;
#[cfg(pomelo_fpu)]
use alloc::boxed::Box;

pub const FS_MASK: usize = 3 << 13;
pub const FS_OFF: usize = 0;
pub const FS_CLEAN: usize = 2 << 13;
pub const FS_DIRTY: usize = 3 << 13;

/// f0..f31 and fcsr (32-bit registers: F only, no D).
#[repr(C)]
pub struct FpRegs {
    pub f: [u32; 32],
    pub fcsr: u32,
}

#[derive(Clone, Copy)]
pub struct Stats {
    /// FP-enable traps taken (first FP instruction of a time slice).
    pub enables: u32,
    /// switch-outs that had to save (FS Dirty).
    pub saves: u32,
    /// switch-outs of an FP-active task whose state was Clean: no save needed.
    pub clean_skips: u32,
    /// save areas allocated (= distinct tasks that ever used FP).
    pub allocs: u32,
}
static mut STATS: Stats = Stats { enables: 0, saves: 0, clean_skips: 0, allocs: 0 };
/// Counters (read under the scheduler's mask like everything else).
pub fn stats() -> Stats {
    // SAFETY: counters are only written with MIE masked (and the kernel lock on SMP); a racy read for a printout is acceptable.
    unsafe { core::ptr::read(core::ptr::addr_of!(STATS)) }
}
fn stats_mut() -> &'static mut Stats {
    // SAFETY: callers run with MIE masked under the kernel lock.
    unsafe { &mut *core::ptr::addr_of_mut!(STATS) }
}

#[cfg(pomelo_fpu)]
mod hw {
    use super::FpRegs;
    use core::arch::asm;
    pub fn save(r: &mut FpRegs) {
        // SAFETY: caller has FS != Off; stores the 32 registers and fcsr into `r`.
        unsafe {
            asm!(
                "fsw f0, 0({0})", "fsw f1, 4({0})", "fsw f2, 8({0})", "fsw f3, 12({0})", "fsw f4, 16({0})", "fsw f5, 20({0})", "fsw f6, 24({0})", "fsw f7, 28({0})",
                "fsw f8, 32({0})", "fsw f9, 36({0})", "fsw f10, 40({0})", "fsw f11, 44({0})", "fsw f12, 48({0})", "fsw f13, 52({0})", "fsw f14, 56({0})", "fsw f15, 60({0})",
                "fsw f16, 64({0})", "fsw f17, 68({0})", "fsw f18, 72({0})", "fsw f19, 76({0})", "fsw f20, 80({0})", "fsw f21, 84({0})", "fsw f22, 88({0})", "fsw f23, 92({0})",
                "fsw f24, 96({0})", "fsw f25, 100({0})", "fsw f26, 104({0})", "fsw f27, 108({0})", "fsw f28, 112({0})", "fsw f29, 116({0})", "fsw f30, 120({0})", "fsw f31, 124({0})",
                "frcsr {1}", "sw {1}, 128({0})",
                in(reg) r as *mut FpRegs, out(reg) _, options(nostack)
            );
        }
    }
    pub fn load(r: &FpRegs) {
        // SAFETY: caller has FS != Off; loads the 32 registers and fcsr from `r`.
        unsafe {
            asm!(
                "lw {1}, 128({0})", "fscsr {1}",
                "flw f0, 0({0})", "flw f1, 4({0})", "flw f2, 8({0})", "flw f3, 12({0})", "flw f4, 16({0})", "flw f5, 20({0})", "flw f6, 24({0})", "flw f7, 28({0})",
                "flw f8, 32({0})", "flw f9, 36({0})", "flw f10, 40({0})", "flw f11, 44({0})", "flw f12, 48({0})", "flw f13, 52({0})", "flw f14, 56({0})", "flw f15, 60({0})",
                "flw f16, 64({0})", "flw f17, 68({0})", "flw f18, 72({0})", "flw f19, 76({0})", "flw f20, 80({0})", "flw f21, 84({0})", "flw f22, 88({0})", "flw f23, 92({0})",
                "flw f24, 96({0})", "flw f25, 100({0})", "flw f26, 104({0})", "flw f27, 108({0})", "flw f28, 112({0})", "flw f29, 116({0})", "flw f30, 120({0})", "flw f31, 124({0})",
                in(reg) r as *const FpRegs, out(reg) _, options(nostack)
            );
        }
    }
    /// Does this instruction (or compressed instruction) need the FPU?  `insn` is mtval of the illegal-instruction trap.
    pub fn is_fp_insn(insn: u32) -> bool {
        if insn & 3 != 3 {
            // compressed: c.flw/c.fsw/c.flwsp/c.fswsp (funct3 011/111; 001/101 are the D forms, which trap again and kill the task)
            let (op, f3) = (insn & 3, (insn >> 13) & 7);
            return (op == 0 || op == 2) && matches!(f3, 1 | 3 | 5 | 7);
        }
        match insn & 0x7f {
            0x07 | 0x27 | 0x43 | 0x47 | 0x4b | 0x4f | 0x53 => true, // FLW/FSW, FMADD/FMSUB/FNMSUB/FNMADD, OP-FP
            0x73 => (insn >> 12) & 7 != 0 && matches!(insn >> 20, 1..=3), // csrr* fflags/frm/fcsr
            _ => false,
        }
    }
}

/// Boot: kernel runs with FS Off (an FP instruction in the kernel traps and panics: it would corrupt a task's registers).
pub fn boot_init() {
    #[cfg(pomelo_fpu)]
    // SAFETY: clears mstatus.FS.
    unsafe {
        core::arch::asm!("csrc mstatus, {0}", in(reg) FS_MASK, options(nostack))
    };
}

/// Illegal-instruction trap of a user task: true if it was the first FP instruction of the slice and has been made runnable
/// (the trap frame's FS is now Clean, the same instruction will be re-executed).  False: a genuinely illegal instruction.
pub fn handle_illegal(f: &mut TrapFrame, t: &mut Task) -> bool {
    #[cfg(pomelo_fpu)]
    {
        if !f.from_user() || f.mstatus & FS_MASK != FS_OFF || t.fp_active {
            return false;
        }
        // mtval = the instruction on QEMU; real cores may report 0 -> retry once (a real illegal instruction traps again with FS On)
        if f.mtval != 0 && !hw::is_fp_insn(f.mtval as u32) {
            return false;
        }
        if t.fp.is_none() {
            let b = Box::new(FpRegs { f: [0; 32], fcsr: 0 });
            t.fp = Some(b);
            stats_mut().allocs += 1;
        }
        // enable FS for the kernel's own load (live mstatus) and give the frame Clean
        // SAFETY: sets the live mstatus.FS to Clean so that flw/fscsr below do not trap.
        unsafe { core::arch::asm!("csrc mstatus, {0}", "csrs mstatus, {1}", in(reg) FS_MASK, in(reg) FS_CLEAN, options(nostack)) };
        hw::load(t.fp.as_ref().unwrap());
        // SAFETY: back to Off for kernel code; the task's own FS lives in the frame.
        unsafe { core::arch::asm!("csrc mstatus, {0}", in(reg) FS_MASK, options(nostack)) };
        t.fp_active = true;
        f.mstatus = (f.mstatus & !FS_MASK) | FS_CLEAN;
        stats_mut().enables += 1;
        return true;
    }
    #[allow(unreachable_code)]
    {
        let _ = (f, t);
        false
    }
}

/// `schedule()` is about to switch away from `prev` (MIE masked, kernel lock held): save its FP registers if it dirtied them.
pub fn switch_out(prev: &mut Task) {
    #[cfg(pomelo_fpu)]
    {
        if !prev.fp_active {
            return;
        }
        prev.fp_active = false;
        let live: usize;
        // SAFETY: reads mstatus; the live FS is the outgoing task's (the kernel never touches FS while running its trap handler).
        unsafe { core::arch::asm!("csrr {0}, mstatus", out(reg) live, options(nomem, nostack)) };
        if live & FS_MASK == FS_DIRTY {
            if let Some(b) = prev.fp.as_mut() {
                hw::save(b);
                stats_mut().saves += 1;
            }
        } else {
            stats_mut().clean_skips += 1;
        }
        // SAFETY: kernel runs with FS Off.
        unsafe { core::arch::asm!("csrc mstatus, {0}", in(reg) FS_MASK, options(nostack)) };
    }
    #[cfg(not(pomelo_fpu))]
    let _ = prev;
}

/// Called by trap_exit (boot.S) with the frame about to be restored: FS in the frame is only kept for the task whose registers are in
/// the FPU; everyone else resumes with FS Off.
#[cfg(pomelo_fpu)]
#[unsafe(no_mangle)]
extern "C" fn fp_before_return(f: &mut TrapFrame) {
    // SAFETY: MIE is masked in the trap path and this hart's current task cannot change until mret.
    let t = unsafe { crate::sched::cur() };
    if !t.fp_active {
        f.mstatus &= !FS_MASK;
    }
}
