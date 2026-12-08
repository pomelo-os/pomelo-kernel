// SPDX-License-Identifier: GPL-2.0-only
//! Trap frame, trap dispatch and the register-dump panic path.
use crate::csr::{self, MSTATUS_MPP};

/// Mirrors the layout built by boot.S: word 0 mepc, 1..=31 = x1..x31.
#[repr(C)]
pub struct TrapFrame {
    pub mepc: usize,
    pub x: [usize; 31], // x[0] = ra (x1) ... x[9] = a0 (x10) ...
    pub mstatus: usize,
    pub mcause: usize,
    pub mtval: usize,
    _pad: usize,
}
pub const FRAME_SIZE: usize = 144;
const _: () = assert!(core::mem::size_of::<TrapFrame>() == FRAME_SIZE);

impl TrapFrame {
    pub const fn zero() -> Self {
        Self { mepc: 0, x: [0; 31], mstatus: 0, mcause: 0, mtval: 0, _pad: 0 }
    }
    pub fn from_user(&self) -> bool {
        self.mstatus & MSTATUS_MPP == 0
    }
    pub fn a(&self, n: usize) -> usize {
        self.x[9 + n]
    }
    pub fn set_a(&mut self, n: usize, v: usize) {
        self.x[9 + n] = v;
    }
    pub fn sp(&self) -> usize {
        self.x[1]
    }
    pub fn set_sp(&mut self, v: usize) {
        self.x[1] = v;
    }
}

const NAMES: [&str; 32] = [
    "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
    "s10", "s11", "t3", "t4", "t5", "t6", "",
];

pub fn cause_name(c: usize) -> &'static str {
    match c {
        0 => "instruction address misaligned",
        1 => "instruction access fault",
        2 => "illegal instruction",
        3 => "breakpoint",
        4 => "load address misaligned",
        5 => "load access fault",
        6 => "store address misaligned",
        7 => "store access fault",
        8 => "ecall from U",
        11 => "ecall from M",
        _ => "other",
    }
}

pub fn dump(f: &TrapFrame) {
    let irq = f.mcause >> 31 != 0;
    let code = f.mcause & 0x7fff_ffff;
    println!(
        "  mcause={:#010x} ({}{}) mepc={:#010x} mtval={:#010x} mstatus={:#010x} (from {})",
        f.mcause,
        if irq { "interrupt " } else { "" },
        if irq { "" } else { cause_name(code) },
        f.mepc,
        f.mtval,
        f.mstatus,
        if f.from_user() { "U" } else { "M" }
    );
    for i in 0..31 {
        print!("  {:>3}={:#010x}", NAMES[i], f.x[i]);
        if i % 4 == 3 {
            println!();
        }
    }
    println!();
}

/// Called by trap_entry (boot.S) with interrupts masked.  Returns into trap_exit.  With several harts the whole handler runs under the
/// big kernel lock (smp.rs); a task that gets switched away inside it keeps its lock depth and resumes still holding it.
#[unsafe(no_mangle)]
extern "C" fn trap_handler(f: &mut TrapFrame) {
    crate::smp::klock_enter();
    trap_inner(f);
    crate::smp::klock_leave();
}

fn trap_inner(f: &mut TrapFrame) {
    let irq = f.mcause >> 31 != 0;
    let code = f.mcause & 0x7fff_ffff;
    if irq {
        if crate::chip::is_tick(code) {
            crate::sched::tick();
        } else if crate::chip::NUM_HARTS > 1 && crate::chip::is_ipi(code) {
            crate::smp::on_ipi();
        } else {
            panic_frame("unexpected interrupt", f);
        }
        return;
    }
    if code == 8 && f.from_user() {
        f.mepc = f.mepc.wrapping_add(4);
        crate::syscall::dispatch(f);
        return;
    }
    if crate::pmp::probe_trap(f) {
        return;
    }
    // F extension: first FP instruction of a time slice (FS is Off in the frame): enable the FPU for the task and retry the instruction
    // SAFETY: trap context, kernel lock held / MIE masked.
    if code == 2 && f.from_user() && crate::fpu::handle_illegal(f, unsafe { crate::sched::cur() }) {
        return;
    }
    if f.from_user() {
        crate::sched::user_fault(f);
        return;
    }
    panic_frame("exception in the kernel", f);
}

pub fn panic_frame(why: &str, f: &TrapFrame) -> ! {
    println!("\n*** KERNEL PANIC (trap): {why}");
    dump(f);
    csr::irq_save();
    crate::chip::poweroff(2)
}
