// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! RV64 phases 1-3: entered in S-mode by OpenSBI (a0 = hart id, a1 = DTB) on QEMU virt.
//!  1: UART console (16550 at 0x1000_0000), SBI calls, poweroff.
//!  2: trap entry/exit, SBI timer interrupts, Sv39 identity gigapages.
//!  3: physical frame allocator, 4 KiB page tables, U-mode processes with their own page table, Linux-numbered
//!     system calls (write 64, exit 93, getpid 172), user page faults that kill only the process.
//!  4: RAM size from the DTB, frame free list; a process's frames are returned when it exits or is killed.
//! Limits: one hart; no scheduler.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicUsize, Ordering};

global_asm!(
    ".section .text.boot",
    ".globl _start",
    "_start:",
    "  la sp, __stack_top",
    "  la t0, __bss_start",
    "  la t1, __bss_end",
    "1: bgeu t0, t1, 2f",
    "  sd zero, 0(t0)",
    "  addi t0, t0, 8",
    "  j 1b",
    "2: call rv64_main",
    "3: wfi",
    "  j 3b",
);

// Trap entry.  Convention: sscratch = 0 while running in S-mode, = the kernel stack top while running in U-mode.
// Frame (288 bytes): slot 0 = sstatus, slots 1..31 = x1..x31, then sepc, scause, stval.
global_asm!(
    ".section .text",
    ".balign 4",
    ".globl trap_entry",
    "trap_entry:",
    "  csrrw sp, sscratch, sp",
    "  bnez sp, 1f",
    "  csrrw sp, sscratch, sp",        // came from S-mode: sp is the interrupted sp again, sscratch is 0
    "1: addi sp, sp, -288",
    "  sd x1, 8(sp)",
    "  sd x3, 24(sp)",
    "  sd x4, 32(sp)",
    "  sd x6, 48(sp)",
    "  sd x7, 56(sp)",
    "  sd x8, 64(sp)",
    "  sd x9, 72(sp)",
    "  sd x10, 80(sp)",
    "  sd x11, 88(sp)",
    "  sd x12, 96(sp)",
    "  sd x13, 104(sp)",
    "  sd x14, 112(sp)",
    "  sd x15, 120(sp)",
    "  sd x16, 128(sp)",
    "  sd x17, 136(sp)",
    "  sd x18, 144(sp)",
    "  sd x19, 152(sp)",
    "  sd x20, 160(sp)",
    "  sd x21, 168(sp)",
    "  sd x22, 176(sp)",
    "  sd x23, 184(sp)",
    "  sd x24, 192(sp)",
    "  sd x25, 200(sp)",
    "  sd x26, 208(sp)",
    "  sd x27, 216(sp)",
    "  sd x28, 224(sp)",
    "  sd x29, 232(sp)",
    "  sd x30, 240(sp)",
    "  sd x31, 248(sp)",
    "  sd x5, 40(sp)",
    "  csrr t0, sstatus",
    "  sd t0, 0(sp)",
    "  andi t0, t0, 0x100",
    "  bnez t0, 2f",
    "  csrrw t0, sscratch, zero",      // from U-mode: sscratch held the user sp; clear it for S-mode
    "  sd t0, 16(sp)",
    "  j 3f",
    "2: addi t0, sp, 288",
    "  sd t0, 16(sp)",
    "3: csrr t0, sepc",   "  sd t0, 256(sp)",
    "  csrr t0, scause", "  sd t0, 264(sp)",
    "  csrr t0, stval",  "  sd t0, 272(sp)",
    "  mv a0, sp",
    "  call trap_handler",
    "  ld t0, 256(sp)", "  csrw sepc, t0",
    "  ld t0, 0(sp)",   "  csrw sstatus, t0",
    "  andi t0, t0, 0x100",
    "  bnez t0, 4f",
    "  addi t0, sp, 288",
    "  csrw sscratch, t0",              // returning to U-mode: park the kernel stack top
    "4:",
    "  ld x1, 8(sp)",
    "  ld x3, 24(sp)",
    "  ld x4, 32(sp)",
    "  ld x6, 48(sp)",
    "  ld x7, 56(sp)",
    "  ld x8, 64(sp)",
    "  ld x9, 72(sp)",
    "  ld x10, 80(sp)",
    "  ld x11, 88(sp)",
    "  ld x12, 96(sp)",
    "  ld x13, 104(sp)",
    "  ld x14, 112(sp)",
    "  ld x15, 120(sp)",
    "  ld x16, 128(sp)",
    "  ld x17, 136(sp)",
    "  ld x18, 144(sp)",
    "  ld x19, 152(sp)",
    "  ld x20, 160(sp)",
    "  ld x21, 168(sp)",
    "  ld x22, 176(sp)",
    "  ld x23, 184(sp)",
    "  ld x24, 192(sp)",
    "  ld x25, 200(sp)",
    "  ld x26, 208(sp)",
    "  ld x27, 216(sp)",
    "  ld x28, 224(sp)",
    "  ld x29, 232(sp)",
    "  ld x30, 240(sp)",
    "  ld x31, 248(sp)",
    "  csrr t0, sstatus",
    "  andi t0, t0, 0x100",
    "  bnez t0, 5f",
    "  ld x5, 40(sp)",
    "  ld sp, 16(sp)",
    "  sret",
    "5: ld x5, 40(sp)",
    "  addi sp, sp, 288",
    "  sret",
);

// Two tiny user programs (position independent; copied into a user page).
global_asm!(
    ".section .rodata",
    ".balign 4",
    ".globl user_prog1_start",
    ".globl user_prog1_end",
    ".globl user_prog2_start",
    ".globl user_prog2_end",
    "user_prog1_start:",
    "  li a7, 64",
    "  li a0, 1",
    "  lla a1, 2f",
    "  li a2, 17",
    "  ecall",
    "  li a7, 172",
    "  ecall",
    "  addi a0, a0, 41",
    "  li a7, 93",
    "  ecall",
    "1: j 1b",
    "2: .ascii \"hello from user!\\n\"",
    "user_prog1_end:",
    ".balign 4",
    "user_prog2_start:",
    "  li a1, 0x80200000",
    "  ld a0, 0(a1)",
    "  li a7, 93",
    "  li a0, 0",
    "  ecall",
    "user_prog2_end:",
);

unsafe extern "C" {
    fn trap_entry();
    static __stack_top: u8;
    static user_prog1_start: u8;
    static user_prog1_end: u8;
    static user_prog2_start: u8;
    static user_prog2_end: u8;
}

#[repr(C)]
pub struct Frame { x: [usize; 32], sepc: usize, scause: usize, stval: usize }

const SPP: usize = 1 << 8;
const SPIE: usize = 1 << 5;
const SIE: usize = 1 << 1;
const SUM: usize = 1 << 18;

static TICKS: AtomicUsize = AtomicUsize::new(0);
static EBREAKS: AtomicUsize = AtomicUsize::new(0);
static LOADFAULTS: AtomicUsize = AtomicUsize::new(0);
static LAST_FAULT: AtomicUsize = AtomicUsize::new(0);
const TICK_CYCLES: u64 = 100_000; // 10 ms at the 10 MHz timebase of QEMU virt

fn rdtime() -> u64 { let t: u64; unsafe { asm!("rdtime {}", out(reg) t) }; t }
fn set_timer(at: u64) { sbi_call(0x5449_4D45, 0, at as usize, 0); }

/// Length of the instruction at `pc` (2 for compressed, 4 otherwise).
fn insn_len(pc: usize) -> usize { if unsafe { (pc as *const u16).read() } & 3 == 3 { 4 } else { 2 } }

// ---- processes -------------------------------------------------------------------------------------------------
const USER_CODE: usize = 0x4000_0000;
const USER_STACK: usize = 0x4000_1000;
const USER_TOP: usize = 0x4000_2000;

static CUR_PID: AtomicUsize = AtomicUsize::new(0);
static EXIT_CODE: AtomicUsize = AtomicUsize::new(0);
static KILLED: AtomicUsize = AtomicUsize::new(0); // scause + 1 of the fault that killed it, 0 = exited normally
static KILL_STVAL: AtomicUsize = AtomicUsize::new(0);
static KSATP: AtomicUsize = AtomicUsize::new(0);
static NEXT_PROG: AtomicUsize = AtomicUsize::new(0);
static GOOD: AtomicUsize = AtomicUsize::new(0);

/// Copies from user memory with a range check (the kernel runs with SUM set while a process is current).
fn user_range_ok(p: usize, n: usize) -> bool { n <= 256 && p >= USER_CODE && p.checked_add(n).is_some_and(|e| e <= USER_TOP) }

fn finish_process(f: &mut Frame) {
    // Resume in S-mode at user_done on the kernel stack, on the kernel page table, with interrupts off.
    unsafe { asm!("csrw satp, {}", "sfence.vma", in(reg) KSATP.load(Ordering::SeqCst)) };
    f.sepc = user_done as *const () as usize;
    f.x[0] = (f.x[0] | SPP) & !(SPIE | SIE);
}

#[unsafe(no_mangle)]
extern "C" fn trap_handler(f: &mut Frame) {
    let from_user = f.x[0] & SPP == 0;
    let interrupt = f.scause >> 63 != 0;
    let code = f.scause & 0xfff;
    match (interrupt, code, from_user) {
        (true, 5, _) => {
            let n = TICKS.fetch_add(1, Ordering::SeqCst) + 1;
            if n < 3 { set_timer(rdtime() + TICK_CYCLES); } else { set_timer(u64::MAX); }
        }
        (false, 3, false) => { EBREAKS.fetch_add(1, Ordering::SeqCst); f.sepc += insn_len(f.sepc); }
        (false, 13, false) => { LOADFAULTS.fetch_add(1, Ordering::SeqCst); LAST_FAULT.store(f.stval, Ordering::SeqCst); f.sepc += insn_len(f.sepc); }
        (false, 8, true) => {
            // ecall from U-mode: a7 = number, a0.. = arguments, result in a0 (Linux riscv ABI numbers).
            f.sepc += 4;
            match f.x[17] {
                64 => {
                    let (fd, p, n) = (f.x[10], f.x[11], f.x[12]);
                    if fd != 1 && fd != 2 { f.x[10] = (-9isize) as usize; }          // EBADF
                    else if !user_range_ok(p, n) { f.x[10] = (-14isize) as usize; }   // EFAULT
                    else {
                        let s = unsafe { core::slice::from_raw_parts(p as *const u8, n) };
                        for &b in s { let _ = Uart.write_char(b as char); }
                        f.x[10] = n;
                    }
                }
                93 => { EXIT_CODE.store(f.x[10], Ordering::SeqCst); KILLED.store(0, Ordering::SeqCst); finish_process(f); }
                172 => f.x[10] = CUR_PID.load(Ordering::SeqCst),
                _ => f.x[10] = (-38isize) as usize,                                    // ENOSYS
            }
        }
        (false, 12 | 13 | 15, true) => {
            KILLED.store(f.scause + 1, Ordering::SeqCst);
            KILL_STVAL.store(f.stval, Ordering::SeqCst);
            finish_process(f);
        }
        _ => {
            let _ = writeln!(Uart, "unhandled trap scause {:#x} sepc {:#x} stval {:#x}", f.scause, f.sepc, f.stval);
            poweroff();
        }
    }
}

// ---- memory ----------------------------------------------------------------------------------------------------
static RAM_LIMIT: AtomicUsize = AtomicUsize::new(0x8f00_0000); // replaced from the DTB in rv64_main
static NEXT_FRAME: AtomicUsize = AtomicUsize::new(0);
static FRAMES: AtomicUsize = AtomicUsize::new(0);      // frames currently in use
static FREE_HEAD: AtomicUsize = AtomicUsize::new(0);   // intrusive free list: first word of a free frame = next
const MAX_TRACK: usize = 16;
static mut TRACK: [usize; MAX_TRACK] = [0; MAX_TRACK];
static TRACK_N: AtomicUsize = AtomicUsize::new(0);
static TRACKING: AtomicUsize = AtomicUsize::new(0);

fn alloc_frame() -> usize {
    let head = FREE_HEAD.load(Ordering::SeqCst);
    let p = if head != 0 {
        FREE_HEAD.store(unsafe { (head as *const usize).read() }, Ordering::SeqCst);
        head
    } else {
        let mut p = NEXT_FRAME.load(Ordering::SeqCst);
        if p == 0 { p = (core::ptr::addr_of!(__stack_top) as usize + 0xfff) & !0xfff; }
        if p + 4096 > RAM_LIMIT.load(Ordering::SeqCst) { let _ = writeln!(Uart, "out of frames"); poweroff(); }
        NEXT_FRAME.store(p + 4096, Ordering::SeqCst);
        p
    };
    FRAMES.fetch_add(1, Ordering::SeqCst);
    unsafe { core::ptr::write_bytes(p as *mut u8, 0, 4096) };
    if TRACKING.load(Ordering::SeqCst) != 0 {
        let n = TRACK_N.fetch_add(1, Ordering::SeqCst);
        if n >= MAX_TRACK { let _ = writeln!(Uart, "process frame list full"); poweroff(); }
        unsafe { (&raw mut TRACK as *mut usize).add(n).write(p) };
    }
    p
}

fn free_frame(p: usize) {
    unsafe { (p as *mut usize).write(FREE_HEAD.load(Ordering::SeqCst)) };
    FREE_HEAD.store(p, Ordering::SeqCst);
    FRAMES.fetch_sub(1, Ordering::SeqCst);
}

/// Returns every frame the current process allocated (tables, code, stack, root) to the free list.
fn free_process_frames() -> usize {
    let n = TRACK_N.swap(0, Ordering::SeqCst);
    TRACKING.store(0, Ordering::SeqCst);
    for i in 0..n { free_frame(unsafe { (&raw const TRACK as *const usize).add(i).read() }); }
    n
}

fn be32(p: usize) -> u32 { u32::from_be(unsafe { (p as *const u32).read_unaligned() }) }

/// Minimal FDT walk: returns (base, size) of the first `memory*` node's first `reg` entry.
fn dtb_memory(dtb: usize) -> Option<(u64, u64)> {
    if be32(dtb) != 0xd00d_feed { return None; }
    let st = dtb + be32(dtb + 8) as usize;
    let strs = dtb + be32(dtb + 12) as usize;
    let (mut ac, mut sc) = (2u32, 1u32);
    let (mut depth, mut p, mut in_mem) = (0usize, st, false);
    loop {
        let tok = be32(p); p += 4;
        match tok {
            1 => {
                let name = p as *const u8;
                let mut n = 0; while unsafe { *name.add(n) } != 0 { n += 1; }
                let nm = unsafe { core::slice::from_raw_parts(name, n) };
                depth += 1;
                in_mem = depth == 2 && nm.starts_with(b"memory");
                p = (p + n + 1 + 3) & !3;
            }
            2 => { depth -= 1; in_mem = false; }
            3 => {
                let len = be32(p) as usize; let off = be32(p + 4) as usize; p += 8;
                let pn = (strs + off) as *const u8;
                let mut n = 0; while unsafe { *pn.add(n) } != 0 { n += 1; }
                let pname = unsafe { core::slice::from_raw_parts(pn, n) };
                if depth == 1 && pname == b"#address-cells" { ac = be32(p); }
                if depth == 1 && pname == b"#size-cells" { sc = be32(p); }
                if in_mem && pname == b"reg" && len >= ((ac + sc) * 4) as usize {
                    let rd = |q: usize, c: u32| -> u64 { if c == 2 { ((be32(q) as u64) << 32) | be32(q + 4) as u64 } else { be32(q) as u64 } };
                    return Some((rd(p, ac), rd(p + (ac * 4) as usize, sc)));
                }
                p = (p + len + 3) & !3;
            }
            4 => {}
            _ => return None,
        }
    }
}

const V: u64 = 1; const R: u64 = 2; const W: u64 = 4; const X: u64 = 8; const U: u64 = 0x10; const A: u64 = 0x40; const D: u64 = 0x80;

/// Maps one 4 KiB page at `va` in the Sv39 table `root` (physical == virtual in the kernel, so tables are used directly).
fn map_page(root: usize, va: usize, pa: usize, flags: u64) {
    let mut table = root as *mut u64;
    for level in [2usize, 1] {
        let idx = (va >> (12 + 9 * level)) & 511;
        let e = unsafe { table.add(idx).read() };
        let next = if e & V == 0 {
            let f = alloc_frame();
            unsafe { table.add(idx).write(((f as u64) >> 2) | V) };
            f
        } else {
            if e & (R | W | X) != 0 { let _ = writeln!(Uart, "map_page: {:#x} is covered by a leaf", va); poweroff(); }
            ((e >> 10) << 12) as usize
        };
        table = next as *mut u64;
    }
    unsafe { table.add((va >> 12) & 511).write(((pa as u64) >> 2) | flags | V | A | D) };
}

// Sv39 kernel root: gigapage leaves, identity mapped: VA 0..1G (devices, UART), 2G..3G (RAM).  1G..2G is unmapped in
// the kernel's table (it is where user processes live in their own tables).
#[repr(C, align(4096))]
struct Table([u64; 512]);
static mut ROOT: Table = Table([0; 512]);

fn enable_sv39() {
    const LEAF: u64 = V | R | W | X | A | D;
    unsafe {
        let root = &raw mut ROOT;
        (*root).0[0] = LEAF;
        (*root).0[2] = (0x8000_0000u64 >> 2) | LEAF;
        let satp = (8u64 << 60) | ((root as u64) >> 12);
        KSATP.store(satp as usize, Ordering::SeqCst);
        asm!("csrw satp, {}", "sfence.vma", in(reg) satp);
    }
}

/// Builds a process: its own root (kernel gigapages shared, no U bit), one code page, one stack page.
fn spawn(start: *const u8, end: *const u8) -> ! {
    let len = end as usize - start as usize;
    TRACK_N.store(0, Ordering::SeqCst);
    TRACKING.store(1, Ordering::SeqCst);
    let root = alloc_frame();
    unsafe {
        let k = &raw const ROOT;
        (root as *mut u64).write((*k).0[0]);
        (root as *mut u64).add(2).write((*k).0[2]);
    }
    let code = alloc_frame();
    let stack = alloc_frame();
    unsafe { core::ptr::copy_nonoverlapping(start, code as *mut u8, len) };
    map_page(root, USER_CODE, code, R | X | U);
    map_page(root, USER_STACK, stack, R | W | U);
    let pid = CUR_PID.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = writeln!(Uart, "spawn pid {} ({} bytes of code), frames in use {}", pid, len, FRAMES.load(Ordering::SeqCst));
    let satp = (8usize << 60) | (root >> 12);
    let ktop = core::ptr::addr_of!(__stack_top) as usize;
    unsafe {
        asm!(
            "csrw sscratch, {ktop}",
            "csrw sepc, {entry}",
            "li t0, {clr}", "csrc sstatus, t0",
            "li t0, {set}", "csrs sstatus, t0",
            "csrw satp, {satp}", "sfence.vma",
            "mv sp, {usp}",
            "sret",
            ktop = in(reg) ktop, entry = in(reg) USER_CODE, satp = in(reg) satp, usp = in(reg) USER_TOP,
            clr = const (SPP | SPIE | SIE), set = const SUM,
            options(noreturn)
        );
    }
}

extern "C" fn user_done() -> ! {
    let pid = CUR_PID.load(Ordering::SeqCst);
    let freed = free_process_frames();
    let mut u = Uart;
    let _ = writeln!(u, "pid {} reaped, {} frames returned, in use {}", pid, freed, FRAMES.load(Ordering::SeqCst));
    let k = KILLED.load(Ordering::SeqCst);
    let ok = match NEXT_PROG.load(Ordering::SeqCst) {
        1 => {
            let c = EXIT_CODE.load(Ordering::SeqCst);
            let _ = writeln!(u, "pid {} exited with code {} (want 42)", pid, c);
            k == 0 && c == 42
        }
        _ => {
            let _ = writeln!(u, "pid {} killed by scause {} stval {:#x} (want 13, 0x80200000)", pid, k.wrapping_sub(1), KILL_STVAL.load(Ordering::SeqCst));
            k == 14 && KILL_STVAL.load(Ordering::SeqCst) == 0x8020_0000
        }
    };
    if ok { GOOD.fetch_add(1, Ordering::SeqCst); }
    run_next()
}

fn run_next() -> ! {
    let n = NEXT_PROG.fetch_add(1, Ordering::SeqCst);
    {
        match n {
            0 => spawn(&raw const user_prog1_start, &raw const user_prog1_end),
            1 => spawn(&raw const user_prog2_start, &raw const user_prog2_end),
            _ => {
                let ok = GOOD.load(Ordering::SeqCst) == 2 && FRAMES.load(Ordering::SeqCst) == 0;
                let _ = writeln!(Uart, "frames in use at end: {} (want 0)", FRAMES.load(Ordering::SeqCst));
                let _ = writeln!(Uart, "{}", if ok { "rv64: phase 3 OK" } else { "rv64: phase 3 FAILED" });
                poweroff()
            }
        }
    }
}

const UART: *mut u8 = 0x1000_0000 as *mut u8;

struct Uart;
impl Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            // LSR (offset 5) bit 5: transmit holding register empty.
            unsafe {
                while UART.add(5).read_volatile() & 0x20 == 0 {}
                UART.write_volatile(b);
            }
        }
        Ok(())
    }
}

fn sbi_call(eid: usize, fid: usize, a0: usize, a1: usize) -> (isize, usize) {
    let (err, val): (usize, usize);
    unsafe {
        asm!("ecall", inlateout("a0") a0 => err, inlateout("a1") a1 => val,
             in("a6") fid, in("a7") eid, options(nostack));
    }
    (err as isize, val)
}

fn poweroff() -> ! {
    // SRST (0x53525354), fid 0 = system_reset, type 0 = shutdown, reason 0.
    sbi_call(0x5352_5354, 0, 0, 0);
    loop { unsafe { asm!("wfi") } }
}

#[unsafe(no_mangle)]
extern "C" fn rv64_main(hartid: usize, dtb: usize) -> ! {
    let mut u = Uart;
    let (sstatus, satp): (usize, usize);
    unsafe {
        asm!("csrr {}, sstatus", out(reg) sstatus);
        asm!("csrr {}, satp", out(reg) satp);
    }
    let (_, spec) = sbi_call(0x10, 0, 0, 0); // base: get_spec_version
    let _ = writeln!(u, "Pomelo OS rv64: S-mode entry");
    let _ = writeln!(u, "hart {} dtb {:#x} sstatus {:#x} satp {:#x}", hartid, dtb, sstatus, satp);
    let _ = writeln!(u, "SBI spec {}.{}", spec >> 24, spec & 0xffffff);
    let _ = writeln!(u, "rv64: phase 1 OK");
    match dtb_memory(dtb) {
        Some((base, size)) => {
            // Frames stop below the DTB when it sits at the top of RAM (OpenSBI puts it there).
            let end = base + size;
            let lim = if (dtb as u64) < end && (dtb as u64) >= end - (4 << 20) { dtb as u64 & !0xfff } else { end };
            // The kernel maps only 0x8000_0000..0xC000_0000 (one gigapage), so frames stop there on bigger machines.
            let lim = lim.min(0xc000_0000);
            RAM_LIMIT.store(lim as usize, Ordering::SeqCst);
            let _ = writeln!(u, "DTB memory: base {:#x} size {} MiB, frames below {:#x}", base, size >> 20, lim);
        }
        None => { let _ = writeln!(u, "DTB memory: not found, using the 0x8f000000 fallback"); }
    }

    // Phase 2: traps, timer interrupts, Sv39.
    unsafe { asm!("csrw stvec, {}", in(reg) trap_entry as *const () as usize) };
    unsafe { asm!("ebreak") };
    unsafe { asm!("ebreak") };
    let _ = writeln!(u, "ebreak handled {} times (want 2)", EBREAKS.load(Ordering::SeqCst));

    unsafe {
        asm!("csrs sie, {}", in(reg) 1usize << 5);   // STIE
        asm!("csrs sstatus, {}", in(reg) SIE);
    }
    let t0 = rdtime();
    set_timer(t0 + TICK_CYCLES);
    while TICKS.load(Ordering::SeqCst) < 3 { unsafe { asm!("wfi") }; }
    let dt = rdtime() - t0;
    let _ = writeln!(u, "timer ticks {} in {} timebase cycles (want about 300000)", TICKS.load(Ordering::SeqCst), dt);

    enable_sv39();
    let satp: usize;
    unsafe { asm!("csrr {}, satp", out(reg) satp) };
    let _ = writeln!(u, "Sv39 on, satp {:#x}; console still works", satp);
    // 1G..2G is unmapped: a load must fault with scause 13 and stval = the address.
    let v: usize;
    unsafe { asm!("ld {}, 0({})", out(reg) v, in(reg) 0x4000_0000usize) };
    let _ = v;
    let _ = writeln!(u, "load page fault handled {} time(s), stval {:#x} (want 1, 0x40000000)",
        LOADFAULTS.load(Ordering::SeqCst), LAST_FAULT.load(Ordering::SeqCst));
    let ok = EBREAKS.load(Ordering::SeqCst) == 2 && TICKS.load(Ordering::SeqCst) == 3
        && LOADFAULTS.load(Ordering::SeqCst) == 1 && LAST_FAULT.load(Ordering::SeqCst) == 0x4000_0000;
    let _ = writeln!(u, "{}", if ok { "rv64: phase 2 OK" } else { "rv64: phase 2 FAILED" });

    // Phase 3: processes.  Interrupts stay off from here on.
    unsafe { asm!("csrc sstatus, {}", in(reg) SIE) };
    run_next()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Uart, "PANIC");
    poweroff()
}
