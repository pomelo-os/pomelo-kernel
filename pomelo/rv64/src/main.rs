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
const USER_LO: usize = 0x4000_0000;          // user space = the second gigabyte, below the kernel's identity map
const USER_IMAGE_END: usize = 0x7ff0_0000;   // ELF segments must end below this
const ESTACK_TOP: usize = 0x8000_0000;       // top of the ELF process's 2-page stack
static CUR_ROOT: AtomicUsize = AtomicUsize::new(0);

static CUR_PID: AtomicUsize = AtomicUsize::new(0);
static EXIT_CODE: AtomicUsize = AtomicUsize::new(0);
static KILLED: AtomicUsize = AtomicUsize::new(0); // scause + 1 of the fault that killed it, 0 = exited normally
static KILL_STVAL: AtomicUsize = AtomicUsize::new(0);
static KSATP: AtomicUsize = AtomicUsize::new(0);
static NEXT_PROG: AtomicUsize = AtomicUsize::new(0);
static GOOD: AtomicUsize = AtomicUsize::new(0);

/// Software page-table walk: physical address of user virtual address `va` in `root`, only for a 4 KiB leaf that is
/// user-accessible and readable (and writable when `w`).  Kernel gigapages (no U bit) and unmapped addresses give None.
fn translate_user(root: usize, va: usize, w: bool) -> Option<usize> {
    if va < USER_LO || va >= 0x8000_0000 { return None; }
    let mut table = root as *const u64;
    for level in [2usize, 1, 0] {
        let e = unsafe { table.add((va >> (12 + 9 * level)) & 511).read() };
        if e & V == 0 { return None; }
        if e & (R | W | X) != 0 {
            if level != 0 || e & U == 0 || e & R == 0 || (w && e & W == 0) { return None; }
            return Some((((e >> 10) << 12) as usize) | (va & 0xfff));
        }
        table = (((e >> 10) << 12) as usize) as *const u64;
    }
    None
}

/// Copies user memory into `out`, translating page by page.  The kernel never dereferences a user virtual address
/// directly (SUM stays clear).  False when any byte is not readable user memory.
fn copy_from_user(root: usize, p: usize, out: &mut [u8]) -> bool {
    if p.checked_add(out.len()).is_none() { return false; }
    let (mut va, mut done) = (p, 0);
    while done < out.len() {
        let Some(pa) = translate_user(root, va, false) else { return false };
        let k = (out.len() - done).min(4096 - (va & 0xfff));
        out[done..done + k].copy_from_slice(unsafe { core::slice::from_raw_parts(pa as *const u8, k) });
        va += k; done += k;
    }
    true
}

/// Copies `data` to user memory (pages must be user-writable).
fn copy_to_user(root: usize, p: usize, data: &[u8]) -> bool {
    if p.checked_add(data.len()).is_none() { return false; }
    let (mut va, mut done) = (p, 0);
    while done < data.len() {
        let Some(pa) = translate_user(root, va, true) else { return false };
        let k = (data.len() - done).min(4096 - (va & 0xfff));
        unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, k).copy_from_slice(&data[done..done + k]) };
        va += k; done += k;
    }
    true
}

/// Writes `n` bytes of user memory at `p` to the console.
fn user_to_console(root: usize, p: usize, n: usize) -> bool {
    if n > 65536 { return false; }
    let mut buf = [0u8; 256];
    let (mut va, mut left) = (p, n);
    while left > 0 {
        let k = left.min(256);
        if !copy_from_user(root, va, &mut buf[..k]) { return false; }
        for &b in &buf[..k] { let _ = Uart.write_char(b as char); }
        va += k; left -= k;
    }
    true
}

// ---- per-process memory state and the Linux system calls ------------------------------------------------------------
const HEAP_BASE: usize = 0x5000_0000;
const HEAP_MAX: usize = 1 << 20;              // brk may grow the heap to 1 MiB
const MMAP_BASE: usize = 0x6000_0000;
const MMAP_END: usize = 0x7000_0000;
const MMAP_MAX_PAGES: usize = 512;            // at most 2 MiB mapped at a time through mmap
struct Mem { brk: usize, heap_end: usize, mmap_next: usize, mmap_pages: usize, rng: u64 }
static mut MEM: Mem = Mem { brk: HEAP_BASE, heap_end: HEAP_BASE, mmap_next: MMAP_BASE, mmap_pages: 0, rng: 0 };
fn mem() -> &'static mut Mem { unsafe { &mut *(&raw mut MEM) } }
fn reset_mem() { let m = mem(); m.brk = HEAP_BASE; m.heap_end = HEAP_BASE; m.mmap_next = MMAP_BASE; m.mmap_pages = 0; }

const ENOMEM: isize = -12; const EFAULT: isize = -14; const EINVAL: isize = -22; const EBADF: isize = -9; const ENOTTY: isize = -25; const ENOSYS: isize = -38;

/// Pointer to the level-0 entry for `va` (the leaf slot), if the intermediate tables exist.
fn pte_slot(root: usize, va: usize) -> Option<*mut u64> {
    let mut table = root as *mut u64;
    for level in [2usize, 1] {
        let e = unsafe { table.add((va >> (12 + 9 * level)) & 511).read() };
        if e & V == 0 || e & (R | W | X) != 0 { return None; }
        table = (((e >> 10) << 12) as usize) as *mut u64;
    }
    Some(unsafe { table.add((va >> 12) & 511) })
}

/// Unmaps one user page and gives its frame back (also removing it from the process's frame list).
fn unmap_user_page(root: usize, va: usize) -> bool {
    let Some(slot) = pte_slot(root, va) else { return false };
    let e = unsafe { slot.read() };
    if e == 0 { return false; }
    unsafe { slot.write(0) };
    let frame = ((e >> 10) << 12) as usize;
    let n = TRACK_N.load(Ordering::SeqCst);
    for i in 0..n { let t = unsafe { (&raw mut TRACK as *mut usize).add(i) }; if unsafe { t.read() } == frame { unsafe { t.write(0) }; break; } }
    free_frame(frame);
    unsafe { asm!("sfence.vma") };
    true
}

fn prot_flags(prot: usize) -> Option<u64> {
    if prot & 2 != 0 && prot & 4 != 0 { return None; } // W^X
    Some(if prot & 7 == 0 { 0 } else { R | U | if prot & 2 != 0 { W } else { 0 } | if prot & 4 != 0 { X } else { 0 } })
}

fn sys_brk(root: usize, want: usize) -> isize {
    let m = mem();
    if want == 0 || want < HEAP_BASE || want > HEAP_BASE + HEAP_MAX { return m.brk as isize; } // failure returns the current break
    if want > m.heap_end {
        // Pages below heap_end are still mapped (shrinking keeps them): zero the part being handed out again.
        let mut a = m.brk;
        while a < want.min(m.heap_end) { let n = (want.min(m.heap_end) - a).min(4096 - (a & 0xfff)); if let Some(pa) = translate_user(root, a, true) { unsafe { core::ptr::write_bytes(pa as *mut u8, 0, n) }; } a += n; }
        let mut pg = m.heap_end;
        while pg < want { let f = alloc_frame(); map_page(root, pg, f, R | W | U); pg += 4096; }
        m.heap_end = (want + 0xfff) & !0xfff;
    } else if want > m.brk {
        let mut a = m.brk;
        while a < want { let n = (want - a).min(4096 - (a & 0xfff)); if let Some(pa) = translate_user(root, a, true) { unsafe { core::ptr::write_bytes(pa as *mut u8, 0, n) }; } a += n; }
    }
    m.brk = want;
    want as isize
}

fn sys_mmap(root: usize, len: usize, prot: usize, flags: usize, fd: isize) -> isize {
    let m = mem();
    if len == 0 || len > MMAP_END - MMAP_BASE { return EINVAL; }
    if flags & 0x10 != 0 { return EINVAL; }                       // MAP_FIXED
    if flags & 0x20 == 0 { return EBADF; }                        // no files yet: only MAP_ANONYMOUS
    if flags & 3 == 0 || flags & 3 == 3 { return EINVAL; }        // need MAP_PRIVATE or MAP_SHARED (treated alike: no sharing yet)
    if fd != -1 && fd != 0xffff_ffff { return EBADF; }
    let Some(fl) = prot_flags(prot) else { return EINVAL };
    let pages = (len + 0xfff) >> 12;
    if m.mmap_pages + pages > MMAP_MAX_PAGES || m.mmap_next + pages * 4096 > MMAP_END { return ENOMEM; }
    let base = m.mmap_next;
    for i in 0..pages {
        let f = alloc_frame();
        if fl == 0 { map_page(root, base + i * 4096, f, 0); if let Some(sl) = pte_slot(root, base + i * 4096) { unsafe { sl.write(sl.read() & !V) }; } }
        else { map_page(root, base + i * 4096, f, fl); }
    }
    m.mmap_next += pages * 4096; m.mmap_pages += pages;
    base as isize
}

fn sys_munmap(root: usize, addr: usize, len: usize) -> isize {
    if addr & 0xfff != 0 || len == 0 || addr < MMAP_BASE || addr.checked_add(len).is_none_or(|e| e > MMAP_END) { return EINVAL; }
    let m = mem();
    for i in 0..(len + 0xfff) >> 12 { if unmap_user_page(root, addr + i * 4096) { m.mmap_pages = m.mmap_pages.saturating_sub(1); } }
    0
}

fn sys_mprotect(root: usize, addr: usize, len: usize, prot: usize) -> isize {
    if addr & 0xfff != 0 || len == 0 || addr < MMAP_BASE || addr.checked_add(len).is_none_or(|e| e > MMAP_END) { return EINVAL; }
    let Some(fl) = prot_flags(prot) else { return EINVAL };
    let pages = (len + 0xfff) >> 12;
    for i in 0..pages { match pte_slot(root, addr + i * 4096) { Some(sl) if unsafe { sl.read() } != 0 => {} _ => return ENOMEM } }
    for i in 0..pages {
        let sl = pte_slot(root, addr + i * 4096).unwrap();
        let ppn = unsafe { sl.read() } & !0x3ff;
        unsafe { sl.write(ppn | if fl == 0 { 0 } else { fl | V | A | D }) };
    }
    unsafe { asm!("sfence.vma") };
    0
}

fn next_random() -> u64 { let m = mem(); if m.rng == 0 { m.rng = rdtime() | 1; } let mut x = m.rng; x ^= x << 13; x ^= x >> 7; x ^= x << 17; m.rng = x; x.wrapping_mul(0x2545_f491_4f6c_dd1d) }

/// One Linux riscv64 system call (not exit): returns the value for a0 (negative errno on failure).
fn syscall(n: usize, a: [usize; 6]) -> isize {
    let root = CUR_ROOT.load(Ordering::SeqCst);
    let pid = CUR_PID.load(Ordering::SeqCst) as isize;
    match n {
        63 => if a[0] == 0 { 0 } else { EBADF },                                         // read: stdin is always at EOF
        64 => if a[0] != 1 && a[0] != 2 { EBADF } else if a[2] > 4096 { EINVAL } else if user_to_console(root, a[1], a[2]) { a[2] as isize } else { EFAULT },
        66 => {                                                                          // writev
            if a[0] != 1 && a[0] != 2 { return EBADF; }
            if a[2] > 16 { return EINVAL; }
            let mut total = 0usize;
            for i in 0..a[2] {
                let mut iov = [0u8; 16];
                if !copy_from_user(root, a[1] + 16 * i, &mut iov) { return EFAULT; }
                let (base, len) = (usize::from_le_bytes(iov[..8].try_into().unwrap()), usize::from_le_bytes(iov[8..].try_into().unwrap()));
                if len > 4096 { return EINVAL; }
                if !user_to_console(root, base, len) { return if total > 0 { total as isize } else { EFAULT }; }
                total += len;
            }
            total as isize
        }
        29 => ENOTTY,                                                                    // ioctl: no terminals
        73 | 124 => 0,                                                                   // ppoll (nothing to wait for) / sched_yield
        96 | 178 => pid,                                                                 // set_tid_address / gettid
        101 => {                                                                         // nanosleep: spins, there is no scheduler yet
            let mut ts = [0u8; 16];
            if !copy_from_user(root, a[0], &mut ts) { return EFAULT; }
            let (sec, nsec) = (u64::from_le_bytes(ts[..8].try_into().unwrap()), u64::from_le_bytes(ts[8..].try_into().unwrap()));
            if nsec >= 1_000_000_000 || sec > 5 { return EINVAL; }
            let until = rdtime() + (sec * 1_000_000_000 + nsec) / 100;
            while rdtime() < until {}
            0
        }
        113 => {                                                                         // clock_gettime: CLOCK_REALTIME(0) and CLOCK_MONOTONIC(1) both count from boot
            if a[0] > 1 { return EINVAL; }
            let t = rdtime();
            let mut ts = [0u8; 16];
            ts[..8].copy_from_slice(&(t / 10_000_000).to_le_bytes()); ts[8..].copy_from_slice(&((t % 10_000_000) * 100).to_le_bytes());
            if copy_to_user(root, a[1], &ts) { 0 } else { EFAULT }
        }
        160 => {                                                                         // uname
            let mut u = [0u8; 65 * 6];
            for (i, s) in ["Pomelo", "pomelo", "0.1-rv64", "phase 6", "riscv64", ""].iter().enumerate() { u[65 * i..65 * i + s.len()].copy_from_slice(s.as_bytes()); }
            if copy_to_user(root, a[0], &u) { 0 } else { EFAULT }
        }
        172 => pid,
        173 | 174 | 175 | 176 | 177 => 0,                                                // getppid, uid, euid, gid, egid
        214 => sys_brk(root, a[0]),
        215 => sys_munmap(root, a[0], a[1]),
        222 => sys_mmap(root, a[1], a[2], a[3], a[4] as i32 as isize),
        226 => sys_mprotect(root, a[0], a[1], a[2]),
        278 => {                                                                         // getrandom: xorshift seeded from the timer, NOT cryptographically secure
            if a[1] > 4096 { return EINVAL; }
            let mut buf = [0u8; 256]; let mut done = 0;
            while done < a[1] { let k = (a[1] - done).min(256); for c in buf[..k].chunks_mut(8) { let r = next_random().to_le_bytes(); c.copy_from_slice(&r[..c.len()]); } if !copy_to_user(root, a[0] + done, &buf[..k]) { return EFAULT; } done += k; }
            a[1] as isize
        }
        _ => ENOSYS,
    }
}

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
                93 | 94 => { EXIT_CODE.store(f.x[10], Ordering::SeqCst); KILLED.store(0, Ordering::SeqCst); finish_process(f); }
                n => { let args = [f.x[10], f.x[11], f.x[12], f.x[13], f.x[14], f.x[15]]; f.x[10] = syscall(n, args) as usize; }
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
const MAX_TRACK: usize = 1100;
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
        // Reuse a slot emptied by munmap before growing the list.
        let used = TRACK_N.load(Ordering::SeqCst);
        let slot = (0..used).find(|&i| unsafe { (&raw const TRACK as *const usize).add(i).read() } == 0);
        match slot {
            Some(i) => unsafe { (&raw mut TRACK as *mut usize).add(i).write(p) },
            None => {
                if used >= MAX_TRACK { let _ = writeln!(Uart, "process frame list full"); poweroff(); }
                TRACK_N.store(used + 1, Ordering::SeqCst);
                unsafe { (&raw mut TRACK as *mut usize).add(used).write(p) };
            }
        }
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
    let mut freed = 0; for i in 0..n { let f = unsafe { (&raw const TRACK as *const usize).add(i).read() }; if f != 0 { free_frame(f); freed += 1; } }
    freed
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
    enter_user(root, USER_CODE, USER_TOP)
}

/// Switches to the process page table and drops to U-mode at `entry` with stack pointer `usp`.
fn enter_user(root: usize, entry: usize, usp: usize) -> ! {
    CUR_ROOT.store(root, Ordering::SeqCst);
    let satp = (8usize << 60) | (root >> 12);
    let ktop = core::ptr::addr_of!(__stack_top) as usize;
    unsafe {
        asm!(
            "csrw sscratch, {ktop}",
            "csrw sepc, {entry}",
            "li t0, {clr}", "csrc sstatus, t0",
            "csrw satp, {satp}", "sfence.vma",
            "mv sp, {usp}",
            "sret",
            ktop = in(reg) ktop, entry = in(reg) entry, satp = in(reg) satp, usp = in(reg) usp,
            clr = const (SPP | SPIE | SIE | SUM),
            options(noreturn)
        );
    }
}

// ---- ELF loader --------------------------------------------------------------------------------------------------
static HELLO: &[u8] = include_bytes!("../user/target/riscv64gc-unknown-none-elf/release/hello");
static SYSDEMO: &[u8] = include_bytes!("../user/target/riscv64gc-unknown-none-elf/release/sysdemo");

#[derive(Clone, Copy, Default)]
struct Seg { vaddr: usize, off: usize, filesz: usize, memsz: usize, flags: u32 }
const MAX_SEGS: usize = 8;
struct Plan { entry: usize, n: usize, segs: [Seg; MAX_SEGS] }

fn le(d: &[u8], o: usize, n: usize) -> Option<u64> {
    let b = d.get(o..o.checked_add(n)?)?;
    Some(b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64))
}

/// Validates a static RISC-V ELF64 executable without allocating anything.  Every offset and size comes from the file,
/// so every arithmetic step is checked.
fn plan_elf(d: &[u8]) -> Result<Plan, &'static str> {
    if d.len() < 64 { return Err("ELF header truncated"); }
    if d[..4] != [0x7f, b'E', b'L', b'F'] { return Err("not an ELF file"); }
    if d[4] != 2 { return Err("not a 64-bit ELF"); }
    if d[5] != 1 { return Err("not little-endian"); }
    if d[6] != 1 { return Err("bad ELF version"); }
    if le(d, 16, 2) != Some(2) { return Err("not a static executable (ET_EXEC)"); }
    if le(d, 18, 2) != Some(243) { return Err("not a RISC-V executable"); }
    let entry = le(d, 24, 8).ok_or("ELF header truncated")?;
    let phoff = le(d, 32, 8).ok_or("ELF header truncated")?;
    if le(d, 54, 2) != Some(56) { return Err("unexpected program header size"); }
    let phnum = le(d, 56, 2).ok_or("ELF header truncated")?;
    if phnum == 0 || phnum > 16 { return Err("bad program header count"); }
    let phend = phoff.checked_add(phnum * 56).ok_or("program headers outside the file")?;
    if phend > d.len() as u64 { return Err("program headers outside the file"); }
    let (phoff, entry) = (phoff as usize, entry as usize);
    let mut plan = Plan { entry, n: 0, segs: [Seg::default(); MAX_SEGS] };
    let mut pages = 0usize;
    for i in 0..phnum as usize {
        let h = phoff + 56 * i;
        let (t, flags) = (le(d, h, 4).unwrap() as u32, le(d, h + 4, 4).unwrap() as u32);
        match t {
            1 => {
                let (off, vaddr, filesz, memsz) = (le(d, h + 8, 8).unwrap(), le(d, h + 16, 8).unwrap(), le(d, h + 32, 8).unwrap(), le(d, h + 40, 8).unwrap());
                if memsz == 0 { continue; }
                if filesz > memsz { return Err("segment file size exceeds its memory size"); }
                if memsz > (4 << 20) { return Err("segment larger than 4 MiB"); }
                if flags & 2 != 0 && flags & 1 != 0 { return Err("segment is both writable and executable"); }
                let end = vaddr.checked_add(memsz).ok_or("segment address overflow")?;
                if vaddr < USER_LO as u64 || end > USER_IMAGE_END as u64 { return Err("segment outside user address space"); }
                let fend = off.checked_add(filesz).ok_or("segment file range overflow")?;
                if fend > d.len() as u64 { return Err("segment data outside the file"); }
                if plan.n == MAX_SEGS { return Err("too many loadable segments"); }
                let (v, m) = (vaddr as usize, memsz as usize);
                let (p0, p1) = (v >> 12, (v + m + 0xfff) >> 12);
                for s in &plan.segs[..plan.n] { let (q0, q1) = (s.vaddr >> 12, (s.vaddr + s.memsz + 0xfff) >> 12); if p0 < q1 && q0 < p1 { return Err("two segments share a page"); } }
                pages += p1 - p0;
                if pages > 1024 { return Err("image larger than 4 MiB"); }
                plan.segs[plan.n] = Seg { vaddr: v, off: off as usize, filesz: filesz as usize, memsz: m, flags };
                plan.n += 1;
            }
            2 | 3 => return Err("dynamic linking is not supported"),
            7 => return Err("thread-local storage is not supported"),
            0x6474e551 => { if flags & 1 != 0 { return Err("executable stack requested"); } }
            _ => {}
        }
    }
    if plan.n == 0 { return Err("no loadable segments"); }
    if !plan.segs[..plan.n].iter().any(|s| s.flags & 1 != 0 && entry >= s.vaddr && entry - s.vaddr < s.filesz) { return Err("entry point is not in an executable segment"); }
    Ok(plan)
}

/// Loads a validated image into a fresh address space: (root table, entry, initial stack pointer).
fn load_elf(d: &[u8]) -> Result<(usize, usize, usize), &'static str> {
    let plan = plan_elf(d)?;
    TRACK_N.store(0, Ordering::SeqCst);
    TRACKING.store(1, Ordering::SeqCst);
    reset_mem();
    let root = alloc_frame();
    unsafe {
        let k = &raw const ROOT;
        (root as *mut u64).write((*k).0[0]);
        (root as *mut u64).add(2).write((*k).0[2]);
    }
    for s in &plan.segs[..plan.n] {
        let fl = R | U | if s.flags & 2 != 0 { W } else { 0 } | if s.flags & 1 != 0 { X } else { 0 };
        for page in (s.vaddr >> 12)..((s.vaddr + s.memsz + 0xfff) >> 12) {
            let frame = alloc_frame(); // zero-filled: covers .bss and the unused tail of a page
            let pva = page << 12;
            let (lo, hi) = (pva.max(s.vaddr), (pva + 4096).min(s.vaddr + s.filesz));
            if lo < hi { unsafe { core::ptr::copy_nonoverlapping(d.as_ptr().add(s.off + (lo - s.vaddr)), (frame + (lo - pva)) as *mut u8, hi - lo) }; }
            map_page(root, pva, frame, fl);
        }
    }
    // Two stack pages with a System V style start: argc, argv[0], NULL, envp NULL, auxv (AT_PAGESZ, AT_NULL).
    let (s0, s1) = (alloc_frame(), alloc_frame());
    map_page(root, ESTACK_TOP - 8192, s0, R | W | U);
    map_page(root, ESTACK_TOP - 4096, s1, R | W | U);
    let name = b"/hello\0";
    let name_va = ESTACK_TOP - 16;
    let sp = ESTACK_TOP - 128;
    let words: [usize; 8] = [1, name_va, 0, 0, 6, 4096, 0, 0];
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), (s1 + (name_va & 0xfff)) as *mut u8, name.len());
        for (i, w) in words.iter().enumerate() { ((s1 + (sp & 0xfff) + 8 * i) as *mut usize).write(*w); }
    }
    Ok((root, plan.entry, sp))
}

fn spawn_elf(d: &[u8]) -> ! {
    match load_elf(d) {
        Ok((root, entry, sp)) => {
            let pid = CUR_PID.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = writeln!(Uart, "spawn pid {} from ELF ({} bytes, entry {:#x}), frames in use {}", pid, d.len(), entry, FRAMES.load(Ordering::SeqCst));
            enter_user(root, entry, sp)
        }
        Err(m) => { let _ = writeln!(Uart, "ELF load failed: {}", m); poweroff() }
    }
}

static mut EBUF: [u8; 32768] = [0; 32768];
fn put(b: &mut [u8], o: usize, n: usize, v: u64) { for i in 0..n { b[o + i] = (v >> (8 * i)) as u8; } }

/// Feeds deliberately damaged copies of the test ELF to the validator; every one must be rejected, the original accepted.
fn elf_selftest() -> bool {
    let mut u = Uart;
    if HELLO.len() > 32768 { let _ = writeln!(u, "ELF selftest: test image too large"); return false; }
    let good = match plan_elf(HELLO) { Ok(p) => p, Err(m) => { let _ = writeln!(u, "ELF selftest: the good image was rejected: {}", m); return false; } };
    let ph = le(HELLO, 32, 8).unwrap() as usize;
    let np = le(HELLO, 56, 2).unwrap() as usize;
    let find = |pred: &dyn Fn(u32, u32) -> bool| (0..np).find(|&i| pred(le(HELLO, ph + 56 * i, 4).unwrap() as u32, le(HELLO, ph + 56 * i + 4, 4).unwrap() as u32)).map(|i| ph + 56 * i);
    let text = find(&|t, f| t == 1 && f & 1 != 0).unwrap();
    let data = find(&|t, f| t == 1 && f & 2 != 0).unwrap();
    let other = find(&|t, _| t != 1);
    let len = HELLO.len();
    let mut cases: [(&str, &dyn Fn(&mut [u8]) -> usize); 22] = [
        ("truncated header", &|_| 63), ("bad magic", &|b| { b[0] = 0; len }), ("32-bit class", &|b| { b[4] = 1; len }), ("big-endian", &|b| { b[5] = 2; len }),
        ("x86-64 machine", &|b| { put(b, 18, 2, 62); len }), ("shared object type", &|b| { put(b, 16, 2, 3); len }), ("bad phentsize", &|b| { put(b, 54, 2, 32); len }),
        ("zero phnum", &|b| { put(b, 56, 2, 0); len }), ("phnum 200", &|b| { put(b, 56, 2, 200); len }), ("phoff past the end", &|b| { put(b, 32, 8, len as u64 + 1); len }),
        ("phoff overflow", &|b| { put(b, 32, 8, u64::MAX); len }), ("segment in kernel space", &|b| { put(b, text + 16, 8, 0x8000_0000); len }),
        ("segment below user space", &|b| { put(b, text + 16, 8, 0x1000); len }), ("writable + executable", &|b| { put(b, text + 4, 4, 7); len }),
        ("filesz > memsz", &|b| { let m = le(b, text + 40, 8).unwrap(); put(b, text + 32, 8, m + 1); len }), ("file offset past the end", &|b| { put(b, text + 8, 8, len as u64); len }),
        ("memsz 1 TiB", &|b| { put(b, data + 40, 8, 1 << 40); len }), ("overlapping segments", &|b| { let v = le(b, text + 16, 8).unwrap(); put(b, data + 16, 8, v); len }),
        ("entry outside segments", &|b| { put(b, 24, 8, 0x6000_0000); len }), ("address overflow", &|b| { put(b, data + 16, 8, u64::MAX - 10); put(b, data + 40, 8, 100); len }),
        ("PT_INTERP", &|b| { if let Some(o) = other { put(b, o, 4, 3); } else { put(b, 0, 1, 0); } len }), ("executable stack", &|b| { if let Some(o) = other { put(b, o + 4, 4, 7); } else { put(b, 0, 1, 0); } len }),
    ];
    let mut rejected = 0;
    for (name, f) in cases.iter_mut() {
        let buf = unsafe { &mut *(&raw mut EBUF) };
        buf[..len].copy_from_slice(HELLO);
        let n = f(&mut buf[..len]);
        match plan_elf(&buf[..n]) { Err(m) => { rejected += 1; let _ = writeln!(u, "  rejected {:<26} {}", name, m); } Ok(_) => { let _ = writeln!(u, "  ACCEPTED {}", name); } }
    }
    let _ = writeln!(u, "ELF loader: {} of {} damaged images rejected; the good image has {} segments, entry {:#x}", rejected, cases.len(), good.n, good.entry);
    rejected == cases.len() && good.n == 3 && FRAMES.load(Ordering::SeqCst) == 0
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
        2 => {
            let _ = writeln!(u, "pid {} killed by scause {} stval {:#x} (want 13, 0x80200000)", pid, k.wrapping_sub(1), KILL_STVAL.load(Ordering::SeqCst));
            k == 14 && KILL_STVAL.load(Ordering::SeqCst) == 0x8020_0000
        }
        5 => {
            let c = EXIT_CODE.load(Ordering::SeqCst);
            let _ = writeln!(u, "pid {} (sysdemo) exited with code {} (want 0 = no failed checks)", pid, c);
            k == 0 && c == 0
        }
        _ => {
            let c = EXIT_CODE.load(Ordering::SeqCst);
            let _ = writeln!(u, "pid {} (ELF) exited with code {} (want 168 = number of primes below 1000)", pid, c);
            k == 0 && c == 168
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
            2 | 3 => spawn_elf(HELLO),
            4 => spawn_elf(SYSDEMO),
            _ => {
                let ok = GOOD.load(Ordering::SeqCst) == 6 && FRAMES.load(Ordering::SeqCst) == 0;
                let _ = writeln!(Uart, "frames in use at end: {} (want 0)", FRAMES.load(Ordering::SeqCst));
                let _ = writeln!(Uart, "{}", if ok { "rv64: phase 6 OK" } else { "rv64: phase 6 FAILED" });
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

    // Phases 3-5: processes and the ELF loader.  Interrupts stay off from here on.
    unsafe { asm!("csrc sstatus, {}", in(reg) SIE) };
    if elf_selftest() { GOOD.fetch_add(1, Ordering::SeqCst); }
    run_next()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Uart, "PANIC");
    poweroff()
}
