// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! RV64 phase 1: entered in S-mode by OpenSBI (a0 = hart id, a1 = DTB), prints over the 16550 UART of QEMU virt
//! (0x1000_0000), reads a few CSRs and powers off through the SBI SRST extension.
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

// Trap entry: saves x1..x31 + sepc/scause/stval into a 36*8-byte frame on the current stack, calls trap_handler(&mut frame).
global_asm!(
    ".section .text",
    ".balign 4",
    ".globl trap_entry",
    "trap_entry:",
    "  addi sp, sp, -288",
    "  sd x1, 8(sp)",  "  sd x3, 24(sp)", "  sd x4, 32(sp)", "  sd x5, 40(sp)", "  sd x6, 48(sp)", "  sd x7, 56(sp)",
    "  sd x8, 64(sp)", "  sd x9, 72(sp)", "  sd x10, 80(sp)", "  sd x11, 88(sp)", "  sd x12, 96(sp)", "  sd x13, 104(sp)",
    "  sd x14, 112(sp)", "  sd x15, 120(sp)", "  sd x16, 128(sp)", "  sd x17, 136(sp)", "  sd x18, 144(sp)",
    "  sd x19, 152(sp)", "  sd x20, 160(sp)", "  sd x21, 168(sp)", "  sd x22, 176(sp)", "  sd x23, 184(sp)",
    "  sd x24, 192(sp)", "  sd x25, 200(sp)", "  sd x26, 208(sp)", "  sd x27, 216(sp)", "  sd x28, 224(sp)",
    "  sd x29, 232(sp)", "  sd x30, 240(sp)", "  sd x31, 248(sp)",
    "  addi t0, sp, 288",
    "  sd t0, 16(sp)",              // x2 = interrupted sp
    "  csrr t0, sepc",   "  sd t0, 256(sp)",
    "  csrr t0, scause", "  sd t0, 264(sp)",
    "  csrr t0, stval",  "  sd t0, 272(sp)",
    "  mv a0, sp",
    "  call trap_handler",
    "  ld t0, 256(sp)", "  csrw sepc, t0",
    "  ld x1, 8(sp)",  "  ld x3, 24(sp)", "  ld x4, 32(sp)", "  ld x5, 40(sp)", "  ld x6, 48(sp)", "  ld x7, 56(sp)",
    "  ld x8, 64(sp)", "  ld x9, 72(sp)", "  ld x10, 80(sp)", "  ld x11, 88(sp)", "  ld x12, 96(sp)", "  ld x13, 104(sp)",
    "  ld x14, 112(sp)", "  ld x15, 120(sp)", "  ld x16, 128(sp)", "  ld x17, 136(sp)", "  ld x18, 144(sp)",
    "  ld x19, 152(sp)", "  ld x20, 160(sp)", "  ld x21, 168(sp)", "  ld x22, 176(sp)", "  ld x23, 184(sp)",
    "  ld x24, 192(sp)", "  ld x25, 200(sp)", "  ld x26, 208(sp)", "  ld x27, 216(sp)", "  ld x28, 224(sp)",
    "  ld x29, 232(sp)", "  ld x30, 240(sp)", "  ld x31, 248(sp)",
    "  addi sp, sp, 288",
    "  sret",
);

#[repr(C)]
pub struct Frame { x: [usize; 32], sepc: usize, scause: usize, stval: usize }

unsafe extern "C" { fn trap_entry(); }
static TICKS: AtomicUsize = AtomicUsize::new(0);
static EBREAKS: AtomicUsize = AtomicUsize::new(0);
static LOADFAULTS: AtomicUsize = AtomicUsize::new(0);
const TICK_CYCLES: u64 = 100_000; // 10 ms at the 10 MHz timebase of QEMU virt

fn rdtime() -> u64 { let t: u64; unsafe { asm!("rdtime {}", out(reg) t) }; t }

fn set_timer(at: u64) { sbi_call(0x5449_4D45, 0, at as usize, 0); }

/// Length of the instruction at `pc` (2 for compressed, 4 otherwise).
fn insn_len(pc: usize) -> usize { if unsafe { (pc as *const u16).read() } & 3 == 3 { 4 } else { 2 } }

#[unsafe(no_mangle)]
extern "C" fn trap_handler(f: &mut Frame) {
    let interrupt = f.scause >> 63 != 0;
    let code = f.scause & 0xfff;
    match (interrupt, code) {
        (true, 5) => {
            // Supervisor timer: re-arm until three ticks have been counted, then stop asking.
            let n = TICKS.fetch_add(1, Ordering::SeqCst) + 1;
            if n < 3 { set_timer(rdtime() + TICK_CYCLES); } else { set_timer(u64::MAX); }
        }
        (false, 3) => { EBREAKS.fetch_add(1, Ordering::SeqCst); f.sepc += insn_len(f.sepc); }
        (false, 13) => { LOADFAULTS.fetch_add(1, Ordering::SeqCst); LAST_FAULT.store(f.stval, Ordering::SeqCst); f.sepc += insn_len(f.sepc); }
        _ => {
            let _ = writeln!(Uart, "unhandled trap scause {:#x} sepc {:#x} stval {:#x}", f.scause, f.sepc, f.stval);
            poweroff();
        }
    }
}

static LAST_FAULT: AtomicUsize = AtomicUsize::new(0);

// Sv39 root table.  Gigapage leaves, identity mapped: VA 0..1G (devices, UART), 2G..3G (RAM, the kernel).  1G..2G is left
// unmapped on purpose so that the load-page-fault path can be exercised.  PTE bits: V=1 R=2 W=4 X=8 A=0x40 D=0x80.
#[repr(C, align(4096))]
struct Table([u64; 512]);
static mut ROOT: Table = Table([0; 512]);

fn enable_sv39() {
    const LEAF: u64 = 0x1 | 0x2 | 0x4 | 0x8 | 0x40 | 0x80;
    unsafe {
        let root = &raw mut ROOT;
        (*root).0[0] = LEAF;                      // 0x0000_0000.. -> 0x0000_0000.. (1 GiB, devices)
        (*root).0[2] = (0x8000_0000u64 >> 2) | LEAF; // PPN = pa >> 12 placed at bit 10 => pa >> 2
        let satp = (8u64 << 60) | ((root as u64) >> 12);
        asm!("csrw satp, {}", "sfence.vma", in(reg) satp);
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

    // Phase 2: traps, timer interrupts, Sv39.
    unsafe { asm!("csrw stvec, {}", in(reg) trap_entry as *const () as usize) };
    unsafe { asm!("ebreak") };
    unsafe { asm!("ebreak") };
    let _ = writeln!(u, "ebreak handled {} times (want 2)", EBREAKS.load(Ordering::SeqCst));

    unsafe {
        asm!("csrs sie, {}", in(reg) 1usize << 5);   // STIE
        asm!("csrs sstatus, {}", in(reg) 1usize << 1); // SIE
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
    poweroff()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Uart, "PANIC");
    poweroff()
}
