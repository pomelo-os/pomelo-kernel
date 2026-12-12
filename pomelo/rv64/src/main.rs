// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! RV64 phase 1: entered in S-mode by OpenSBI (a0 = hart id, a1 = DTB), prints over the 16550 UART of QEMU virt
//! (0x1000_0000), reads a few CSRs and powers off through the SBI SRST extension.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};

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
    poweroff()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Uart, "PANIC");
    poweroff()
}
