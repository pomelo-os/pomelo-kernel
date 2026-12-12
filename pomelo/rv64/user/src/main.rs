// SPDX-License-Identifier: GPL-2.0-only
//! Test program for the rv64 ELF loader: uses .text, .rodata, initialised .data and zero-filled .bss, the initial stack
//! (argc, argv, auxv) and three Linux system calls (write 64, getpid 172, exit 93).
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};

global_asm!(
    ".section .text.start",
    ".globl _start",
    "_start:",
    "  mv a0, sp",       // pointer to argc
    "  call main",
    "  li a7, 93",       // exit(a0)
    "  ecall",
    "1: j 1b",
);

fn sys(n: usize, a0: usize, a1: usize, a2: usize) -> usize {
    let r;
    unsafe { asm!("ecall", inlateout("a0") a0 => r, in("a1") a1, in("a2") a2, in("a7") n, options(nostack)) };
    r
}

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result { sys(64, 1, s.as_ptr() as usize, s.len()); Ok(()) }
}

static GREETING: &str = "hello from a static RV64 ELF\n";   // .rodata
static mut COUNTER: u32 = 41;                                // .data
static mut SIEVE: [u8; 1000] = [0; 1000];                    // .bss

#[unsafe(no_mangle)]
extern "C" fn main(sp: *const usize) -> usize {
    let mut o = Out;
    let _ = o.write_str(GREETING);
    // argc, argv[0], and the auxiliary vector as the kernel built them on the stack.
    let argc = unsafe { *sp };
    let argv0 = unsafe { *sp.add(1) } as *const u8;
    let mut n = 0; while unsafe { *argv0.add(n) } != 0 { n += 1; }
    let name = unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(argv0, n)) };
    let mut p = unsafe { sp.add(1 + argc + 1) };           // skip argv and its NULL
    while unsafe { *p } != 0 { p = unsafe { p.add(1) }; }  // skip envp
    p = unsafe { p.add(1) };
    let mut aux = 0; let mut pagesz = 0;
    while unsafe { *p } != 0 { if unsafe { *p } == 6 { pagesz = unsafe { *p.add(1) }; } aux += 1; p = unsafe { p.add(2) }; }
    let _ = writeln!(o, "argc={} argv[0]={} auxv entries={} AT_PAGESZ={} pid={}", argc, name, aux, pagesz, sys(172, 0, 0, 0));
    let (r1, r2) = (sys(64, 1, 0x8020_0000, 4) as isize, sys(64, 1, 0x5000_0000, 1) as isize);
    let _ = writeln!(o, "write from a kernel address: {}, from an unmapped address: {} (want -14 -14)", r1, r2);
    unsafe {
        let before = COUNTER; COUNTER += 1; let after = COUNTER;
        let zero = (*(&raw const SIEVE)).iter().all(|&b| b == 0);
        let _ = writeln!(o, "data counter {} -> {}, bss zero-filled: {}", before, after, zero);
        let s = &mut *(&raw mut SIEVE);
        let (mut count, mut sum) = (0usize, 0usize);
        for i in 2..1000usize { if s[i] == 0 { count += 1; sum += i; let mut j = i * i; while j < 1000 { s[j] = 1; j += i; } } }
        let _ = writeln!(o, "primes below 1000: {}, sum {}", count, sum);
        count
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { sys(93, 101, 0, 0); loop {} }
