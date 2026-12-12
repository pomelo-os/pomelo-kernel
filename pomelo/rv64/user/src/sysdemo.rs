// SPDX-License-Identifier: GPL-2.0-only
//! Exercises the Linux system calls of the rv64 kernel from a static ELF.  Prints PASS/FAIL per check and exits with
//! the number of failures.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};

global_asm!(".section .text.start", ".globl _start", "_start:", "  call main", "  li a7, 94", "  ecall", "1: j 1b");

fn sys6(n: usize, a: [usize; 6]) -> isize {
    let r: isize;
    unsafe { asm!("ecall", inlateout("a0") a[0] as isize => r, in("a1") a[1], in("a2") a[2], in("a3") a[3], in("a4") a[4], in("a5") a[5], in("a7") n, options(nostack)) };
    r
}
fn sys(n: usize, a0: usize, a1: usize, a2: usize) -> isize { sys6(n, [a0, a1, a2, 0, 0, 0]) }

struct Out;
impl Write for Out { fn write_str(&mut self, s: &str) -> fmt::Result { sys(64, 1, s.as_ptr() as usize, s.len()); Ok(()) } }

static mut FAILS: usize = 0;
fn check(name: &str, ok: bool) {
    let mut o = Out;
    let _ = writeln!(o, "{} {}", if ok { "PASS" } else { "FAIL" }, name);
    if !ok { unsafe { FAILS += 1 } }
}

const EINVAL: isize = -22; const EFAULT: isize = -14; const EBADF: isize = -9; const ENOMEM: isize = -12; const ENOTTY: isize = -25; const ENOSYS: isize = -38;
const MAP_PRIVATE: usize = 2; const MAP_ANON: usize = 0x20;

fn mmap(len: usize, prot: usize) -> isize { sys6(222, [0, len, prot, MAP_PRIVATE | MAP_ANON, usize::MAX, 0]) }

#[unsafe(no_mangle)]
extern "C" fn main() -> usize {
    // brk
    let base = sys(214, 0, 0, 0) as usize;
    check("brk(0) returns the heap base", base >= 0x5000_0000 && base < 0x6000_0000);
    check("brk grows by 10000 bytes", sys(214, base + 10000, 0, 0) as usize == base + 10000);
    unsafe { for i in 0..10000usize { *((base + i) as *mut u8) = (i % 251) as u8 } }
    let ok = unsafe { (0..10000usize).all(|i| *((base + i) as *const u8) == (i % 251) as u8) };
    check("heap memory keeps what was written", ok);
    check("brk shrinks to 100 bytes", sys(214, base + 100, 0, 0) as usize == base + 100);
    check("brk regrows", sys(214, base + 10000, 0, 0) as usize == base + 10000);
    check("regrown heap is zero-filled", unsafe { (100..10000usize).all(|i| *((base + i) as *const u8) == 0) });
    check("brk past the 1 MiB limit fails and returns the current break", sys(214, base + (4 << 20), 0, 0) as usize == base + 10000);
    // mmap / mprotect / munmap
    let m = mmap(3 * 4096, 3);
    check("mmap of 3 pages succeeds, page aligned", m > 0 && (m as usize) % 4096 == 0);
    let m = m as usize;
    check("mmap pages are zero", unsafe { (0..3 * 4096usize).all(|i| *((m + i) as *const u8) == 0) });
    unsafe { *((m + 2 * 4096 + 7) as *mut u8) = 0x5a; }
    check("mmap memory is writable", unsafe { *((m + 2 * 4096 + 7) as *const u8) } == 0x5a);
    check("mmap with write+execute is refused (W^X)", mmap(4096, 6) == EINVAL);
    check("mmap of a file descriptor is refused", sys6(222, [0, 4096, 3, MAP_PRIVATE, 3, 0]) == EBADF);
    check("mmap of 0 bytes is refused", mmap(0, 3) == EINVAL);
    check("mmap larger than the 2 MiB budget fails", mmap(4 << 20, 3) == EINVAL || mmap(4 << 20, 3) == ENOMEM);
    check("mprotect to read-only", sys(226, m, 4096, 1) == 0);
    check("mprotect to write+execute is refused", sys(226, m, 4096, 6) == EINVAL);
    check("mprotect of unmapped memory fails", sys(226, 0x6800_0000, 4096, 1) == ENOMEM);
    check("munmap of the middle page", sys(215, m + 4096, 4096, 0) == 0);
    check("munmap with an unaligned address is refused", sys(215, m + 1, 4096, 0) == EINVAL);
    for _ in 0..40 { let t = mmap(16 * 4096, 3); if t < 0 { break; } sys(215, t as usize, 16 * 4096, 0); }
    check("mmap/munmap 40 times does not run the budget out", mmap(16 * 4096, 3) > 0);
    // writev
    let (a, b, c) = (b"ab", b"cd", b"ef\n");
    let iov: [[usize; 2]; 3] = [[a.as_ptr() as usize, 2], [b.as_ptr() as usize, 2], [c.as_ptr() as usize, 3]];
    check("writev of three buffers returns 7", sys(66, 1, iov.as_ptr() as usize, 3) == 7);
    let bad: [[usize; 2]; 1] = [[0x8020_0000, 4]];
    check("writev from a kernel address returns EFAULT", sys(66, 1, bad.as_ptr() as usize, 1) == EFAULT);
    check("write to an unopened descriptor returns EBADF", sys(64, 5, a.as_ptr() as usize, 2) == EBADF);
    // time
    let mut t0 = [0u64; 2]; let mut t1 = [0u64; 2];
    check("clock_gettime", sys(113, 1, t0.as_mut_ptr() as usize, 0) == 0);
    let req = [0u64, 10_000_000]; // 10 ms
    check("nanosleep(10 ms)", sys(101, req.as_ptr() as usize, 0, 0) == 0);
    sys(113, 1, t1.as_mut_ptr() as usize, 0);
    let ns = (t1[0] - t0[0]) * 1_000_000_000 + t1[1] - t0[1];
    check("the sleep took between 10 ms and 500 ms", ns >= 10_000_000 && ns < 500_000_000);
    let mut o = Out; let _ = writeln!(o, "  measured {} us", ns / 1000);
    // identity, random, uname, misc
    let mut r1 = [0u8; 16]; let mut r2 = [0u8; 16];
    check("getrandom returns 16 bytes", sys(278, r1.as_mut_ptr() as usize, 16, 0) == 16);
    sys(278, r2.as_mut_ptr() as usize, 16, 0);
    check("two getrandom calls differ and are not all zero", r1 != r2 && r1 != [0u8; 16]);
    let mut u = [0u8; 65 * 6];
    check("uname", sys(160, u.as_mut_ptr() as usize, 0, 0) == 0 && &u[65 * 4..65 * 4 + 7] == b"riscv64");
    let pid = sys(172, 0, 0, 0);
    check("gettid and set_tid_address equal getpid", sys(178, 0, 0, 0) == pid && sys(96, 0, 0, 0) == pid);
    check("getuid is 0", sys(174, 0, 0, 0) == 0);
    check("ioctl returns ENOTTY", sys(29, 1, 0x5413, 0) == ENOTTY);
    let mut buf = [0u8; 8];
    check("read from stdin returns end of file", sys(63, 0, buf.as_mut_ptr() as usize, 8) == 0);
    check("an unknown system call returns ENOSYS", sys(999, 0, 0, 0) == ENOSYS);
    unsafe { FAILS }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { sys(93, 101, 0, 0); loop {} }
