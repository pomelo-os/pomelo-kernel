// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! 32-bit (compatibility mode) support: the "wow" system call gate. See docs/WOW64.md.
//!
//! A 32-bit process is an ordinary Pomelo process whose saved user frame has `cs == USER_CS32`. It is entered from a
//! 64-bit program (the PE loader) with `pomelo_enter32(entry, esp, eax)` and talks to the kernel with `int 0x80`:
//!
//! | eax   | call                                   | maps to (x86_64 number)                |
//! |-------|----------------------------------------|----------------------------------------|
//! | 1     | exit_group(ebx)                        | 231                                    |
//! | 2     | exit(ebx) (this thread only)           | 60                                     |
//! | 3,4   | read, write (fd, buf, count)           | 0, 1                                   |
//! | 5,6   | open(path, flags, mode), close(fd)     | 2, 3                                   |
//! | 20    | getpid                                 | 39                                     |
//! | 90    | mmap(addr,len,prot,flags,fd,off)       | 9 (MAP_32BIT added unless MAP_FIXED)   |
//! | 91    | munmap                                 | 11                                     |
//! | 125   | mprotect                               | 10                                     |
//! | 158   | sched_yield                            | 24                                     |
//! | 162   | nanosleep(64-bit timespec *, *)        | 35                                     |
//! | 224   | gettid                                 | 186                                    |
//! | 240   | futex(uaddr,op,val,timeout,uaddr2,v3) | 202                                    |
//! | 243   | set_thread_area(struct user_desc *)    | 205                                    |
//! | 265   | clock_gettime(clk, 64-bit timespec *)  | 228                                    |
//! | 0x100 | gateway: ebx -> u64[7] {nr, a1..a6}    | any x86_64 number, 64-bit clean args   |
//!
//! Arguments are ebx, ecx, edx, esi, edi, ebp (zero-extended). The result is edx:eax (a 64-bit value; errors are
//! -errno sign-extended, so eax alone suffices for calls that return a 32-bit value). All other registers are kept.
//! Structures (timespec, ...) use the x86_64 layout, because the call is simply forwarded to the 64-bit handler.

use super::{Flow, dispatch, uread, uwrite};
use crate::arch::gdt;
use crate::arch::trap::TrapFrame;
use crate::errno::*;
use crate::task::{self, Process};

const GATEWAY: u64 = 0x100;
const MAP_FIXED: u64 = 0x10;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MAP_32BIT: u64 = 0x40;

/// `int 0x80` from the 32-bit code segment.
pub fn handle(tf: &mut TrapFrame) {
    let p = task::current();
    let (a1, a2, a3, a4, a5, a6) = (tf.rbx & 0xffff_ffff, tf.rcx & 0xffff_ffff, tf.rdx & 0xffff_ffff,
        tf.rsi & 0xffff_ffff, tf.rdi & 0xffff_ffff, tf.rbp & 0xffff_ffff);
    let nr = tf.rax & 0xffff_ffff;
    if nr == 0x101 || nr == 0x102 {
        // exception dispatch (wow_exc.rs): 0x101 register the dispatcher, 0x102 NtContinue
        let r = if nr == 0x101 { super::wow_exc::set_handler(&p, a1) } else { super::wow_exc::cont(&p, tf, a1) };
        if let Err(e) = r {
            tf.rax = -(e.0 as i64) as u64 & 0xffff_ffff;
        } else if nr == 0x101 {
            tf.rax = 0;
        }
        return;
    }
    if nr == 0x103 {
        tf.rax = match super::wow_exc::set_signal_handler(&p, a1) {
            Ok(()) => 0,
            Err(e) => -(e.0 as i64) as u64 & 0xffff_ffff,
        };
        return;
    }
    let mapped: Option<(u64, [u64; 6])> = match nr {
        1 => Some((231, [a1, 0, 0, 0, 0, 0])),
        2 => Some((60, [a1, 0, 0, 0, 0, 0])),
        3 => Some((0, [a1, a2, a3, 0, 0, 0])),
        4 => Some((1, [a1, a2, a3, 0, 0, 0])),
        5 => Some((2, [a1, a2, a3, 0, 0, 0])),
        6 => Some((3, [a1, 0, 0, 0, 0, 0])),
        20 => Some((39, [0; 6])),
        90 => {
            // A 32-bit process can only use the low 4 GiB: anonymous placement is forced there.
            let flags = if a4 & (MAP_FIXED | MAP_FIXED_NOREPLACE) == 0 { a4 | MAP_32BIT } else { a4 };
            // The descriptor is zero-extended, so -1 (anonymous) becomes 0xffffffff; the 64-bit call ignores it then.
            Some((9, [a1, a2, a3, flags, a5, a6]))
        }
        91 => Some((11, [a1, a2, 0, 0, 0, 0])),
        125 => Some((10, [a1, a2, a3, 0, 0, 0])),
        158 => Some((24, [0; 6])),
        162 => Some((35, [a1, a2, 0, 0, 0, 0])),
        224 => Some((186, [0; 6])),
        240 => Some((202, [a1, a2, a3, a4, a5, a6])),
        243 => Some((205, [a1, 0, 0, 0, 0, 0])),
        265 => Some((228, [a1, a2, 0, 0, 0, 0])),
        _ => None,
    };
    let call = match (mapped, nr) {
        (Some(m), _) => Ok(m),
        (None, GATEWAY) => {
            let mut raw = [0u8; 56];
            uread(&p, a1, &mut raw).map(|_| {
                let w = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
                (w(0), [w(1), w(2), w(3), w(4), w(5), w(6)])
            })
        }
        _ => Err(ENOSYS),
    };
    let result = match call {
        Ok((n, a)) => {
            let mut c = *tf;
            c.rax = n;
            // fork / vfork take no arguments, and the child starts from this copy of the frame: leave edi/esi/edx alone so
            // that it sees the registers its parent had (the callee-saved ones of the 32-bit code that called fork)
            if n != 57 && n != 58 {
                c.rdi = a[0];
                c.rsi = a[1];
                c.rdx = a[2];
                c.r10 = a[3];
                c.r8 = a[4];
                c.r9 = a[5];
            }
            let r = dispatch(&p, &mut c);
            if matches!(r, Ok(Flow::Resume)) {
                *tf = c; // execve / sigreturn replaced the frame
            }
            r
        }
        Err(e) => Err(e),
    };
    drop(p);
    let ret = match result {
        Ok(Flow::Return(v)) => v,
        Ok(Flow::Resume) => return,
        Err(e) => -(e.0 as i64) as u64,
        Ok(Flow::Exit(status)) => task::exit_current(status),
        Ok(Flow::ExitThread(status)) => task::exit_thread(status),
    };
    tf.rax = ret & 0xffff_ffff;
    tf.rdx = ret >> 32;
}

/// `pomelo_enter32(entry, esp, eax)`: continue this thread in 32-bit compatibility mode at `entry` with the stack
/// pointer `esp`, all other registers cleared except eax. Does not return to the caller.
pub fn sys_enter32(tf: &mut TrapFrame, entry: u64, esp: u64, eax: u64) -> Result<Flow, Errno> {
    if entry == 0 || entry >= 1 << 32 || esp < 16 || esp >= 1 << 32 {
        return Err(EINVAL);
    }
    *tf = TrapFrame {
        rip: entry,
        cs: gdt::USER_CS32,
        rflags: 0x202,
        rsp: esp,
        ss: gdt::USER_DS,
        rax: eax & 0xffff_ffff,
        ..Default::default()
    };
    Ok(Flow::Resume)
}

/// `set_thread_area(struct user_desc *)`: only the base is used (flat 4 GiB read/write data segment); the descriptor
/// is loaded into %fs whenever the thread returns to 32-bit code. entry_number is -1 (allocate) or 8..=10.
pub fn sys_set_thread_area(p: &Process, uptr: u64) -> Result<u64, Errno> {
    let mut d = [0u8; 16];
    uread(p, uptr, &mut d)?;
    let entry = i32::from_le_bytes(d[0..4].try_into().unwrap());
    let base = u32::from_le_bytes(d[4..8].try_into().unwrap());
    let slot = match entry {
        -1 => 0,
        e if (gdt::TLS_FIRST as i32..(gdt::TLS_FIRST + gdt::TLS_COUNT) as i32).contains(&e) => e as usize - gdt::TLS_FIRST,
        _ => return Err(EINVAL),
    };
    let t = task::current_thread();
    t.tls32[slot].store(gdt::tls_descriptor(base), core::sync::atomic::Ordering::Relaxed);
    gdt::set_tls(core::array::from_fn(|i| t.tls32[i].load(core::sync::atomic::Ordering::Relaxed)));
    d[0..4].copy_from_slice(&((gdt::TLS_FIRST + slot) as u32).to_le_bytes());
    uwrite(p, uptr, &d)?;
    Ok(0)
}
