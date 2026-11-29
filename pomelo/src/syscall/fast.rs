// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! System calls and page faults that run **without the big kernel lock** (docs/SMP.md, section 5).
//!
//! Only calls that touch nothing but data protected by its own lock (or atomics) may be listed here: the
//! per-thread/per-process identity words, the clock, the per-process file table, pipe buffers, and the shared
//! (read) side of the address-space lock.  Every function here either completes the call or returns `None` /
//! `false` *without any side effect*, and the caller then runs the normal path under the big lock (so blocking,
//! errors, signals, and everything unusual stay in the old, well-tested code).
//!
//! The syscall table flag is [`bkl_free`]: a system call number not listed there always takes the big lock.

use crate::arch::pic;
use crate::arch::trap::{self, TrapFrame};
use crate::fs::FastKind;
use crate::task::{self, Thread, signal};
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

/// Largest transfer handled here (on the kernel stack); bigger ones take the normal path.
const SMALL: usize = 1024;
static ZEROS: [u8; 4096] = [0; 4096];

/// `nofast` on the kernel command line turns the lock-free paths off (debugging aid, A/B measurements).
pub static DISABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `fastoff=MASK` (decimal) turns single fast paths off, for bisecting: bit i = the i-th entry of `LIST`, bit 63 = the
/// page-fault path.
pub static OFF: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const LIST: [u64; 15] = [0, 1, 24, 39, 96, 102, 104, 107, 108, 110, 111, 186, 201, 202, 228];

fn off(nr: u64) -> bool {
    LIST.iter().position(|&n| n == nr).is_some_and(|i| OFF.load(Ordering::Relaxed) & (1 << i) != 0)
}

/// Does system call `nr` have a lock-free implementation?
pub const fn bkl_free(nr: u64) -> bool {
    matches!(nr, 0 | 1 | 39 | 96 | 102 | 104 | 107 | 108 | 110 | 111 | 24 | 186 | 201 | 202 | 228)
}

/// Try to run the system call in `tf.rax` without the big lock.  True = done (the frame is ready to return to user
/// mode, and the big lock may have been taken for the return path); false = nothing happened, use the normal path.
pub fn syscall(tf: &mut TrapFrame) -> bool {
    let nr = tf.rax;
    if !bkl_free(nr) || off(nr) || DISABLED.load(Ordering::Relaxed) || super::STRACE.load(Ordering::Relaxed) != 0 {
        return false;
    }
    let me = task::current_thread();
    if me.proc.personality.load(Ordering::Relaxed) != task::PERS_LINUX {
        return false;
    }
    // A seccomp filter must see every call (read/write used to bypass it through this path).
    if me.proc.has_seccomp.load(Ordering::Relaxed) {
        return false;
    }
    crate::sync::debug::enter(nr, 0, me.tid);
    me.last_sys.store(nr as u32, Ordering::Relaxed);
    let kt0 = if crate::diag::kt_on() { crate::arch::cpu::rdtsc() } else { 0 };
    let a1 = tf.rsi;
    let Some(value) = run(&me, tf) else { return false };
    tf.rax = value;
    if kt0 != 0 {
        crate::diag::kt(crate::diag::KT_SYS_FAST, nr as u32, me.tid as u32, kt0, a1, value);
    }
    if crate::diag::on() {
        crate::diag::fast(nr);
    }
    finish(me, tf);
    true
}

/// A page fault in user mode on a missing anonymous page (the error code says: not present, no reserved bit).
pub fn page_fault(tf: &mut TrapFrame) -> bool {
    if tf.error & 0x9 != 0 || DISABLED.load(Ordering::Relaxed) || OFF.load(Ordering::Relaxed) >> 63 != 0 {
        return false;
    }
    let addr = crate::arch::cpu::read_cr2();
    let kt0 = if crate::diag::kt_on() { crate::arch::cpu::rdtsc() } else { 0 };
    let me = task::current_thread();
    crate::sync::debug::enter(0xffff, 14, me.tid);
    let done = {
        let mm = me.proc.mm.read();
        mm.as_ref().is_some_and(|mm| mm.fault_anon_shared(addr, tf.error & 0x2 != 0, tf.error & 0x10 != 0))
    };
    if !done {
        return false;
    }
    me.proc.minflt.fetch_add(1, Ordering::Relaxed);
    if kt0 != 0 {
        crate::diag::kt(crate::diag::KT_PF_FAST, 0, me.tid as u32, kt0, addr, tf.rip);
    }
    if crate::diag::on() {
        crate::diag::PF_FAST.fetch_add(1, Ordering::Relaxed);
    }
    finish(me, tf);
    true
}

/// Return to user mode: directly if nothing needs the kernel's attention, otherwise through the normal path.
/// Takes the thread reference so that it is dropped before the normal path, which may never return (a fatal signal).
fn finish(me: Arc<Thread>, tf: &mut TrapFrame) {
    let direct = signal::fast_return_ok(&me, tf);
    drop(me);
    if !direct {
        crate::sync::bkl::lock();
        trap::return_to_user(tf, None);
    }
}

fn run(me: &Arc<Thread>, tf: &TrapFrame) -> Option<u64> {
    let p = &me.proc;
    let (a0, a1, a2) = (tf.rdi, tf.rsi, tf.rdx);
    match tf.rax {
        // sched_yield with nobody else waiting for a CPU: nothing to do.
        24 => task::runq_is_empty().then_some(0),
        39 => Some(p.pid as u64),
        186 => Some(me.tid as u64),
        110 => Some(p.ppid.load(Ordering::Relaxed) as u64),
        111 => Some(p.pgid.load(Ordering::Relaxed) as u64),
        102 => Some(p.cred.lock().ruid as u64),
        104 => Some(p.cred.lock().rgid as u64),
        107 => Some(p.cred.lock().euid as u64),
        108 => Some(p.cred.lock().egid as u64),
        228 => {
            if a0 > 11 {
                return None;
            }
            let epoch = if matches!(a0, 0 | 5 | 8 | 11) { pic::boot_epoch() } else { 0 };
            let ns = pic::now_ns();
            let mut ts = [0u8; 16];
            ts[..8].copy_from_slice(&(ns / 1_000_000_000 + epoch).to_le_bytes());
            ts[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
            user_out(me, a1, &ts).then_some(0)
        }
        96 => {
            if a0 == 0 {
                return Some(0);
            }
            let ns = pic::now_ns();
            let mut tv = [0u8; 16];
            tv[..8].copy_from_slice(&(ns / 1_000_000_000 + pic::boot_epoch()).to_le_bytes());
            tv[8..].copy_from_slice(&(ns % 1_000_000_000 / 1000).to_le_bytes());
            user_out(me, a0, &tv).then_some(0)
        }
        201 => {
            let secs = pic::ticks() / pic::HZ + pic::boot_epoch();
            if a0 != 0 && !user_out(me, a0, &secs.to_le_bytes()) {
                return None;
            }
            Some(secs)
        }
        202 => {
            // FUTEX_WAKE / FUTEX_WAKE_BITSET on a private futex.
            let cmd = a1 & !(128 | 256);
            if a1 & 128 != 0 && (cmd == 1 || cmd == 10) && a0 < crate::mm::vm::USER_MAX {
                crate::task::futex::wake_private(p, a0, a2 as u32)
            } else {
                None
            }
        }
        0 => read(me, a0, a1, a2),
        1 => write(me, a0, a1, a2),
        _ => None,
    }
}

fn user_out(me: &Thread, addr: u64, data: &[u8]) -> bool {
    me.proc.mm.read().as_ref().is_some_and(|mm| mm.copy_out_present(addr, data))
}

/// What the file table holds for `fd` (the pipe is cloned so that closing the descriptor meanwhile is harmless:
/// the file itself is never dropped here).
fn lookup(me: &Thread, fd: u64) -> Option<FastKind> {
    me.proc.files.lock().entry(fd).ok().and_then(|e| e.file.fast_kind())
}

fn read(me: &Thread, fd: u64, buf: u64, len: u64) -> Option<u64> {
    let len = len as usize;
    if len == 0 {
        return None;
    }
    match lookup(me, fd)? {
        FastKind::Zero { readable: true, .. } if len <= ZEROS.len() => user_out(me, buf, &ZEROS[..len]).then_some(len as u64),
        FastKind::Null { readable: true, .. } => Some(0),
        FastKind::PipeRead(pipe) if len <= SMALL => {
            // Hold the address space (shared) across "check the destination, take the data, store it" so that the
            // data cannot be lost to a destination that vanished in between.
            let guard = me.proc.mm.read();
            let mm = guard.as_ref()?;
            if !mm.present(buf, len, true) {
                return None;
            }
            let mut tmp = [0u8; SMALL];
            let n = pipe.try_read(&mut tmp[..len])?;
            let copied = mm.copy_out_present(buf, &tmp[..n]);
            debug_assert!(copied);
            Some(n as u64)
        }
        _ => None,
    }
}

fn write(me: &Thread, fd: u64, buf: u64, len: u64) -> Option<u64> {
    let len = len as usize;
    if len == 0 {
        return None;
    }
    match lookup(me, fd)? {
        // The normal path clamps one call to 1 MiB.
        FastKind::Null { writable: true, .. } | FastKind::Zero { writable: true, .. } => Some(len.min(1 << 20) as u64),
        FastKind::PipeWrite(pipe) if len <= SMALL => {
            let mut tmp = [0u8; SMALL];
            if !me.proc.mm.read().as_ref()?.copy_in_present(buf, &mut tmp[..len]) {
                return None;
            }
            pipe.try_write(&tmp[..len]).then_some(len as u64)
        }
        _ => None,
    }
}
