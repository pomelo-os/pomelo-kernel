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
const LIST: [u64; 51] = [0, 1, 24, 39, 96, 102, 104, 107, 108, 110, 111, 186, 201, 202, 228, 5, 8, 17, 18, 3, 63, 229, 97, 118, 120, 121, 124, 218, 95, 273, 309, 318, 99, 115, 100, 98, 79, 4, 6, 262, 2, 257, 332, 21, 269, 439, 9, 10, 11, 12, 28];

fn off(nr: u64) -> bool {
    LIST.iter().position(|&n| n == nr).is_some_and(|i| OFF.load(Ordering::Relaxed) & (1 << i) != 0)
}

/// Does system call `nr` have a lock-free implementation?
pub const fn bkl_free(nr: u64) -> bool {
    matches!(nr, 0 | 1 | 3 | 5 | 8 | 17 | 18 | 39 | 96 | 102 | 104 | 107 | 108 | 110 | 111 | 24 | 186 | 201 | 202 | 228
            | 63 | 229 | 97 | 118 | 120 | 121 | 124 | 218 | 95 | 273 | 309 | 318 | 99 | 115 | 100 | 98 | 79 | 4 | 6 | 262 | 2 | 257 | 332 | 21 | 269 | 439 | 9 | 10 | 11 | 12 | 28)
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
        #[cfg(feature = "bklprof")]
        crate::bklprof::pend(crate::bklprof::KEY_FAST_RETURN);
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
        // open / openat of a regular file of the in-memory tree for reading (docs/lock-scaling/X86-BKL.md, section 12).
        2 => open_ro(me, u64::MAX, a0, a1),
        257 => open_ro(me, a0, a1, a2),
        // stat / lstat / newfstatat on a path of the in-memory tree (docs/lock-scaling/X86-BKL.md, section 12).
        4 => stat_path(me, u64::MAX, a0, a1, true),
        6 => stat_path(me, u64::MAX, a0, a1, false),
        9 => mmap_anon(me, a0, a1, a2, tf.r10),
        10 => mprotect_anon(me, a0, a1, a2),
        11 => munmap_anon(me, a0, a1),
        12 => brk(me, a0),
        28 => madvise_anon(me, a0, a1, a2),
        332 => statx_path(me, a0, a1, a2, tf.r8),
        21 => access_path(me, u64::MAX, a0, a1, 0),
        269 => access_path(me, a0, a1, a2, 0),
        439 => access_path(me, a0, a1, a2, tf.r10),
        262 => {
            if tf.r10 & !0x100 != 0 {
                return None; // AT_EMPTY_PATH and anything unusual: normal path
            }
            stat_path(me, a0, a1, a2, tf.r10 & 0x100 == 0)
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
            } else if crate::task::lf() && a1 & 128 != 0 && (cmd == 0 || cmd == 9) && tf.r10 == 0 && a0 % 4 == 0 && a0 < crate::mm::vm::USER_MAX {
                // FUTEX_WAIT / WAIT_BITSET without a timeout on a private futex: queue and sleep without the lock (`lfsleep=1`).
                match crate::task::futex::wait_lf(p, a0, a2 as u32)? {
                    Ok(()) => Some(0),
                    Err(e) => Some(-(e.0 as i64) as u64),
                }
            } else {
                None
            }
        }
        // getcwd: one snapshot of cwd and root under both locks (`visible_cwd`); too small a buffer (ERANGE) or a bad
        // pointer is left to the normal path.
        79 => {
            let cwd = super::visible_cwd(&me.proc);
            let n = cwd.len() as u64 + 1;
            if n > a1 {
                return None;
            }
            let mut tmp = alloc::vec::Vec::with_capacity(n as usize);
            tmp.extend_from_slice(cwd.as_bytes());
            tmp.push(0);
            user_out(me, a0, &tmp).then_some(n)
        }
        // uname: the host name is behind its own spinlock; nothing else is read.
        63 => user_out(me, a0, &super::uname_bytes()).then_some(0),
        // clock_getres: constant 1 ns; a bad clock id (EINVAL) or a null pointer is left to the normal path.
        229 => {
            if a0 > 11 || a1 == 0 {
                return None;
            }
            let mut res = [0u8; 16];
            res[8..].copy_from_slice(&1u64.to_le_bytes());
            user_out(me, a1, &res).then_some(0)
        }
        // getrlimit(resource, *rlim): reads two atomics.  A bad resource (EINVAL) is left to the normal path.
        97 => {
            if a0 as usize >= crate::task::RLIM_COUNT {
                return None;
            }
            let (cur, max) = super::rlimit_get(p, a0 as usize);
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&cur.to_le_bytes());
            out[8..].copy_from_slice(&max.to_le_bytes());
            user_out(me, a1, &out).then_some(0)
        }
        // getresuid / getresgid: one snapshot of the credentials, stored only if all three destinations are writable (no partial store).
        118 | 120 => {
            let c = p.cred.lock();
            let ids = if tf.rax == 118 { [c.ruid, c.euid, c.suid] } else { [c.rgid, c.egid, c.sgid] };
            drop(c);
            let guard = p.mm.read();
            let mm = guard.as_ref()?;
            if ![a0, a1, a2].iter().all(|&ptr| mm.present(ptr, 4, true)) {
                return None;
            }
            for (ptr, id) in [a0, a1, a2].into_iter().zip(ids) {
                let ok = mm.copy_out_present(ptr, &id.to_le_bytes());
                debug_assert!(ok);
            }
            Some(0)
        }
        // getpgid(0) / getsid(0): another pid needs the process table (normal path).
        121 => (a0 == 0).then(|| p.pgid.load(Ordering::Relaxed) as u64),
        124 => Some(p.sid.load(Ordering::Relaxed) as u64),
        // set_tid_address: one atomic store in the calling thread.
        218 => {
            me.clear_child_tid.store(a0, Ordering::Relaxed);
            Some(me.tid as u64)
        }
        // umask: one atomic swap.
        95 => Some(p.umask.swap(a0 as u32 & 0o777, Ordering::Relaxed) as u64),
        // set_robust_list: accepted and ignored by the normal path too.
        273 => Some(0),
        // getcpu: the CPU id of the calling CPU (interrupts are off, so it cannot change under us).  The node pointer needs the
        // NUMA table (built lazily from ACPI under its own lock, with allocation): left to the normal path.
        309 => {
            if a1 != 0 {
                return None;
            }
            if a0 != 0 && !user_out(me, a0, &(crate::arch::gdt::cpu_id() as u32).to_le_bytes()) {
                return None;
            }
            Some(0)
        }
        // getrandom: up to 256 bytes (one chunk of the normal path) from the generator behind its own leaf spinlock.  The destination
        // is checked present+writable first (under the shared address-space guard), so nothing is drawn or stored for a bad buffer.
        318 => {
            let len = a1 as usize;
            if len == 0 || len > 256 {
                return None;
            }
            let guard = p.mm.read();
            let mm = guard.as_ref()?;
            if !mm.present(a0, len, true) {
                return None;
            }
            let mut tmp = [0u8; 256];
            crate::rng::fill(&mut tmp[..len]);
            let ok = mm.copy_out_present(a0, &tmp[..len]);
            debug_assert!(ok);
            tmp.fill(0);
            Some(len as u64)
        }
        // sysinfo: `FRAMES` and `TABLE` (each held for a few instructions, never across anything that waits) plus atomics.
        99 => user_out(me, a0, &super::sysinfo_bytes()).then_some(0),
        // getgroups: snapshot of the supplementary list (at most 32 entries, on the stack: no allocation here) under the `cred` lock.
        115 => {
            let mut ids = [0u32; 32];
            let n = {
                let c = p.cred.lock();
                if c.groups.len() > ids.len() {
                    return None;
                }
                ids[..c.groups.len()].copy_from_slice(&c.groups);
                c.groups.len()
            };
            if a0 == 0 {
                return Some(n as u64);
            }
            // size too small (EINVAL) or an empty list with a pointer to validate: the normal path.
            if (a0 as usize) < n || n == 0 {
                return None;
            }
            let mut raw = [0u8; 128];
            for (i, g) in ids[..n].iter().enumerate() {
                raw[i * 4..i * 4 + 4].copy_from_slice(&g.to_le_bytes());
            }
            user_out(me, a1, &raw[..n * 4]).then_some(n as u64)
        }
        // times: `rusage` (atomics, `mm` read) and the `children` leaf lock; the tick counter is the return value.
        100 => {
            if a0 != 0 && !user_out(me, a0, &super::prio::times_bytes(p)) {
                return None;
            }
            Some(pic::ticks())
        }
        // getrusage: self / thread / children; another `who` (EINVAL) or a bad buffer goes to the normal path.
        98 => {
            let usage = match a0 as u32 as i32 {
                0 | 1 => p.rusage(),
                -1 => *p.children.lock(),
                _ => return None,
            };
            user_out(me, a1, &usage.to_bytes()).then_some(0)
        }
        0 => read(me, a0, a1, a2),
        1 => write(me, a0, a1, a2),
        17 => pread(me, a0, a1, a2, tf.r10),
        18 => pwrite(me, a0, a1, a2, tf.r10),
        8 => lseek(me, a0, a1, a2),
        5 => fstat(me, a0, a1),
        3 => close(me, a0),
        _ => None,
    }
}

// ---- address space calls on anonymous memory (docs/lock-scaling/X86-BKL.md section 15) ------------------------------------------------
// The address space has its own lock (`Process::mm`); page-table changes shoot down other CPUs' TLBs without the big lock (mm/tlb.rs).
// Only private anonymous memory is handled here (file, device and shared mappings keep per-inode state and go the normal way); every
// refusal happens before anything has changed, so the normal path can redo the call.

/// Run `f` with the address space locked exclusively.  With `--features bklprof` the wait and hold cycles are accounted to row 700 + `key`.
/// `f` may hand back work for after the lock (the TLB shoot-down of an unmap or protection change: it must not run under the lock,
/// where it would stall every other thread of the process for the length of the inter-processor interrupts).
fn with_mm<R>(me: &Thread, key: usize, f: impl FnOnce(&mut crate::mm::vm::AddressSpace, &mut crate::mm::vm::Deferred) -> Option<R>) -> Option<R> {
    #[cfg(feature = "bklprof")]
    let t0 = crate::arch::cpu::rdtsc();
    let mut guard = me.proc.mm.lock();
    #[cfg(feature = "bklprof")]
    let t1 = crate::arch::cpu::rdtsc();
    let mut after = crate::mm::vm::Deferred::new();
    let r = guard.as_mut().and_then(|mm| f(mm, &mut after));
    drop(guard);
    #[cfg(feature = "bklprof")]
    crate::bklprof::account(700 + key, t1 - t0, crate::arch::cpu::rdtsc() - t1);
    #[cfg(not(feature = "bklprof"))]
    let _ = key;
    after.run();
    r
}

/// `mmap(NULL or hint, len, prot, MAP_PRIVATE|MAP_ANONYMOUS[|MAP_NORESERVE|MAP_STACK])`, kernel-chosen address.
fn mmap_anon(me: &Thread, _hint: u64, len: u64, prot: u64, flags: u64) -> Option<u64> {
    const PRIVATE: u64 = 0x02;
    const ANON: u64 = 0x20;
    const OK: u64 = PRIVATE | ANON | 0x4000 /* NORESERVE */ | 0x2_0000 /* STACK */;
    if flags & !OK != 0 || flags & (PRIVATE | ANON) != (PRIVATE | ANON) || len == 0 || len > crate::mm::vm::USER_MAX {
        return None;
    }
    let len = crate::mm::paging::page_up(len)?;
    let prot = crate::mm::vm::Prot::from_linux_wx(prot).ok()?;
    let p = &me.proc;
    with_mm(me, 9, |mm, _| {
        if mm.lock_future() {
            return None;
        }
        let start = mm.find_free(len)?;
        if !super::vm_limit_ok(p, mm, len, prot.write()) {
            return None;
        }
        mm.map(start, len, prot, crate::mm::vm::Backing::Anon).ok()
    })
}

/// `[addr, addr+len)` rounded like the normal path: the start must be page aligned, the length is rounded up.
fn page_range(addr: u64, len: u64) -> Option<(u64, u64)> {
    if addr & 0xfff != 0 || len == 0 {
        return None;
    }
    let end = addr.checked_add(crate::mm::paging::page_up(len)?).filter(|&e| e <= crate::mm::vm::USER_MAX)?;
    Some((addr, end))
}

fn munmap_anon(me: &Thread, addr: u64, len: u64) -> Option<u64> {
    let (start, end) = page_range(addr, len)?;
    with_mm(me, 11, |mm, after| {
        if !mm.range_is_anon_or_free(start, end) {
            return None;
        }
        mm.unmap_deferred(addr, len, after).ok()?;
        Some(0)
    })
}

fn mprotect_anon(me: &Thread, addr: u64, len: u64, prot: u64) -> Option<u64> {
    let (start, end) = page_range(addr, len)?;
    let prot = crate::mm::vm::Prot::from_linux_wx(prot).ok()?;
    with_mm(me, 10, |mm, after| {
        if !mm.range_is_anon(start, end) {
            return None;
        }
        mm.protect_deferred(addr, len, prot, after).ok()?;
        Some(0)
    })
}

/// `madvise(MADV_DONTNEED / MADV_FREE)` on a mapped anonymous range.
fn madvise_anon(me: &Thread, addr: u64, len: u64, advice: u64) -> Option<u64> {
    if advice != 4 && advice != 8 {
        return None;
    }
    let (start, end) = page_range(addr, len)?;
    with_mm(me, 28, |mm, after| {
        if !mm.range_is_anon(start, end) {
            return None;
        }
        mm.discard_deferred(addr, end - addr, after).ok()?;
        Some(0)
    })
}

fn brk(me: &Thread, new: u64) -> Option<u64> {
    let p = &me.proc;
    with_mm(me, 12, |mm, _| {
        let cur = mm.set_brk(0);
        if new > cur && cur != 0 && !super::vm_limit_ok(p, mm, new - cur, true) {
            Some(cur)
        } else {
            Some(mm.set_brk(new))
        }
    })
}

/// `open`/`openat(O_RDONLY[|O_CLOEXEC])` of a plain in-memory regular file; everything else (other flags, other kinds of file, errors,
/// a full descriptor table) is declined before anything has changed, and the normal path runs.
fn open_ro(me: &Thread, dirfd: u64, path: u64, flags: u64) -> Option<u64> {
    let flags = u32::try_from(flags).ok()?;
    let room = (4096 - (path & 4095)) as usize;
    let mut buf = [0u8; 256];
    let n = room.min(buf.len());
    if !me.proc.mm.read().as_ref().is_some_and(|mm| mm.copy_in_present(path, &mut buf[..n])) {
        return None;
    }
    let len = buf[..n].iter().position(|&b| b == 0)?;
    let p = core::str::from_utf8(&buf[..len]).ok()?;
    let f = if p.starts_with('/') {
        crate::fs::open_nowait("/", p, flags, &me.proc)?
    } else if dirfd == u64::MAX || dirfd as i32 == -100 {
        let base = me.proc.cwd.lock().clone();
        crate::fs::open_nowait(&base, p, flags, &me.proc)?
    } else {
        return None;
    };
    let installed = me.proc.files.lock().install(f.clone(), flags & crate::fs::O_CLOEXEC != 0, 0);
    match installed {
        Ok(fd) => {
            drop(f); // the descriptor holds the other reference
            Some(fd)
        }
        Err(_) => {
            release(f);
            None
        }
    }
}

/// `stat`-family call on a path.  `dirfd == u64::MAX` is the plain `stat`/`lstat` (relative to the working directory).  The path is read
/// only if all of it lies in one mapped page (no fault handling here); a relative path against a directory descriptor is left to the
/// normal path.  Declines (None) on every error: the normal path produces the errno.
fn stat_path(me: &Thread, dirfd: u64, path: u64, out: u64, follow: bool) -> Option<u64> {
    let st = with_path(me, dirfd, path, |base, p| crate::fs::stat_path_nowait(base, p, follow, &me.proc))?;
    user_out(me, out, &st).then_some(0)
}

/// `statx` on a path (no AT_EMPTY_PATH): the same walk as `stat`, converted to `struct statx`.
fn statx_path(me: &Thread, dirfd: u64, path: u64, flags: u64, out: u64) -> Option<u64> {
    if flags & !(0x100 | 0x800 | 0x6000) != 0 {
        return None; // AT_EMPTY_PATH and unknown flags: normal path (which also gives EINVAL)
    }
    let st = with_path(me, dirfd, path, |base, p| crate::fs::stat_path_nowait(base, p, flags & 0x100 == 0, &me.proc))?;
    user_out(me, out, &super::statx_bytes(&st)).then_some(0)
}

/// `access`/`faccessat`/`faccessat2`: granted answers only (0); a refusal, an error or anything unusual goes to the normal path.
fn access_path(me: &Thread, dirfd: u64, path: u64, mode: u64, flags: u64) -> Option<u64> {
    if mode & !7 != 0 || flags & !0x200 != 0 {
        return None; // AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH, bad mode: normal path
    }
    with_path(me, dirfd, path, |base, p| crate::fs::access_nowait(base, p, mode as u32, flags & 0x200 != 0, &me.proc))?;
    Some(0)
}

/// Read a path from user memory (only if all of it lies in one mapped page, up to 255 bytes, no faults handled here) and call `f` with
/// the base directory ("/" for absolute paths, the working directory for relative ones against `dirfd == AT_FDCWD`/`u64::MAX`).  A
/// relative path against a directory descriptor is left to the normal path.
fn with_path<R>(me: &Thread, dirfd: u64, path: u64, f: impl FnOnce(&str, &str) -> Option<R>) -> Option<R> {
    let room = (4096 - (path & 4095)) as usize;
    let mut buf = [0u8; 256];
    let n = room.min(buf.len());
    if !me.proc.mm.read().as_ref().is_some_and(|mm| mm.copy_in_present(path, &mut buf[..n])) {
        return None;
    }
    let len = buf[..n].iter().position(|&b| b == 0)?;
    let p = core::str::from_utf8(&buf[..len]).ok()?;
    if p.starts_with('/') {
        f("/", p)
    } else if dirfd == u64::MAX || dirfd as i32 == -100 {
        let base = me.proc.cwd.lock().clone();
        f(&base, p)
    } else {
        None
    }
}

fn user_out(me: &Thread, addr: u64, data: &[u8]) -> bool {
    me.proc.mm.read().as_ref().is_some_and(|mm| mm.copy_out_present(addr, data))
}

/// What the file table holds for `fd` (the pipe is cloned so that closing the descriptor meanwhile is harmless:
/// the file itself is never dropped here).
fn lookup(me: &Thread, fd: u64) -> Option<FastKind> {
    me.proc.files.read().entry(fd).ok().and_then(|e| e.file.fast_kind())
}

fn read(me: &Thread, fd: u64, buf: u64, len: u64) -> Option<u64> {
    let len = len as usize;
    if len == 0 {
        return None;
    }
    match lookup(me, fd)? {
        FastKind::Zero { readable: true, .. } if len <= ZEROS.len() => user_out(me, buf, &ZEROS[..len]).then_some(len as u64),
        FastKind::Null { readable: true, .. } => Some(0),
        FastKind::Ram(f) => ram_read(me, f, buf, len, None),
        FastKind::PipeRead(pipe) if len <= SMALL => loop {
            {
                // Hold the address space (shared) across "check the destination, take the data, store it" so that the
                // data cannot be lost to a destination that vanished in between.
                let guard = me.proc.mm.read();
                let mm = guard.as_ref()?;
                if !mm.present(buf, len, true) {
                    return None;
                }
                let mut tmp = [0u8; SMALL];
                if let Some(n) = pipe.try_read(&mut tmp[..len]) {
                    let copied = mm.copy_out_present(buf, &tmp[..n]);
                    debug_assert!(copied);
                    return Some(n as u64);
                }
            } // the address space is not held while we sleep
            // Empty: with `lfsleep=1` a blocking read sleeps here without the big lock; everything else (non-blocking,
            // a pending signal, errors) is left to the normal path.
            if !task::lf() || me.proc.files.read().entry(fd).ok()?.file.nonblock() {
                return None;
            }
            if pipe.is_eof() {
                return Some(0);
            }
            if !pipe.wait_readable_lf() {
                return None;
            }
        },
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
        FastKind::Ram(f) => ram_write(me, f, buf, len, None),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Regular files of memory-only file systems (ramfs / tmpfs / memfd) without the big kernel lock.
//
// What makes this correct (docs/BKL-PROFILE.md section 6):
// * Everything these calls touch is a lock of the file or an atomic: `File::pos`, the inode's `FileData` (size, page list, dirty
//   sets), the inode's time/attribute atomics.  Every other user of that state (the normal path, page faults on mappings, truncate,
//   writeback) takes the same locks, so running beside them is what those locks are for; none of them relied on the big lock for this.
// * Lock order: `Process.files` (only to copy the `Arc<File>` out) > `Process.mm` (read) > `File::pos` > `FileData`.  Neither `pos` nor
//   `FileData` is held while waiting for anything above them (user memory is copied with the non-faulting `*_present` helpers under
//   the shared address-space guard), and the big lock is never taken with any of them held (see `release` and `notify_modified`).
// * The `Arc<File>` clone keeps the file (and through it the inode and its pages) alive against `close`/`dup2`/`exec`/`exit` of other
//   threads; the user buffer cannot be unmapped under us because `munmap` needs the address-space lock exclusively.
// * Nothing is changed on the way to a "not handled" (`None`) result, so the normal path then runs from scratch.
// * Not handled here (normal path under the big lock): sizes above one 64 KiB step, a short of memory (the normal path reclaims page
//   cache first), anything that needs an error code, a user page that is not present, files that are not purely in memory.
// ---------------------------------------------------------------------------

/// Largest transfer of one fast file read/write: the normal path's step (`IO_CHUNK`), so that a single call is one step there too.
const RAM_STEP: usize = 64 * 1024;

/// Drop a file reference taken by `lookup` (or the one a closed descriptor held).  If it is the last one, `File::drop` runs here:
/// for a plain in-memory file it only frees the file's own memory, wakes pollers (`notify`, the lock-free wake) and, if any
/// inotify instance exists, sends IN_CLOSE_WRITE, and the event machinery walks the directory tree, so that case takes the big lock.
/// (`inotify::active()` can turn true right after the check: the drop then sends an event without the big lock, which only
/// uses locked state; a watch added in that instant may see the event or not, as for any close racing with `inotify_add_watch`.)
fn release(f: Arc<crate::fs::File>) {
    if let Some(last) = Arc::into_inner(f) {
        if last.is_ram_regular() && !crate::fs::inotify::active() {
            drop(last);
            return;
        }
        #[cfg(feature = "bklprof")]
        crate::bklprof::pend(crate::bklprof::KEY_FAST_RETURN);
        crate::sync::bkl::lock();
        drop(last);
        crate::sync::bkl::unlock();
    }
}

/// An inotify event for a write that already happened.  Called with no lock held (the big lock is the outermost one).
fn notify_modified(f: &crate::fs::File) {
    if crate::fs::inotify::active() {
        #[cfg(feature = "bklprof")]
        crate::bklprof::pend(crate::bklprof::KEY_FAST_RETURN);
        crate::sync::bkl::lock();
        f.inotify(crate::fs::inotify::IN_MODIFY);
        crate::sync::bkl::unlock();
    }
}

fn ram_read(me: &Thread, f: Arc<crate::fs::File>, buf: u64, len: usize, at: Option<u64>) -> Option<u64> {
    let r = if len <= RAM_STEP && !crate::fs::ramfs::reclaim_needed() {
        let guard = me.proc.mm.read();
        guard.as_ref().and_then(|mm| f.read_user_direct(mm, buf, len, at)).map(|n| n as u64)
    } else {
        None
    };
    release(f);
    r
}

fn ram_write(me: &Thread, f: Arc<crate::fs::File>, buf: u64, len: usize, at: Option<u64>) -> Option<u64> {
    let r = if len <= RAM_STEP && !crate::fs::ramfs::reclaim_needed() {
        let guard = me.proc.mm.read();
        guard.as_ref().and_then(|mm| f.write_user_quiet(mm, buf, len, at)).map(|n| n as u64)
    } else {
        None
    };
    if r.is_some() {
        notify_modified(&f);
    }
    release(f);
    r
}

fn pread(me: &Thread, fd: u64, buf: u64, len: u64, pos: u64) -> Option<u64> {
    let len = usize::try_from(len).ok().filter(|&l| l != 0)?;
    match lookup(me, fd)? {
        FastKind::Ram(f) => ram_read(me, f, buf, len, Some(pos)),
        _ => None,
    }
}

fn pwrite(me: &Thread, fd: u64, buf: u64, len: u64, pos: u64) -> Option<u64> {
    let len = usize::try_from(len).ok().filter(|&l| l != 0)?;
    match lookup(me, fd)? {
        FastKind::Ram(f) => ram_write(me, f, buf, len, Some(pos)),
        _ => None,
    }
}

fn lseek(me: &Thread, fd: u64, off: u64, whence: u64) -> Option<u64> {
    let FastKind::Ram(f) = lookup(me, fd)? else { return None };
    // `seek` changes nothing when it fails, so an error is left for the normal path to report.
    let r = f.seek(off as i64, whence).ok();
    release(f);
    r
}

fn fstat(me: &Thread, fd: u64, out: u64) -> Option<u64> {
    let FastKind::Ram(f) = lookup(me, fd)? else { return None };
    let st = f.stat();
    release(f);
    user_out(me, out, &st).then_some(0)
}

/// `close` of a descriptor that refers to a regular file of a memory-only file system.  Nothing else about closing a descriptor
/// exists in the normal path (it is `FdTable::close`), so this is the same operation; the file itself is dropped by `release`.
fn close(me: &Thread, fd: u64) -> Option<u64> {
    let entry = {
        let mut files = me.proc.files.lock();
        if !files.entry(fd).ok()?.file.is_ram_regular() {
            return None;
        }
        files.close(fd).ok()?
    };
    release(entry.file);
    Some(0)
}
