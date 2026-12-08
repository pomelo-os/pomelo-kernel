// SPDX-License-Identifier: GPL-2.0-only
//! System call dispatch (ecall from U).  No panic is reachable from user input: every length/pointer is validated with checked
//! arithmetic, sizes are capped, and every failure is a negative errno in a0.
use crate::abi::*;
use crate::errno::*;
use crate::pmp::{self, R, W, X};
use crate::sched;
use crate::sec::{self, Ev};
use crate::task::*;
use crate::trap::TrapFrame;
use crate::{ipc, uaccess, vfs};
use alloc::alloc::{Layout, alloc_zeroed};
use cred_core::caps::{Cap, after_setuid};

fn ret(f: &mut TrapFrame, r: Result<usize, Errno>) {
    f.set_a(0, match r {
        Ok(v) => v,
        Err(e) => (-e.0) as usize,
    });
}

pub fn dispatch(f: &mut TrapFrame) {
    // SAFETY: trap context, MIE masked.
    let t = unsafe { sched::cur() };
    let (a0, a1, a2, a3) = (f.a(0), f.a(1), f.a(2), f.a(3));
    // stack canary at the bottom of the user stack: smashed -> the task dies before it can use a syscall result
    // Smepmp (MML): M-mode may not touch U regions, so the canary is read through the validated MPRV path; otherwise directly.
    // SAFETY (direct read): stack_lo is the first word of the task's own block inside the kernel heap.
    let canary = if crate::pmp::smepmp() { uaccess::read_u32(t, t.mem.stack_lo) } else { Some(unsafe { (t.mem.stack_lo as *const u32).read() }) };
    if t.mem.canary != 0 && canary != Some(t.mem.canary) {
        println!("pomelo: task {} ({}) killed: user stack canary smashed", t.pid, sched::task_name(t));
        sec::audit(Ev::StackSmash, t.pid, 0, 0);
        sched::exit_current(-KILLED_BASE - 100);
    }
    let r: Result<usize, Errno> = match f.a(7) {
        SYS_EXIT => sched::exit_current(a0 as i32),
        SYS_WRITE => vfs::write(t, a0, a1, a2),
        SYS_READ => vfs::read(t, a0, a1, a2),
        SYS_YIELD => {
            sched::yield_now();
            Ok(0)
        }
        SYS_SLEEP => {
            sched::sleep_ms(a0.min(60_000) as u32);
            Ok(0)
        }
        SYS_GETPID => Ok(t.pid as usize),
        SYS_ALLOC => sys_alloc(t, a0),
        SYS_OPEN => uaccess::path(t, a0, a1).and_then(|(p, n)| vfs::open(t, &p[..n], a2)),
        SYS_CLOSE => vfs::close(t, a0).map(|_| 0),
        SYS_PIPE => vfs::pipe_pair(t).and_then(|(r, w)| {
            let res = uaccess::put_u32(t, a0, r as u32).and_then(|_| uaccess::put_u32(t, a0 + 4, w as u32));
            if res.is_err() {
                let _ = vfs::close(t, r);
                let _ = vfs::close(t, w);
            }
            res.map(|_| 0)
        }),
        SYS_SPAWN => {
            let nm = [b'p', b'0' + (a0 / 10 % 10) as u8, b'0' + (a0 % 10) as u8];
            sched::spawn_user(core::str::from_utf8(&nm).unwrap_or("p"), a0, a1, 0, a2, t.pid, t.cred).map(|p| p as usize)
        }
        SYS_WAIT => sys_wait(t, a0 as u32, a1),
        SYS_REGION => sys_region(t, a0, a1),
        SYS_MQ_SEND => {
            let mut b = [0u8; ipc::MQ_MSG];
            if a2 > ipc::MQ_MSG {
                Err(EMSGSIZE)
            } else {
                uaccess::copy_from_user(t, &mut b[..a2], a1).and_then(|_| ipc::mq_send(a0, &b[..a2])).map(|_| 0)
            }
        }
        SYS_MQ_RECV => {
            let mut b = [0u8; ipc::MQ_MSG];
            uaccess::check(t, a1, a2.min(ipc::MQ_MSG), W).and_then(|_| ipc::mq_recv(a0, &mut b)).and_then(|n| {
                let n = n.min(a2);
                uaccess::copy_to_user(t, a1, &b[..n]).map(|_| n)
            })
        }
        SYS_GETRANDOM => {
            let len = a1.min(256);
            let mut b = [0u8; 256];
            sec::rng::fill(&mut b[..len]);
            uaccess::copy_to_user(t, a0, &b[..len]).map(|_| len)
        }
        SYS_GETUID => Ok(t.cred.uid as usize),
        SYS_SETUID => sys_setuid(t, a0 as u32),
        SYS_TIME => Ok(sched::ms() as usize),
        SYS_INFO => sys_info(t, a0),
        SYS_UNLINK => uaccess::path(t, a0, a1).and_then(|(p, n)| vfs::unlink(t, &p[..n])).map(|_| 0),
        SYS_KILL => sys_kill(t, a0 as u32),
        // ---- storage (BEGIN) ----
        SYS_RENAME => uaccess::path(t, a0, a1).and_then(|(p, n)| uaccess::path(t, a2, a3).and_then(|(q, m)| crate::storage::rename(t, &p[..n], &q[..m]))),
        SYS_STORCTL => match t.fds.get(a0) {
            Some(crate::task::Fd::Stor(slot)) => crate::storage::ctl(t, *slot as usize, a1, a2),
            _ => Err(EBADF),
        },
        // ---- storage (END) ----
        _ => Err(ENOSYS),
    };
    ret(f, r);
    let _ = a3;
}

fn sys_alloc(t: &mut Task, size: usize) -> Result<usize, Errno> {
    let size = size.checked_add(7).ok_or(ENOMEM)? & !7;
    if size == 0 {
        return Err(EINVAL);
    }
    let m = &mut t.mem;
    let new = m.arena_brk.checked_add(size).ok_or(ENOMEM)?;
    if new > m.arena_end {
        sec::audit(Ev::Limit, t.pid, 5, size as u32);
        return Err(ENOMEM); // per-task heap limit: the arena reserved at spawn
    }
    let old = m.arena_brk;
    m.arena_brk = new;
    m.regions[1].end = new;
    match pmp::build(m.regions()) {
        Ok(img) => m.pmp = img,
        Err(e) => {
            m.arena_brk = old;
            m.regions[1].end = old;
            return Err(e);
        }
    }
    pmp::load(&m.pmp);
    // SAFETY: syscall path, kernel lock held.  The image changed in place: other harts must not trust their cached copy of it.
    unsafe { sched::sched().invalidate_loaded() };
    sched_loaded_set(&m.pmp);
    Ok(old)
}

/// This hart's PMP now holds `img`: remember it so the next switch back to this task does not reload.
fn sched_loaded_set(img: &crate::pmp::PmpImage) {
    // SAFETY: kernel lock held.
    unsafe { sched::sched().set_loaded(img) };
}

fn sys_region(t: &mut Task, len: usize, prot: usize) -> Result<usize, Errno> {
    if prot & X as usize != 0 || prot & !((R | W) as usize) != 0 || prot & R as usize == 0 {
        // W^X, strictly: W+X is refused outright (WxRefused), X alone too - tasks cannot load code, only the kernel image is executable
        sec::audit(if prot & W as usize != 0 && prot & X as usize != 0 { Ev::WxRefused } else { Ev::Denied }, t.pid, prot as u32, 0);
        return Err(EPERM);
    }
    if len == 0 || len > 4096 {
        return Err(EINVAL);
    }
    let len = (len + 15) & !15;
    let m = &mut t.mem;
    if m.nreg >= MAX_REGIONS {
        sec::audit(Ev::PmpFull, t.pid, m.nreg as u32, 0);
        return Err(ENOSPC);
    }
    let layout = Layout::from_size_align(len, 16).map_err(|_| EINVAL)?;
    // SAFETY: non-zero size; zeroed so nothing leaks from earlier users of the memory.
    let p = unsafe { alloc_zeroed(layout) } as usize;
    if p == 0 {
        return Err(ENOMEM);
    }
    let n = m.nreg;
    m.regions[n] = Region { base: p, end: p + len, perm: prot as u8, owned: true };
    m.nreg += 1;
    match pmp::build(m.regions()) {
        Ok(img) => {
            m.pmp = img;
            pmp::load(&m.pmp);
            // SAFETY: as in sys_alloc.
            unsafe { sched::sched().invalidate_loaded() };
            sched_loaded_set(&m.pmp);
            Ok(p)
        }
        Err(e) => {
            m.nreg -= 1;
            // SAFETY: just allocated above with this layout.
            unsafe { alloc::alloc::dealloc(p as *mut u8, layout) };
            sec::audit(Ev::PmpFull, t.pid, n as u32, 1);
            Err(e)
        }
    }
}

fn sys_wait(t: &mut Task, pid: u32, status: usize) -> Result<usize, Errno> {
    if status != 0 {
        uaccess::check(t, status, 4, W)?;
        if status & 3 != 0 {
            return Err(EFAULT);
        }
    }
    let code = sched::CHILD_WQ.wait_until(None, || match sched::try_reap(pid) {
        Ok(Some(c)) => Some(Ok(c)),
        Ok(None) => None,
        Err(e) => Some(Err(e)),
    })??;
    if status != 0 {
        let _ = uaccess::put_u32(t, status, code as u32);
    }
    Ok(pid as usize)
}

fn sys_setuid(t: &mut Task, uid: u32) -> Result<usize, Errno> {
    if !t.cred.caps.has(Cap::Setuid) && uid != t.cred.uid {
        sec::audit(Ev::Denied, t.pid, 3, uid);
        return Err(EPERM);
    }
    let old = (t.cred.uid, t.cred.uid, t.cred.uid);
    t.cred.caps = after_setuid(&t.cred.caps, old, (uid, uid, uid), false);
    t.cred.uid = uid;
    t.cred.gid = uid;
    sec::audit(Ev::SetUid, t.pid, old.0, uid);
    Ok(0)
}

fn sys_kill(t: &mut Task, pid: u32) -> Result<usize, Errno> {
    if pid == 0 || pid == t.pid {
        return Err(EINVAL);
    }
    // SAFETY: MIE masked in syscall context.
    let ok = unsafe { sched::sched().tasks.iter().find(|x| x.state != State::Free && x.pid == pid).map(|x| (x.user, x.cred.uid)) };
    match ok {
        None => Err(ESRCH),
        Some((user, uid)) => {
            if !user || (uid != t.cred.uid && !t.cred.caps.has(Cap::Kill)) {
                sec::audit(Ev::Denied, t.pid, 4, pid);
                return Err(EPERM);
            }
            sched::kill(pid, -9).map(|_| 0)
        }
    }
}

fn sys_info(t: &mut Task, what: usize) -> Result<usize, Errno> {
    Ok(match what {
        INFO_TICKS => sched::ticks() as usize,
        INFO_PREEMPTS => sched::counters().0 as usize,
        INFO_SWITCHES => sched::counters().1 as usize,
        INFO_HEAP_FREE => crate::heap::HEAP.free_bytes(),
        INFO_TASKS => sched::live_tasks(),
        INFO_PMP_USED => t.mem.pmp.used,
        INFO_PMP_BUDGET => pmp::TASK_BUDGET,
        INFO_SMEPMP => pmp::smepmp() as usize,
        INFO_INSTRET => crate::chip::instret() as usize,
        INFO_UCOUNT => sched::uid_tasks(t.cred.uid),
        10 => t.mem.stack_lo,
        INFO_FPU => crate::chip::HAS_FPU as usize,
        INFO_HARTS => crate::chip::NUM_HARTS,
        INFO_STACK_REGION => crate::heap::HEAP.region_of(t.mem.stack_lo).map_or(2, |r| r), // 0 = SRAM, 1 = PSRAM
        INFO_HART => crate::csr::hart(),
        INFO_FP_ENABLES => crate::fpu::stats().enables as usize,
        INFO_FP_SAVES => crate::fpu::stats().saves as usize,
        INFO_FP_CLEAN => crate::fpu::stats().clean_skips as usize,
        INFO_FP_ALLOCS => crate::fpu::stats().allocs as usize,
        INFO_PSRAM_KIB => crate::heap::HEAP.psram_stats().map_or(0, |p| p.2 / 1024),
        INFO_USER_HARTS => sched::user_harts(),
        100 => crate::ktest::done() as usize, // harness: kernel self-tests finished
        // ---- storage (BEGIN) ----
        INFO_STOR_FLASH_FILES..=INFO_STOR_LAST => return crate::storage::info(what),
        // ---- storage (END) ----
        _ => return Err(EINVAL),
    })
}
