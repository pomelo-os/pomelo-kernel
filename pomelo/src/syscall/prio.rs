// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Priorities and scheduling policies: setpriority / getpriority, sched_set/getscheduler, sched_set/getparam,
//! sched_set/getattr, sched_get_priority_min/max, getcpu, times (docs/scheduler.md).
//!
//! Policies SCHED_OTHER, SCHED_BATCH and SCHED_IDLE exist (static priority 0, nice -20..19).  SCHED_FIFO, SCHED_RR and
//! SCHED_DEADLINE are refused with EPERM: there is no throttling that would stop a runaway real-time thread from
//! hanging the machine.  There are no capabilities: "privileged" means euid 0, and RLIMIT_NICE is always 0 (an
//! unprivileged process can raise its nice value but never lower it).

use super::{SysResult, uread, uwrite};
use crate::errno::*;
use crate::task::sched::*;
use crate::task::{self, Process, Thread};
use alloc::sync::Arc;
use alloc::vec::Vec;

const PRIO_PROCESS: u64 = 0;
const PRIO_PGRP: u64 = 1;
const PRIO_USER: u64 = 2;

fn privileged(p: &Process) -> bool {
    p.cred.lock().euid == 0
}

/// Linux `check_same_owner`: the caller's effective uid is the target's real or effective uid.
fn same_owner(p: &Process, t: &Thread) -> bool {
    let me = p.cred.lock().euid;
    let c = t.proc.cred.lock();
    me == c.euid || me == c.ruid
}

/// The thread a `pid` argument names (0 = the caller; a thread id, as for Linux).
fn target(pid: i64) -> Result<Arc<Thread>, Errno> {
    if pid < 0 {
        return Err(EINVAL);
    }
    if pid == 0 {
        return Ok(task::current_thread());
    }
    if pid > u32::MAX as i64 {
        return Err(ESRCH);
    }
    task::find_thread(pid as u32).filter(|t| t.state_char() != 'Z').ok_or(ESRCH)
}

/// The threads `which` / `who` select for set/getpriority.
fn selected(p: &Process, which: u64, who: u64) -> Result<Vec<Arc<Thread>>, Errno> {
    let who = who as u32;
    Ok(match which {
        PRIO_PROCESS => {
            if who == 0 {
                alloc::vec![task::current_thread()]
            } else {
                task::find_thread(who).into_iter().filter(|t| t.state_char() != 'Z').collect()
            }
        }
        PRIO_PGRP => {
            let pgid = if who == 0 { p.pgid.load(core::sync::atomic::Ordering::Relaxed) } else { who };
            task::threads_where(|_| true)
                .into_iter()
                .filter(|t| t.proc.pgid.load(core::sync::atomic::Ordering::Relaxed) == pgid && t.state_char() != 'Z')
                .collect()
        }
        PRIO_USER => {
            let uid = if who == 0 { p.cred.lock().ruid } else { who };
            task::threads_where(|_| true).into_iter().filter(|t| t.proc.cred.lock().ruid == uid && t.state_char() != 'Z').collect()
        }
        _ => return Err(EINVAL),
    })
}

pub fn sys_setpriority(p: &Process, which: u64, who: u64, prio: u64) -> SysResult {
    let nice = (prio as u32 as i32).clamp(-20, 19);
    let threads = selected(p, which, who)?;
    let root = privileged(p);
    // None = nothing selected yet, Some(None) = success so far, Some(Some(e)) = the last error.
    let mut err: Option<Option<Errno>> = None;
    for t in &threads {
        if !root && !same_owner(p, t) {
            err = Some(Some(EPERM));
            continue;
        }
        if nice < t.nice() && !root {
            err = Some(Some(EACCES)); // lowering nice needs CAP_SYS_NICE or RLIMIT_NICE (always 0 here)
            continue;
        }
        t.set_nice(nice);
        err = err.or(Some(None));
    }
    match err {
        None => Err(ESRCH),
        Some(None) => Ok(0),
        Some(Some(e)) => Err(e),
    }
}

/// Returns 20 - nice of the best (lowest nice) match, the raw system call's convention (glibc converts back).
pub fn sys_getpriority(p: &Process, which: u64, who: u64) -> SysResult {
    let threads = selected(p, which, who)?;
    let best = threads.iter().map(|t| t.nice()).min().ok_or(ESRCH)?;
    Ok((20 - best) as u64)
}

fn can_leave_idle(p: &Process, t: &Thread) -> bool {
    privileged(p) || t.policy() != SCHED_IDLE
}

/// Apply policy/nice to `t` after the permission checks.  `nice` None = keep.
fn apply(p: &Process, t: &Thread, policy: u32, reset: bool, nice: Option<i32>) -> Result<(), Errno> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => {}
        SCHED_FIFO | SCHED_RR | SCHED_DEADLINE => return Err(EPERM),
        _ => return Err(EINVAL),
    }
    let root = privileged(p);
    if !root {
        if !same_owner(p, t) {
            return Err(EPERM);
        }
        if let Some(n) = nice
            && n < t.nice()
        {
            return Err(EPERM);
        }
        if policy != SCHED_IDLE && !can_leave_idle(p, t) {
            return Err(EPERM);
        }
    }
    if let Some(n) = nice {
        t.set_nice(n);
    }
    t.set_policy(policy, reset);
    Ok(())
}

fn read_i32(p: &Process, addr: u64) -> Result<i32, Errno> {
    let mut b = [0u8; 4];
    uread(p, addr, &mut b)?;
    Ok(i32::from_le_bytes(b))
}

/// Validate a policy number and the static priority that goes with it.
fn check_policy_prio(policy: u32, prio: i32) -> Result<(), Errno> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => {
            if prio == 0 {
                Ok(())
            } else {
                Err(EINVAL)
            }
        }
        SCHED_FIFO | SCHED_RR => {
            if (1..=99).contains(&prio) {
                Ok(())
            } else {
                Err(EINVAL)
            }
        }
        SCHED_DEADLINE => Err(EINVAL),
        _ => Err(EINVAL),
    }
}

pub fn sys_sched_setscheduler(p: &Process, pid: i64, policy: u64, param: u64) -> SysResult {
    if param == 0 || pid < 0 {
        return Err(EINVAL);
    }
    let raw = policy as u32;
    let reset = raw & RESET_ON_FORK != 0;
    let policy = raw & !RESET_ON_FORK;
    let prio = read_i32(p, param)?;
    check_policy_prio(policy, prio)?;
    let t = target(pid)?;
    apply(p, &t, policy, reset, None).map(|_| 0)
}

pub fn sys_sched_setparam(p: &Process, pid: i64, param: u64) -> SysResult {
    if param == 0 || pid < 0 {
        return Err(EINVAL);
    }
    let prio = read_i32(p, param)?;
    let t = target(pid)?;
    check_policy_prio(t.policy(), prio)?;
    if !privileged(p) && !same_owner(p, &t) {
        return Err(EPERM);
    }
    Ok(0)
}

pub fn sys_sched_getparam(p: &Process, pid: i64, param: u64) -> SysResult {
    if param == 0 || pid < 0 {
        return Err(EINVAL);
    }
    target(pid)?;
    uwrite(p, param, &[0u8; 4]).map(|_| 0)
}

pub fn sys_sched_getscheduler(pid: i64) -> SysResult {
    let t = target(pid)?;
    Ok((t.policy() | if t.reset_on_fork() { RESET_ON_FORK } else { 0 }) as u64)
}

pub fn sys_sched_get_priority(policy: u64, max: bool) -> SysResult {
    match policy {
        0 | 3 | 5 => Ok(0),
        1 | 2 => Ok(if max { 99 } else { 1 }),
        6 => Ok(0),
        _ => Err(EINVAL),
    }
}

/// sched_rr_get_interval: SCHED_OTHER threads have no fixed slice; report the tick.
pub fn sys_sched_rr_get_interval(p: &Process, pid: i64, ts: u64) -> SysResult {
    target(pid)?;
    let mut b = [0u8; 16];
    b[8..16].copy_from_slice(&(1_000_000_000u64 / crate::arch::pic::HZ).to_le_bytes());
    uwrite(p, ts, &b).map(|_| 0)
}

const ATTR_VER0: usize = 48;
const ATTR_VER1: usize = 56;
const FLAG_RESET_ON_FORK: u64 = 0x01;
const FLAG_KEEP_POLICY: u64 = 0x08;
const FLAG_KEEP_PARAMS: u64 = 0x10;

pub fn sys_sched_setattr(p: &Process, pid: i64, uattr: u64, flags: u64) -> SysResult {
    if uattr == 0 || pid < 0 || flags != 0 {
        return Err(EINVAL);
    }
    let mut sz = [0u8; 4];
    uread(p, uattr, &mut sz)?;
    let mut size = u32::from_le_bytes(sz) as usize;
    if size == 0 {
        size = ATTR_VER0;
    }
    if size < ATTR_VER0 {
        let _ = uwrite(p, uattr, &(ATTR_VER1 as u32).to_le_bytes());
        return Err(E2BIG);
    }
    if size > 4096 {
        let _ = uwrite(p, uattr, &(ATTR_VER1 as u32).to_le_bytes());
        return Err(E2BIG);
    }
    let mut raw = alloc::vec![0u8; size];
    uread(p, uattr, &mut raw)?;
    if raw[ATTR_VER1.min(size)..].iter().any(|&b| b != 0) {
        let _ = uwrite(p, uattr, &(ATTR_VER1 as u32).to_le_bytes());
        return Err(E2BIG);
    }
    raw.resize(ATTR_VER1, 0);
    let u32at = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
    let policy_in = u32at(4);
    let aflags = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let nice = u32at(16) as i32;
    let prio = u32at(20) as i32;
    if aflags & !(FLAG_RESET_ON_FORK | FLAG_KEEP_POLICY | FLAG_KEEP_PARAMS) != 0 {
        return Err(EINVAL);
    }
    let t = target(pid)?;
    let policy = if aflags & FLAG_KEEP_POLICY != 0 { t.policy() } else { policy_in };
    let keep_params = aflags & FLAG_KEEP_PARAMS != 0;
    if !keep_params {
        check_policy_prio(policy, prio)?;
        if matches!(policy, SCHED_OTHER | SCHED_BATCH) && !(-20..=19).contains(&nice) {
            return Err(EINVAL);
        }
    } else if !matches!(policy, SCHED_OTHER | SCHED_BATCH | SCHED_IDLE) {
        check_policy_prio(policy, prio.max(1))?;
    }
    let new_nice = (!keep_params && matches!(policy, SCHED_OTHER | SCHED_BATCH)).then_some(nice);
    apply(p, &t, policy, aflags & FLAG_RESET_ON_FORK != 0, new_nice).map(|_| 0)
}

pub fn sys_sched_getattr(p: &Process, pid: i64, uattr: u64, usize_: u64, flags: u64) -> SysResult {
    if uattr == 0 || pid < 0 || flags != 0 || (usize_ as usize) < ATTR_VER0 || usize_ > 4096 {
        return Err(EINVAL);
    }
    let t = target(pid)?;
    let n = (usize_ as usize).min(ATTR_VER1);
    let mut b = [0u8; ATTR_VER1];
    b[0..4].copy_from_slice(&(n as u32).to_le_bytes());
    b[4..8].copy_from_slice(&t.policy().to_le_bytes());
    let fl = if t.reset_on_fork() { FLAG_RESET_ON_FORK } else { 0 };
    b[8..16].copy_from_slice(&fl.to_le_bytes());
    let nice = if t.policy() == SCHED_IDLE { 0 } else { t.nice() };
    b[16..20].copy_from_slice(&nice.to_le_bytes());
    uwrite(p, uattr, &b[..n]).map(|_| 0)
}

/// getcpu(cpu*, node*, unused): the CPU this thread runs on now.
pub fn sys_getcpu(p: &Process, cpu_ptr: u64, node_ptr: u64) -> SysResult {
    let cpu = crate::arch::gdt::cpu_id();
    if cpu_ptr != 0 {
        uwrite(p, cpu_ptr, &(cpu as u32).to_le_bytes())?;
    }
    if node_ptr != 0 {
        let node = if cpu < 64 { crate::arch::cpuinfo::numa().node_of_cpu(cpu) } else { 0 };
        uwrite(p, node_ptr, &(node as u32).to_le_bytes())?;
    }
    Ok(0)
}

/// The `struct tms` of times(2): process and waited-for children CPU times in clock ticks (100 Hz).  Shared with the lock-free path.
pub(super) fn times_bytes(p: &Process) -> [u8; 32] {
    let me = p.rusage();
    let ch = *p.children.lock();
    let tick = |us: u64| us / (1_000_000 / crate::arch::pic::HZ);
    let mut b = [0u8; 32];
    b[0..8].copy_from_slice(&tick(me.utime_us).to_le_bytes());
    b[8..16].copy_from_slice(&tick(me.stime_us).to_le_bytes());
    b[16..24].copy_from_slice(&tick(ch.utime_us).to_le_bytes());
    b[24..32].copy_from_slice(&tick(ch.stime_us).to_le_bytes());
    b
}

/// times(2): returns the tick count.
pub fn sys_times(p: &Process, buf: u64) -> SysResult {
    if buf != 0 {
        uwrite(p, buf, &times_bytes(p))?;
    }
    Ok(crate::arch::pic::ticks())
}
