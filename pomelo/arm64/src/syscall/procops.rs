// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Process, thread, signal, time, memory and identity calls.

use super::SysResult;
use crate::errno::*;
use crate::mm::uvm::*;
use crate::sched;
use crate::signal::{self, ERESTARTSYS, SigAction, SigInfo};
use crate::task::{self, CloneArgs};
use crate::trap::TrapFrame;
use crate::uaccess::*;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

// ---- creation, exec, exit ------------------------------------------------------------------------------------

pub fn sys_clone(frame: &mut TrapFrame, a: &[u64; 6]) -> SysResult {
    // aarch64: clone(flags, stack, parent_tid, tls, child_tid)
    let tid = task::do_clone(frame, CloneArgs { flags: a[0], stack: a[1], ptid: a[2], tls: a[3], ctid: a[4] })?;
    Ok(tid as u64)
}

fn read_strv(p: u64) -> Result<Vec<String>, Errno> {
    let mut v = Vec::new();
    if p == 0 {
        return Ok(v);
    }
    let mut total = 0usize;
    for i in 0..4096u64 {
        let s = get_u64(p.wrapping_add(i * 8))?;
        if s == 0 {
            return Ok(v);
        }
        let b = read_cstr_bytes(s, 128 * 1024)?;
        // ARG_MAX: the strings of one exec may not outgrow a quarter of the stack (they are copied into kernel heap first).
        total += b.len() + 1 + 8;
        if total > (crate::mm::uvm::STACK_SIZE / 4) as usize {
            return Err(E2BIG);
        }
        v.push(String::from_utf8(b).map_err(|_| EINVAL)?);
    }
    Err(E2BIG)
}

pub fn sys_execve(frame: &mut TrapFrame, path: u64, argv: u64, envp: u64) -> SysResult {
    let p = read_cstr(path)?;
    let (args, env) = (read_strv(argv)?, read_strv(envp)?);
    crate::exec::execve(frame, &p, &args, &env)?;
    // The new image starts with these registers: the syscall return value is not written.
    sched::cur().in_syscall.store(false, Ordering::Relaxed);
    Ok(0).map(|_: u64| frame.regs[0])
}

pub fn sys_execveat(frame: &mut TrapFrame, a: &[u64; 6]) -> SysResult {
    let p = read_cstr(a[1])?;
    let path = if p.starts_with('/') || a[0] as i32 as i64 == -100 {
        p
    } else {
        let f = sched::cur().proc.files().get(a[0] as i32 as i64)?;
        alloc::format!("{}/{}", f.path, p)
    };
    let (args, env) = (read_strv(a[2])?, read_strv(a[3])?);
    crate::exec::execve(frame, &path, &args, &env)?;
    Ok(frame.regs[0])
}

pub fn exit(code: u64) -> SysResult {
    task::do_exit(((code & 0xff) << 8) as i32, false)
}

pub fn exit_group(code: u64) -> SysResult {
    task::do_exit(((code & 0xff) << 8) as i32, true)
}

pub fn set_tid_address(p: u64) -> SysResult {
    let me = sched::cur();
    me.clear_child_tid.store(p, Ordering::Relaxed);
    Ok(me.tid as u64)
}

pub fn set_robust_list(head: u64, len: u64) -> SysResult {
    if len != 24 {
        return Err(EINVAL);
    }
    sched::cur().robust_list.store(head, Ordering::Release);
    Ok(0)
}

pub fn get_robust_list(pid: u64, head: u64, len: u64) -> SysResult {
    let t = if pid == 0 { sched::current() } else { task::find_task(pid as u32).ok_or(ESRCH)? };
    put_u64(head, t.robust_list.load(Ordering::Acquire))?;
    put_u64(len, 24)?;
    Ok(0)
}

pub fn futex(a: &[u64; 6]) -> SysResult {
    crate::futex::futex(a[0], a[1] as u32, a[2] as u32, a[3], a[4], a[5] as u32).map(|v| v as u64)
}

fn wait_status(w: Result<Option<(u32, i32)>, Errno>, status: u64) -> SysResult {
    match w? {
        Some((pid, st)) => {
            if status != 0 {
                put_u32(status, st as u32)?;
            }
            Ok(pid as u64)
        }
        None => Ok(0),
    }
}

pub fn wait4(pid: u64, status: u64, options: u64, rusage: u64) -> SysResult {
    if options & !(1 | 2 | 8 | 0x4000_0000 | 0x2000_0000 | 0x8000_0000) != 0 {
        return Err(EINVAL);
    }
    let r = task::wait_child(pid as i32 as i64, options & 1 != 0, false, options as u32);
    let r = match r {
        Err(e) if e == EINTR => Err(ERESTARTSYS),
        r => r,
    };
    if rusage != 0 {
        copy_to_user(rusage, &[0u8; 144])?;
    }
    wait_status(r, status)
}

pub fn waitid(a: &[u64; 6]) -> SysResult {
    // waitid(idtype, id, siginfo*, options, rusage): P_ALL 0, P_PID 1, P_PGID 2
    let want: i64 = match a[0] {
        0 => -1,
        1 => a[1] as i64,
        2 => (a[1] as i64).wrapping_neg(), // -(i64::MIN) panicked
        _ => return Err(EINVAL),
    };
    let nohang = a[3] & 1 != 0;
    let peek = a[3] & 0x0100_0000 != 0; // WNOWAIT
    let r = task::wait_child(want, nohang, peek, 0)?;
    if a[2] != 0 {
        let mut b = [0u8; 128];
        if let Some((pid, st)) = r {
            let i = SigInfo::child(pid, st);
            b = i.to_bytes(signal::SIGCHLD);
            b[16..20].copy_from_slice(&pid.to_le_bytes());
            b[24..28].copy_from_slice(&i.status.to_le_bytes());
        }
        copy_to_user(a[2], &b)?;
    }
    Ok(0)
}

// ---- time and sleeping ---------------------------------------------------------------------------------------

fn read_timespec(p: u64) -> Result<u64, Errno> {
    let (s, n) = (get_u64(p)? as i64, get_u64(p.wrapping_add(8))? as i64);
    if s < 0 || !(0..1_000_000_000).contains(&n) {
        return Err(EINVAL);
    }
    Ok((s as u64).saturating_mul(1_000_000_000).saturating_add(n as u64))
}

fn put_timespec(p: u64, ns: u64) -> Result<(), Errno> {
    put_u64(p, ns / 1_000_000_000)?;
    put_u64(p.wrapping_add(8), ns % 1_000_000_000)
}

fn clock_ns(id: u64) -> Result<u64, Errno> {
    match id {
        0 | 5 | 8 => Ok(crate::time::realtime_ns()),
        1 | 2 | 3 | 4 | 6 | 7 | 9 => Ok(sched::now_ns()),
        _ => Err(EINVAL),
    }
}

pub fn clock_gettime(id: u64, ts: u64) -> SysResult {
    put_timespec(ts, clock_ns(id)?)?;
    Ok(0)
}

pub fn clock_getres(id: u64, ts: u64) -> SysResult {
    clock_ns(id)?;
    if ts != 0 {
        put_timespec(ts, 1_000_000_000 / crate::timer::frequency().max(1))?;
    }
    Ok(0)
}

pub fn gettimeofday(tv: u64) -> SysResult {
    if tv != 0 {
        let ns = crate::time::realtime_ns();
        put_u64(tv, ns / 1_000_000_000)?;
        put_u64(tv.wrapping_add(8), ns % 1_000_000_000 / 1000)?;
    }
    Ok(0)
}

fn sleep_for(deadline_cnt: u64, rem: u64, req: u64) -> SysResult {
    match sched::sleep_until(deadline_cnt) {
        Ok(()) => Ok(0),
        Err(_) => {
            if signal::stop_pending(sched::cur()) {
                // SIGSTOP/SIGTSTP (default action) interrupted the sleep: after SIGCONT it goes on with the time that was left
                if req != 0 {
                    let left = deadline_cnt.saturating_sub(crate::timer::now());
                    let ns = (left as u128 * 1_000_000_000 / crate::timer::frequency() as u128) as u64;
                    let _ = put_timespec(req, ns);
                }
                return Err(ERESTARTSYS);
            }
            if rem != 0 {
                let left = deadline_cnt.saturating_sub(crate::timer::now());
                let ns = (left as u128 * 1_000_000_000 / crate::timer::frequency() as u128) as u64;
                put_timespec(rem, ns)?;
            }
            Err(EINTR)
        }
    }
}

pub fn nanosleep(req: u64, rem: u64) -> SysResult {
    let ns = read_timespec(req)?;
    sleep_for(crate::timer::now() + sched::ns_to_cnt(ns), rem, req)
}

pub fn clock_nanosleep(a: &[u64; 6]) -> SysResult {
    let ns = read_timespec(a[2])?;
    let clk = clock_ns(a[0])?;
    let abs = a[1] & 1 != 0;
    let rel = if abs { ns.saturating_sub(clk) } else { ns };
    sleep_for(crate::timer::now() + sched::ns_to_cnt(rel), if abs { 0 } else { a[3] }, if abs { 0 } else { a[2] })
}

pub fn itimer(nr: u64, a: &[u64; 6]) -> SysResult {
    // ITIMER_REAL only; the virtual and profiling timers are accepted and never fire.
    let me = sched::cur();
    let proc = me.proc.clone();
    let which = if nr == 102 { a[0] } else { a[0] };
    if which > 2 {
        return Err(EINVAL);
    }
    let freq = crate::timer::frequency();
    let to_cnt = |s: u64, us: u64| s.saturating_mul(freq).saturating_add(us.saturating_mul(freq) / 1_000_000);
    let from_cnt = |c: u64| ((c / freq), (c % freq) * 1_000_000 / freq);
    let cur = |proc: &crate::task::Process| -> [u8; 32] {
        let (next, interval) = *proc.itimer.lock();
        let left = if next == 0 { 0 } else { next.saturating_sub(crate::timer::now()).max(1) };
        let mut b = [0u8; 32];
        let (is, iu) = from_cnt(interval);
        let (vs, vu) = from_cnt(left);
        b[0..8].copy_from_slice(&is.to_le_bytes());
        b[8..16].copy_from_slice(&iu.to_le_bytes());
        b[16..24].copy_from_slice(&vs.to_le_bytes());
        b[24..32].copy_from_slice(&vu.to_le_bytes());
        b
    };
    if nr == 102 {
        let b = if which == 0 { cur(&proc) } else { [0u8; 32] };
        copy_to_user(a[1], &b)?;
        return Ok(0);
    }
    if a[2] != 0 {
        let b = if which == 0 { cur(&proc) } else { [0u8; 32] };
        copy_to_user(a[2], &b)?;
    }
    if which != 0 || a[1] == 0 {
        return Ok(0);
    }
    let (is, iu, vs, vu) = (get_u64(a[1])?, get_u64(a[1].wrapping_add(8))?, get_u64(a[1].wrapping_add(16))?, get_u64(a[1].wrapping_add(24))?);
    if iu >= 1_000_000 || vu >= 1_000_000 {
        return Err(EINVAL);
    }
    let tgen = proc.itimer_gen.fetch_add(1, Ordering::AcqRel) + 1;
    let (value, interval) = (to_cnt(vs, vu), to_cnt(is, iu));
    if value == 0 {
        *proc.itimer.lock() = (0, 0);
    } else {
        let deadline = crate::timer::now().saturating_add(value);
        *proc.itimer.lock() = (deadline, interval);
        sched::arm_alarm(&proc, deadline, interval, tgen);
    }
    Ok(0)
}

pub fn times(buf: u64) -> SysResult {
    if buf != 0 {
        copy_to_user(buf, &[0u8; 32])?;
    }
    Ok(sched::now_ns() / 10_000_000)
}

// ---- scheduling ----------------------------------------------------------------------------------------------

pub fn sched_getaffinity(pid: u64, len: u64, mask: u64) -> SysResult {
    let t = if pid == 0 { sched::current() } else { task::find_task(pid as u32).ok_or(ESRCH)? };
    if len < 8 || len & 7 != 0 {
        return Err(EINVAL);
    }
    let online = (1u64 << crate::smp::online().min(63)) - 1;
    let m = t.affinity.load(Ordering::Relaxed) & online;
    let mut b = alloc::vec![0u8; len.min(128) as usize]; // len is the user's: was vec![0; len] (kernel allocation of any size)
    b[..8].copy_from_slice(&m.to_le_bytes());
    copy_to_user(mask, &b)?;
    Ok(len.min(128))
}

pub fn sched_setaffinity(pid: u64, len: u64, mask: u64) -> SysResult {
    let t = if pid == 0 { sched::current() } else { task::find_task(pid as u32).ok_or(ESRCH)? };
    if !crate::cred::may_control(&t.proc) {
        crate::audit::deny("setaffinity", t.proc.pid as u64);
        return Err(EPERM);
    }
    if len < 8 {
        return Err(EINVAL);
    }
    let m = get_u64(mask)?;
    let online = (1u64 << crate::smp::online().min(63)) - 1;
    if m & online == 0 {
        return Err(EINVAL);
    }
    t.affinity.store(m, Ordering::Relaxed);
    Ok(0)
}

pub fn sched_rr_get_interval(ts: u64) -> SysResult {
    put_timespec(ts, 10_000_000)?;
    Ok(0)
}

pub fn getcpu(cpu: u64, node: u64) -> SysResult {
    if cpu != 0 {
        put_u32(cpu, crate::cpu::cpu_id() as u32)?;
    }
    if node != 0 {
        put_u32(node, 0)?;
    }
    Ok(0)
}

// ---- signals -------------------------------------------------------------------------------------------------

fn sig_ok(sig: u64) -> Result<u32, Errno> {
    if sig > 64 {
        return Err(EINVAL);
    }
    Ok(sig as u32)
}

pub fn kill(pid: u64, sig: u64) -> SysResult {
    let sig = sig_ok(sig)?;
    let me = sched::cur();
    let pid = pid as i32 as i64; // pid_t is 32 bits: -pgid arrives as 0xffffffxx when the caller zero-extends
    let info = SigInfo::user(me.proc.pid, me.proc.uid.load(Ordering::Relaxed));
    // Permission (cred::may_signal) is checked per target, also for signal 0; a group / broadcast kill skips the
    // processes the caller may not signal and fails with EPERM only if it could signal none of them.
    if pid > 0 {
        let p = task::find_proc(pid as u32).ok_or(ESRCH)?;
        if !crate::cred::may_signal(&p, sig) {
            crate::audit::deny("kill", p.pid as u64);
            return Err(EPERM);
        }
        if !signal::init_discards(&p, sig) {
            signal::send_proc(&p, sig, info);
        }
    } else if pid == 0 || pid < -1 {
        let pg = if pid == 0 { me.proc.pgid.load(Ordering::Relaxed) } else { (-pid) as u32 };
        let (mut any, mut denied) = (false, false);
        for id in task::all_pids() {
            if let Some(p) = task::find_proc(id) {
                if p.pgid.load(Ordering::Relaxed) == pg && id != 0 {
                    if crate::cred::may_signal(&p, sig) {
                        if !signal::init_discards(&p, sig) {
                            signal::send_proc(&p, sig, info);
                        }
                        any = true;
                    } else {
                        denied = true;
                    }
                }
            }
        }
        if !any {
            if denied {
                crate::audit::deny("killpg", pg as u64);
                return Err(EPERM);
            }
            return Err(ESRCH);
        }
    } else {
        let (mut any, mut denied) = (false, false);
        for id in task::all_pids() {
            if id > 1 && id != me.proc.pid {
                if let Some(p) = task::find_proc(id) {
                    if crate::cred::may_signal(&p, sig) {
                        if !signal::init_discards(&p, sig) {
                            signal::send_proc(&p, sig, info);
                        }
                        any = true;
                    } else {
                        denied = true;
                    }
                }
            }
        }
        if !any && denied {
            crate::audit::deny("kill-all", 0);
            return Err(EPERM);
        }
    }
    Ok(0)
}

pub fn tkill(tid: u64, sig: u64) -> SysResult {
    let sig = sig_ok(sig)?;
    let t = task::find_task(tid as u32).ok_or(ESRCH)?;
    if !crate::cred::may_signal(&t.proc, sig) {
        crate::audit::deny("tkill", tid);
        return Err(EPERM);
    }
    if signal::init_discards(&t.proc, sig) {
        return Ok(0);
    }
    let me = &sched::cur().proc;
    signal::send_task(&t, sig, SigInfo::tkill(me.pid, me.uid.load(Ordering::Relaxed)));
    Ok(0)
}

pub fn tgkill(tgid: u64, tid: u64, sig: u64) -> SysResult {
    let sig = sig_ok(sig)?;
    let t = task::find_task(tid as u32).ok_or(ESRCH)?;
    if t.proc.pid as u64 != tgid {
        return Err(ESRCH);
    }
    if !crate::cred::may_signal(&t.proc, sig) {
        crate::audit::deny("tgkill", tid);
        return Err(EPERM);
    }
    if signal::init_discards(&t.proc, sig) {
        return Ok(0);
    }
    let me = &sched::cur().proc;
    signal::send_task(&t, sig, SigInfo::tkill(me.pid, me.uid.load(Ordering::Relaxed)));
    Ok(0)
}

pub fn rt_sigqueueinfo(pid: u64, sig: u64, _info: u64) -> SysResult {
    kill(pid, sig)
}

pub fn sigaltstack(new: u64, old: u64) -> SysResult {
    let me = sched::cur();
    let cur = *me.altstack.lock();
    if old != 0 {
        let on = {
            let sp = me.frame().sp;
            cur.2 & 2 == 0 && sp >= cur.0 && sp < cur.0 + cur.1
        };
        let mut b = [0u8; 24];
        b[0..8].copy_from_slice(&cur.0.to_le_bytes());
        b[8..12].copy_from_slice(&((cur.2 & !1) | on as u32).to_le_bytes());
        b[16..24].copy_from_slice(&cur.1.to_le_bytes());
        copy_to_user(old, &b)?;
    }
    if new != 0 {
        let (sp, flags, size) = (get_u64(new)?, get_u32(new.wrapping_add(8))?, get_u64(new.wrapping_add(16))?);
        let frame_sp = me.frame().sp;
        if cur.2 & 2 == 0 && frame_sp >= cur.0 && frame_sp < cur.0 + cur.1 {
            return Err(EPERM);
        }
        if flags & !(2 | 0x8000_0000) != 0 {
            return Err(EINVAL);
        }
        if flags & 2 == 0 && size < 5120 {
            return Err(ENOMEM);
        }
        *me.altstack.lock() = (sp, size, flags & 2);
    }
    Ok(0)
}

pub fn rt_sigaction(sig: u64, act: u64, old: u64, size: u64) -> SysResult {
    if size != 8 || sig == 0 || sig > 64 {
        return Err(EINVAL);
    }
    let sh = sched::cur().proc.sighand();
    let idx = sig as usize - 1;
    if old != 0 {
        let a = sh.actions.lock()[idx];
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&a.handler.to_le_bytes());
        b[8..16].copy_from_slice(&a.flags.to_le_bytes());
        b[16..24].copy_from_slice(&a.restorer.to_le_bytes());
        b[24..32].copy_from_slice(&a.mask.to_le_bytes());
        copy_to_user(old, &b)?;
    }
    if act != 0 {
        if sig == signal::SIGKILL as u64 || sig == signal::SIGSTOP as u64 {
            return Err(EINVAL);
        }
        let mut b = [0u8; 32];
        copy_from_user(act, &mut b)?;
        let na = SigAction {
            handler: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            flags: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            restorer: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            mask: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        };
        sh.actions.lock()[idx] = na;
        // Ignoring a signal discards what is pending.
        if na.handler == signal::SIG_IGN || (na.handler == signal::SIG_DFL && matches!(sig, 17 | 18 | 23 | 28)) {
            let bit = 1u64 << idx;
            sched::cur().proc.sig_pending.fetch_and(!bit, Ordering::AcqRel);
            sched::cur().sig_pending.fetch_and(!bit, Ordering::AcqRel);
        }
    }
    Ok(0)
}

pub fn rt_sigprocmask(how: u64, set: u64, old: u64, size: u64) -> SysResult {
    if size != 8 {
        return Err(EINVAL);
    }
    let me = sched::cur();
    let cur = me.sig_blocked.load(Ordering::Relaxed);
    if old != 0 {
        put_u64(old, cur)?;
    }
    if set != 0 {
        let s = get_u64(set)?;
        let unblockable = 1u64 << 8 | 1u64 << 18;
        let new = match how {
            0 => cur | s,
            1 => cur & !s,
            2 => s,
            _ => return Err(EINVAL),
        } & !unblockable;
        me.sig_blocked.store(new, Ordering::Relaxed);
    }
    Ok(0)
}

pub fn rt_sigpending(set: u64, size: u64) -> SysResult {
    if size != 8 {
        return Err(EINVAL);
    }
    let me = sched::cur();
    put_u64(set, signal::pending_set(me) & me.sig_blocked.load(Ordering::Relaxed))?;
    Ok(0)
}

pub fn rt_sigsuspend(set: u64, size: u64) -> SysResult {
    if size != 8 {
        return Err(EINVAL);
    }
    let me = sched::current();
    let new = get_u64(set)? & !(1u64 << 8 | 1u64 << 18);
    let old = me.sig_blocked.swap(new, Ordering::Relaxed);
    me.saved_mask.store(old, Ordering::Relaxed);
    me.has_saved_mask.store(true, Ordering::Release);
    // Sleep until a signal that is not blocked arrives; the old mask comes back after its handler (sigreturn
    // restores the mask in the frame) or, if nothing runs, on the way back to user mode.
    let wq = crate::sched::WaitQueue::new();
    let _ = wq.wait_until::<()>(None, || None);
    Err(EINTR)
}

pub fn rt_sigtimedwait(a: &[u64; 6]) -> SysResult {
    let set = get_u64(a[0])? & !(1u64 << 8 | 1u64 << 18);
    let deadline = if a[2] != 0 { Some(crate::timer::now() + sched::ns_to_cnt(read_timespec(a[2])?)) } else { None };
    let me = sched::current();
    let wq = crate::sched::WaitQueue::new();
    loop {
        if let Some((sig, info)) = signal::take_pending(&me, set) {
            if a[1] != 0 {
                copy_to_user(a[1], &info.to_bytes(sig))?;
            }
            return Ok(sig as u64);
        }
        if deadline.is_some_and(|d| crate::timer::now() >= d) {
            return Err(EAGAIN);
        }
        // The signals we wait for are blocked, so `signal_pending` ignores them: poll with short sleeps.
        let until = crate::timer::now() + sched::ns_to_cnt(1_000_000);
        let until = deadline.map_or(until, |d| d.min(until));
        // A deliverable signal that is not in `set` interrupts the wait (EINTR); before, a NULL timeout waited forever.
        if wq.wait_until::<()>(Some(until), || None) == Err(EINTR) || me.proc.exiting.load(Ordering::Acquire) {
            return Err(EINTR);
        }
    }
}

// ---- identity, limits, misc ----------------------------------------------------------------------------------

pub fn getres(nr: u64, a: &[u64; 6]) -> SysResult {
    let pr = &sched::cur().proc;
    let v = if nr == 148 { [&pr.uid, &pr.euid, &pr.suid] } else { [&pr.gid, &pr.egid, &pr.sgid] };
    for (p, x) in a[..3].iter().zip(v) {
        put_u32(*p, x.load(Ordering::Relaxed))?;
    }
    Ok(0)
}

/// uid/gid system calls with Linux's rules (CAP_SETUID/CAP_SETGID is "effective uid 0").  `u`: user ids, else group ids.
pub fn setid(nr: u64, a: &[u64; 6]) -> SysResult {
    use core::sync::atomic::AtomicU32;
    let pr = &sched::cur().proc;
    let user = matches!(nr, 146 | 145 | 147 | 151);
    let (r, e, s): (&AtomicU32, &AtomicU32, &AtomicU32) = if user { (&pr.uid, &pr.euid, &pr.suid) } else { (&pr.gid, &pr.egid, &pr.sgid) };
    let priv_ = crate::cred::capable(if user { crate::cred::Cap::Setuid } else { crate::cred::Cap::Setgid });
    let old_ids = (pr.uid.load(Ordering::Relaxed), pr.euid.load(Ordering::Relaxed), pr.suid.load(Ordering::Relaxed));
    let id = |v: u64| -> Option<u32> { if v as u32 == u32::MAX { None } else { Some(v as u32) } };
    let (cr, ce, cs) = (r.load(Ordering::Relaxed), e.load(Ordering::Relaxed), s.load(Ordering::Relaxed));
    let ok = |v: u32| v == cr || v == ce || v == cs;
    match nr {
        146 | 144 => {
            let u = a[0] as u32;
            if priv_ {
                r.store(u, Ordering::Relaxed);
                e.store(u, Ordering::Relaxed);
                s.store(u, Ordering::Relaxed);
            } else if u == cr || u == cs {
                e.store(u, Ordering::Relaxed);
            } else {
                crate::audit::deny(if user { "setuid" } else { "setgid" }, u as u64);
                return Err(EPERM);
            }
        }
        145 | 143 => {
            let (nr_, ne) = (id(a[0]), id(a[1]));
            if !priv_ && (nr_.is_some_and(|v| v != cr && v != ce) || ne.is_some_and(|v| !ok(v))) {
                crate::audit::deny(if user { "setuid" } else { "setgid" }, ne.or(nr_).unwrap_or(0) as u64);
                return Err(EPERM);
            }
            let old_r = cr;
            if let Some(v) = nr_ {
                r.store(v, Ordering::Relaxed);
            }
            if let Some(v) = ne {
                e.store(v, Ordering::Relaxed);
            }
            if nr_.is_some() || ne.is_some_and(|v| v != old_r) {
                s.store(e.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
        147 | 149 => {
            let (nr_, ne, ns) = (id(a[0]), id(a[1]), id(a[2]));
            if !priv_ && [nr_, ne, ns].iter().flatten().any(|&v| !ok(v)) {
                crate::audit::deny(if user { "setuid" } else { "setgid" }, ne.or(nr_).or(ns).unwrap_or(0) as u64);
                return Err(EPERM);
            }
            if let Some(v) = nr_ {
                r.store(v, Ordering::Relaxed);
            }
            if let Some(v) = ne {
                e.store(v, Ordering::Relaxed);
            }
            if let Some(v) = ns {
                s.store(v, Ordering::Relaxed);
            }
        }
        _ => return Ok(if user { ce } else { pr.egid.load(Ordering::Relaxed) } as u64), // setfsuid / setfsgid: report the old value
    }
    if user {
        crate::cred::ids_changed(pr, old_ids, (pr.uid.load(Ordering::Relaxed), pr.euid.load(Ordering::Relaxed), pr.suid.load(Ordering::Relaxed)));
    }
    Ok(0)
}

pub fn getgroups(n: u64, list: u64) -> SysResult {
    let g = sched::cur().proc.groups.lock().clone();
    if n == 0 {
        return Ok(g.len() as u64);
    }
    if (n as usize) < g.len() {
        return Err(EINVAL);
    }
    let mut b = Vec::new();
    for x in &g {
        b.extend_from_slice(&x.to_le_bytes());
    }
    copy_to_user(list, &b)?;
    Ok(g.len() as u64)
}

pub fn setgroups(n: u64, list: u64) -> SysResult {
    let pr = &sched::cur().proc;
    crate::cred::require_for(crate::cred::Cap::Setgid, "setgroups")?;
    if n > 65536 {
        return Err(EINVAL);
    }
    let mut b = alloc::vec![0u8; n as usize * 4];
    copy_from_user(list, &mut b)?;
    *pr.groups.lock() = b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    Ok(0)
}

pub fn getid(nr: u64) -> SysResult {
    let p = &sched::cur().proc;
    Ok(match nr {
        174 => p.uid.load(Ordering::Relaxed),
        175 => p.euid.load(Ordering::Relaxed),
        176 => p.gid.load(Ordering::Relaxed),
        _ => p.egid.load(Ordering::Relaxed),
    } as u64)
}

pub fn seccomp(op: u64, flags: u64, prog: u64) -> SysResult {
    let pr = &sched::cur().proc;
    match op {
        0 => {
            // SECCOMP_SET_MODE_STRICT: read, write, exit, exit_group, rt_sigreturn; anything else ends the process (SIGSYS)
            if flags != 0 || prog != 0 {
                return Err(EINVAL);
            }
            pr.seccomp.lock().push(Arc::new(crate::cred::strict_seccomp_prog()));
            pr.seccomp_on.store(true, Ordering::Release);
            Ok(0)
        }
        1 => {
            if flags & !1 != 0 {
                return Err(EINVAL);
            }
            install_filter(pr, prog, false)?;
            Ok(0)
        }
        2 => Ok(0), // SECCOMP_GET_ACTION_AVAIL
        _ => Err(EINVAL),
    }
}

pub fn install_filter(pr: &Arc<task::Process>, prog: u64, on_exec: bool) -> Result<(), Errno> {
    if !pr.no_new_privs.load(Ordering::Relaxed) && !crate::cred::capable(crate::cred::Cap::SysAdmin) {
        return Err(EACCES);
    }
    let f = crate::seccomp::read_prog(prog)?;
    if on_exec {
        *pr.seccomp_exec.lock() = Some(f);
    } else {
        pr.seccomp.lock().push(f);
        pr.seccomp_on.store(true, Ordering::Release);
    }
    Ok(())
}

pub fn getpgid(pid: u64) -> SysResult {
    let p = if pid == 0 { sched::cur().proc.clone() } else { task::find_proc(pid as u32).ok_or(ESRCH)? };
    Ok(p.pgid.load(Ordering::Relaxed) as u64)
}

/// setpgid(pid, pgid): the caller or one of its children (not after the child's exec is checked: not tracked), within the caller's session.
pub fn setpgid(pid: u64, pgid: u64) -> SysResult {
    let me = sched::cur().proc.clone();
    let pid = if pid == 0 { me.pid } else { pid as u32 };
    let p = if pid == me.pid { me.clone() } else { task::find_proc(pid).ok_or(ESRCH)? };
    if pid != me.pid && p.ppid.load(Ordering::Relaxed) != me.pid {
        return Err(ESRCH);
    }
    if p.sid.load(Ordering::Relaxed) != me.sid.load(Ordering::Relaxed) || p.sid.load(Ordering::Relaxed) == p.pid {
        return Err(EPERM); // different session, or a session leader
    }
    let pg = if pgid == 0 { pid } else { pgid as u32 };
    if pg as i32 <= 0 {
        return Err(EINVAL);
    }
    if pg != pid {
        // joining an existing group of the same session
        let ok = task::all_pids().into_iter().filter_map(task::find_proc).any(|q| q.pgid.load(Ordering::Relaxed) == pg && q.sid.load(Ordering::Relaxed) == me.sid.load(Ordering::Relaxed));
        if !ok {
            return Err(EPERM);
        }
    }
    p.pgid.store(pg, Ordering::Relaxed);
    Ok(0)
}

pub fn setsid() -> SysResult {
    let me = sched::cur().proc.clone();
    if me.pgid.load(Ordering::Relaxed) == me.pid && me.sid.load(Ordering::Relaxed) != me.pid {
        return Err(EPERM); // a group leader that is not a session leader
    }
    me.sid.store(me.pid, Ordering::Relaxed);
    me.pgid.store(me.pid, Ordering::Relaxed);
    me.ctty.store(0, Ordering::Relaxed);
    Ok(me.pid as u64)
}

pub fn getsid(pid: u64) -> SysResult {
    let p = if pid == 0 { sched::cur().proc.clone() } else { task::find_proc(pid as u32).ok_or(ESRCH)? };
    Ok(p.sid.load(Ordering::Relaxed) as u64)
}

static HOSTNAME: crate::sync::Spinlock<String> = crate::sync::Spinlock::new(String::new());

pub fn sethostname(name: u64, len: u64) -> SysResult {
    crate::cred::require_for(crate::cred::Cap::SysAdmin, "sethostname")?;
    if len > 64 {
        return Err(EINVAL);
    }
    let mut b = alloc::vec![0u8; len as usize];
    copy_from_user(name, &mut b)?;
    *HOSTNAME.lock() = String::from_utf8_lossy(&b).into_owned();
    Ok(0)
}

pub fn uname(buf: u64) -> SysResult {
    let mut b = [0u8; 65 * 6];
    let mut host = HOSTNAME.lock().clone();
    if host.is_empty() {
        host = String::from("pomelo");
    }
    for (i, s) in ["Linux", host.as_str(), "6.1.0-pomelo", "#1 SMP Pomelo aarch64", "aarch64", "(none)"].iter().enumerate() {
        b[i * 65..i * 65 + s.len()].copy_from_slice(s.as_bytes());
    }
    copy_to_user(buf, &b)?;
    Ok(0)
}

pub fn getrlimit(res: u64, p: u64) -> SysResult {
    prlimit(0, res, 0, p)
}

pub fn setrlimit(res: u64, p: u64) -> SysResult {
    prlimit(0, res, p, 0)
}

pub fn prlimit64(a: &[u64; 6]) -> SysResult {
    prlimit(a[0], a[1], a[2], a[3])
}

fn prlimit(pid: u64, res: u64, new: u64, old: u64) -> SysResult {
    if res >= 16 {
        return Err(EINVAL);
    }
    let p = if pid == 0 { sched::cur().proc.clone() } else { task::find_proc(pid as u32).ok_or(ESRCH)? };
    if !crate::cred::may_prlimit(&p) {
        crate::audit::deny("prlimit", p.pid as u64);
        return Err(EPERM);
    }
    let res = crate::spec::index_nospec(res as usize, 16) as u64; // Spectre v1 (res < 16 was checked above)
    let mut r = p.rlimits.lock();
    if old != 0 {
        let (c, m) = r[res as usize];
        put_u64(old, c)?;
        put_u64(old.wrapping_add(8), m)?;
    }
    if new != 0 {
        let (c, m) = (get_u64(new)?, get_u64(new.wrapping_add(8))?);
        crate::cred::check_setrlimit(r[res as usize], (c, m))?;
        r[res as usize] = (c, m);
        drop(r);
        crate::cred::limits_changed(&p);
    }
    Ok(0)
}

pub fn getrusage(buf: u64) -> SysResult {
    let mut b = [0u8; 144];
    let ns = sched::now_ns();
    b[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    b[8..16].copy_from_slice(&(ns % 1_000_000_000 / 1000).to_le_bytes());
    copy_to_user(buf, &b)?;
    Ok(0)
}

pub fn umask(m: u64) -> SysResult {
    let fs = sched::cur().proc.fs();
    let mut g = fs.lock();
    let old = g.umask;
    g.umask = m as u32 & 0o777;
    Ok(old as u64)
}

pub fn prctl(a: &[u64; 6]) -> SysResult {
    let me = sched::cur();
    match a[0] {
        7 | 8 | 23 | 24 => crate::cred::prctl_caps(a),
        15 => {
            // PR_SET_NAME
            let mut b = [0u8; 16];
            copy_from_user(a[1], &mut b)?;
            let n = b.iter().position(|&c| c == 0).unwrap_or(15).min(15);
            *me.proc.comm.lock() = String::from_utf8_lossy(&b[..n]).into_owned();
            Ok(0)
        }
        16 => {
            let c = me.proc.comm.lock().clone();
            let mut b = [0u8; 16];
            b[..c.len().min(15)].copy_from_slice(&c.as_bytes()[..c.len().min(15)]);
            copy_to_user(a[1], &b)?;
            Ok(0)
        }
        3 => Ok(1), // PR_GET_DUMPABLE
        38 => {
            // PR_SET_NO_NEW_PRIVS (only 1 is accepted, and it cannot be undone)
            if a[1] != 1 || a[2] | a[3] | a[4] != 0 {
                return Err(EINVAL);
            }
            me.proc.no_new_privs.store(true, Ordering::Relaxed);
            Ok(0)
        }
        39 => Ok(me.proc.no_new_privs.load(Ordering::Relaxed) as u64),
        21 => Ok(if me.proc.seccomp_on.load(Ordering::Relaxed) { 2 } else { 0 }), // PR_GET_SECCOMP
        22 => {
            // PR_SET_SECCOMP: only filter mode
            if a[1] != 2 {
                return Err(EINVAL);
            }
            install_filter(&me.proc, a[2], false)?;
            Ok(0)
        }
        0x504f4d53 => {
            // PR_POMELO_SECCOMP_EXEC: arm the filter for the next execve
            install_filter(&me.proc, a[1], true)?;
            Ok(0)
        }
        4 | 1 | 36 | 0x53564d41 => Ok(0), // SET_DUMPABLE, PDEATHSIG, CHILD_SUBREAPER, SET_VMA, ...
        2 => {
            put_u32(a[1], 0)?;
            Ok(0)
        }
        37 | 40 => Ok(0),
        _ => Err(EINVAL),
    }
}

pub fn sysinfo(buf: u64) -> SysResult {
    let (free, total) = crate::mm::phys::stats();
    let mut b = [0u8; 112];
    b[0..8].copy_from_slice(&(sched::now_ns() / 1_000_000_000).to_le_bytes());
    b[32..40].copy_from_slice(&((total as u64) * 4096).to_le_bytes());
    b[40..48].copy_from_slice(&((free as u64) * 4096).to_le_bytes());
    b[80..82].copy_from_slice(&(task::process_count() as u16).to_le_bytes());
    b[104..108].copy_from_slice(&1u32.to_le_bytes());
    copy_to_user(buf, &b)?;
    Ok(0)
}

pub fn getrandom(buf: u64, len: u64, flags: u64) -> SysResult {
    if flags & !7 != 0 {
        return Err(EINVAL);
    }
    // In chunks on the stack: a request must not become a kernel allocation of its own size.
    let n = len.min(1 << 24);
    let mut done = 0u64;
    let mut tmp = [0u8; 512];
    while done < n {
        let c = (n - done).min(tmp.len() as u64) as usize;
        crate::rng::fill(&mut tmp[..c]);
        let r = copy_to_user(buf.wrapping_add(done), &tmp[..c]);
        crate::hardening::zeroize(&mut tmp[..c]);
        if let Err(e) = r {
            return if done > 0 { Ok(done) } else { Err(e) };
        }
        done += c as u64;
    }
    Ok(n)
}

pub fn reboot(arg: u64) -> SysResult {
    crate::cred::require_for(crate::cred::Cap::SysBoot, "reboot")?;
    // LINUX_REBOOT_CMD_RESTART 0x01234567, HALT 0xcdef0123, POWER_OFF 0x4321fedc; CAD_OFF 0 / CAD_ON 0x89abcdef
    // (busybox init sends CAD_OFF at start-up) only set the Ctrl-Alt-Del policy.
    if arg == 0 || arg == 0x89ab_cdef {
        return Ok(0);
    }
    crate::println!("arm64: reboot({:#x}) requested", arg);
    crate::fs::ext2::sync_all();
    if arg == 0x0123_4567 {
        crate::psci::system_reset()
    }
    crate::psci::system_off()
}

// ---- memory --------------------------------------------------------------------------------------------------

fn mm() -> Arc<Mm> {
    sched::cur().proc.mm()
}

pub fn brk(addr: u64) -> SysResult {
    Ok(mm().set_brk(addr)) // RLIMIT_AS is checked inside (mm/uvm.rs as_limit_exceeded)
}

pub fn munmap(addr: u64, len: u64) -> SysResult {
    mm().munmap(addr, len)?;
    Ok(0)
}

pub fn mprotect(addr: u64, len: u64, prot: u64) -> SysResult {
    if prot & 0x20 != 0 {
        return Err(EINVAL); // PROT_MTE: memory tagging is not supported (spec.rs, docs/arm64-mte-design.md); do not pretend
    }
    let bti = if crate::hardening::bti_supported() { crate::hardening::PROT_BTI } else { 0 };
    mm().mprotect(addr, len, prot as u32 & (7 | bti))?;
    Ok(0)
}

pub fn mremap(a: &[u64; 6]) -> SysResult {
    mm().mremap(a[0], a[1], a[2], a[3], a[4])
}

pub fn mmap(a: &[u64; 6]) -> SysResult {
    let (addr, len, prot, flags, fd, off) = (a[0], a[1], a[2] as u32, a[3], a[4] as i32 as i64, a[5]);
    let bti = if crate::hardening::bti_supported() { crate::hardening::PROT_BTI } else { 0 };
    if prot & !(7 | bti | 0x0100_0000 | 0x0200_0000) != 0 {
        return Err(EINVAL);
    }
    let prot = prot & (7 | bti);
    if off & 0xfff != 0 {
        return Err(EINVAL);
    }
    let file = if flags & MAP_ANONYMOUS == 0 {
        let f = sched::cur().proc.files().get(fd)?;
        let b = f.ops.backing(&f).ok_or(ENODEV)?;
        if flags & MAP_SHARED != 0 && prot & PROT_WRITE != 0 && !f.writable() {
            return Err(EACCES);
        }
        if !f.readable() {
            return Err(EACCES);
        }
        if prot & PROT_EXEC != 0 {
            crate::mntflags::check_exec(&f.path)?; // no executable mappings from a MS_NOEXEC mount
        }
        let size = f.ops.stat(&f).size;
        Some((b, off, size))
    } else {
        None
    };
    let (backing, limit) = match file {
        Some((b, off, size)) => (Some((b, off)), size.saturating_sub(off)),
        None => (None, 0),
    };
    mm().mmap(addr, len, prot, flags, backing, limit, "")
}

pub fn madvise(addr: u64, len: u64, advice: u64) -> SysResult {
    if addr & 0xfff != 0 {
        return Err(EINVAL);
    }
    match advice {
        4 | 8 => mm().madvise_dontneed(addr, len)?, // MADV_DONTNEED, MADV_FREE
        _ => {}
    }
    Ok(0)
}

pub fn mincore(addr: u64, len: u64, vec: u64) -> SysResult {
    if addr & 0xfff != 0 {
        return Err(EINVAL);
    }
    let m = mm();
    let pages = len.div_ceil(4096);
    let end = pages.checked_mul(4096).and_then(|l| addr.checked_add(l)).filter(|&e| e <= crate::mm::uvm::USER_TOP).ok_or(ENOMEM)?;
    if !m.covered(addr, end) {
        return Err(ENOMEM);
    }
    // In chunks: `pages` may be huge, the answer is one byte per page.
    let mut done = 0u64;
    while done < pages {
        let n = (pages - done).min(1024);
        let v: Vec<u8> = (0..n).map(|i| m.present(addr + (done + i) * 4096) as u8).collect();
        copy_to_user(vec.wrapping_add(done), &v)?;
        done += n;
    }
    Ok(0)
}

/// process_vm_readv / process_vm_writev (docs/PROCESS-VM.md describes the x86 kernel's version; the
/// behaviour is the same: partial progress counts, EFAULT only when nothing moved, root may do anything).
pub fn process_vm(read: bool, a: &[u64; 6]) -> SysResult {
    let (pid, liov, lcnt, riov, rcnt, flags) = (a[0] as i64, a[1], a[2], a[3], a[4], a[5]);
    if pid <= 0 {
        return Err(ESRCH);
    }
    if flags != 0 || lcnt > 1024 || rcnt > 1024 {
        return Err(EINVAL);
    }
    let target = match task::find_task(pid as u32) {
        Some(t) => t.proc.clone(),
        None => task::find_proc(pid as u32).ok_or(ESRCH)?,
    };
    if target.zombie.load(Ordering::Acquire) {
        return Err(ESRCH);
    }
    if !crate::cred::may_vm_access(&target) {
        crate::audit::deny(if read { "process_vm_readv" } else { "process_vm_writev" }, target.pid as u64);
        return Err(EPERM);
    }
    let read_iov = |p: u64, n: u64| -> Result<Vec<(u64, u64)>, Errno> {
        let mut v = Vec::new();
        for i in 0..n {
            let (b, l) = (get_u64(p.wrapping_add(i * 16))?, get_u64(p.wrapping_add(i * 16).wrapping_add(8))?);
            if l > i64::MAX as u64 {
                return Err(EINVAL);
            }
            v.push((b, l));
        }
        Ok(v)
    };
    let (l, r) = (read_iov(liov, lcnt)?, read_iov(riov, rcnt)?);
    let me = sched::cur().proc.mm();
    let other = target.mm();
    let total: u64 = l.iter().fold(0u64, |a, x| a.saturating_add(x.1)).min(0x7fff_f000);
    if total == 0 {
        return Ok(0);
    }
    let (mut li, mut lo, mut ri, mut ro) = (0usize, 0u64, 0usize, 0u64);
    let mut moved = 0u64;
    let mut buf = [0u8; 4096];
    while moved < total {
        while li < l.len() && lo >= l[li].1 {
            li += 1;
            lo = 0;
        }
        while ri < r.len() && ro >= r[ri].1 {
            ri += 1;
            ro = 0;
        }
        if li >= l.len() || ri >= r.len() {
            break;
        }
        let (la, ra) = (l[li].0.wrapping_add(lo), r[ri].0.wrapping_add(ro)); // (the user-space walk rejects what wrapped)
        let n = (l[li].1 - lo).min(r[ri].1 - ro).min(4096 - (la & 0xfff)).min(4096 - (ra & 0xfff)).min(total - moved) as usize;
        let res = if read {
            other.read(ra, &mut buf[..n]).and_then(|_| me.write(la, &buf[..n]))
        } else {
            me.read(la, &mut buf[..n]).and_then(|_| other.write(ra, &buf[..n]))
        };
        if res.is_err() {
            break;
        }
        moved += n as u64;
        lo += n as u64;
        ro += n as u64;
    }
    if moved == 0 { Err(EFAULT) } else { Ok(moved) }
}
