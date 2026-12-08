// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! POSIX signals with the aarch64 Linux frame layout (`rt_sigframe`: siginfo, ucontext, sigcontext with an
//! fpsimd record) and a kernel-provided `rt_sigreturn` trampoline page (there is no `sa_restorer` use on
//! arm64: the trampoline is mapped at `uvm::SIGPAGE` in every address space).
//!
//! Job control: SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU (default action) stop the process, SIGCONT resumes it; wait4 reports both
//! (WUNTRACED / WCONTINUED).  Gaps: no real-time signal queueing beyond one
//! siginfo per signal number, no SA_NOCLDWAIT/SA_NOCLDSTOP effects, no core dumps (the status of a fatal
//! signal is the plain signal number).

use crate::errno::*;
use crate::mm::{phys, uvm};
use crate::sched;
use crate::sync::Spinlock;
use crate::task::{Process, Task};
use crate::trap::TrapFrame;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub const NSIG: usize = 64;
pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGSEGV: u32 = 11;
pub const SIGSYS: u32 = 31;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGTERM: u32 = 15;
pub const SIGCHLD: u32 = 17;
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;

pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_SIGINFO: u64 = 4;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;
pub const SA_RESTORER: u64 = 0x0400_0000;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

/// Internal "interrupted, restart if the handler asks for it".
pub const ERESTARTSYS: Errno = Errno(512);

#[derive(Clone, Copy, Debug)]
pub struct SigInfo {
    pub signo: i32,
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub addr: u64,
    pub status: i32,
}

pub const SI_USER: i32 = 0;
pub const SI_TKILL: i32 = -6;
pub const SI_KERNEL: i32 = 0x80;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;
pub const BUS_ADRALN: i32 = 1;

impl SigInfo {
    pub fn user(pid: u32, uid: u32) -> SigInfo {
        SigInfo { signo: 0, code: SI_USER, pid, uid, addr: 0, status: 0 }
    }
    pub fn kernel_timer() -> SigInfo {
        SigInfo { signo: 0, code: -2, pid: 0, uid: 0, addr: 0, status: 0 } // SI_TIMER
    }
    pub fn tkill(pid: u32, uid: u32) -> SigInfo {
        SigInfo { signo: 0, code: SI_TKILL, pid, uid, addr: 0, status: 0 }
    }
    pub fn fault(code: i32, addr: u64) -> SigInfo {
        SigInfo { signo: 0, code, pid: 0, uid: 0, addr, status: 0 }
    }
    pub fn child(pid: u32, status: i32) -> SigInfo {
        let (code, st) = if status & 0x7f == 0 { (CLD_EXITED, status >> 8) } else { (CLD_KILLED, status & 0x7f) };
        SigInfo { signo: 0, code, pid, uid: 0, addr: 0, status: st }
    }

    /// The 128-byte `siginfo_t`.
    pub fn to_bytes(&self, signo: u32) -> [u8; 128] {
        let mut b = [0u8; 128];
        b[0..4].copy_from_slice(&(signo as i32).to_le_bytes());
        b[8..12].copy_from_slice(&self.code.to_le_bytes());
        if matches!(signo, SIGSEGV | SIGBUS | SIGILL | SIGFPE | SIGTRAP) && self.code > 0 && self.code != SI_KERNEL {
            b[16..24].copy_from_slice(&self.addr.to_le_bytes());
        } else {
            b[16..20].copy_from_slice(&self.pid.to_le_bytes());
            b[20..24].copy_from_slice(&self.uid.to_le_bytes());
            if signo == SIGCHLD {
                b[24..28].copy_from_slice(&self.status.to_le_bytes());
            }
        }
        b
    }
}

#[derive(Clone, Copy, Default)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

pub struct SigHand {
    pub actions: Spinlock<[SigAction; NSIG]>,
}

impl SigHand {
    pub fn new() -> SigHand {
        SigHand { actions: Spinlock::new([SigAction::default(); NSIG]) }
    }
    pub fn duplicate(&self) -> SigHand {
        SigHand { actions: Spinlock::new(*self.actions.lock()) }
    }
    pub fn get(&self, sig: u32) -> SigAction {
        let a = self.actions.lock();
        a[crate::spec::index_nospec((sig as usize).wrapping_sub(1), NSIG)] // Spectre v1
    }
}

fn bit(sig: u32) -> u64 {
    1u64 << (sig - 1)
}

/// Signals that cannot be blocked, caught or ignored.
const UNBLOCKABLE: u64 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));

fn default_ignored(sig: u32) -> bool {
    matches!(sig, 17 | 18 | 23 | 28) // SIGCHLD, SIGCONT, SIGURG, SIGWINCH
}

fn is_stop_sig(sig: u32) -> bool {
    matches!(sig, 19..=22) // SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU
}

/// A job-control stop (default action) is pending for `t`: a syscall interrupted only by it is restarted after SIGCONT.
pub fn stop_pending(t: &Task) -> bool {
    let blocked = t.sig_blocked.load(Ordering::Relaxed);
    let pend = (t.sig_pending.load(Ordering::Acquire) | t.proc.sig_pending.load(Ordering::Acquire)) & !blocked;
    let sh = t.proc.sighand();
    (19..=22u32).any(|s| pend & bit(s) != 0 && sh.get(s).handler == SIG_DFL)
}

/// Tell the parent that `p` changed state (stopped / continued): SIGCHLD and the wait queue.
fn notify_parent(p: &Arc<Process>) {
    if let Some(parent) = crate::task::find_proc(p.ppid.load(Ordering::Relaxed)) {
        let st = p.stop_sig.load(Ordering::Relaxed) as i32;
        send_proc(&parent, SIGCHLD, SigInfo { signo: 0, code: if st != 0 { 5 } else { 6 }, pid: p.pid, uid: 0, addr: 0, status: st }); // CLD_STOPPED / CLD_CONTINUED
        parent.child_wq.wake_all();
    }
}

/// Default action of a stop signal: stay asleep until SIGCONT (or a fatal signal).
fn do_stop(me: &Task, sig: u32) {
    let p = &me.proc;
    p.stop_sig.store(sig, Ordering::Release);
    p.stop_unreported.store(true, Ordering::Release);
    p.cont_unreported.store(false, Ordering::Release);
    notify_parent(p);
    let saved = me.sig_blocked.load(Ordering::Relaxed);
    me.sig_blocked.store(!0, Ordering::Relaxed); // only SIGKILL (the exiting flag) ends the sleep early
    while p.stop_sig.load(Ordering::Acquire) != 0 && !p.exiting.load(Ordering::Acquire) {
        let _ = sched::sleep_until(crate::timer::now() + sched::ns_to_cnt(10_000_000));
    }
    me.sig_blocked.store(saved, Ordering::Relaxed);
    if p.exiting.load(Ordering::Acquire) {
        crate::task::do_exit(p.exit_status.load(Ordering::Relaxed), false);
    }
}

fn is_ignored(h: &SigHand, sig: u32) -> bool {
    let a = h.get(sig);
    a.handler == SIG_IGN || (a.handler == SIG_DFL && default_ignored(sig))
}

// -------------------------------------------------------------------------------------------------------------
// Sending
// -------------------------------------------------------------------------------------------------------------

/// A thread has something to do (signal pending or group exit): get it out of any sleep.
pub fn kill_thread(t: &Arc<Task>) {
    sched::wake(t);
    // Another CPU may be running it in user mode: nothing to do, it checks at its next kernel entry (timer tick).
}

/// Linux semantics for pid 1 (sig_task_ignored): another process cannot kill or stop init, and signals init has no
/// handler for (SIG_DFL) are discarded unless it blocks them (so they stay pending for a sigtimedwait loop).  Only
/// signals sent through kill / tkill / tgkill / rt_sigqueueinfo go through this; the kernel's own (SIGCHLD, faults,
/// SIGPIPE, timers) and a signal init sends itself do not.  The sender gets success, as on Linux.
pub fn init_discards(target: &Process, sig: u32) -> bool {
    if target.pid != 1 || sig == 0 || sched::cur().proc.pid == 1 {
        return false;
    }
    if sig == SIGKILL || sig == SIGSTOP {
        return true;
    }
    target.sighand().get(sig).handler == SIG_DFL && !target.threads.lock().iter().all(|t| t.sig_blocked.load(Ordering::Relaxed) & bit(sig) != 0)
}

/// Send `sig` to a process (any thread that does not block it).
pub fn send_proc(p: &Arc<Process>, sig: u32, mut info: SigInfo) {
    if sig == 0 || sig as usize > NSIG || p.zombie.load(Ordering::Acquire) {
        return;
    }
    info.signo = sig as i32;
    if sig == SIGKILL {
        p.exit_status.store(SIGKILL as i32, Ordering::Relaxed);
        p.exiting.store(true, Ordering::Release);
        for t in p.threads.lock().iter() {
            kill_thread(t);
        }
        return;
    }
    if sig == SIGCONT || is_stop_sig(sig) {
        // a stop signal discards a pending SIGCONT and the other way round; SIGCONT resumes a stopped process at once
        let drop_mask = if sig == SIGCONT { (1u64 << 18) | (1 << 19) | (1 << 20) | (1 << 21) } else { 1 << 17 };
        p.sig_pending.fetch_and(!drop_mask, Ordering::AcqRel);
        if sig == SIGCONT && p.stop_sig.swap(0, Ordering::AcqRel) != 0 {
            p.cont_unreported.store(true, Ordering::Release);
            p.stop_unreported.store(false, Ordering::Release);
            for t in p.threads.lock().iter() {
                kill_thread(t);
            }
            notify_parent(p);
        }
    }
    if is_ignored(&p.sighand(), sig) {
        // A default-ignored signal that every thread blocks stays pending (busybox init waits for SIGCHLD with
        // sigtimedwait); an explicit SIG_IGN always discards it.  deliver() drops it when it is unblocked.
        let blocked_everywhere = p.sighand().get(sig).handler == SIG_DFL && p.threads.lock().iter().all(|t| t.sig_blocked.load(Ordering::Relaxed) & bit(sig) != 0);
        if !blocked_everywhere {
            return;
        }
    }
    p.sig_pending.fetch_or(bit(sig), Ordering::AcqRel);
    {
        let mut q = p.sig_info.lock();
        q.retain(|(s, _)| *s != sig);
        q.push((sig, info));
    }
    let threads = p.threads.lock().clone();
    let target = threads.iter().find(|t| t.sig_blocked.load(Ordering::Relaxed) & bit(sig) == 0).or(threads.first());
    if let Some(t) = target {
        kill_thread(t);
    }
    crate::fs::notify(); // signalfd pollers
}

/// Send to one thread (tgkill, synchronous faults).
pub fn send_task(t: &Arc<Task>, sig: u32, mut info: SigInfo) {
    if sig == 0 || sig as usize > NSIG {
        return;
    }
    info.signo = sig as i32;
    if sig == SIGKILL {
        send_proc(&t.proc, sig, info);
        return;
    }
    if is_ignored(&t.proc.sighand(), sig) && t.sig_blocked.load(Ordering::Relaxed) & bit(sig) == 0 {
        return;
    }
    t.sig_pending.fetch_or(bit(sig), Ordering::AcqRel);
    {
        let mut q = t.sig_info.lock();
        q.retain(|(s, _)| *s != sig);
        q.push((sig, info));
    }
    kill_thread(t);
    crate::fs::notify(); // signalfd pollers
}

/// Take the lowest pending unblocked signal of the thread or its process.
fn dequeue(t: &Task) -> Option<(u32, SigInfo)> {
    let blocked = t.sig_blocked.load(Ordering::Relaxed) & !UNBLOCKABLE;
    let mine = t.sig_pending.load(Ordering::Acquire) & !blocked;
    let shared = t.proc.sig_pending.load(Ordering::Acquire) & !blocked;
    let pend = mine | shared;
    if pend == 0 {
        return None;
    }
    let sig = pend.trailing_zeros() + 1;
    let (mask, q, fromt) = if mine & bit(sig) != 0 { (&t.sig_pending, &t.sig_info, true) } else { (&t.proc.sig_pending, &t.proc.sig_info, false) };
    let _ = fromt;
    mask.fetch_and(!bit(sig), Ordering::AcqRel);
    let mut q = q.lock();
    let info = match q.iter().position(|(s, _)| *s == sig) {
        Some(i) => q.remove(i).1,
        None => SigInfo { signo: sig as i32, code: SI_USER, pid: 0, uid: 0, addr: 0, status: 0 },
    };
    Some((sig, info))
}

pub fn pending_set(t: &Task) -> u64 {
    t.sig_pending.load(Ordering::Acquire) | t.proc.sig_pending.load(Ordering::Acquire)
}

/// For rt_sigtimedwait: take one of `set` if pending.
pub fn take_pending(t: &Task, set: u64) -> Option<(u32, SigInfo)> {
    let saved = t.sig_blocked.load(Ordering::Relaxed);
    // Dequeue as if only the wanted signals were unblocked.
    t.sig_blocked.store(!set, Ordering::Relaxed);
    let r = dequeue(t);
    t.sig_blocked.store(saved, Ordering::Relaxed);
    r
}

// -------------------------------------------------------------------------------------------------------------
// Delivery
// -------------------------------------------------------------------------------------------------------------

const MAGIC_FPSIMD: u32 = 0x4650_8001;
const UC_OFF: u64 = 16 + 128; // frame record, siginfo
const MCTX_OFF: u64 = 176; // uc_mcontext within ucontext
const RESERVED_OFF: u64 = 288; // __reserved within sigcontext
const FRAME_BYTES: usize = (UC_OFF + MCTX_OFF + RESERVED_OFF) as usize + 528 + 16;

/// Deliver pending signals to the thread about to return to user mode.  Returns after at most one handler
/// frame has been set up (the handler runs first).
pub fn deliver(frame: &mut TrapFrame) {
    let me = sched::cur();
    while let Some((sig, info)) = dequeue(me) {
        let act = me.proc.sighand().get(sig);
        if sig == SIGKILL {
            crate::task::do_exit(SIGKILL as i32, true);
        }
        if act.handler == SIG_IGN || (act.handler == SIG_DFL && default_ignored(sig)) {
            continue;
        }
        if act.handler == SIG_DFL && is_stop_sig(sig) {
            do_stop(me, sig);
            continue;
        }
        if act.handler == SIG_DFL {
            crate::task::do_exit(sig as i32, true);
        }
        setup_frame(me, frame, sig, &info, act);
        return;
    }
}

fn setup_frame(me: &Task, frame: &mut TrapFrame, sig: u32, info: &SigInfo, act: SigAction) {
    me.sync_fp();
    // A syscall that was interrupted restarts after the handler (SA_RESTART) or fails with EINTR.
    if me.in_syscall.swap(false, Ordering::AcqRel) {
        if act.flags & SA_RESTART != 0 {
            frame.elr -= 4;
            frame.regs[0] = me.syscall_x0.load(Ordering::Relaxed);
        } else {
            frame.regs[0] = -(EINTR.0 as i64) as u64;
        }
    }
    let old_mask = if me.has_saved_mask.swap(false, Ordering::AcqRel) { me.saved_mask.load(Ordering::Relaxed) } else { me.sig_blocked.load(Ordering::Relaxed) };
    // Stack: alternate stack if asked for and not already on it.
    let mut sp = frame.sp;
    {
        let alt = me.altstack.lock();
        if act.flags & SA_ONSTACK != 0 && alt.2 & 2 == 0 && alt.1 != 0 {
            let on_alt = sp >= alt.0 && sp - alt.0 < alt.1;
            if !on_alt {
                sp = alt.0.wrapping_add(alt.1);
            }
        }
    }
    sp = sp.wrapping_sub(FRAME_BYTES as u64) & !15; // sp may be garbage (sigreturn restored it): the write below then fails
    let mut b: Vec<u8> = alloc::vec![0u8; FRAME_BYTES];
    // Frame record (x29, x30 of the interrupted code).
    b[0..8].copy_from_slice(&frame.regs[29].to_le_bytes());
    b[8..16].copy_from_slice(&frame.regs[30].to_le_bytes());
    b[16..144].copy_from_slice(&info.to_bytes(sig));
    let uc = UC_OFF as usize;
    let (as_sp, as_size, as_flags) = *me.altstack.lock();
    b[uc + 16..uc + 24].copy_from_slice(&as_sp.to_le_bytes());
    b[uc + 24..uc + 28].copy_from_slice(&(as_flags as i32).to_le_bytes());
    b[uc + 32..uc + 40].copy_from_slice(&as_size.to_le_bytes());
    b[uc + 40..uc + 48].copy_from_slice(&old_mask.to_le_bytes());
    let mc = uc + MCTX_OFF as usize;
    b[mc..mc + 8].copy_from_slice(&frame.far.to_le_bytes());
    for i in 0..31 {
        b[mc + 8 + i * 8..mc + 16 + i * 8].copy_from_slice(&frame.regs[i].to_le_bytes());
    }
    b[mc + 256..mc + 264].copy_from_slice(&frame.sp.to_le_bytes());
    b[mc + 264..mc + 272].copy_from_slice(&frame.elr.to_le_bytes());
    b[mc + 272..mc + 280].copy_from_slice(&(frame.spsr & 0xf000_0000).to_le_bytes());
    let rs = mc + RESERVED_OFF as usize;
    b[rs..rs + 4].copy_from_slice(&MAGIC_FPSIMD.to_le_bytes());
    b[rs + 4..rs + 8].copy_from_slice(&528u32.to_le_bytes());
    let fp = me.fp_state();
    b[rs + 8..rs + 12].copy_from_slice(&fp.fpsr.to_le_bytes());
    b[rs + 12..rs + 16].copy_from_slice(&fp.fpcr.to_le_bytes());
    for i in 0..32 {
        b[rs + 16 + i * 16..rs + 32 + i * 16].copy_from_slice(&fp.v[i].to_le_bytes());
    }
    let written = me.proc.mm().write(sp, &b).is_ok();
    if !written {
        // No room for the frame: the signal kills the process (SIGSEGV semantics).  do_exit never returns, so nothing
        // that owns memory may still be alive here: the Arc<Mm> clone of `proc.mm()` (the whole address space, leaked
        // for ever before) and the frame buffer are released first.
        drop(b);
        crate::task::do_exit(SIGSEGV as i32, true);
    }
    // Registers for the handler.
    frame.regs[0] = sig as u64;
    frame.regs[1] = sp + 16;
    frame.regs[2] = sp + UC_OFF;
    frame.regs[29] = sp;
    frame.regs[30] = uvm::SIGPAGE;
    frame.sp = sp;
    frame.elr = act.handler;
    let mut mask = old_mask | act.mask;
    if act.flags & SA_NODEFER == 0 {
        mask |= bit(sig);
    }
    me.sig_blocked.store(mask & !UNBLOCKABLE, Ordering::Relaxed);
    if act.flags & SA_RESETHAND != 0 {
        me.proc.sighand().actions.lock()[sig as usize - 1] = SigAction::default();
    }
}

/// rt_sigreturn: restore the context saved by `setup_frame`.
pub fn sigreturn(frame: &mut TrapFrame) -> Result<(), Errno> {
    let me = sched::cur();
    let sp = frame.sp;
    if sp & 15 != 0 {
        return Err(EFAULT);
    }
    let mm = me.proc.mm();
    let mut b: Vec<u8> = alloc::vec![0u8; FRAME_BYTES];
    mm.read(sp, &mut b)?;
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let uc = UC_OFF as usize;
    let mc = uc + MCTX_OFF as usize;
    for i in 0..31 {
        frame.regs[i] = u64_at(mc + 8 + i * 8);
    }
    frame.sp = u64_at(mc + 256);
    frame.elr = u64_at(mc + 264);
    frame.spsr = u64_at(mc + 272) & 0xf000_0000;
    me.sig_blocked.store(u64_at(uc + 40) & !UNBLOCKABLE, Ordering::Relaxed);
    let rs = mc + RESERVED_OFF as usize;
    if u32::from_le_bytes(b[rs..rs + 4].try_into().unwrap()) == MAGIC_FPSIMD {
        let fp = me.fp_state();
        fp.fpsr = u32::from_le_bytes(b[rs + 8..rs + 12].try_into().unwrap());
        fp.fpcr = u32::from_le_bytes(b[rs + 12..rs + 16].try_into().unwrap());
        for i in 0..32 {
            fp.v[i] = u128::from_le_bytes(b[rs + 16 + i * 16..rs + 32 + i * 16].try_into().unwrap());
        }
        me.load_user_state_fp();
    }
    // The saved alternate-stack state is not restored (Linux restores only the stack the frame lives on).
    Ok(())
}

// -------------------------------------------------------------------------------------------------------------
// The trampoline page
// -------------------------------------------------------------------------------------------------------------

static SIGPAGE_PA: AtomicU64 = AtomicU64::new(0);
static SIGPAGE_LOCK: Spinlock<()> = Spinlock::new(());

pub fn sigpage_frame() -> u64 {
    let g = SIGPAGE_LOCK.lock();
    let mut pa = SIGPAGE_PA.load(Ordering::Acquire);
    if pa == 0 {
        pa = phys::alloc_ref().expect("sigpage");
        let code: [u32; 3] = [0xd280_1168, 0xd400_0001, 0xd420_0000]; // mov x8, #139; svc #0; brk #0
        unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), crate::mm::paging::phys_to_virt(pa) as *mut u32, 3) };
        SIGPAGE_PA.store(pa, Ordering::Release);
    }
    drop(g);
    pa
}
