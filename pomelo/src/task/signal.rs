// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! POSIX signals: pending/blocked sets, dispositions, delivery to user
//! handlers and `rt_sigreturn`.
//!
//! Signals are only ever acted upon by the target process itself, on its way
//! back to user mode.  Sending a signal just marks it pending and wakes the
//! target, whose blocking system call then fails with `EINTR`.
//!
//! `rt_sigreturn` consumes a frame that user space can forge, so everything
//! restored from it is sanitised: segment selectors are never taken from the
//! frame, RFLAGS is masked to the user-modifiable bits, and RIP/RSP must be
//! canonical user addresses.

use super::{ExitStatus, Process, Thread, current, current_thread, exit_current, exit_thread, wake, wake_process};
use crate::arch::gdt::{USER_CS, USER_DS};
use crate::arch::trap::TrapFrame;
use crate::errno::*;
use crate::mm::vm::USER_MAX;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

pub const SIGINT: i32 = 2;
pub const SIGILL: i32 = 4;
pub const SIGTRAP: i32 = 5;
pub const SIGBUS: i32 = 7;
pub const SIGFPE: i32 = 8;
pub const SIGKILL: i32 = 9;
pub const SIGSEGV: i32 = 11;
pub const SIGPIPE: i32 = 13;
pub const SIGALRM: i32 = 14;
pub const SIGCHLD: i32 = 17;
pub const SIGQUIT: i32 = 3;
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;
pub const SIGTSTP: i32 = 20;
pub const SIGTTIN: i32 = 21;
const SIGTTOU: i32 = 22;
const SIGURG: i32 = 23;
const SIGWINCH: i32 = 28;
pub const NSIG: i32 = 64;

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

const fn bit(sig: i32) -> u64 {
    1 << (sig - 1)
}

/// Signals whose default action is to be ignored.
const DEFAULT_IGNORED: u64 = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH);
/// Signals whose default action is to stop the process (job control).
const STOP_SIGNALS: u64 = bit(SIGSTOP) | bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);
const SA_RESTART: u64 = 0x1000_0000;
const UNBLOCKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);

/// User-modifiable RFLAGS bits (CF PF AF ZF SF TF DF OF, AC, ID).
const USER_RFLAGS: u64 = 0x24_0dd5;
const RFLAGS_FIXED: u64 = 0x202; // IF + the always-one bit

/// The kernel's view of `struct sigaction` (same layout as the syscall ABI).
#[derive(Clone, Copy, Default)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// Signal dispositions of a process (shared by its threads).
#[derive(Clone)]
pub struct SigActions {
    pub actions: [SigAction; NSIG as usize],
}

impl SigActions {
    pub fn new() -> SigActions {
        SigActions { actions: [SigAction::default(); NSIG as usize] }
    }

    /// `execve`: handlers cannot survive a new program image; ignores do.
    pub fn reset_for_exec(&mut self) {
        for a in &mut self.actions {
            if a.handler != SIG_IGN {
                *a = SigAction::default();
            }
        }
    }
}

/// The blocked-signal mask of a thread.
pub struct SigMask {
    pub blocked: u64,
    /// Mask to reinstate after `rt_sigsuspend` (which runs with a temporary one).
    saved_mask: Option<u64>,
}

impl SigMask {
    pub fn new() -> SigMask {
        SigMask { blocked: 0, saved_mask: None }
    }

    /// The mask a new thread or forked child starts with.
    pub fn inherit(&self) -> SigMask {
        SigMask { blocked: self.blocked, saved_mask: None }
    }

    pub fn set_blocked(&mut self, mask: u64) {
        self.blocked = mask & !UNBLOCKABLE;
    }

    /// Install a temporary mask; the previous one comes back once a signal
    /// has been delivered (or immediately, if none is).
    pub fn suspend_with(&mut self, mask: u64) {
        self.saved_mask = Some(self.blocked);
        self.set_blocked(mask);
    }
}

pub fn valid(sig: i32) -> bool {
    (1..=NSIG).contains(&sig)
}

/// Would `sig` be thrown away on arrival?  `blocked` says whether the
/// recipient currently blocks it: a blocked signal always stays pending,
/// because its disposition may change before it is unblocked (and so that
/// `signalfd` can read signals whose default action is "ignore").
/// Side effects a signal has the moment it is sent, whatever its disposition:
/// SIGCONT resumes a stopped process and cancels pending stops; a stop signal
/// cancels a pending SIGCONT; SIGKILL gets a stopped process moving so it can die.
fn job_control(p: &Arc<Process>, sig: i32) {
    if p.pid == 1 {
        return;
    }
    let clear = |set: u64| {
        p.sig_pending.fetch_and(!set, Ordering::Relaxed);
        for t in &super::threads_of(p) {
            t.sig_pending.fetch_and(!set, Ordering::Relaxed);
        }
    };
    if sig == SIGCONT {
        clear(STOP_SIGNALS);
        super::resume(p, true);
    } else if sig == SIGKILL {
        super::resume(p, false);
    } else if STOP_SIGNALS & bit(sig) != 0 {
        clear(bit(SIGCONT));
    }
}

/// Is SIGKILL pending for `t`?  (Used to break out of a job-control stop.)
pub fn kill_pending(t: &Thread) -> bool {
    (t.sig_pending.load(Ordering::Relaxed) | t.proc.sig_pending.load(Ordering::Relaxed)) & bit(SIGKILL) != 0
}

/// Would a blocked terminal read by the calling process be answered with
/// SIGTTIN stopping it (true), or must it fail because the signal is ignored
/// or blocked (false)?
pub fn stops_on(sig: i32) -> bool {
    let me = current_thread();
    let handler = me.proc.sig.lock().actions[(sig - 1) as usize].handler;
    handler != SIG_IGN && me.mask.lock().blocked & bit(sig) == 0
}

fn ignored(p: &Process, sig: i32, blocked: bool) -> bool {
    let action = p.sig.lock().actions[(sig - 1) as usize];
    if blocked && p.pid != 1 {
        return false;
    }
    // init only receives signals it explicitly handles (as on Linux).
    if p.pid == 1 && action.handler <= SIG_IGN {
        return true;
    }
    sig != SIGKILL && (action.handler == SIG_IGN || (action.handler == SIG_DFL && DEFAULT_IGNORED & bit(sig) != 0))
}

/// Send `sig` to the process as a whole: any thread that does not block it may take it.
pub fn send(p: &Arc<Process>, sig: i32) {
    debug_assert!(valid(sig));
    job_control(p, sig);
    if ignored(p, sig, super::all_threads_block(p, bit(sig))) {
        return;
    }
    p.sig_pending.fetch_or(bit(sig), Ordering::Relaxed);
    wake_process(p);
    crate::fs::notify(); // signalfd readiness
}

/// Send `sig` to one specific thread (`tgkill`, `pthread_kill`).
pub fn send_thread(t: &Arc<Thread>, sig: i32) {
    debug_assert!(valid(sig));
    job_control(&t.proc, sig);
    if ignored(&t.proc, sig, t.mask.lock().blocked & bit(sig) != 0) {
        return;
    }
    t.sig_pending.fetch_or(bit(sig), Ordering::Relaxed);
    wake(t);
    crate::fs::notify();
}

/// Does the calling thread have something to act on before it may block
/// (a deliverable signal, or an order to terminate)?  Blocking system calls
/// use this to bail out with `EINTR`.
pub fn pending() -> bool {
    let me = current_thread();
    if me.must_exit() {
        return true;
    }
    let blocked = me.mask.lock().blocked;
    (me.sig_pending.load(Ordering::Relaxed) | me.proc.sig_pending.load(Ordering::Relaxed)) & !blocked != 0
}

/// `rt_sigaction`.
pub fn set_action(sig: i32, new: Option<SigAction>) -> Result<SigAction, Errno> {
    if !valid(sig) {
        return Err(EINVAL);
    }
    let me = current();
    let mut state = me.sig.lock();
    let old = state.actions[(sig - 1) as usize];
    if let Some(mut action) = new {
        if sig == SIGKILL || sig == SIGSTOP {
            return Err(EINVAL);
        }
        // A handler outside user space could never be returned to safely.
        if action.handler > SIG_IGN && action.handler >= USER_MAX {
            return Err(EFAULT);
        }
        action.mask &= !UNBLOCKABLE;
        state.actions[(sig - 1) as usize] = action;
        if action.handler == SIG_IGN {
            me.sig_pending.fetch_and(!bit(sig), Ordering::Relaxed);
            current_thread().sig_pending.fetch_and(!bit(sig), Ordering::Relaxed);
        }
    }
    Ok(old)
}

/// A synchronous fault (e.g. SIGSEGV) raised by the current thread.  If it
/// has a handler the signal is queued for this thread, otherwise the process dies here.
pub fn fault(sig: i32) {
    let handled = {
        let me = current_thread();
        let handler = me.proc.sig.lock().actions[(sig - 1) as usize].handler;
        let handled = handler > SIG_IGN && me.mask.lock().blocked & bit(sig) == 0;
        if handled {
            me.sig_pending.fetch_or(bit(sig), Ordering::Relaxed);
        }
        handled
    };
    if !handled {
        exit_current(ExitStatus::Signaled(sig));
    }
}

/// A fault in 32-bit (compatibility mode) code: it has no 32-bit signal frame, so the process just dies by the signal.
pub fn kill_compat(sig: i32) -> ! {
    exit_current(ExitStatus::Signaled(sig))
}

enum Action {
    Nothing,
    Skip,
    Stop(i32),
    Die,
    Terminate(i32),
    Handle(i32, SigAction, u64),
}

/// How an interrupted system call may be re-issued.
#[derive(Clone, Copy)]
pub struct Restart {
    /// The system call number.
    pub nr: u64,
    /// Also restart after a handler that was installed with `SA_RESTART`.
    /// (Calls with time-outs and calls that wait for signals only restart
    /// when no handler ran at all.)
    pub after_handler: bool,
}

/// Make the interrupted system call run again: back up to the `syscall`
/// instruction with its number back in `rax` (the arguments are untouched).
fn restart_syscall(tf: &mut TrapFrame, nr: u64) {
    tf.rax = nr;
    tf.rip -= 2;
}

/// Act on pending signals.  Called with the user register frame right before
/// every return to user mode.
///
/// `restart` is `Some(number)` when a restartable system call has just been
/// interrupted (`EINTR`).  It is then re-issued transparently unless a handler
/// without `SA_RESTART` runs: stopping and continuing a job, or a signal that
/// turns out to be ignored, never shows up as an error in the program.
pub fn deliver(tf: &mut TrapFrame, restart: Option<Restart>) {
    loop {
        // A stopped process stays here until SIGCONT or SIGKILL.
        if current().is_stopped() {
            super::wait_while_stopped();
        }
        let action = {
            let me = current_thread();
            let mut mask = me.mask.lock();
            let own = me.sig_pending.load(Ordering::Relaxed) & !mask.blocked;
            let shared = me.proc.sig_pending.load(Ordering::Relaxed) & !mask.blocked;
            if me.must_exit() {
                Action::Die
            } else if own | shared == 0 {
                if let Some(saved) = mask.saved_mask.take() {
                    mask.set_blocked(saved);
                }
                Action::Nothing
            } else {
                // Thread-directed signals first, then process-wide ones.
                let (set, source) = if own != 0 { (own, &me.sig_pending) } else { (shared, &me.proc.sig_pending) };
                let sig = set.trailing_zeros() as i32 + 1;
                if source.fetch_and(!bit(sig), Ordering::Relaxed) & bit(sig) == 0 {
                    Action::Skip // another thread took it first
                } else {
                    let mut actions = me.proc.sig.lock();
                    let act = actions.actions[(sig - 1) as usize];
                    if sig == SIGKILL {
                        Action::Terminate(sig)
                    } else if act.handler == SIG_IGN {
                        Action::Skip
                    } else if act.handler == SIG_DFL {
                        if DEFAULT_IGNORED & bit(sig) != 0 {
                            Action::Skip
                        } else if STOP_SIGNALS & bit(sig) != 0 {
                            Action::Stop(sig)
                        } else {
                            Action::Terminate(sig)
                        }
                    } else {
                        // The handler returns to the mask from before any sigsuspend.
                        let old_mask = mask.saved_mask.take().unwrap_or(mask.blocked);
                        let also = if act.flags & SA_NODEFER != 0 { 0 } else { bit(sig) };
                        let during = mask.blocked | act.mask | also;
                        mask.set_blocked(during);
                        if act.flags & SA_RESETHAND != 0 {
                            actions.actions[(sig - 1) as usize] = SigAction::default();
                        }
                        Action::Handle(sig, act, old_mask)
                    }
                }
            }
        };
        match action {
            Action::Nothing => {
                if let Some(r) = restart {
                    restart_syscall(tf, r.nr);
                }
                return;
            }
            Action::Skip => continue,
            Action::Stop(sig) => {
                super::stop_current(sig);
                continue;
            }
            // Ordered to stop by a sibling (group exit or execve): just this thread ends.
            Action::Die => exit_thread(ExitStatus::Signaled(SIGKILL)),
            Action::Terminate(sig) => exit_current(ExitStatus::Signaled(sig)),
            Action::Handle(sig, act, old_mask) => {
                if tf.cs == crate::arch::gdt::USER_CS32 {
                    // No 32-bit signal frames: the handler runs through the program's signal dispatcher (wow call 0x103,
                    // syscall/wow_exc.rs); without one the signal is fatal.
                    current_thread().sleep_resume.store(0, Ordering::Relaxed);
                    if crate::syscall::wow_exc::deliver_signal(tf, sig, act.handler, old_mask) {
                        return;
                    }
                    exit_current(ExitStatus::Signaled(sig));
                }
                // The interrupted sleep, if any, is over as far as the program can tell.
                current_thread().sleep_resume.store(0, Ordering::Relaxed);
                if let Some(r) = restart
                    && r.after_handler
                    && act.flags & SA_RESTART != 0
                {
                    restart_syscall(tf, r.nr); // the handler returns into the re-issued call
                }
                if push_frame(tf, sig, &act, old_mask).is_err() {
                    // No usable stack for the handler.
                    crate::println!("pomelo: no stack for the signal {} handler: rip={:#x} rsp={:#x}", sig, tf.rip, tf.rsp);
                    exit_current(ExitStatus::Signaled(SIGSEGV));
                }
                return;
            }
        }
    }
}

// Layout of the Linux x86_64 `rt_sigframe` as seen by the handler:
//   +0    return address (sa_restorer)
//   +8    struct ucontext   { flags, link, stack(24), mcontext(256), sigmask(8) } = 304 bytes
//   +312  struct siginfo    (128 bytes)
const UC: usize = 8;
const MC: usize = UC + 40;
const UC_SIGMASK: usize = UC + 296;
const SIGINFO: usize = 312;
const FRAME_SIZE: usize = 440;
const UC_SIZE: usize = 304;

// Offsets inside mcontext (struct sigcontext).
const MC_GPRS: usize = 0; // r8 r9 r10 r11 r12 r13 r14 r15 rdi rsi rbp rbx rdx rax rcx rsp rip eflags
const MC_SEGS: usize = 144;
const MC_FPSTATE: usize = 184;

fn put(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn get(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn push_frame(tf: &mut TrapFrame, sig: i32, act: &SigAction, old_mask: u64) -> Result<(), Errno> {
    // Without a restorer there is nothing to return through (no vDSO yet).
    if act.flags & SA_RESTORER == 0 || act.restorer >= USER_MAX || act.handler >= USER_MAX {
        return Err(EFAULT);
    }
    let fx = crate::arch::xsave::save_to_user().ok_or(ENOMEM)?;

    // Skip the red zone, then place the FPU/extended state image (64-byte aligned, as XSAVE requires) and the frame.
    let sp = tf.rsp.checked_sub(128).ok_or(EFAULT)?;
    let fp_addr = sp.checked_sub(fx.len() as u64).ok_or(EFAULT)? & !63;
    let frame_addr = (fp_addr.checked_sub(FRAME_SIZE as u64).ok_or(EFAULT)? & !15).checked_sub(8).ok_or(EFAULT)?;

    let mut f = [0u8; FRAME_SIZE];
    put(&mut f, 0, act.restorer);
    let gprs = [
        tf.r8, tf.r9, tf.r10, tf.r11, tf.r12, tf.r13, tf.r14, tf.r15, tf.rdi, tf.rsi, tf.rbp, tf.rbx, tf.rdx,
        tf.rax, tf.rcx, tf.rsp, tf.rip, tf.rflags,
    ];
    for (i, v) in gprs.iter().enumerate() {
        put(&mut f, MC + MC_GPRS + i * 8, *v);
    }
    put(&mut f, MC + MC_SEGS, USER_CS | (USER_DS << 48));
    put(&mut f, MC + MC_FPSTATE, fp_addr);
    if crate::arch::xsave::xsave_enabled() {
        put(&mut f, UC, 1); // uc_flags = UC_FP_XSTATE: the FP block holds an XSAVE image
    }
    put(&mut f, UC_SIGMASK, old_mask);
    f[SIGINFO..SIGINFO + 4].copy_from_slice(&sig.to_le_bytes());
    // A synchronous fault says what it was: sigcontext err / trapno / cr2, siginfo si_code / si_addr.
    {
        let me = current_thread();
        let mut fi = me.fault.lock();
        if fi.sig == sig {
            put(&mut f, MC + 152, fi.error); // err
            put(&mut f, MC + 160, fi.vector); // trapno
            put(&mut f, MC + 176, fi.cr2); // cr2
            f[SIGINFO + 8..SIGINFO + 12].copy_from_slice(&fi.code.to_le_bytes()); // si_code
            put(&mut f, SIGINFO + 16, fi.addr); // si_addr
            fi.sig = 0;
        }
    }

    {
        let me = current();
        let mut mm = me.mm.lock();
        let mm = mm.as_mut().ok_or(EFAULT)?;
        mm.copy_out(fp_addr, &fx)?;
        mm.copy_out(frame_addr, &f)?;
    }

    tf.rsp = frame_addr;
    tf.rip = act.handler;
    tf.rdi = sig as u64;
    tf.rsi = frame_addr + SIGINFO as u64;
    tf.rdx = frame_addr + UC as u64;
    tf.rax = 0;
    tf.rflags &= !0x500; // clear TF and DF for the handler
    Ok(())
}

/// `rt_sigreturn`: restore the context saved by [`push_frame`].
pub fn sigreturn(tf: &mut TrapFrame) -> Result<(), Errno> {
    let me = current();
    let mut uc = [0u8; UC_SIZE];
    let mut fx = alloc::vec::Vec::new();
    let fp_addr;
    {
        let mut mm = me.mm.lock();
        let mm = mm.as_mut().ok_or(EFAULT)?;
        mm.copy_in(tf.rsp, &mut uc)?;
        fp_addr = get(&uc, MC - UC + MC_FPSTATE);
        if fp_addr != 0 {
            fx = alloc::vec![0u8; crate::arch::xsave::user_frame_len()];
            mm.copy_in(fp_addr, &mut fx)?;
        }
    }
    let mc = MC - UC;
    let reg = |i: usize| get(&uc, mc + MC_GPRS + i * 8);
    let (rsp, rip, rflags) = (reg(15), reg(16), reg(17));
    if rip >= USER_MAX || rsp >= USER_MAX {
        return Err(EFAULT);
    }
    tf.r8 = reg(0);
    tf.r9 = reg(1);
    tf.r10 = reg(2);
    tf.r11 = reg(3);
    tf.r12 = reg(4);
    tf.r13 = reg(5);
    tf.r14 = reg(6);
    tf.r15 = reg(7);
    tf.rdi = reg(8);
    tf.rsi = reg(9);
    tf.rbp = reg(10);
    tf.rbx = reg(11);
    tf.rdx = reg(12);
    tf.rax = reg(13);
    tf.rcx = reg(14);
    tf.rsp = rsp;
    tf.rip = rip;
    tf.rflags = (rflags & USER_RFLAGS) | RFLAGS_FIXED;
    tf.cs = USER_CS;
    tf.ss = USER_DS;

    if fp_addr != 0 {
        crate::arch::xsave::restore_from_user(&fx);
    }
    current_thread().mask.lock().set_blocked(get(&uc, UC_SIGMASK - UC));
    Ok(())
}

/// Last line of defence before `iretq`: the frame must describe user mode.
/// Anything else would be a kernel bug, so it is fatal for the process.
pub fn check_user_frame(tf: &mut TrapFrame) {
    if tf.rip >= USER_MAX || (tf.cs != USER_CS && tf.cs != crate::arch::gdt::USER_CS32) || tf.ss != USER_DS {
        crate::println!("pomelo: bad user frame: rip={:#x} cs={:#x} ss={:#x} rsp={:#x}", tf.rip, tf.cs, tf.ss, tf.rsp);
        exit_current(ExitStatus::Signaled(SIGSEGV));
    }
    tf.rflags = (tf.rflags & USER_RFLAGS) | RFLAGS_FIXED;
}

/// May the thread go straight back to user mode without the big kernel lock?  False if anything needs the
/// full return path: signals to deliver, a stop, an order to exit, a restored signal mask, or a frame that does not
/// look like one the CPU produced.  On true the frame's flags have been sanitised.
pub fn fast_return_ok(me: &super::Thread, tf: &mut TrapFrame) -> bool {
    if tf.rip >= USER_MAX || (tf.cs != USER_CS && tf.cs != crate::arch::gdt::USER_CS32) || tf.ss != USER_DS {
        return false;
    }
    if me.proc.is_stopped() || me.must_exit() {
        return false;
    }
    {
        let mask = me.mask.lock();
        if mask.saved_mask.is_some()
            || (me.sig_pending.load(Ordering::Relaxed) | me.proc.sig_pending.load(Ordering::Relaxed)) & !mask.blocked != 0
        {
            return false;
        }
    }
    tf.rflags = (tf.rflags & USER_RFLAGS) | RFLAGS_FIXED;
    true
}

/// Take one pending signal out of `mask` for the calling thread without
/// running its handler (`signalfd`).  Returns the signal number.
pub fn dequeue(mask: u64) -> Option<i32> {
    let me = current_thread();
    for source in [&me.sig_pending, &me.proc.sig_pending] {
        let set = source.load(Ordering::Relaxed) & mask;
        if set != 0 {
            let sig = set.trailing_zeros() as i32 + 1;
            if source.fetch_and(!bit(sig), Ordering::Relaxed) & bit(sig) != 0 {
                return Some(sig);
            }
        }
    }
    None
}

/// Are any of the signals in `mask` pending for the calling thread?
pub fn pending_in(mask: u64) -> bool {
    let me = current_thread();
    (me.sig_pending.load(Ordering::Relaxed) | me.proc.sig_pending.load(Ordering::Relaxed)) & mask != 0
}
