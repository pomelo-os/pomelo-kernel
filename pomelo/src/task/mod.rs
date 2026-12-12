// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Processes, threads and the scheduler.
//!
//! * A [`Process`] owns the resources (address space, files, signal handlers);
//!   a [`Thread`] is what gets scheduled.  All threads of a process share all
//!   of its resources (the POSIX threads model).
//! * One kernel stack per thread; the kernel itself is not preemptible
//!   (interrupts are off in kernel mode), user code is preempted by the timer.
//! * One global run queue ordered by virtual runtime (weighted fair, see `sched.rs`); `sched=rr` makes it plain round robin.
//! * A thread leaves the CPU only inside [`schedule`].  A dying thread never
//!   comes back, so nothing that owns resources may be alive on its kernel
//!   stack when it makes that final call – see [`exit_current`].

pub mod cgroup;
pub mod exec;
pub mod futex;
pub mod hr;
pub mod oom;
pub mod psi;
pub mod pe;
pub mod sched;
pub mod signal;

use crate::arch::trap::{self, TrapFrame};
use crate::arch::{cpu, gdt, pic};
use crate::errno::*;
use crate::fs::{FdTable, tty};
use crate::mm::kstack::KStack;
use crate::arch::acpi::MAX_CPUS;
use crate::arch::cpumask::{AtomicCpuMask, CpuMask};
use crate::arch::smp;
use crate::mm::{paging, tlb};
use crate::mm::vm::AddressSpace;
use crate::sync::{RwSpinlock, Spinlock};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize, AtomicU64, Ordering};
use signal::{SigActions, SigMask};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitStatus {
    Exited(i32),
    Signaled(i32),
}

impl ExitStatus {
    /// The `wait(2)` status word.
    pub fn wait_status(self) -> u32 {
        match self {
            ExitStatus::Exited(code) => ((code & 0xff) as u32) << 8,
            ExitStatus::Signaled(sig) => (sig & 0x7f) as u32,
        }
    }
}

/// The identity a process acts with (POSIX real / effective / saved ids).
#[derive(Clone)]
pub struct Cred {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
}

impl Cred {
    pub const fn root() -> Cred {
        Cred { ruid: 0, euid: 0, suid: 0, rgid: 0, egid: 0, sgid: 0, groups: Vec::new() }
    }

    pub fn in_group(&self, gid: u32) -> bool {
        self.egid == gid || self.groups.contains(&gid)
    }
}

/// A change of run state that the parent can collect with `wait` (job control).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JobEvent {
    Stopped(i32),
    Continued,
}

/// What `wait` found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitEvent {
    Exited(ExitStatus),
    Stopped(i32),
    Continued,
}

impl WaitEvent {
    /// The `wait(2)` status word.
    pub fn wait_status(self) -> u32 {
        match self {
            WaitEvent::Exited(status) => status.wait_status(),
            WaitEvent::Stopped(sig) => 0x7f | ((sig as u32 & 0xff) << 8),
            WaitEvent::Continued => 0xffff,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcState {
    Alive,
    /// A group exit is in progress; threads are being torn down.
    Exiting(ExitStatus),
    /// All threads are gone; waiting to be reaped by the parent.
    Zombie(ExitStatus),
}

pub struct Process {
    pub pid: u32,
    pub ppid: AtomicU32,
    pub pgid: AtomicU32,
    pub sid: AtomicU32,
    state: Spinlock<ProcState>,
    live_threads: AtomicU32,
    pub cred: Spinlock<Cred>,
    /// Stopped by a job-control signal: its threads do not return to user mode.
    stopped: AtomicBool,
    /// Stop / continue not yet reported to the parent.
    job_event: Spinlock<Option<JobEvent>>,
    pub mm: RwSpinlock<Option<AddressSpace>>,
    /// CR3 value to load when a thread of this process runs.
    cr3: AtomicU64,
    pub files: RwSpinlock<FdTable>,
    pub cwd: Spinlock<String>,
    /// Path of the running executable and its arguments, for /proc.
    pub exe: Spinlock<String>,
    /// Short command name: the last component of the path given to `execve`.
    pub comm: Spinlock<String>,
    pub cmdline: Spinlock<Vec<u8>>,
    pub umask: AtomicU32,
    /// Signal dispositions (shared by all threads).
    pub sig: Spinlock<SigActions>,
    /// Signals sent to the process as a whole; any thread may take them.
    pub sig_pending: AtomicU64,
    /// Woken when one of our children changes state.
    pub child_wq: WaitQueue,
    /// ITIMER_REAL: when SIGALRM is due (boot-relative nanoseconds, 0 = off) and the repeat interval.
    pub itimer_at: AtomicU64,
    pub itimer_interval: AtomicU64,
    /// Which system-call ABI this process speaks (`PERS_LINUX` / `PERS_NT`).
    /// Inherited by children; only an image loader may change it.
    pub personality: AtomicU8,
    /// 32-bit programs: entry of the user-mode exception dispatcher (wow call 0x101), 0 = none (`syscall/wow_exc.rs`).
    pub wow_exc: AtomicU64,
    /// 32-bit programs: entry of the signal dispatcher (wow call 0x103), 0 = none (`syscall/wow_exc.rs`).
    pub wow_sig: AtomicU64,
    /// Accounting for /proc/PID/stat (docs/BROWSER-SPEED.md): timer ticks that hit user code, cycles spent on a CPU
    /// (all threads, user + kernel, not sleeping), and page faults resolved.
    pub user_ticks: AtomicU64,
    pub oncpu_cycles: AtomicU64,
    pub minflt: AtomicU64,
    /// Resource usage for getrusage / wait4 (see `Process::rusage`): major faults and peak resident pages of
    /// address spaces that are gone (exit, exec), context switches (counted when a thread leaves a CPU), and the
    /// totals of the children already waited for.
    pub majflt: AtomicU64,
    pub maxrss_pages: AtomicU64,
    pub nvcsw: AtomicU64,
    pub nivcsw: AtomicU64,
    pub children: Spinlock<Rusage>,
    /// Tick of creation (/proc/PID/stat starttime).
    pub started: u64,
    /// RLIMIT_MEMLOCK: soft and hard limit in bytes (inherited by children, kept across exec).
    pub memlock: [AtomicU64; 2],
    /// seccomp filters (src/syscall/seccomp.rs): the programs, whether there are any (checked on every system call), and no_new_privs.
    /// All three are inherited by children and kept across execve.
    pub seccomp: Spinlock<crate::syscall::seccomp::Filters>,
    pub has_seccomp: AtomicBool,
    pub no_new_privs: AtomicBool,
    /// PR_SET_DUMPABLE (stored only: nothing here writes core dumps or lets another process ptrace, so it gates nothing yet).
    pub dumpable: AtomicU8,
    /// Resource limits (docs/ai-security.md): `[soft, hard]` per RLIMIT_* number (0..16), `RLIM_INF` = unlimited.  Inherited by
    /// children and kept across exec.  RLIMIT_MEMLOCK also lives here (mirrored in `memlock`); NOFILE is enforced by the fd table.
    pub rlim: [[AtomicU64; 2]; RLIM_COUNT],
    /// Root directory of this process (chroot): canonical absolute path, "/" for none.  Inherited, kept across exec.
    pub root: Spinlock<String>,
    /// Filters armed with `PR_POMELO_SECCOMP_EXEC`: they become active when the next execve succeeds.
    pub seccomp_exec: Spinlock<Vec<Arc<Vec<crate::syscall::seccomp::Insn>>>>,
    /// OOM killer: -1000 (never chosen) .. 1000 (chosen first), like /proc/PID/oom_score_adj.
    pub oom_adj: core::sync::atomic::AtomicI32,
    /// Control group (None = the root).  A child starts in its parent's group.  Last, so it does not move the hot fields above.
    pub cgroup: Spinlock<Option<Arc<cgroup::Cg>>>,
}

/// Number of RLIMIT_* resources and the "unlimited" value.
pub const RLIM_COUNT: usize = 16;
pub const RLIM_INF: u64 = u64::MAX;
pub const RLIMIT_CPU: usize = 0;
pub const RLIMIT_FSIZE: usize = 1;
pub const RLIMIT_DATA: usize = 2;
pub const RLIMIT_STACK: usize = 3;
pub const RLIMIT_NPROC: usize = 6;
pub const RLIMIT_NOFILE: usize = 7;
pub const RLIMIT_MEMLOCK: usize = 8;
pub const RLIMIT_AS: usize = 9;

/// Default limits of a new boot (PID 1): like Linux, except that nothing but the stack and the descriptor table is limited.
fn default_rlim(r: usize) -> [u64; 2] {
    match r {
        RLIMIT_STACK => [8 << 20, RLIM_INF],
        RLIMIT_NOFILE => [1024, 1024],
        RLIMIT_MEMLOCK => [8 << 20, 8 << 20],
        13 => [0, 0], // RLIMIT_NICE
        _ => [RLIM_INF, RLIM_INF],
    }
}

impl Process {
    /// Soft limit of resource `r`.
    pub fn rlim_soft(&self, r: usize) -> u64 {
        self.rlim[r][0].load(Ordering::Relaxed)
    }
    /// Number of live threads (and processes) whose real uid is `uid`, for RLIMIT_NPROC.
    pub fn count_uid_tasks(uid: u32) -> u64 {
        THREADS.lock().values().filter(|t| t.proc.cred.lock().ruid == uid).count() as u64
    }
    /// RLIMIT_NPROC check for a new process/thread of the calling process (root is exempt, like CAP_SYS_RESOURCE).
    pub fn nproc_ok(&self) -> bool {
        let lim = self.rlim_soft(RLIMIT_NPROC);
        let (uid, euid) = {
            let c = self.cred.lock();
            (c.ruid, c.euid)
        };
        lim == RLIM_INF || euid == 0 || Process::count_uid_tasks(uid) < lim
    }
}

/// CPU time and counters of a process (or of a set of waited-for children), as getrusage reports them.
#[derive(Clone, Copy, Default)]
pub struct Rusage {
    /// Microseconds.
    pub utime_us: u64,
    pub stime_us: u64,
    pub maxrss_kb: u64,
    pub minflt: u64,
    pub majflt: u64,
    pub nvcsw: u64,
    pub nivcsw: u64,
}

impl Rusage {
    /// Fold the usage of a waited-for child (and its own waited-for children) into this total.
    pub fn add_child(&mut self, c: &Rusage) {
        self.utime_us += c.utime_us;
        self.stime_us += c.stime_us;
        self.maxrss_kb = self.maxrss_kb.max(c.maxrss_kb);
        self.minflt += c.minflt;
        self.majflt += c.majflt;
        self.nvcsw += c.nvcsw;
        self.nivcsw += c.nivcsw;
    }

    /// The 144-byte `struct rusage` of Linux x86-64.
    pub fn to_bytes(&self) -> [u8; 144] {
        let mut b = [0u8; 144];
        let mut put = |i: usize, v: u64| b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        put(0, self.utime_us / 1_000_000);
        put(1, self.utime_us % 1_000_000);
        put(2, self.stime_us / 1_000_000);
        put(3, self.stime_us % 1_000_000);
        put(4, self.maxrss_kb);
        put(8, self.minflt);
        put(9, self.majflt);
        put(16, self.nvcsw);
        put(17, self.nivcsw);
        b
    }
}

/// System-call personalities (see `syscall::dispatch`).
pub const PERS_LINUX: u8 = 0;
/// Windows NT x64 syscall ABI.  Reserved: no loader sets it yet, so every
/// process runs as `PERS_LINUX`.
pub const PERS_NT: u8 = 1;
/// Darwin (macOS) x86_64 syscall ABI, set by `exec` for a Mach-O image (docs/MACHO.md).
pub const PERS_DARWIN: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThreadState {
    Runnable,
    Blocked,
    Dead,
}

/// What a synchronous fault (page fault, #DE, #UD, int3, ...) looked like, kept until the signal it caused is
/// delivered so the handler's `siginfo` / `ucontext` can say what happened (fault address, access, `si_code`).
#[derive(Clone, Copy, Default)]
pub struct FaultInfo {
    /// The signal this belongs to (0 = nothing recorded).
    pub sig: i32,
    pub vector: u64,
    pub error: u64,
    pub cr2: u64,
    pub code: i32,
    pub addr: u64,
}

pub struct Thread {
    pub tid: u32,
    /// TSC value when the thread was last switched in (for `Process::oncpu_cycles`).
    on_since: AtomicU64,
    pub proc: Arc<Process>,
    state: Spinlock<ThreadState>,
    /// Blocked signals (per thread).
    pub mask: Spinlock<SigMask>,
    /// Signals directed at this thread specifically.
    pub sig_pending: AtomicU64,
    /// Set when the thread has to terminate (group exit, execve by a sibling).
    must_exit: AtomicBool,
    /// User FS/GS base, tracked in software (FSGSBASE instructions are disabled).
    pub fs_base: AtomicU64,
    pub gs_base: AtomicU64,
    /// GDT TLS descriptors of a 32-bit (compatibility mode) thread; entry 0 is the FS base (docs/WOW64.md).
    pub tls32: [AtomicU64; gdt::TLS_COUNT],
    /// `set_tid_address` / CLONE_CHILD_CLEARTID: cleared and futex-woken at thread exit.
    pub clear_child_tid: AtomicU64,
    /// Set by a futex wake-up so the waiter can tell it from a timeout or signal.
    pub futex_woken: AtomicBool,
    /// Deadline (in ticks) of a `nanosleep` that was interrupted and is about
    /// to be re-issued, so that the restarted call sleeps only for the rest.
    pub sleep_resume: AtomicU64,
    /// Depth of nested `epoll` readiness scans of this thread (an epoll fd inside an epoll set): per thread, because on SMP
    /// several CPUs scan at the same time (a global counter made concurrent `epoll_wait` callers miss events).
    pub epoll_depth: AtomicU32,
    /// The synchronous fault whose signal is about to be delivered.
    pub fault: Spinlock<FaultInfo>,
    /// Page-fault loop guard (`arch::trap::pf_spurious_repeat`): the fault key (rip, address, error code) that was last
    /// found to need no repair, and how many times in a row it came back.
    pub pf_spurious: [AtomicU64; 5],
    /// Saved x87/SSE state while the thread is not running.
    fpu: UnsafeCell<crate::arch::xsave::XArea>,
    kstack: KStack,
    /// Saved kernel stack pointer while switched out.
    ctx_rsp: AtomicU64,
    /// Tick at which a timed sleep ends (0 = none).
    wake_at: AtomicU64,
    /// CPUs this thread may run on (bit i = CPU i); `sched_setaffinity`.
    pub affinity: AtomicCpuMask,
    /// A wake-up arrived from code running without the big kernel lock while the thread was not (yet) blocked:
    /// the next `block` returns at once instead of losing it.
    wake_token: AtomicBool,
    /// Set while this thread sleeps (or is about to) in a lock-free system call (`lfsleep=1`): it may be switched in
    /// without the big kernel lock held, any other thread needs the lock before it is switched in.
    lf_sleep: AtomicBool,
    /// The thread is on the run queue (a lock-free `wake` and the scheduler's own re-queueing of a thread that was
    /// woken while it was still switching out must not queue it twice).
    queued: AtomicBool,
    /// Number of the last system call this thread entered (diagnostics: stall dump).
    pub last_sys: AtomicU32,
    /// Where the thread last called `block` (diagnostics: stall dump).
    block_site: core::sync::atomic::AtomicPtr<core::panic::Location<'static>>,
    /// Value of `WAKE_GEN` when the thread last started looking at the state it may sleep on (see `WaitQueue`).
    wake_base: AtomicU32,
    /// Nice value (-20..19, per thread), scheduling policy (`sched::SCHED_*`) and SCHED_RESET_ON_FORK.
    nice: AtomicI32,
    policy: AtomicU32,
    reset_on_fork: AtomicBool,
    /// Virtual runtime (see `sched.rs`).
    vr: AtomicU64,
    /// CPU time (TSC cycles) and timer ticks that hit user code, of this thread; the CPU it ran on last.
    cycles: AtomicU64,
    user_ticks: AtomicU64,
    last_cpu: AtomicU32,
}

// The interior-mutable fields are only touched by the scheduler with the
// thread switched out, or by the thread itself.
unsafe impl Sync for Thread {}
unsafe impl Send for Thread {}

impl Process {
    fn state(&self) -> ProcState {
        *self.state.lock()
    }

    pub fn set_address_space(&self, mm: AddressSpace) -> Option<AddressSpace> {
        self.cr3.store(mm.root(), Ordering::Relaxed);
        self.mm.lock().replace(mm)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub fn is_zombie(&self) -> bool {
        matches!(self.state(), ProcState::Zombie(_))
    }

    pub fn thread_count(&self) -> u32 {
        self.live_threads.load(Ordering::Relaxed)
    }

    /// An address space of this process is going away (exit, exec): keep what rusage needs from it.
    pub fn fold_mm_usage(&self, mm: Option<&AddressSpace>) {
        if let Some(mm) = mm {
            self.maxrss_pages.fetch_max(mm.rss_pages().1, Ordering::Relaxed);
            self.majflt.fetch_add(mm.major_faults(), Ordering::Relaxed);
        }
    }

    /// CPU time, faults and context switches of this process (all threads).  CPU time is the on-CPU time of the
    /// threads (utime from the sampled timer ticks that hit user code, stime = the rest); see /proc/PID/stat.
    pub fn rusage(&self) -> Rusage {
        let khz = crate::arch::cpuinfo::tsc_khz().max(1);
        let mut cycles = self.oncpu_cycles.load(Ordering::Relaxed);
        // The slice of the calling thread (it is on a CPU now and has not been accounted yet).
        if let Some(t) = try_current_thread()
            && core::ptr::eq(&*t.proc, self)
        {
            let since = t.on_since.load(Ordering::Relaxed);
            if since != 0 {
                cycles = cycles.wrapping_add(cpu::rdtsc().wrapping_sub(since));
            }
        }
        let total_us = cycles / khz * 1000 + (cycles % khz) * 1000 / khz;
        let utime_us = (self.user_ticks.load(Ordering::Relaxed) * (1_000_000 / pic::HZ)).min(total_us);
        let (mut maxrss, mut major) = (self.maxrss_pages.load(Ordering::Relaxed), self.majflt.load(Ordering::Relaxed));
        if let Some(mm) = self.mm.read().as_ref() {
            maxrss = maxrss.max(mm.rss_pages().1);
            major += mm.major_faults();
        }
        Rusage {
            utime_us,
            stime_us: total_us - utime_us,
            maxrss_kb: maxrss * 4,
            minflt: self.minflt.load(Ordering::Relaxed).saturating_sub(major),
            majflt: major,
            nvcsw: self.nvcsw.load(Ordering::Relaxed),
            nivcsw: self.nivcsw.load(Ordering::Relaxed),
        }
    }

    /// Usage of this process plus its waited-for children (what a parent's `RUSAGE_CHILDREN` adds up, for the
    /// parent that waits for this one).
    pub fn rusage_total(&self) -> Rusage {
        let mut r = self.rusage();
        r.add_child(&self.children.lock());
        r
    }
}

impl Thread {
    pub fn nice(&self) -> i32 {
        self.nice.load(Ordering::Relaxed)
    }

    /// Set the nice value (clamped to -20..19).  Takes effect for the thread's next time slice.
    pub fn set_nice(&self, n: i32) {
        self.nice.store(n.clamp(-20, 19), Ordering::Relaxed);
    }

    pub fn policy(&self) -> u32 {
        self.policy.load(Ordering::Relaxed)
    }

    pub fn reset_on_fork(&self) -> bool {
        self.reset_on_fork.load(Ordering::Relaxed)
    }

    /// Change the policy (one of OTHER / BATCH / IDLE: validated by the caller).
    pub fn set_policy(&self, policy: u32, reset_on_fork: bool) {
        self.policy.store(policy, Ordering::Relaxed);
        self.reset_on_fork.store(reset_on_fork, Ordering::Relaxed);
    }

    pub fn weight(&self) -> u64 {
        sched::weight(self.nice(), self.policy())
    }

    pub fn virtual_runtime(&self) -> u64 {
        self.vr.load(Ordering::Relaxed)
    }

    /// CPU the thread ran on last.
    pub fn last_cpu(&self) -> u32 {
        self.last_cpu.load(Ordering::Relaxed)
    }

    /// Run state letter as /proc shows it: R (on a CPU or runnable), S (blocked), Z (dead).
    pub fn state_char(&self) -> char {
        match *self.state.lock() {
            ThreadState::Runnable => 'R',
            ThreadState::Blocked => 'S',
            ThreadState::Dead => 'Z',
        }
    }

    /// (utime, stime) of this thread in microseconds: utime from the sampled timer ticks that hit user code, stime = the
    /// rest of the on-CPU time.  Includes the slice in progress when the thread is the caller.
    pub fn cpu_times_us(&self) -> (u64, u64) {
        let khz = (crate::drivers::tsc_hz() / 1000).max(1);
        let mut cycles = self.cycles.load(Ordering::Relaxed);
        if let Some(t) = try_current_thread()
            && core::ptr::eq(&*t, self)
        {
            let since = self.on_since.load(Ordering::Relaxed);
            if since != 0 {
                cycles += cpu::rdtsc().wrapping_sub(since).min(sched::max_slice());
            }
        }
        let total = cycles / khz * 1000 + (cycles % khz) * 1000 / khz;
        let utime = (self.user_ticks.load(Ordering::Relaxed) * (1_000_000 / pic::HZ)).min(total);
        (utime, total - utime)
    }

    pub fn must_exit(&self) -> bool {
        self.must_exit.load(Ordering::Relaxed)
    }

    /// Lay out the kernel stack so the first switch to this thread "returns"
    /// through `trap_return` into user mode with the registers in `frame`.
    fn prepare_first_run(&self, frame: &TrapFrame) {
        let top = self.kstack.top();
        let frame_at = top - core::mem::size_of::<TrapFrame>() as u64;
        // return address + six callee-saved registers popped by `context_switch`
        let ctx = frame_at - 7 * 8;
        unsafe {
            (frame_at as *mut TrapFrame).write(*frame);
            let words = ctx as *mut u64;
            for i in 0..6 {
                words.add(i).write(0);
            }
            words.add(6).write(trap::trap_return_addr());
        }
        self.ctx_rsp.store(ctx, Ordering::Relaxed);
    }

    /// Block until [`wake`] (or `deadline`, in ticks).  The caller re-checks
    /// its condition afterwards: wake-ups can be spurious.
    #[track_caller]
    pub fn block(&self, deadline: Option<u64>) {
        self.block_site.store(core::panic::Location::caller() as *const _ as *mut _, Ordering::Relaxed);
        self.wake_at.store(deadline.unwrap_or(0), Ordering::Relaxed);
        if let Some(d) = deadline.filter(|d| d & pic::FINE != 0) {
            hr::arm(d & !pic::FINE);
        }
        if lf() {
            self.ctx_rsp.store(CTX_UNSAVED, Ordering::Release); // before a waker can queue us: see `ctx_saved`
        }
        {
            let mut st = self.state.lock();
            if self.wake_token.swap(false, Ordering::Relaxed) {
                // A waker without the big lock got here first: do not sleep (spurious wake-ups are allowed).
                drop(st);
                self.wake_at.store(0, Ordering::Relaxed);
                self.wake_base.store(WAKE_GEN.load(Ordering::SeqCst), Ordering::Relaxed);
                return;
            }
            *st = ThreadState::Blocked;
        }
        schedule();
        self.wake_at.store(0, Ordering::Relaxed);
        self.wake_base.store(WAKE_GEN.load(Ordering::SeqCst), Ordering::Relaxed);
    }

    /// The thread is about to inspect state that a lock-free waker may change: remember the wake generation.
    pub fn note_wake_base(&self) {
        self.wake_base.store(WAKE_GEN.load(Ordering::SeqCst), Ordering::Relaxed);
    }
}

/// Counts wake-ups issued by code that runs without the big kernel lock.  A thread that checks a condition under
/// the big lock and then sleeps cannot be raced by another *locked* waker, but can be raced by a lock-free one in the
/// window between the check and the registration on the wait queue.  The sleeper therefore remembers the generation
/// before it checks (`Thread::wake_base`), registers, and refuses to sleep if the generation moved.
static WAKE_GEN: AtomicU32 = AtomicU32::new(0);

/// A list of threads waiting for an event.
pub struct WaitQueue {
    waiters: Spinlock<Vec<Arc<Thread>>>,
    /// Number of registered sleepers (lets wakers skip the list lock when nobody waits).
    nwait: AtomicU32,
}

impl WaitQueue {
    pub const fn new() -> WaitQueue {
        WaitQueue { waiters: Spinlock::new(Vec::new()), nwait: AtomicU32::new(0) }
    }

    /// Block the calling thread until [`wake_all`](Self::wake_all) or a signal.
    /// Wake-ups can be spurious: callers re-check their condition in a loop.
    #[track_caller]
    pub fn sleep(&self) {
        self.sleep_until(None);
    }

    /// Like [`sleep`](Self::sleep), but also returns once `deadline` (in ticks) has passed.
    #[track_caller]
    pub fn sleep_until(&self, deadline: Option<u64>) {
        let me = current_thread();
        self.nwait.fetch_add(1, Ordering::SeqCst);
        self.waiters.lock().push(me.clone());
        if WAKE_GEN.load(Ordering::SeqCst) == me.wake_base.load(Ordering::Relaxed) {
            me.block(deadline);
        } else {
            // A lock-free waker ran since the caller looked at its condition: let it look again.
            me.note_wake_base();
        }
        {
            let mut w = self.waiters.lock();
            w.retain(|t| !Arc::ptr_eq(t, &me));
            if w.is_empty() {
                *w = Vec::new(); // do not keep the buffer: static queues must not look like leaks
            }
        }
        self.nwait.fetch_sub(1, Ordering::SeqCst);
    }

    /// Sleep without the big lock (`lfsleep=1`) unless `ready()` holds.  The order is the reverse of `sleep`: register
    /// first, then look at the condition.  A waker changes the state and then looks at `nwait` (both `SeqCst`), so either it
    /// sees us registered and wakes us (a thread in the window before it blocks gets `wake_token`, see `wake`), or the
    /// change happened before our look at the condition.  Returns whether `ready()` held.
    pub fn sleep_lf_unless(&self, ready: impl FnOnce() -> bool) -> bool {
        let me = current_thread();
        me.lf_sleep.store(true, Ordering::Release);
        self.nwait.fetch_add(1, Ordering::SeqCst);
        self.waiters.lock().push(me.clone());
        let r = ready();
        if !r {
            me.block(None);
            lf_resumed();
        }
        self.waiters.lock().retain(|t| !Arc::ptr_eq(t, &me)); // keeps the buffer: no allocation for the next sleeper
        self.nwait.fetch_sub(1, Ordering::SeqCst);
        me.lf_sleep.store(false, Ordering::Release);
        r
    }

    pub fn wake_all(&self) {
        if !crate::sync::bkl::held() && crate::sync::bkl::busy() {
            WAKE_GEN.fetch_add(1, Ordering::SeqCst);
        }
        if self.nwait.load(Ordering::SeqCst) == 0 {
            return;
        }
        // A few waiters (the common case) are moved to the stack: the list keeps its buffer, so that the next sleeper
        // does not allocate (the kernel heap has one lock).  A long list is taken as a whole, as before.
        let mut few: [Option<Arc<Thread>>; 4] = [None, None, None, None];
        let mut many: Vec<Arc<Thread>> = Vec::new();
        {
            let mut w = self.waiters.lock();
            if w.len() <= few.len() {
                for (slot, t) in few.iter_mut().zip(w.drain(..)) {
                    *slot = Some(t);
                }
            } else {
                many = core::mem::take(&mut *w);
            }
        }
        for t in few.iter().flatten().chain(many.iter()) {
            wake(t);
        }
    }

    pub fn reset(&self) {
        *self.waiters.lock() = Vec::new();
    }
}

static TABLE: Spinlock<BTreeMap<u32, Arc<Process>>> = Spinlock::new(BTreeMap::new());
static THREADS: Spinlock<BTreeMap<u32, Arc<Thread>>> = Spinlock::new(BTreeMap::new());
/// The run queue, ordered by (virtual runtime, arrival number): the first entry that may run on the CPU is picked.
/// With `sched=rr` the virtual runtime part is always 0, so the order is plain first-in first-out.
///
/// Split into one queue per CPU ("shard", picked by the CPU the thread ran on last) under `lfsleep=1`, so that wake-ups
/// and picks on different CPUs do not fight for one lock; without it everything lives in shard 0, as before.  A CPU
/// picks from its own shard first, then takes from the others (nothing waits while another CPU has work for it).
struct Shard {
    q: Spinlock<BTreeMap<(u64, u64), Arc<Thread>>>,
    /// Entries, counted before an insert and after a removal: a lock-free "is it empty" test that never misses an insert in flight.
    len: AtomicUsize,
    /// Smallest virtual runtime queued here (u64::MAX when empty); written with the lock held.
    minvr: AtomicU64,
    seq: AtomicU64,
}
static RUNQ: [crate::sync::CacheAligned<Shard>; MAX_CPUS] = [const {
    crate::sync::CacheAligned(Shard {
        q: Spinlock::new(BTreeMap::new()),
        len: AtomicUsize::new(0),
        minvr: AtomicU64::new(u64::MAX),
        seq: AtomicU64::new(0),
    })
}; MAX_CPUS];

/// Shards in use: every CPU the machine has, not the number online right now (that drops to 1 while the others restart
/// after a system sleep, and a queued thread must not become invisible meanwhile).
fn nshards() -> usize {
    smp::present().clamp(1, MAX_CPUS)
}
fn rq_empty() -> bool {
    RUNQ[..nshards()].iter().all(|s| s.len.load(Ordering::Acquire) == 0)
}
fn rq_len() -> usize {
    RUNQ[..nshards()].iter().map(|s| s.len.load(Ordering::Relaxed)).sum()
}
fn rq_clear() {
    for s in RUNQ.iter() {
        s.q.lock().clear();
        s.len.store(0, Ordering::Relaxed);
        s.minvr.store(u64::MAX, Ordering::Relaxed);
    }
}
/// The smallest virtual runtime queued anywhere.
fn rq_min_vr() -> Option<u64> {
    let m = RUNQ[..nshards()].iter().map(|s| s.minvr.load(Ordering::Relaxed)).min()?;
    (m != u64::MAX).then_some(m)
}
/// The thread each CPU is running (one slot per CPU, only touched with the big kernel lock held).
static CURRENT: [crate::sync::CacheAligned<Spinlock<Option<Arc<Thread>>>>; MAX_CPUS] =
    [const { crate::sync::CacheAligned(Spinlock::new(None)) }; MAX_CPUS];
/// Saved stack pointer of each CPU's idle context while it runs a thread.
static IDLE_RSP: [crate::sync::CacheAligned<AtomicU64>; MAX_CPUS] = [const { crate::sync::CacheAligned(AtomicU64::new(0)) }; MAX_CPUS];
/// CPU is halted in its idle loop with the big kernel lock released / an IPI is on its way to wake it.
static IDLE: [crate::sync::CacheAligned<AtomicBool>; MAX_CPUS] = [const { crate::sync::CacheAligned(AtomicBool::new(false)) }; MAX_CPUS];
static KICKED: [crate::sync::CacheAligned<AtomicBool>; MAX_CPUS] = [const { crate::sync::CacheAligned(AtomicBool::new(false)) }; MAX_CPUS];
/// The idle CPU is spinning (see `idle_poll`) and looks at `KICKED` itself: waking it needs no IPI.
static POLLING: [crate::sync::CacheAligned<AtomicBool>; MAX_CPUS] = [const { crate::sync::CacheAligned(AtomicBool::new(false)) }; MAX_CPUS];
/// Per CPU: how long (TSC cycles) the idle loop spins before it halts; adapts to the observed idle times.  0 = never.
static POLL_CYC: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Upper limit of the spin window in microseconds (`idle.poll=US` on the kernel command line; 0 turns it off).
/// Default: 200 us in a virtual machine (a halted virtual CPU costs a VM exit plus a host wake-up to restart: tens of
/// microseconds), none on real hardware.
pub static IDLE_POLL_US: AtomicU32 = AtomicU32::new(u32::MAX);
const POLL_MIN_US: u64 = 5;
const POLL_DEFAULT_US: u32 = 200;
/// Context switches per CPU (`/proc/smp`).
static SWITCHES: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Set once the boot CPU has taken the big kernel lock for good and starts scheduling.
static SCHED_READY: AtomicBool = AtomicBool::new(false);

/// Has the scheduler started (more than one context may run)?
pub fn sched_ready() -> bool {
    SCHED_READY.load(Ordering::Relaxed)
}

fn cur() -> &'static Spinlock<Option<Arc<Thread>>> {
    &CURRENT[gdt::cpu_id()].0
}

/// Context switches done by logical CPU `cpu` so far.
pub fn switches(cpu: usize) -> u64 {
    SWITCHES[cpu].load(Ordering::Relaxed)
}
/// Threads that have exited; their kernel stacks are freed by whoever runs next.
static DEAD: Spinlock<Vec<Arc<Thread>>> = Spinlock::new(Vec::new());
/// Process and thread ids come from one number space; a main thread's tid is its pid.
static NEXT_ID: AtomicU32 = AtomicU32::new(1);
/// Saved stack pointer of the boot context (resumed at shutdown).
static BOOT_CTX: AtomicU64 = AtomicU64::new(0);
static INIT_STATUS: Spinlock<Option<ExitStatus>> = Spinlock::new(None);

#[track_caller]
pub fn current_thread() -> Arc<Thread> {
    cur().lock().as_ref().expect("no current thread").clone()
}

/// The calling thread, if there is one (not during early boot or in the idle context).
pub fn try_current_thread() -> Option<Arc<Thread>> {
    cur().lock().as_ref().cloned()
}

/// The process the calling thread belongs to.
#[track_caller]
pub fn current() -> Arc<Process> {
    cur().lock().as_ref().expect("no current thread").proc.clone()
}

fn find(pid: u32) -> Option<Arc<Process>> {
    TABLE.lock().get(&pid).cloned()
}

/// Set once any process has called chroot (path walks look at the caller's root only after that).
pub static CHROOTED: AtomicBool = AtomicBool::new(false);

/// The calling process's root directory if it is not "/" (canonical absolute path).
pub fn current_root() -> Option<String> {
    if !CHROOTED.load(Ordering::Relaxed) {
        return None;
    }
    let current = cur().lock();
    current.as_ref().and_then(|t| {
        let r = t.proc.root.lock();
        (r.as_str() != "/").then(|| r.clone())
    })
}

/// Does `f` hold for any process?
pub fn any_process(mut f: impl FnMut(&Arc<Process>) -> bool) -> bool {
    TABLE.lock().values().any(|p| f(p))
}

pub fn find_process(pid: u32) -> Option<Arc<Process>> {
    find(pid)
}

/// All process ids, ascending.
pub fn pids() -> Vec<u32> {
    TABLE.lock().keys().copied().collect()
}

pub fn find_thread(tid: u32) -> Option<Arc<Thread>> {
    THREADS.lock().get(&tid).cloned()
}

pub(crate) fn threads_of(p: &Arc<Process>) -> Vec<Arc<Thread>> {
    THREADS.lock().values().filter(|t| Arc::ptr_eq(&t.proc, p)).cloned().collect()
}

/// Every live thread for which `pred` is true (snapshot).
pub fn threads_where(mut pred: impl FnMut(&Arc<Thread>) -> bool) -> Vec<Arc<Thread>> {
    THREADS.lock().values().filter(|t| pred(t)).cloned().collect()
}

/// (threads that are runnable or running, threads that exist), for /proc/stat and the load average.
pub fn run_counts() -> (usize, usize) {
    let th = THREADS.lock();
    (th.values().filter(|t| *t.state.lock() == ThreadState::Runnable).count(), th.len())
}

/// Make a blocked thread runnable.
pub fn wake(t: &Arc<Thread>) {
    let mut state = t.state.lock();
    if *state == ThreadState::Blocked {
        *state = ThreadState::Runnable;
        let pre = place_woken(t);
        // Queue it while the state lock is held: the thread may still be on its way into `schedule` on another CPU,
        // which decides under the same lock whether to queue it (once, see `runq_push`).
        if lf() && mailbox_wake(t) {
            return; // handed to an idle CPU without touching the shared queue
        }
        runq_push(t);
        drop(state);
        kick_idle(&t.affinity.load(), pre);
    } else if !crate::sync::bkl::held() || t.lf_sleep.load(Ordering::Acquire) {
        // Without the big lock the thread may be between "registered on a wait queue" and "blocked".  A thread that
        // sleeps lock-free (`lfsleep`) can be in that window while a waker holds the lock, too.
        t.wake_token.store(true, Ordering::Relaxed);
    }
}

/// A sleeper wakes up: its virtual runtime becomes at least `MIN_VR - bonus`, so that it runs ahead of the CPU hogs
/// but cannot have saved up more than the bonus.  SCHED_BATCH and SCHED_IDLE get no bonus (and preempt nobody).
/// Returns the (virtual runtime, weight) with which the wake-up may preempt a running thread, if it may.
fn place_woken(t: &Arc<Thread>) -> Option<(u64, u64)> {
    if !sched::fair() {
        return None;
    }
    let policy = t.policy.load(Ordering::Relaxed);
    let min = sched::MIN_VR.load(Ordering::Relaxed);
    if policy == sched::SCHED_BATCH || policy == sched::SCHED_IDLE {
        t.vr.fetch_max(min, Ordering::Relaxed);
        return None;
    }
    let floor = min.saturating_sub(sched::wake_bonus());
    let prev = t.vr.fetch_max(floor, Ordering::Relaxed);
    Some((prev.max(floor), sched::weight(t.nice.load(Ordering::Relaxed), policy)))
}

/// Put a runnable thread on the run queue and wake an idle CPU to run it.
fn enqueue(t: Arc<Thread>) {
    let allowed = t.affinity.load();
    runq_push(&t);
    let pre = (sched::fair() && !matches!(t.policy.load(Ordering::Relaxed), sched::SCHED_BATCH | sched::SCHED_IDLE))
        .then(|| (t.vr.load(Ordering::Relaxed), sched::weight(t.nice.load(Ordering::Relaxed), t.policy.load(Ordering::Relaxed))));
    kick_idle(&allowed, pre);
}

/// Is nothing waiting for a CPU?
pub fn runq_is_empty() -> bool {
    rq_empty()
}

/// Insert `t` into the run queue unless it is queued already.
fn runq_push(t: &Arc<Thread>) {
    if !t.queued.swap(true, Ordering::AcqRel) {
        runq_insert(t);
    }
}

/// Insert `t` into the run queue (its `queued` flag is set already).
fn runq_insert(t: &Arc<Thread>) {
    let vr = if sched::fair() { t.vr.load(Ordering::Relaxed) } else { 0 };
    let sh = &RUNQ[if lf() { t.last_cpu.load(Ordering::Relaxed) as usize % nshards() } else { 0 }];
    sh.len.fetch_add(1, Ordering::AcqRel);
    let mut q = sh.q.lock();
    let seq = sh.seq.fetch_add(1, Ordering::Relaxed);
    q.insert((vr, seq), t.clone());
    sh.minvr.store(q.keys().next().map_or(u64::MAX, |k| k.0), Ordering::Relaxed);
}

/// Per-CPU hand-off slot (`lfsleep=1`): a waker that finds an idle CPU puts the woken thread here instead of into the
/// shared `RUNQ`, whose lock every wake-up and every idle CPU would otherwise fight for.  Only the owning CPU takes
/// from its slot; a thread in a slot has `queued` set, like one in `RUNQ`.  `MB_FULL` is the lock-free "is there
/// something" test (changed only with the slot lock held).
static MAILBOX: [crate::sync::CacheAligned<Spinlock<Option<Arc<Thread>>>>; MAX_CPUS] = [const { crate::sync::CacheAligned(Spinlock::new(None)) }; MAX_CPUS];
static MB_FULL: [crate::sync::CacheAligned<AtomicBool>; MAX_CPUS] = [const { crate::sync::CacheAligned(AtomicBool::new(false)) }; MAX_CPUS];

/// Hand the woken thread `t` (state already Runnable, not queued) to an idle CPU allowed by its affinity, trying the CPU
/// it ran on last first.  False = no slot taken: the caller queues it in `RUNQ` and kicks as usual.
/// Order matters: slot first, then the kick flag (a CPU that sees the flag finds the thread), then look at `IDLE` again:
/// a CPU that left its idle loop meanwhile may not look at its slot for a whole tick, so the thread is taken back.
fn mailbox_wake(t: &Arc<Thread>) -> bool {
    let online = smp::online();
    if online == 1 || t.queued.load(Ordering::Acquire) {
        return false;
    }
    let me = gdt::cpu_id();
    let allowed = t.affinity.load();
    let start = t.last_cpu.load(Ordering::Relaxed) as usize;
    for i in 0..online {
        let c = (start + i) % online;
        if c == me || !allowed.test(c) || !IDLE[c].load(Ordering::Acquire) || MB_FULL[c].load(Ordering::Acquire) {
            continue;
        }
        if t.queued.swap(true, Ordering::AcqRel) {
            return true; // somebody queued it in the meantime
        }
        {
            let mut slot = MAILBOX[c].lock();
            if slot.is_some() {
                drop(slot);
                t.queued.store(false, Ordering::Release);
                continue;
            }
            *slot = Some(t.clone());
            MB_FULL[c].store(true, Ordering::Release);
        }
        if !KICKED[c].swap(true, Ordering::SeqCst) && !POLLING[c].load(Ordering::SeqCst) {
            smp::send_resched(c); // a spinning idle CPU sees the flag by itself, a halted one needs the IPI
        }
        if !IDLE[c].load(Ordering::SeqCst) {
            // It left the idle loop after we chose it: take the thread back unless it was taken already.
            let mut slot = MAILBOX[c].lock();
            if slot.as_ref().is_some_and(|x| Arc::ptr_eq(x, t)) {
                *slot = None;
                MB_FULL[c].store(false, Ordering::Release);
                drop(slot);
                t.queued.store(false, Ordering::Release);
                return false;
            }
        }
        return true;
    }
    false
}

/// Take the thread handed to this CPU, if any (`lfsleep=1`).
fn mailbox_take(cpu: usize) -> Option<Arc<Thread>> {
    if !MB_FULL[cpu].load(Ordering::Acquire) {
        return None;
    }
    let t = {
        let mut slot = MAILBOX[cpu].lock();
        let t = slot.take();
        MB_FULL[cpu].store(false, Ordering::Release);
        t?
    };
    if !t.affinity.test(cpu) || !pm_may_run(&t) {
        runq_insert(&t); // not for this CPU after all: the shared queue decides
        return None;
    }
    if !ctx_saved(&t, cpu) {
        // The CPU that put it to sleep is still saving its registers (a few hundred cycles).  Wait for it, unless that CPU
        // may be waiting for the big lock that we hold: then the shared queue takes it, and the saving CPU looks again.
        if crate::sync::bkl::held() {
            runq_insert(&t);
            return None;
        }
        while !ctx_saved(&t, cpu) {
            crate::mm::tlb::poll(); // like every other wait: the CPU we wait for may wait for a shoot-down that needs our answer
            core::hint::spin_loop();
        }
    }
    t.queued.store(false, Ordering::Release);
    Some(t)
}

/// Is there a queued thread that may run on `cpu`?
fn runq_has_for(cpu: usize) -> bool {
    if MB_FULL[cpu].load(Ordering::Acquire) {
        return true;
    }
    RUNQ[..nshards()].iter().any(|s| s.len.load(Ordering::Acquire) != 0 && s.q.lock().values().any(|t| t.affinity.test(cpu) && pm_may_run(t) && ctx_saved(t, cpu)))
}

/// A pick on `cpu` saw `v` as the smallest virtual runtime in the queue: advance the scheduler clock.  The clock may only
/// advance to the smallest virtual runtime among everything runnable *and running*: a sleeper is placed relative to it,
/// and must not be put behind threads that run on other CPUs with less.  (Shared by `pop_runnable` and `tick_quiet`:
/// threads created or woken later are seeded from this clock, so a tick that skips it would let it fall behind and
/// start new threads ahead of the old ones.)
fn advance_min_vr(cpu: usize, v: u64) {
    if v > sched::MIN_VR.load(Ordering::Relaxed) {
        let mut m = v;
        for c in (0..smp::online()).filter(|&c| c != cpu) {
            if let Some(cv) = sched::cpu_start_vr(c) {
                m = m.min(cv);
            }
        }
        sched::note_min_vr(m);
    }
}

/// The queued thread with the smallest virtual runtime that may run on `cpu`.
fn pop_runnable(cpu: usize) -> Option<Arc<Thread>> {
    if lf()
        && let Some(t) = mailbox_take(cpu)
    {
        return Some(t);
    }
    // Own shard first, then the others in turn (all but shard 0 are empty without `lfsleep`).
    let online = nshards();
    for i in 0..online {
        let sh = &RUNQ[(cpu + i) % online];
        if sh.len.load(Ordering::Acquire) == 0 {
            continue;
        }
        let mut q = sh.q.lock();
        let Some(key) = q.iter().find(|(_, t)| t.affinity.test(cpu) && pm_may_run(t) && ctx_saved(t, cpu)).map(|(k, _)| *k) else {
            continue;
        };
        if sched::fair()
            && let Some(v) = rq_min_vr()
        {
            advance_min_vr(cpu, v);
        }
        let t = q.remove(&key)?;
        sh.minvr.store(q.keys().next().map_or(u64::MAX, |k| k.0), Ordering::Relaxed);
        sh.len.fetch_sub(1, Ordering::AcqRel);
        t.queued.store(false, Ordering::Release);
        return Some(t);
    }
    None
}

/// `Thread::ctx_rsp` while the thread is on its way out of a CPU (`lfsleep`): its registers are not saved yet, so no
/// other CPU may switch to it.  Under the big lock nobody could pop it before the save; without the lock they can.
const CTX_UNSAVED: u64 = 1;
/// The thread `schedule` on each CPU is switching away from (it may pick it again at once: no switch, nothing to save).
static SELF_OUT: [crate::sync::CacheAligned<AtomicUsize>; MAX_CPUS] = [const { crate::sync::CacheAligned(AtomicUsize::new(0)) }; MAX_CPUS];
#[inline]
fn ctx_saved(t: &Arc<Thread>, cpu: usize) -> bool {
    t.ctx_rsp.load(Ordering::Acquire) != CTX_UNSAVED || Arc::as_ptr(t) as usize == SELF_OUT[cpu].load(Ordering::Relaxed)
}

/// `lfsleep=1` on the kernel command line: `FUTEX_WAIT` on a private futex queues and sleeps without the big kernel
/// lock (see `futex::wait_lf`).  Off by default: with it off, no code below behaves differently.
pub static LF_SLEEP: AtomicBool = AtomicBool::new(false);
#[inline]
pub fn lf() -> bool {
    LF_SLEEP.load(Ordering::Relaxed)
}
/// A thread that slept without the big lock (`lfsleep`) has been switched in: the CPU may still hold the lock for the thread
/// that was switched out before it (the lock belongs to the CPU, not to a thread, and passes on with the switch).  Nothing
/// that thread did needs it any more and this one runs without it, so drop it completely now.  Left held, a later
/// `lock()` of this thread would nest, a single `unlock()` would leave the lock to a CPU that halts.
pub fn lf_resumed() {
    crate::sync::bkl::bkl_leave_user();
}
/// Take the big lock unless this CPU holds it already (the idle loop and `schedule` may run without it under `lfsleep`).
#[inline]
fn need_bkl() {
    if !crate::sync::bkl::held() {
        crate::sync::bkl::lock();
    }
}

/// A reschedule IPI is on its way to this busy CPU (set by the waker, cleared when the CPU enters `schedule`).
static RESCHED: [crate::sync::CacheAligned<AtomicBool>; MAX_CPUS] = [const { crate::sync::CacheAligned(AtomicBool::new(false)) }; MAX_CPUS];
/// Next CPU to try when every CPU is busy (round robin, so that wake-ups spread out).
static NEXT_VICTIM: AtomicU32 = AtomicU32::new(0);

/// Send the wake-up IPI to one idle CPU (allowed by `allowed`) that has not been woken already.  When every
/// allowed CPU is busy, interrupt one of them instead (round robin) so that the woken thread does not wait for that
/// CPU's next timer tick (up to 10 ms): the CPU preempts its user code (`trap_handler`, vector 241) and runs it.
fn kick_idle(allowed: &CpuMask, pre: Option<(u64, u64)>) {
    let online = smp::online();
    if online == 1 {
        return;
    }
    let me = gdt::cpu_id();
    let mut any_idle = false;
    // First choice: an idle CPU that spins (no IPI to send: a VM exit per IPI on a virtual machine, ~10 us).
    for c in (0..online).filter(|&c| c != me && allowed.test(c)) {
        if IDLE[c].load(Ordering::Acquire) && POLLING[c].load(Ordering::SeqCst) && !KICKED[c].swap(true, Ordering::SeqCst) {
            if POLLING[c].load(Ordering::SeqCst) {
                return;
            }
            smp::send_resched(c); // it stopped spinning in the meantime: it halts, needs the IPI
            return;
        }
    }
    for c in (0..online).filter(|&c| c != me && allowed.test(c)) {
        if IDLE[c].load(Ordering::Acquire) {
            any_idle = true;
            if !KICKED[c].swap(true, Ordering::SeqCst) {
                // A spinning idle CPU sees the flag by itself.  (SeqCst on both sides: either the poller still
                // spins and sees KICKED, or it stopped spinning first and then we see POLLING false.)
                if !POLLING[c].load(Ordering::SeqCst) {
                    smp::send_resched(c);
                }
                return;
            }
        }
    }
    if any_idle {
        return; // the idle CPUs are all on their way already
    }
    // Everything is busy: preempt one CPU that runs user code.
    if sched::fair() {
        // Weighted fair: only a thread that is clearly ahead of what runs may take a CPU, and it takes the CPU whose
        // thread is furthest ahead (largest virtual runtime).  Otherwise it waits for the next tick.
        let Some((vr, w)) = pre else { return };
        let now = cpu::rdtsc();
        let gran = sched::charge(sched::wake_gran(), w);
        let mut best: Option<(usize, u64)> = None;
        for c in (0..online).filter(|&c| c != me && allowed.test(c)) {
            if let Some(cv) = sched::cpu_cur_vr(c, now)
                && cv > vr.saturating_add(gran)
                && best.is_none_or(|(_, b)| cv > b)
            {
                best = Some((c, cv));
            }
        }
        if let Some((c, _)) = best
            && !RESCHED[c].swap(true, Ordering::AcqRel)
        {
            smp::send_resched(c);
        }
        return;
    }
    let start = NEXT_VICTIM.fetch_add(1, Ordering::Relaxed) as usize;
    for i in 0..online {
        let c = (start + i) % online;
        if c != me && allowed.test(c) && !RESCHED[c].swap(true, Ordering::AcqRel) {
            smp::send_resched(c);
            return;
        }
    }
}

/// Wake one idle CPU (never preempts a busy one) so that it looks for work in its idle loop: used by the background prefetch.
pub fn kick_one_idle() {
    let online = smp::online();
    let me = gdt::cpu_id();
    for c in (0..online).filter(|&c| c != me) {
        if IDLE[c].load(Ordering::Acquire) && !KICKED[c].swap(true, Ordering::SeqCst) {
            if !POLLING[c].load(Ordering::SeqCst) {
                smp::send_resched(c);
            }
            return;
        }
    }
}

/// `sched_setaffinity`: set the CPUs `t` may run on.  A thread that runs (or is queued) on a CPU outside the new mask
/// leaves it at once: the caller reschedules itself, a thread running elsewhere is interrupted.
pub fn set_affinity(t: &Arc<Thread>, mask: &CpuMask) {
    t.affinity.store(mask);
    let me = gdt::cpu_id();
    if CURRENT[me].lock().as_ref().is_some_and(|x| Arc::ptr_eq(x, t)) {
        if !mask.test(me) {
            // The state stays Runnable: `schedule` queues the thread again and an allowed CPU takes it (kicked below).
            kick_idle(mask, None);
            schedule();
        }
        return;
    }
    for c in (0..smp::online()).filter(|&c| c != me && !mask.test(c)) {
        if CURRENT[c].lock().as_ref().is_some_and(|x| Arc::ptr_eq(x, t)) {
            smp::send_resched(c);
        }
    }
}

/// Make `t` notice a state change (pending signal, order to exit) soon even if it is running in user mode on
/// another CPU: interrupt that CPU so that it enters the kernel.
pub fn kick_running(t: &Arc<Thread>) {
    let me = gdt::cpu_id();
    for c in (0..smp::online()).filter(|&c| c != me) {
        if CURRENT[c].lock().as_ref().is_some_and(|x| Arc::ptr_eq(x, t)) {
            smp::send_resched(c);
        }
    }
}

/// The identity file-system permission checks apply: (uid, gid, groups) of
/// the calling process, or `None` in kernel context (boot), which may do anything.
pub fn fs_cred() -> Option<Cred> {
    let current = cur().lock();
    current.as_ref().map(|t| t.proc.cred.lock().clone())
}

/// Has the calling process set no_new_privs (false when there is no current process, e.g. while spawning init)?
pub fn current_no_new_privs() -> bool {
    let current = cur().lock();
    current.as_ref().is_some_and(|t| t.proc.no_new_privs.load(Ordering::Relaxed))
}

/// Tell `p`'s parent that something about `p` changed (exit, stop, continue).
fn notify_parent(p: &Process) {
    if let Some(parent) = find(p.ppid.load(Ordering::Relaxed)) {
        signal::send(&parent, signal::SIGCHLD);
        parent.child_wq.wake_all();
    }
}

/// Job control: stop the calling process because of `sig`, and keep the calling
/// thread here until the process is continued (or killed).
pub fn stop_current(sig: i32) {
    let me = current_thread();
    let p = &me.proc;
    if !p.stopped.swap(true, Ordering::Relaxed) {
        *p.job_event.lock() = Some(JobEvent::Stopped(sig));
        notify_parent(p);
    }
    wait_while_stopped();
}

/// Park the calling thread while its process is stopped.
pub fn wait_while_stopped() {
    let me = current_thread();
    while me.proc.is_stopped() && !me.must_exit() && !signal::kill_pending(&me) {
        me.block(None);
    }
}

/// SIGCONT (or SIGKILL) arrived: let a stopped process run again.
pub fn resume(p: &Arc<Process>, report: bool) {
    if p.stopped.swap(false, Ordering::Relaxed) {
        if report {
            *p.job_event.lock() = Some(JobEvent::Continued);
            notify_parent(p);
        }
        wake_process(p);
    }
}

/// Do all threads of `p` block every signal in `set`?
pub fn all_threads_block(p: &Arc<Process>, set: u64) -> bool {
    threads_of(p).iter().all(|t| t.mask.lock().blocked & set == set)
}

/// Wake every thread of `p` (a process-directed signal arrived).
pub fn wake_process(p: &Arc<Process>) {
    for t in &threads_of(p) {
        wake(t);
        kick_running(t);
    }
}

/// Per-CPU state of the idle contexts: allocate the boot CPU's idle stack (the application processors idle on
/// their own start-up stacks).  Call once at boot before the leak baseline.
pub fn init_cpus() {
    const IDLE_FRAMES: usize = 8;
    let pa = crate::mm::phys::alloc_contiguous(IDLE_FRAMES).expect("no memory for the idle stack");
    let top = paging::phys_to_virt(pa) + (IDLE_FRAMES * 4096) as u64;
    let ctx = top - 64;
    unsafe {
        let words = ctx as *mut u64;
        for i in 0..6 {
            words.add(i).write(0);
        }
        words.add(6).write(idle_entry as *const () as u64);
    }
    IDLE_RSP[0].store(ctx, Ordering::Relaxed);
}

extern "C" fn idle_entry() -> ! {
    idle_loop()
}

/// Entry of an application processor once it is up: wait for the scheduler, then idle.
pub fn ap_idle() -> ! {
    while !SCHED_READY.load(Ordering::Acquire) {
        unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) }
    }
    crate::sync::bkl::lock();
    idle_loop()
}

/// The idle context of a CPU.  Runs with the big kernel lock held except while halted.
fn idle_loop() -> ! {
    let cpu = gdt::cpu_id();
    loop {
        let next = pop_runnable(cpu);
        if let Some(next) = next {
            // Resume a thread; we come back here when a thread on this CPU has nothing else to run.
            if lf() && !next.lf_sleep.load(Ordering::Acquire) {
                need_bkl(); // a thread that sleeps under the lock expects it to be held when it resumes
            }
            let next_rsp = switch_in(&next);
            *cur().lock() = Some(next);
            unsafe { trap::context_switch(IDLE_RSP[cpu].as_ptr(), next_rsp) };
            continue;
        }
        // USB enumeration, hub walks and new disks (drivers/usb: `work`): too slow for the tick, so an idle CPU does
        // it, giving the big lock up whenever another CPU wants it.
        if crate::drivers::usb::work_wanted(cpu) && crate::drivers::usb::work_enter() {
            need_bkl();
            crate::sync::bkl::note(0x10fd);
            crate::drivers::usb::work();
            crate::drivers::usb::work_leave();
            crate::sync::bkl::note(0x10ff);
            crate::sync::bkl::step_boundary(); // CPUs that queued for the lock during the step go first
            continue;
        }
        // Boot log on the stick's ESP (bootlog.rs): a few sectors every 2 s, from an idle CPU.
        if crate::bootlog::work_wanted() && (cpu != 0 || crate::arch::smp::online() == 1) {
            need_bkl();
            crate::sync::bkl::note(0x10fe);
            crate::bootlog::work();
            crate::sync::bkl::note(0x10ff);
            continue;
        }
        // Background prefetch of big files (fs/prefetch.rs): without the big lock, one CPU at a time.
        if crate::fs::prefetch::pending() && crate::fs::prefetch::enter() {
            let held = crate::sync::bkl::held();
            if held {
                crate::sync::bkl::unlock();
            }
            let more = crate::fs::prefetch::run_one();
            if held {
                crate::sync::bkl::lock();
            }
            crate::fs::prefetch::leave();
            if more {
                continue;
            }
        }
        if cpu == 0 && (!lf() || crate::fs::ramfs::writeback_due()) {
            need_bkl();
            crate::fs::ramfs::maybe_writeback(); // idle time is the moment to push dirty data out
        }
        if crate::net::busy() {
            // A socket call is waiting for the network, which raises no interrupts: look at the NIC again at
            // once instead of halting until the next tick.  The lock is released between two looks (the thread
            // that makes progress possible may be waiting for it) and interrupts get through meanwhile.
            need_bkl();
            crate::net::poll();
            crate::drivers::devhost::on_tick();
            crate::sync::bkl::unlock();
            unsafe { core::arch::asm!("sti", "nop", "nop", "nop", "cli", options(nomem, nostack)) }
            crate::sync::bkl::lock();
            continue;
        }
        // Halt with the lock released; wake-ups send an IPI because IDLE is set.
        IDLE[cpu].store(true, Ordering::Release);
        if crate::sync::bkl::held() {
            if lf() {
                crate::sync::bkl::bkl_leave_user(); // all levels: see `lf_resumed`
            } else {
                crate::sync::bkl::unlock();
            }
        }
        // Atomically enable interrupts and halt; ticks and IPIs wake us.  Only come back for the big lock when there is a
        // reason: the local timer's tick on an application processor has nothing to do for an idle CPU, and with many
        // CPUs (or virtual CPUs the host preempts) taking the lock on every tick makes them convoy on it.
        // First a short spin (VMs only, see `idle_poll`); only when nothing arrives does the CPU go into its idle state.
        let idle_since = cpu::rdtsc();
        if !idle_poll(cpu) {
            loop {
                crate::pm::cpuidle::enter(cpu);
                if cpu == 0 || KICKED[cpu].load(Ordering::Acquire) || runq_has_for(cpu) || crate::net::busy() {
                    break;
                }
            }
        }
        if crate::diag::KT_IDLE_ON.load(Ordering::Relaxed) {
            crate::diag::kt(crate::diag::KT_IDLE, 0, 0, idle_since, 0, 0);
        }
        idle_adapt(cpu, cpu::rdtsc().wrapping_sub(idle_since));
        if !lf() {
            crate::sync::bkl::lock(); // with `lfsleep` the lock is taken only when something below needs it
        }
        crate::sync::bkl::note(0x10ff); // idle (diag: vec:255)
        IDLE[cpu].store(false, Ordering::Release);
        KICKED[cpu].store(false, Ordering::Release);
    }
}

/// Spin for a short while before halting: a wake-up that arrives within the window costs no IPI and no VM exit /
/// host wake-up of this virtual CPU (the same idea as Linux's cpuidle-haltpoll).  Returns true if something is to
/// run (the caller then skips the halt), false if the window passed (the caller halts).
fn idle_poll(cpu: usize) -> bool {
    let window = POLL_CYC[cpu].load(Ordering::Relaxed);
    if window == 0 {
        return false;
    }
    POLLING[cpu].store(true, Ordering::SeqCst);
    let t0 = cpu::rdtsc();
    let mut hit = false;
    loop {
        if KICKED[cpu].load(Ordering::SeqCst) {
            hit = true;
            break;
        }
        if cpu::rdtsc().wrapping_sub(t0) >= window {
            break;
        }
        // Let interrupts (ticks, other IPIs) through between two looks.
        unsafe { core::arch::asm!("sti", "pause", "cli", options(nomem, nostack)) }
    }
    POLLING[cpu].store(false, Ordering::SeqCst);
    // A kick that arrived after the last look has seen POLLING true and sent no IPI.
    hit || KICKED[cpu].load(Ordering::SeqCst) || runq_has_for(cpu)
}

/// Adapt the spin window to how long the CPU just sat idle (`idle` TSC cycles): if a longer window would have
/// caught the wake-up, grow it; if the idle period was much longer than the maximum, shrink it (spinning was wasted).
fn idle_adapt(cpu: usize, idle: u64) {
    let mut max_us = IDLE_POLL_US.load(Ordering::Relaxed);
    if max_us == u32::MAX {
        // Not set on the command line: decide once (CPUID traps to the hypervisor, keep it off this path).
        max_us = if cpu::cpuid(1, 0).2 & (1 << 31) != 0 { POLL_DEFAULT_US } else { 0 };
        IDLE_POLL_US.store(max_us, Ordering::Relaxed);
    }
    let max_us = max_us as u64;
    let hz = crate::drivers::tsc_hz();
    if max_us == 0 || hz == 0 {
        POLL_CYC[cpu].store(0, Ordering::Relaxed);
        return;
    }
    let (min, max) = (hz / 1_000_000 * POLL_MIN_US, hz / 1_000_000 * max_us);
    let cur = POLL_CYC[cpu].load(Ordering::Relaxed).clamp(min, max);
    let next = if idle > cur && idle <= max {
        (cur * 2).min(max) // woken just after the window: spin longer next time
    } else if idle > max * 4 {
        (cur / 2).max(min) // long sleeps: spinning is a waste
    } else {
        cur
    };
    POLL_CYC[cpu].store(next, Ordering::Relaxed);
}

/// Load the per-CPU state of `next` and return its saved kernel stack pointer.
fn switch_in(next: &Arc<Thread>) -> u64 {
    let cpu = gdt::cpu_id();
    SWITCHES[cpu].fetch_add(1, Ordering::Relaxed);
    let now = cpu::rdtsc();
    next.on_since.store(now, Ordering::Relaxed);
    next.last_cpu.store(cpu as u32, Ordering::Relaxed);
    sched::cpu_enter(cpu, next.vr.load(Ordering::Relaxed), sched::weight(next.nice.load(Ordering::Relaxed), next.policy.load(Ordering::Relaxed)), now);
    paging::pat_sync();
    unsafe {
        let root = next.proc.cr3.load(Ordering::Relaxed);
        if root != cpu::read_cr3() && root != paging::kernel_root() {
            // Trust domain of the process: its effective uid, and whether it is sandboxed (seccomp / no_new_privs).  A cred lock held
            // elsewhere gives the key that always differs, so the barrier is taken (never skipped on a guess).
            let key = match next.proc.cred.try_lock() {
                Some(c) => (c.euid as u64) << 2 | (next.proc.no_new_privs.load(Ordering::Relaxed) as u64) << 1 | next.proc.has_seccomp.load(Ordering::Relaxed) as u64,
                None => u64::MAX,
            };
            crate::arch::spec::switch_barrier(cpu, key);
        }
        tlb::load_root(root);
        cpu::wrmsr(cpu::MSR_FS_BASE, next.fs_base.load(Ordering::Relaxed));
        cpu::wrmsr(cpu::MSR_KERNEL_GS_BASE, next.gs_base.load(Ordering::Relaxed));
        gdt::set_tls(core::array::from_fn(|i| next.tls32[i].load(Ordering::Relaxed)));
        crate::arch::xsave::restore(&*next.fpu.get());
    }
    gdt::set_kernel_stack(next.kstack.top());
    next.ctx_rsp.load(Ordering::Relaxed)
}

/// Charge the on-CPU time since `t` was last charged (switched in, or the last timer tick) to the process, the thread, the
/// CPU and the thread's virtual runtime.  `t` runs on `cpu` (the caller's CPU), so nothing else touches `on_since`.
fn account_slice(t: &Thread, cpu: usize) {
    let now = cpu::rdtsc();
    let since = t.on_since.swap(now, Ordering::Relaxed);
    if since == 0 {
        return;
    }
    let ran = now.wrapping_sub(since);
    t.proc.oncpu_cycles.fetch_add(ran, Ordering::Relaxed);
    let ran = ran.min(sched::max_slice());
    if cgroup::accounting() && cgroup::charge(&t.proc.cgroup.lock(), ran) {
        // A group is out of quota: stop its threads on the other CPUs now, not at their next tick.
        for c in (0..smp::online()).filter(|&c| c != cpu) {
            let hit = CURRENT[c].try_lock().is_some_and(|g| g.as_ref().is_some_and(|th| !cgroup::may_run(&th.proc)));
            if hit {
                smp::send_resched(c);
            }
        }
    }
    t.cycles.fetch_add(ran, Ordering::Relaxed);
    let s = &sched::CPUS[cpu];
    s.busy.fetch_add(ran, Ordering::Relaxed);
    if sched::fair() {
        let w = sched::weight(t.nice.load(Ordering::Relaxed), t.policy.load(Ordering::Relaxed));
        let vr = t.vr.fetch_add(sched::charge(ran, w), Ordering::Relaxed).wrapping_add(sched::charge(ran, w));
        if s.cur_w.load(Ordering::Relaxed) != 0 {
            s.cur_vr.store(vr, Ordering::Relaxed);
            s.cur_since.store(now, Ordering::Relaxed);
        }
    }
}

/// Give up the CPU.  Returns when the caller is scheduled again (never, for a dead thread).
pub fn schedule() {
    let cpu = gdt::cpu_id();
    RESCHED[cpu].store(false, Ordering::Relaxed);
    // Free threads that died earlier.  The caller, if it is dying itself, is
    // not on this list yet: its stack is still in use until the switch below.
    // Under `lfsleep` another CPU may run this before the dying thread's own CPU has switched away: its stack is free
    // only once the switch saved the context (`ctx_rsp` no longer CTX_UNSAVED); until then it stays on the list.
    let mut reaped = core::mem::take(&mut *DEAD.lock());
    if lf() {
        let mut keep = Vec::new();
        let mut i = 0;
        while i < reaped.len() {
            if reaped[i].ctx_rsp.load(Ordering::Acquire) == CTX_UNSAVED {
                keep.push(reaped.swap_remove(i));
            } else {
                i += 1;
            }
        }
        if !keep.is_empty() {
            DEAD.lock().extend(keep);
        }
    }
    drop(reaped);

    let prev = cur().lock().take();
    if let Some(t) = &prev {
        if lf() {
            SELF_OUT[cpu].store(Arc::as_ptr(t) as usize, Ordering::Relaxed);
            t.ctx_rsp.store(CTX_UNSAVED, Ordering::Release); // queued below: nobody may switch to it before the save
        }
        // Charge the process, the thread, the CPU and the thread's virtual runtime *before* it is queued again.
        account_slice(t, cpu);
        match *t.state.lock() {
            ThreadState::Runnable => {
                runq_push(t);
                if !t.affinity.test(cpu) {
                    kick_idle(&t.affinity.load(), None); // pushed off this CPU by a new affinity mask: an allowed CPU must notice
                }
                t.proc.nivcsw.fetch_add(1, Ordering::Relaxed);
            }
            ThreadState::Dead => DEAD.lock().push(t.clone()),
            ThreadState::Blocked => {
                t.proc.nvcsw.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let next = pop_runnable(cpu);
    SELF_OUT[cpu].store(0, Ordering::Relaxed);
    if let (Some(t), Some(n)) = (&prev, &next)
        && Arc::ptr_eq(t, n)
    {
        sched::cpu_enter(cpu, t.vr.load(Ordering::Relaxed), sched::weight(t.nice.load(Ordering::Relaxed), t.policy.load(Ordering::Relaxed)), t.on_since.load(Ordering::Relaxed));
        *cur().lock() = next;
        // Nothing else to run: let CPUs that wait for the kernel lock in (this thread may be waiting for them).
        if !lf() || crate::sync::bkl::held() {
            crate::sync::bkl::yield_now();
        }
        return;
    }

    if lf() && next.as_ref().is_some_and(|n| !n.lf_sleep.load(Ordering::Acquire)) {
        need_bkl(); // switching to a thread that expects the lock (it slept under it)
    }
    let save_slot: *mut u64 = match &prev {
        Some(t) => {
            unsafe { crate::arch::xsave::save(&*t.fpu.get()) };
            t.ctx_rsp.as_ptr()
        }
        None => BOOT_CTX.as_ptr(),
    };
    let next_rsp = match &next {
        Some(n) => switch_in(n),
        None => {
            // Nothing to run: go to this CPU's idle context (on the kernel page tables, so that no stale
            // address space stays loaded).
            tlb::load_root(paging::kernel_root());
            sched::cpu_idle(cpu);
            IDLE_RSP[cpu].load(Ordering::Relaxed)
        }
    };
    if let Some(n) = next {
        *cur().lock() = Some(n);
    }
    // `prev` stays alive through the thread table or the dead list; nothing
    // owned may remain on this stack across the switch if this thread is dying.
    drop(prev);
    unsafe { trap::context_switch(save_slot, next_rsp) };
    // Back on a CPU (diag=1): the big lock is held for this thread's last system call from here on, not for the idle loop.
    if (cfg!(feature = "bklprof") || crate::diag::on())
        && let Some(t) = try_current_thread()
    {
        crate::sync::bkl::note(t.last_sys.load(Ordering::Relaxed) as u64 | (t.tid as u64) << 16);
    }
}

/// A timer tick interrupted user code of the running thread (called without the big lock).
pub fn account_user_tick() {
    if let Some(t) = cur().try_lock().and_then(|g| g.as_ref().cloned()) {
        t.proc.user_ticks.fetch_add(1, Ordering::Relaxed);
        t.user_ticks.fetch_add(1, Ordering::Relaxed);
        // Charge the time up to this tick as well: utime (this tick) never gets ahead of the on-CPU time it is a part of.
        account_slice(&t, gdt::cpu_id());
        let s = &sched::CPUS[gdt::cpu_id()];
        if t.nice.load(Ordering::Relaxed) > 0 { &s.nice } else { &s.user }.fetch_add(1, Ordering::Relaxed);
    }
}

/// `tickfast=0` on the kernel command line (or `nofast`) switches `tick_quiet` off: every local timer tick that hits
/// user code then takes the big kernel lock and runs `preempt`, as before.
pub static TICK_QUIET_OFF: AtomicBool = AtomicBool::new(false);
/// Ticks served by `tick_quiet` (profiling/diagnostics only).
pub static TICK_QUIET_N: AtomicU64 = AtomicU64::new(0);

/// A local-APIC timer tick (vector 240) hit user code.  If `preempt` would be a no-op, serve it without the big kernel
/// lock: returns true when the tick has been counted, acknowledged and the frame is ready for `iretq`.  False = nothing
/// was done (no side effect except `signal::fast_return_ok` sanitising the saved flags, which `return_to_user` does
/// too), take the normal path.
///
/// `preempt` = `cpufreq::poll` + `ramfs::maybe_writeback` + `schedule`, followed by the signal check of `return_to_user`.
/// All of them are provably idle when, on this CPU, right now:
/// * `schedule` re-queues the running thread and pops the queue: with an empty `RUNQ` it picks the same thread again
///   (`Arc::ptr_eq` branch), whose only effects are `account_slice` (already done by `account_user_tick` a few
///   instructions ago), the advance of the scheduler clock `MIN_VR` by `pop_runnable` (repeated below via
///   `advance_min_vr`), `sched::cpu_enter` (repeated below), the `nivcsw` count (repeated below), clearing `RESCHED`
///   (required false here, or the waker's IPI was not yet taken: full path) and reaping `DEAD` (required empty).
///   The thread must be Runnable, allowed on this CPU, and no power-management freeze may be in progress (`PM_ONLY`
///   makes `schedule` throw every other thread off its CPU at the next tick).
/// * `cpufreq::poll` returns at once unless the governor was ever configured; `maybe_writeback` returns until its
///   500-tick interval has elapsed (it does disk I/O, so that tick takes the full path).
/// * the signal part is `signal::fast_return_ok`, the check the lock-free system calls use.
/// A thread woken after the `RUNQ` test sees `RESCHED` false and sends the reschedule IPI (vector 241), which is not
/// handled here: it always takes the big lock.  Locks taken: `cur` (try), `RUNQ` (try), `DEAD` (try), `Thread::state`
/// (try), `Thread::mask`; all are leaf spinlocks that interrupt handlers already took in `schedule` under the big lock,
/// none is held while waiting for it, and `try_lock` failure just means "busy, full path".
pub fn tick_quiet(tf: &mut TrapFrame) -> bool {
    if TICK_QUIET_OFF.load(Ordering::Relaxed) || !tf.from_user() || tf.vector != 240 {
        return false;
    }
    let cpu = gdt::cpu_id();
    if RESCHED[cpu].load(Ordering::Acquire) || PM_ONLY.load(Ordering::Acquire) != 0 || crate::pm::cpufreq::poll_pending() || crate::fs::ramfs::writeback_due() {
        return false;
    }
    let Some(t) = cur().try_lock().and_then(|g| g.as_ref().cloned()) else { return false };
    if !t.affinity.test(cpu) || !cgroup::may_run(&t.proc) || MB_FULL[cpu].load(Ordering::Acquire) || !rq_empty() || !DEAD.try_lock().is_some_and(|d| d.is_empty()) {
        return false;
    }
    if !t.state.try_lock().is_some_and(|s| *s == ThreadState::Runnable) || !signal::fast_return_ok(&t, tf) {
        return false;
    }
    crate::sync::debug::enter(0xffff, 240, t.tid);
    if sched::fair() {
        advance_min_vr(cpu, t.vr.load(Ordering::Relaxed)); // the pick of `schedule` would have seen the thread itself, alone in the queue
    }
    t.proc.nivcsw.fetch_add(1, Ordering::Relaxed);
    sched::cpu_enter(cpu, t.vr.load(Ordering::Relaxed), sched::weight(t.nice.load(Ordering::Relaxed), t.policy.load(Ordering::Relaxed)), t.on_since.load(Ordering::Relaxed));
    TICK_QUIET_N.fetch_add(1, Ordering::Relaxed);
    crate::arch::apic::dispatch(240);
    true
}

/// Timer preemption of user code.
pub fn preempt() {
    crate::pm::cpufreq::poll(gdt::cpu_id());
    crate::fs::ramfs::maybe_writeback();
    schedule();
}

/// The one-shot timer fired at `now` (ns since boot): wake every sleeper whose high-resolution deadline has passed and
/// return the earliest deadline still pending (`u64::MAX` = none).  Big kernel lock held.
pub fn hr_expire(now: u64) -> u64 {
    let mut next = u64::MAX;
    let due: Vec<Arc<Thread>> = THREADS
        .lock()
        .values()
        .filter(|t| {
            let at = t.wake_at.load(Ordering::Relaxed);
            if at & pic::FINE == 0 {
                return false;
            }
            let d = at & !pic::FINE;
            if d <= now {
                return true;
            }
            next = next.min(d);
            false
        })
        .cloned()
        .collect();
    for t in &due {
        wake(t);
    }
    next
}

/// Called on every timer tick (interrupt context, no locks held by the interrupted code).
pub fn on_tick() {
    let now = pic::ticks();
    let now_ns = pic::now_ns();
    let due: Vec<Arc<Thread>> = THREADS
        .lock()
        .values()
        .filter(|t| {
            let at = t.wake_at.load(Ordering::Relaxed);
            at != 0 && if at & pic::FINE != 0 { at & !pic::FINE <= now_ns } else { at <= now }
        })
        .cloned()
        .collect();
    for t in &due {
        wake(t);
    }
    psi::sample(now_ns, !rq_empty());
    if cgroup::tick() {
        for c in 0..smp::online() {
            if IDLE[c].load(Ordering::Acquire) {
                smp::send_resched(c); // threads of a group whose period just started may run again
            }
        }
    }
    if now % (5 * pic::HZ) == 0 {
        sched::update_load(run_counts().0 as u64);
    }
    tty::poll_input();
    crate::net::poll();
    fire_itimers();
    crate::fs::eventfd::on_tick(now);
    crate::drivers::audio::on_tick();
    crate::drivers::drm::on_tick();
    crate::splash::tick(now);
    crate::drivers::input::on_tick();
    if now % 50 == 0 && crate::bootlog::work_wanted() {
        kick_one_idle(); // the boot log is written by an idle CPU (bootlog.rs); a fully idle machine has no other wake-up
    }
    crate::drivers::devhost::on_tick();
    crate::drivers::devreg::on_tick();
    if now % 100 == 0 {
        crate::drivers::iommu::poll_faults();
        stall_check();
    }
    if now % pic::HZ == 0 && CPU_LIMITED.load(Ordering::Relaxed) {
        enforce_cpu_limits();
    }
}

/// Set once any process has a finite RLIMIT_CPU (so that the once-a-second scan costs nothing otherwise).
pub static CPU_LIMITED: AtomicBool = AtomicBool::new(false);

/// RLIMIT_CPU: SIGXCPU every second once the CPU time is over the soft limit, SIGKILL over the hard limit (like Linux).
fn enforce_cpu_limits() {
    let procs: Vec<Arc<Process>> = TABLE.lock().values().filter(|p| p.rlim_soft(RLIMIT_CPU) != RLIM_INF && p.pid != 1).cloned().collect();
    if procs.is_empty() {
        CPU_LIMITED.store(false, Ordering::Relaxed);
    }
    for p in procs {
        let u = p.rusage();
        let secs = (u.utime_us + u.stime_us) / 1_000_000;
        let hard = p.rlim[RLIMIT_CPU][1].load(Ordering::Relaxed);
        if hard != RLIM_INF && secs >= hard {
            signal::send(&p, signal::SIGKILL);
        } else if secs >= p.rlim_soft(RLIMIT_CPU) {
            signal::send(&p, 24); // SIGXCPU
        }
    }
}

/// `stalldump=SECS` on the kernel command line: print every CPU's and thread's state once the system has made no
/// progress (no context switch and no system call on any CPU) for that long.  Finds lost wake-ups and deadlocks.
pub static STALL_SECS: AtomicU32 = AtomicU32::new(0);
static STALL_LAST: AtomicU64 = AtomicU64::new(0);
static STALL_COUNT: AtomicU32 = AtomicU32::new(0);

/// `dumpat=SECS`: print the same dump once when uptime reaches SECS (for hangs that keep a polling thread busy, which the
/// progress test cannot see).
pub static DUMP_AT: AtomicU32 = AtomicU32::new(0);

fn stall_check() {
    let at = DUMP_AT.load(Ordering::Relaxed);
    if at != 0 && pic::ticks() / pic::HZ == at as u64 {
        dump_threads();
    }
    let limit = STALL_SECS.load(Ordering::Relaxed);
    if limit == 0 {
        return;
    }
    let online = smp::online();
    let progress: u64 = (0..online)
        .map(|c| switches(c).wrapping_add(crate::sync::debug::NSYS[c].load(Ordering::Relaxed)))
        .fold(0u64, |a, b| a.wrapping_add(b));
    if progress != STALL_LAST.swap(progress, Ordering::Relaxed) {
        STALL_COUNT.store(0, Ordering::Relaxed);
        return;
    }
    // Only the boot CPU's tick calls this: it is running kernel code itself, so "all CPUs idle" cannot be required.
    if STALL_COUNT.fetch_add(1, Ordering::Relaxed) + 1 == limit {
        dump_threads();
    }
}

/// Print every thread (state, blocking deadline, last system call) and every CPU.
pub fn dump_threads() {
    crate::sync::debug::dump_cpus("stall");
    let threads: Vec<Arc<Thread>> = THREADS.lock().values().cloned().collect();
    for c in 0..smp::online() {
        let cur = CURRENT[c].0.try_lock().map(|g| g.as_ref().map(|t| t.tid));
        let idle = IDLE[c].load(Ordering::Relaxed);
        if cur != Some(None) || !idle {
            crate::println!("cpu {c}: current {:?} idle {idle} kicked {}", cur, KICKED[c].load(Ordering::Relaxed));
        }
    }
    crate::println!("runq len {}", rq_len());
    crate::println!("{} threads:", threads.len());
    for t in threads.iter().take(80) {
        let st = match t.state.try_lock().map(|s| *s) {
            Some(ThreadState::Runnable) => "runnable",
            Some(ThreadState::Blocked) => "blocked",
            Some(ThreadState::Dead) => "dead",
            None => "?locked",
        };
        let comm = t.proc.comm.try_lock().map(|c| c.clone()).unwrap_or_default();
        crate::println!(
            "  tid {} pid {} {} state {} wake_at {} last syscall {} queued {} token {} pending {:#x}/{:#x} stopped {} must_exit {} blocked at {}",
            t.tid,
            t.proc.pid,
            comm,
            st,
            t.wake_at.load(Ordering::Relaxed),
            t.last_sys.load(Ordering::Relaxed),
            t.queued.load(Ordering::Relaxed),
            t.wake_token.load(Ordering::Relaxed),
            t.sig_pending.load(Ordering::Relaxed),
            t.proc.sig_pending.load(Ordering::Relaxed),
            t.proc.is_stopped(),
            t.must_exit(),
            unsafe { t.block_site.load(Ordering::Relaxed).as_ref() }.map_or(alloc::format!("-"), |l| alloc::format!("{}:{}", l.file(), l.line()))
        );
    }
}

/// Block until a signal is deliverable.
pub fn pause() {
    let me = current_thread();
    while !signal::pending() {
        me.block(None);
    }
}

/// Sleep until `deadline` (in ticks, or a `pic::FINE` time).  Returns `EINTR` if a signal arrived first.
pub fn sleep_until(deadline: u64) -> Result<(), Errno> {
    let me = current_thread();
    loop {
        if pic::deadline_passed(deadline) {
            return Ok(());
        }
        if signal::pending() {
            return Err(EINTR);
        }
        me.block(Some(deadline));
    }
}

fn new_thread(tid: u32, proc: Arc<Process>, parent: Option<&Thread>) -> Result<Arc<Thread>, Errno> {
    let kstack = KStack::new().ok_or(ENOMEM)?;
    Ok(Arc::new(Thread {
        tid,
        proc,
        state: Spinlock::new(ThreadState::Runnable),
        mask: Spinlock::new(parent.map_or_else(SigMask::new, |p| p.mask.lock().inherit())),
        sig_pending: AtomicU64::new(0),
        must_exit: AtomicBool::new(false),
        fs_base: AtomicU64::new(parent.map_or(0, |p| p.fs_base.load(Ordering::Relaxed))),
        gs_base: AtomicU64::new(parent.map_or(0, |p| p.gs_base.load(Ordering::Relaxed))),
        tls32: core::array::from_fn(|i| AtomicU64::new(parent.map_or(0, |p| p.tls32[i].load(Ordering::Relaxed)))),
        clear_child_tid: AtomicU64::new(0),
        futex_woken: AtomicBool::new(false),
        sleep_resume: AtomicU64::new(0),
        epoll_depth: AtomicU32::new(0),
        fault: Spinlock::new(FaultInfo::default()),
        pf_spurious: [const { AtomicU64::new(0) }; 5],
        fpu: UnsafeCell::new(crate::arch::xsave::XArea::new_init().ok_or(ENOMEM)?),
        kstack,
        ctx_rsp: AtomicU64::new(0),
        on_since: AtomicU64::new(0),
        wake_at: AtomicU64::new(0),
        affinity: parent.map_or(AtomicCpuMask::new(true), |p| {
            let m = AtomicCpuMask::new(false);
            m.store(&p.affinity.load());
            m
        }),
        wake_token: AtomicBool::new(false),
        lf_sleep: AtomicBool::new(false),
        queued: AtomicBool::new(false),
        last_sys: AtomicU32::new(0),
        block_site: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
        wake_base: AtomicU32::new(0),
        // nice and policy are inherited (SCHED_RESET_ON_FORK: a negative nice does not pass on, the flag is cleared).
        nice: AtomicI32::new(parent.map_or(0, |p| {
            let n = p.nice.load(Ordering::Relaxed);
            if p.reset_on_fork.load(Ordering::Relaxed) { n.max(0) } else { n }
        })),
        policy: AtomicU32::new(parent.map_or(sched::SCHED_OTHER, |p| p.policy.load(Ordering::Relaxed))),
        reset_on_fork: AtomicBool::new(false),
        // A new thread starts one tick behind the queue's front (Linux START_DEBIT): a fork bomb does not jump the queue.
        vr: AtomicU64::new(if parent.is_some() { sched::MIN_VR.load(Ordering::Relaxed) + sched::charge(sched::wake_gran() * 10, 1024) } else { 0 }),
        cycles: AtomicU64::new(0),
        user_ticks: AtomicU64::new(0),
        last_cpu: AtomicU32::new(0),
    }))
}

fn new_process(pid: u32, parent: Option<&Process>, mm: AddressSpace, files: FdTable, cwd: String) -> Arc<Process> {
    Arc::new(Process {
        pid,
        ppid: AtomicU32::new(parent.map_or(0, |p| p.pid)),
        pgid: AtomicU32::new(parent.map_or(pid, |p| p.pgid.load(Ordering::Relaxed))),
        sid: AtomicU32::new(parent.map_or(pid, |p| p.sid.load(Ordering::Relaxed))),
        state: Spinlock::new(ProcState::Alive),
        live_threads: AtomicU32::new(1),
        cred: Spinlock::new(parent.map_or_else(Cred::root, |p| p.cred.lock().clone())),
        stopped: AtomicBool::new(false),
        job_event: Spinlock::new(None),
        cr3: AtomicU64::new(mm.root()),
        mm: RwSpinlock::new(Some(mm)),
        files: RwSpinlock::new(files),
        cwd: Spinlock::new(cwd),
        exe: Spinlock::new(parent.map_or_else(String::new, |p| p.exe.lock().clone())),
        comm: Spinlock::new(parent.map_or_else(String::new, |p| p.comm.lock().clone())),
        cmdline: Spinlock::new(parent.map_or_else(Vec::new, |p| p.cmdline.lock().clone())),
        umask: AtomicU32::new(parent.map_or(0o022, |p| p.umask.load(Ordering::Relaxed))),
        sig: Spinlock::new(parent.map_or_else(SigActions::new, |p| p.sig.lock().clone())),
        sig_pending: AtomicU64::new(0),
        itimer_at: AtomicU64::new(0),
        itimer_interval: AtomicU64::new(0),
        personality: AtomicU8::new(parent.map_or(PERS_LINUX, |p| p.personality.load(Ordering::Relaxed))),
        wow_exc: AtomicU64::new(parent.map_or(0, |p| p.wow_exc.load(Ordering::Relaxed))),
        wow_sig: AtomicU64::new(parent.map_or(0, |p| p.wow_sig.load(Ordering::Relaxed))),
        child_wq: WaitQueue::new(),
        user_ticks: AtomicU64::new(0),
        oncpu_cycles: AtomicU64::new(0),
        minflt: AtomicU64::new(0),
        majflt: AtomicU64::new(0),
        maxrss_pages: AtomicU64::new(0),
        nvcsw: AtomicU64::new(0),
        nivcsw: AtomicU64::new(0),
        children: Spinlock::new(Rusage::default()),
        started: pic::ticks(),
        memlock: core::array::from_fn(|i| AtomicU64::new(parent.map_or(8 << 20, |p| p.memlock[i].load(Ordering::Relaxed)))),
        seccomp: Spinlock::new(parent.map_or_else(Default::default, |p| p.seccomp.lock().clone())),
        has_seccomp: AtomicBool::new(parent.map_or(false, |p| p.has_seccomp.load(Ordering::Relaxed))),
        no_new_privs: AtomicBool::new(parent.map_or(false, |p| p.no_new_privs.load(Ordering::Relaxed))),
        dumpable: AtomicU8::new(parent.map_or(1, |p| p.dumpable.load(Ordering::Relaxed))),
        rlim: core::array::from_fn(|r| core::array::from_fn(|i| AtomicU64::new(parent.map_or(default_rlim(r)[i], |p| p.rlim[r][i].load(Ordering::Relaxed))))),
        root: Spinlock::new(parent.map_or_else(|| String::from("/"), |p| p.root.lock().clone())),
        seccomp_exec: Spinlock::new(parent.map_or_else(Vec::new, |p| p.seccomp_exec.lock().clone())),
        oom_adj: core::sync::atomic::AtomicI32::new(parent.map_or(0, |p| p.oom_adj.load(Ordering::Relaxed))),
        cgroup: Spinlock::new(parent.and_then(|p| p.cgroup.lock().clone())),
    })
}

/// Thread-related arguments of `clone(2)`.
#[derive(Default)]
pub struct CloneArgs {
    /// New stack pointer (0 = keep the caller's).
    pub stack: u64,
    /// TLS base for the new thread, if CLONE_SETTLS.
    pub tls: Option<u64>,
    /// Where to store the new id in the parent (CLONE_PARENT_SETTID), or 0.
    pub parent_tid: u64,
    /// Where to store the new id in the child (CLONE_CHILD_SETTID), or 0.
    pub child_set_tid: u64,
    /// CLONE_CHILD_CLEARTID address, or 0.
    pub child_clear_tid: u64,
}

fn start_frame(tf: &TrapFrame, args: &CloneArgs) -> TrapFrame {
    let mut frame = *tf;
    frame.rax = 0; // the new thread/process sees 0 as the return value
    if args.stack != 0 {
        frame.rsp = args.stack;
    }
    frame
}

fn write_user_u32(p: &Process, addr: u64, value: u32) -> Result<(), Errno> {
    p.mm.lock().as_mut().ok_or(EFAULT)?.copy_out(addr, &value.to_le_bytes())
}

/// `fork(2)` (and fork-style `clone`): returns the child's pid in the parent.
pub fn fork(tf: &TrapFrame, args: &CloneArgs) -> Result<u32, Errno> {
    let me = current_thread();
    let p = &me.proc;
    if !p.nproc_ok() {
        return Err(EAGAIN); // RLIMIT_NPROC
    }
    let child_mm = p.mm.lock().as_mut().ok_or(ESRCH)?.fork()?;
    let files = p.files.lock().clone();
    let cwd = p.cwd.lock().clone();
    let pid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let child = new_process(pid, Some(p), child_mm, files, cwd);
    let thread = new_thread(pid, child.clone(), Some(&me))?;
    // The child starts with a copy of our live FPU state and registers.
    unsafe { crate::arch::xsave::save(&*thread.fpu.get()) };
    if let Some(tls) = args.tls {
        thread.fs_base.store(tls, Ordering::Relaxed);
    }
    thread.clear_child_tid.store(args.child_clear_tid, Ordering::Relaxed);
    if args.child_set_tid != 0 {
        write_user_u32(&child, args.child_set_tid, pid)?;
    }
    if args.parent_tid != 0 {
        write_user_u32(p, args.parent_tid, pid)?;
    }
    thread.prepare_first_run(&start_frame(tf, args));
    TABLE.lock().insert(pid, child);
    THREADS.lock().insert(pid, thread.clone());
    enqueue(thread);
    Ok(pid)
}

/// `clone(CLONE_THREAD | CLONE_VM | ...)`: a new thread in the calling process.
pub fn spawn_thread(tf: &TrapFrame, args: &CloneArgs) -> Result<u32, Errno> {
    let me = current_thread();
    let p = &me.proc;
    if p.state() != ProcState::Alive {
        return Err(EAGAIN); // the process is already exiting
    }
    if !p.nproc_ok() {
        return Err(EAGAIN); // RLIMIT_NPROC
    }
    let tid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let thread = new_thread(tid, p.clone(), Some(&me))?;
    unsafe { crate::arch::xsave::save(&*thread.fpu.get()) };
    if let Some(tls) = args.tls {
        thread.fs_base.store(tls, Ordering::Relaxed);
    }
    thread.clear_child_tid.store(args.child_clear_tid, Ordering::Relaxed);
    if args.parent_tid != 0 {
        write_user_u32(p, args.parent_tid, tid)?;
    }
    if args.child_set_tid != 0 {
        write_user_u32(p, args.child_set_tid, tid)?;
    }
    thread.prepare_first_run(&start_frame(tf, args));
    p.live_threads.fetch_add(1, Ordering::Relaxed);
    THREADS.lock().insert(tid, thread.clone());
    enqueue(thread);
    Ok(tid)
}

/// Tell every other thread of the calling process to terminate.
fn kill_siblings(me: &Arc<Thread>) {
    for t in threads_of(&me.proc).iter().filter(|t| !Arc::ptr_eq(t, me)) {
        t.must_exit.store(true, Ordering::Relaxed);
        wake(t);
        kick_running(t);
    }
}

/// `execve` from a multi-threaded process: destroy the other threads and wait
/// until they are gone.
pub fn become_single_threaded() {
    let me = current_thread();
    kill_siblings(&me);
    while me.proc.thread_count() > 1 {
        schedule(); // we stay runnable; the siblings exit when they next run
    }
}

/// Release a process's resources and turn it into a zombie.  Runs on the
/// kernel stack of its last thread.
fn finalize_process(p: &Arc<Process>, status: ExitStatus) {
    // Leave and destroy the address space, close all files.
    tlb::load_root(paging::kernel_root());
    p.cr3.store(paging::kernel_root(), Ordering::Relaxed);
    let mm = p.mm.lock().take();
    p.fold_mm_usage(mm.as_ref());
    drop(mm);
    let files = p.files.lock().take_all();
    drop(files);
    crate::fbcon::process_exited(p.pid);
    crate::syscall::sysv_process_exit(p.pid); // SEM_UNDO adjustments
    crate::fs::pty::session_leader_exited(p.pid); // hang up the controlling pty of a session leader

    // Orphans are adopted by init.
    let (parent, init, orphan_zombie) = {
        let table = TABLE.lock();
        let mut orphan_zombie = false;
        for child in table.values().filter(|c| c.ppid.load(Ordering::Relaxed) == p.pid) {
            child.ppid.store(1, Ordering::Relaxed);
            orphan_zombie |= matches!(child.state(), ProcState::Zombie(_));
        }
        (table.get(&p.ppid.load(Ordering::Relaxed)).cloned(), table.get(&1).cloned(), orphan_zombie)
    };
    *p.state.lock() = ProcState::Zombie(status);
    if p.pid == 1 {
        *INIT_STATUS.lock() = Some(status);
        return;
    }
    if let Some(parent) = &parent {
        signal::send(parent, signal::SIGCHLD);
        parent.child_wq.wake_all();
    }
    if orphan_zombie && let Some(init) = &init {
        init.child_wq.wake_all();
    }
}

/// init is exiting: kill every other process the way a normal shutdown does and let them finish, so that the threads
/// blocked in the kernel (their kernel stacks hold references to their own thread objects) are released properly instead of
/// showing up as a leak in the shutdown check.  Bounded: a thread that cannot be woken is torn down by `run_init` afterwards.
fn reap_survivors(me: &Arc<Thread>) {
    let deadline = pic::ticks() + 2 * pic::HZ;
    loop {
        let others: Vec<Arc<Thread>> = THREADS.lock().values().filter(|t| t.proc.pid != me.proc.pid).cloned().collect();
        if others.is_empty() || pic::ticks() >= deadline {
            return;
        }
        for t in &others {
            t.must_exit.store(true, Ordering::Relaxed);
            wake(t);
            kick_running(t);
        }
        drop(others);
        schedule(); // stay runnable; the others exit when they next run
    }
}

/// End the calling thread.  With `group = Some(status)` the whole process is
/// taken down with it.  Never returns.
fn thread_exit(group: Option<ExitStatus>, own: ExitStatus) -> ! {
    {
        let me = current_thread();
        let p = me.proc.clone();
        if let Some(status) = group {
            let mut state = p.state.lock();
            if *state == ProcState::Alive {
                *state = ProcState::Exiting(status);
            }
            drop(state);
            kill_siblings(&me);
        }
        // pthread_join waits on this word.
        let ctid = me.clear_child_tid.load(Ordering::Relaxed);
        if ctid != 0 && p.thread_count() > 1 && write_user_u32(&p, ctid, 0).is_ok() {
            futex::wake(&p, ctid, 1, false);
            futex::wake(&p, ctid, 1, true);
        }
        if p.pid == 1 && p.live_threads.load(Ordering::Relaxed) == 1 {
            reap_survivors(&me);
        }
        THREADS.lock().remove(&me.tid);
        *me.state.lock() = ThreadState::Dead;
        if p.live_threads.fetch_sub(1, Ordering::Relaxed) == 1 {
            let status = match p.state() {
                ProcState::Exiting(status) => status,
                _ => own,
            };
            finalize_process(&p, status);
        }
    }
    if INIT_STATUS.lock().is_some() {
        // init is gone: hand control back to the boot context for shutdown.
        // This thread's stack stays in use until the switch, so it is parked
        // on the dead list rather than freed here.
        tlb::halt_others(); // the other CPUs stop for good: nothing may run while the kernel shuts down
        let me = cur().lock().take();
        DEAD.lock().extend(me);
        let mut discard = 0u64;
        unsafe { trap::context_switch(&mut discard, BOOT_CTX.load(Ordering::Relaxed)) };
    }
    schedule();
    unreachable!("a dead thread was scheduled");
}

/// Terminate the whole calling process (`exit_group`, fatal signals).  Never returns.
///
/// The caller must not hold locks or own heap allocations: this kernel stack
/// is abandoned.
pub fn exit_current(status: ExitStatus) -> ! {
    thread_exit(Some(status), status)
}

/// Terminate only the calling thread (`exit`).  If it is the last one, the
/// process exits with `status`.  Never returns; same caveats as [`exit_current`].
pub fn exit_thread(status: ExitStatus) -> ! {
    thread_exit(None, status)
}

/// `wait4(2)`.  `Ok(None)` means WNOHANG found nothing.  `stopped` /
/// `continued` select whether job-control events are reported too.
pub fn wait(pid: i64, nohang: bool, stopped: bool, continued: bool) -> Result<Option<(u32, WaitEvent)>, Errno> {
    wait_usage(pid, nohang, stopped, continued).map(|r| r.map(|(pid, ev, _)| (pid, ev)))
}

/// Like [`wait`], also returning the child's resource usage (`wait4`'s `rusage`).
pub fn wait_usage(pid: i64, nohang: bool, stopped: bool, continued: bool) -> Result<Option<(u32, WaitEvent, Rusage)>, Errno> {
    let me = current();
    loop {
        let mut have_children = false;
        let mut found = None;
        {
            let table = TABLE.lock();
            for (&cpid, child) in table.iter() {
                if child.ppid.load(Ordering::Relaxed) != me.pid {
                    continue;
                }
                let pgid = child.pgid.load(Ordering::Relaxed);
                let matches = match pid {
                    -1 => true,
                    0 => pgid == me.pgid.load(Ordering::Relaxed),
                    p if p > 0 => cpid as i64 == p,
                    p => pgid as i64 == -p,
                };
                if !matches {
                    continue;
                }
                have_children = true;
                if let ProcState::Zombie(status) = child.state() {
                    found = Some((cpid, WaitEvent::Exited(status), child.rusage_total()));
                    break;
                }
                let mut event = child.job_event.lock();
                match *event {
                    Some(JobEvent::Stopped(sig)) if stopped => {
                        *event = None;
                        found = Some((cpid, WaitEvent::Stopped(sig), child.rusage()));
                    }
                    Some(JobEvent::Continued) if continued => {
                        *event = None;
                        found = Some((cpid, WaitEvent::Continued, child.rusage()));
                    }
                    _ => {}
                }
                if found.is_some() {
                    break;
                }
            }
        }
        if let Some((cpid, event, usage)) = found {
            if matches!(event, WaitEvent::Exited(_)) {
                let child = TABLE.lock().remove(&cpid);
                // A reaped child's usage (with its own waited-for children) counts as ours (RUSAGE_CHILDREN).
                me.children.lock().add_child(&usage);
                drop(child);
            }
            return Ok(Some((cpid, event, usage)));
        }
        if !have_children {
            return Err(ECHILD);
        }
        if nohang {
            return Ok(None);
        }
        if signal::pending() {
            return Err(EINTR);
        }
        me.child_wq.sleep();
    }
}

/// `kill(2)` target selection.
pub fn kill(target: i64, sig: i32) -> Result<(), Errno> {
    let me = current();
    let targets: Vec<Arc<Process>> = {
        let table = TABLE.lock();
        let my_pgid = me.pgid.load(Ordering::Relaxed);
        table
            .values()
            .filter(|p| !matches!(p.state(), ProcState::Zombie(_)))
            .filter(|p| match target {
                t if t > 0 => p.pid as i64 == t,
                0 => p.pgid.load(Ordering::Relaxed) == my_pgid,
                -1 => p.pid != 1 && p.pid != me.pid,
                t => p.pgid.load(Ordering::Relaxed) as i64 == -t,
            })
            .cloned()
            .collect()
    };
    if targets.is_empty() {
        return Err(ESRCH);
    }
    // A process may signal another if it is root or their user ids match.
    let cred = me.cred.lock().clone();
    let allowed: Vec<&Arc<Process>> = targets
        .iter()
        .filter(|p| {
            let theirs = p.cred.lock();
            cred.euid == 0 || [cred.ruid, cred.euid].iter().any(|u| *u == theirs.ruid || *u == theirs.suid)
        })
        .collect();
    if allowed.is_empty() {
        return Err(EPERM);
    }
    if sig != 0 {
        for p in allowed {
            signal::send(p, sig);
        }
    }
    Ok(())
}

/// Send `sig` to every process in group `pgid` (terminal-generated signals).
pub fn signal_group(pgid: u32, sig: i32) {
    let targets: Vec<Arc<Process>> =
        TABLE.lock().values().filter(|p| p.pgid.load(Ordering::Relaxed) == pgid).cloned().collect();
    for p in &targets {
        signal::send(p, sig);
    }
}

pub fn pgid_of(pid: u32) -> Option<u32> {
    find(pid).map(|p| p.pgid.load(Ordering::Relaxed))
}

pub fn set_pgid(pid: u32, pgid: u32) -> Result<(), Errno> {
    let me = current();
    let target = find(pid).ok_or(ESRCH)?;
    if target.pid != me.pid && target.ppid.load(Ordering::Relaxed) != me.pid {
        return Err(ESRCH);
    }
    target.pgid.store(pgid, Ordering::Relaxed);
    Ok(())
}

/// Number of processes (for `sysinfo`).
pub fn count() -> usize {
    TABLE.lock().len()
}

/// Create PID 1 from `path` and run until it exits.  Returns its exit status.
pub fn run_init(path: &str) -> Result<ExitStatus, Errno> {
    let env = [b"HOME=/".to_vec(), b"PATH=/bin".to_vec(), b"TERM=vt100".to_vec()];
    let image = exec::load(path, "/", &[path.as_bytes().to_vec()], &env)?;
    if image.personality != PERS_LINUX {
        return Err(crate::errno::ENOEXEC); // init must be a Linux program
    }
    let console = crate::fs::File::console()?;
    let mut files = FdTable::new();
    for _ in 0..3 {
        files.install(console.clone(), false, 0)?;
    }
    drop(console);
    let pid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let init = new_process(pid, None, image.mm, files, String::from("/"));
    *init.exe.lock() = image.exe;
    *init.comm.lock() = image.comm;
    *init.cmdline.lock() = image.cmdline;
    let thread = new_thread(pid, init.clone(), None)?;
    thread.prepare_first_run(&image.frame);
    tty::set_session(pid, pid);
    TABLE.lock().insert(pid, init);
    THREADS.lock().insert(pid, thread.clone());
    runq_push(&thread);
    drop(thread); // the run queue holds it; a local would outlive the leak check

    // From here on kernel code runs under the big kernel lock, which this (boot) context holds until it
    // switches into the first thread; the application processors start scheduling.
    crate::sync::bkl::lock();
    crate::mm::phys::enable_cpu_caches();
    SCHED_READY.store(true, Ordering::Release);
    for c in 1..smp::online() {
        smp::send_resched(c);
    }

    // Switch into the first thread; we come back here (on whichever CPU ran init's last thread, with the other
    // CPUs stopped) when init exits.
    schedule();

    tlb::load_root(paging::kernel_root());
    gdt::set_kernel_stack(gdt::kernel_stack_top());
    // The stopped CPUs still reference the threads they were running.
    for slot in CURRENT.iter() {
        let t = slot.lock().take();
        drop(t);
    }
    let status = INIT_STATUS.lock().take().expect("scheduler returned without init exiting");
    // Tear down whatever is left so the leak check sees a quiescent system.
    rq_clear();
    cgroup::reset();
    futex::reset();
    crate::fs::socket::reset();
    crate::fs::POLL_WQ.reset();
    let threads = core::mem::take(&mut *THREADS.lock());
    let survivors = core::mem::take(&mut *TABLE.lock());
    for p in survivors.values() {
        let mm = p.mm.lock().take();
        drop(mm);
        let files = p.files.lock().take_all();
        drop(files);
        p.child_wq.reset(); // a thread blocked in wait() is referenced from its own process
    }
    drop(threads);
    drop(survivors);
    *DEAD.lock() = Vec::new();
    tty::reset();
    crate::mm::kstack::reset();
    Ok(status)
}

/// Send SIGALRM to every process whose real-time interval timer has run out.
fn fire_itimers() {
    let now = pic::now_ns();
    let due: Vec<Arc<Process>> = TABLE
        .lock()
        .values()
        .filter(|p| {
            let at = p.itimer_at.load(Ordering::Relaxed);
            at != 0 && at <= now
        })
        .cloned()
        .collect();
    for p in due {
        let interval = p.itimer_interval.load(Ordering::Relaxed);
        if interval == 0 {
            p.itimer_at.store(0, Ordering::Relaxed);
        } else {
            let at = p.itimer_at.load(Ordering::Relaxed);
            // Skip periods that were missed entirely instead of firing a burst.
            let missed = (now - at) / interval + 1;
            p.itimer_at.store(at + missed * interval, Ordering::Relaxed);
        }
        signal::send(&p, signal::SIGALRM);
    }
}

/// What the kernel does once init has exited (set by `reboot(2)`).
#[derive(Clone, Copy, PartialEq)]
pub enum RebootAction {
    None,
    PowerOff,
    Halt,
    Restart,
}

static REBOOT_ACTION: Spinlock<RebootAction> = Spinlock::new(RebootAction::None);

pub fn set_reboot_action(a: RebootAction) {
    *REBOOT_ACTION.lock() = a;
}

pub fn reboot_action() -> RebootAction {
    *REBOOT_ACTION.lock()
}


// ---- system sleep (src/pm): park every thread but the one that carries out the sleep ----

/// tid of the only thread the scheduler may run while a sleep is being prepared (0 = no sleep in progress).
static PM_ONLY: AtomicU32 = AtomicU32::new(0);

fn pm_may_run(t: &Arc<Thread>) -> bool {
    let only = PM_ONLY.load(Ordering::Relaxed);
    (only == 0 || only == t.tid) && cgroup::may_run(&t.proc)
}

/// Stop scheduling every thread except the caller and pin the caller to CPU 0.  Returns the caller's old
/// affinity.  Other CPUs finish what they run (their next tick or reschedule IPI sends them to `schedule`, which
/// finds nothing allowed) and idle.
pub fn pm_freeze_begin() -> CpuMask {
    let me = current_thread();
    let old = me.affinity.load();
    me.affinity.store(&CpuMask::first(1));
    PM_ONLY.store(me.tid, Ordering::Release);
    for c in 1..smp::online() {
        smp::send_resched(c);
    }
    old
}

/// Is every CPU but this one idle with nothing running on it?
pub fn pm_others_idle() -> bool {
    let me = gdt::cpu_id();
    if me != 0 {
        return false; // the sleep must be carried out on the boot CPU: the firmware wakes that one
    }
    (0..smp::online()).filter(|&c| c != me).all(|c| IDLE[c].load(Ordering::Acquire) && CURRENT[c].lock().is_none())
}

/// Let the other threads run again and restore the caller's affinity.
pub fn pm_freeze_end(old: CpuMask) {
    current_thread().affinity.store(&old);
    PM_ONLY.store(0, Ordering::Release);
    for c in 1..smp::online() {
        smp::send_resched(c);
    }
}

/// Reset the on-CPU accounting stamp of the caller (the TSC may have restarted across a sleep).
pub fn pm_reset_stamp() {
    current_thread().on_since.store(cpu::rdtsc(), Ordering::Relaxed);
}

/// Number of threads that exist (for the sleep log).
pub fn pm_thread_count() -> usize {
    THREADS.lock().len()
}

/// A processor is about to be started again after a system sleep: forget what its previous life left in the
/// scheduler's per-CPU state.
pub fn pm_cpu_restarting(cpu: usize) {
    IDLE_RSP[cpu].store(0, Ordering::Relaxed);
    IDLE[cpu].store(false, Ordering::Relaxed);
    KICKED[cpu].store(false, Ordering::Relaxed);
    RESCHED[cpu].store(false, Ordering::Relaxed);
    sched::cpu_idle(cpu);
    *CURRENT[cpu].lock() = None;
}

// ---- control groups: the process side (task/cgroup.rs) ----

/// Move process `pid` (all its threads) into the group `cg`.
pub fn cgroup_attach(pid: u32, cg: Arc<cgroup::Cg>) -> Result<(), Errno> {
    let p = TABLE.lock().get(&pid).cloned().ok_or(ESRCH)?;
    *p.cgroup.lock() = if cg.is_root() { None } else { Some(cg) };
    Ok(())
}

/// The pids of the live processes in the group `cg`.
pub fn cgroup_pids(cg: &Arc<cgroup::Cg>) -> Vec<u32> {
    TABLE
        .lock()
        .values()
        .filter(|p| !matches!(*p.state.lock(), ProcState::Zombie(_)))
        .filter(|p| match &*p.cgroup.lock() {
            Some(c) => Arc::ptr_eq(c, cg),
            None => cg.is_root(),
        })
        .map(|p| p.pid)
        .collect()
}
