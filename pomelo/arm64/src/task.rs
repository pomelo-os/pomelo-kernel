// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Threads (`Task`) and thread groups (`Process`): creation (fork/clone/vfork/threads), exit, wait.

use crate::errno::*;
use crate::fs::{self, FdTable, Inode};
use crate::mm::{paging, phys, uvm::Mm};
use crate::sched::{self, WaitQueue};
use crate::signal::{SigHand, SigInfo};
use crate::sync::Spinlock;
use crate::trap::TrapFrame;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};

pub const ST_RUN: u8 = 0;
pub const ST_BLOCKED: u8 = 1;
pub const ST_DEAD: u8 = 2;

pub const KSTACK_FRAMES: usize = crate::mm::kstack::STACK_PAGES;
const FRAME_SIZE: u64 = core::mem::size_of::<TrapFrame>() as u64;

pub const CLONE_VM: u64 = 0x100;
pub const CLONE_FS: u64 = 0x200;
pub const CLONE_FILES: u64 = 0x400;
pub const CLONE_SIGHAND: u64 = 0x800;
pub const CLONE_VFORK: u64 = 0x4000;
pub const CLONE_PARENT: u64 = 0x8000;
pub const CLONE_THREAD: u64 = 0x10000;
pub const CLONE_SETTLS: u64 = 0x80000;
pub const CLONE_PARENT_SETTID: u64 = 0x100000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x200000;
pub const CLONE_CHILD_SETTID: u64 = 0x1000000;

/// x19..x29, x30, sp: what `cpu_switch` saves.
#[repr(C)]
pub struct Context {
    pub r: [u64; 13],
}

/// v0..v31, FPSR, FPCR (layout used by `fp_save` / `fp_load`).
#[repr(C, align(16))]
pub struct FpState {
    pub v: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}

unsafe extern "C" {
    fn fp_save(s: *mut FpState);
    fn fp_load(s: *const FpState);
    fn ret_from_fork();
    fn kthread_entry();
}

pub struct Task {
    pub tid: u32,
    pub proc: Arc<Process>,
    pub state: AtomicU8,
    pub oncpu: core::sync::atomic::AtomicBool,
    pub ctx: UnsafeCell<Context>,
    /// Virtual address of the top of the kernel stack (mm/kstack.rs: 64 KiB aligned, guard below; 0: the CPU's own boot stack).
    pub kstack: AtomicU64,
    pub user: bool,
    pub tpidr: AtomicU64,
    pub fp: UnsafeCell<Box<FpState>>,
    pub ttbr0: AtomicU64,
    // Signals.
    pub sig_blocked: AtomicU64,
    pub sig_pending: AtomicU64,
    pub sig_info: Spinlock<Vec<(u32, SigInfo)>>,
    /// (sp, size, flags) of sigaltstack.
    pub altstack: Spinlock<(u64, u64, u32)>,
    pub clear_child_tid: AtomicU64,
    pub robust_list: AtomicU64,
    pub affinity: AtomicU64,
    /// Syscall interrupted by a signal may be restarted: x0 as it was on entry, and the call's result.
    pub syscall_x0: AtomicU64,
    pub in_syscall: AtomicBool,
    /// Number of the system call being executed (stall diagnostics, `sched::stall_check`).
    pub cur_nr: AtomicU64,
    /// User pc at the last return to user mode (a timer tick interrupts a busy loop there): /proc/PID/threads.
    pub last_pc: AtomicU64,
    pub last_fp: AtomicU64,
    pub last_lr: AtomicU64,
    pub utime_ns: AtomicU64,
    pub stime_ns: AtomicU64,
    /// rt_sigsuspend: the mask to restore once the signal that ended the wait has been delivered.
    pub saved_mask: AtomicU64,
    pub has_saved_mask: AtomicBool,
}

unsafe impl Sync for Task {}
unsafe impl Send for Task {}

impl Task {
    fn alloc(tid: u32, proc: Arc<Process>, user: bool, kstack: u64) -> Task {
        let ttbr0 = proc.mm.lock().ttbr0();
        Task {
            tid,
            proc,
            state: AtomicU8::new(ST_RUN),
            oncpu: core::sync::atomic::AtomicBool::new(false),
            ctx: UnsafeCell::new(Context { r: [0; 13] }),
            kstack: AtomicU64::new(kstack),
            user,
            tpidr: AtomicU64::new(0),
            fp: UnsafeCell::new(Box::new(FpState { v: [0; 32], fpsr: 0, fpcr: 0 })),
            ttbr0: AtomicU64::new(ttbr0),
            sig_blocked: AtomicU64::new(0),
            sig_pending: AtomicU64::new(0),
            sig_info: Spinlock::new(Vec::new()),
            altstack: Spinlock::new((0, 0, 2)),
            clear_child_tid: AtomicU64::new(0),
            robust_list: AtomicU64::new(0),
            affinity: AtomicU64::new(u64::MAX),
            syscall_x0: AtomicU64::new(0),
            in_syscall: AtomicBool::new(false),
            last_pc: AtomicU64::new(0),
            last_fp: AtomicU64::new(0),
            last_lr: AtomicU64::new(0),
            cur_nr: AtomicU64::new(0),
            utime_ns: AtomicU64::new(0),
            stime_ns: AtomicU64::new(0),
            saved_mask: AtomicU64::new(0),
            has_saved_mask: AtomicBool::new(false),
        }
    }

    /// The idle task of a CPU: it runs on the stack the CPU already has.
    pub fn new_idle(cpu: usize, kproc: &Arc<Process>) -> Arc<Task> {
        let t = Task::alloc(0, kproc.clone(), false, 0);
        let _ = cpu;
        Arc::new(t)
    }

    /// Kernel stack top (virtual).
    pub fn kstack_top(&self) -> u64 {
        self.kstack.load(Ordering::Relaxed)
    }

    /// The trap frame at the top of the kernel stack (valid while the task is in the kernel after an EL0 exception).
    pub fn frame(&self) -> &mut TrapFrame {
        unsafe { &mut *((self.kstack_top() - FRAME_SIZE) as *mut TrapFrame) }
    }

    pub fn save_user_state(&self) {
        unsafe { fp_save(&mut **self.fp.get()) };
        self.tpidr.store(crate::sysreg_read!("tpidr_el0"), Ordering::Relaxed);
    }

    pub fn load_user_state(&self) {
        unsafe { fp_load(&**self.fp.get()) };
        crate::sysreg_write!("tpidr_el0", self.tpidr.load(Ordering::Relaxed));
        if sched::set_ttbr0(self.ttbr0.load(Ordering::Relaxed)) {
            crate::hardening::pac_switch(&self.proc); // another address space: its pointer authentication keys
        }
    }

    pub fn load_user_state_fp(&self) {
        unsafe { fp_load(&**self.fp.get()) };
    }

    pub fn free_kstack(&self) {
        let ks = self.kstack.swap(0, Ordering::AcqRel);
        if ks != 0 {
            crate::mm::kstack::free(ks, KSTACK_FRAMES);
        }
    }

    /// Write the live FP/SIMD registers of the running task to its save area (signal frames, fork).
    pub fn sync_fp(&self) {
        unsafe { fp_save(&mut **self.fp.get()) };
    }

    pub fn fp_state(&self) -> &mut FpState {
        unsafe { &mut **self.fp.get() }
    }

    pub fn signal_pending(&self) -> bool {
        let blocked = self.sig_blocked.load(Ordering::Relaxed);
        self.proc.exiting.load(Ordering::Acquire)
            || (self.sig_pending.load(Ordering::Acquire) | self.proc.sig_pending.load(Ordering::Acquire)) & !blocked != 0
    }

    pub fn name(&self) -> String {
        self.proc.comm.lock().clone()
    }
}

pub struct FsState {
    /// Shared strings: reading them (every path lookup does) is a reference count, not a heap copy.
    pub cwd: Arc<str>,
    pub root: Arc<str>,
    pub umask: u32,
}

/// Cache-line aligned: the hot per-process locks and counters (`mm`, `files`, `fs`, ...) must not straddle a line or a page boundary.  When
/// `WaitQueue` grew by one word the fields moved, and `mmap`+`munmap` (a TLB invalidation per call: every extra page touched afterwards is a
/// soft-TLB refill in QEMU) got 8-16% slower with threads on one CPU; aligning the struct made it go away (docs/lock-scaling/SCALING.md).
#[repr(align(128))]
pub struct Process {
    pub pid: u32,
    pub ppid: AtomicU32,
    pub pgid: AtomicU32,
    pub sid: AtomicU32,
    /// Controlling terminal: 0 none, 1 the console, 2 + N /dev/pts/N.
    pub ctty: AtomicU32,
    pub mm: Spinlock<Arc<Mm>>,
    pub files: Spinlock<Arc<FdTable>>,
    pub fs: Spinlock<Arc<Spinlock<FsState>>>,
    pub sighand: Spinlock<Arc<SigHand>>,
    pub sig_pending: AtomicU64,
    pub sig_info: Spinlock<Vec<(u32, SigInfo)>>,
    pub threads: Spinlock<Vec<Arc<Task>>>,
    pub children: Spinlock<Vec<Arc<Process>>>,
    /// Woken when a child changes state (wait4) or a vfork child execs.
    pub child_wq: WaitQueue,
    pub exiting: AtomicBool,
    /// Job control: the signal that stopped the process (0 = running), and whether the parent has been told yet (wait4 WUNTRACED / WCONTINUED).
    pub stop_sig: AtomicU32,
    pub stop_unreported: AtomicBool,
    pub cont_unreported: AtomicBool,
    /// Wait status the group exits with (set by exit_group / fatal signal).
    pub exit_status: AtomicI32,
    pub zombie: AtomicBool,
    pub exit_signal: u32,
    pub comm: Spinlock<String>,
    pub cmdline: Spinlock<Vec<u8>>,
    /// Absolute path of the executable (`/proc/<pid>/exe`).
    pub exe: Spinlock<String>,
    pub rlimits: Spinlock<[(u64, u64); 16]>,
    pub vfork_done: AtomicBool,
    /// ITIMER_REAL: (next expiry as a counter value, interval in counter ticks), and the generation of the armed timer.
    pub itimer: Spinlock<(u64, u64)>,
    pub itimer_gen: AtomicU64,
    pub start_ns: u64,
    pub uid: AtomicU32,
    pub gid: AtomicU32,
    pub euid: AtomicU32,
    pub egid: AtomicU32,
    pub suid: AtomicU32,
    pub sgid: AtomicU32,
    pub groups: Spinlock<Vec<u32>>,
    pub no_new_privs: AtomicBool,
    /// Capability sets and cached rlimits (cred.rs).
    pub cred: crate::cred::Cred,
    /// seccomp-bpf filters (cBPF programs, all must be passed; the most recently installed runs first) and the one
    /// armed for the next execve (`PR_POMELO_SECCOMP_EXEC`).
    pub seccomp: Spinlock<Vec<Arc<Vec<crate::seccomp::Insn>>>>,
    pub seccomp_on: AtomicBool,
    pub seccomp_exec: Spinlock<Option<Arc<Vec<crate::seccomp::Insn>>>>,
}

pub const RLIM_INF: u64 = u64::MAX;

static NEXT_TID: AtomicU32 = AtomicU32::new(1);
pub fn dump_tasks() {
    { let t = TASKS.lock();
        for (tid, task) in t.iter() {
            crate::println!("  task {tid}: state {} oncpu {} user {}", task.state.load(Ordering::Relaxed), task.oncpu.load(Ordering::Relaxed), task.user);
        }
    }
    crate::futex::dump();
}

static TASKS: Spinlock<BTreeMap<u32, Arc<Task>>> = Spinlock::new(BTreeMap::new());
static PROCS: Spinlock<BTreeMap<u32, Arc<Process>>> = Spinlock::new(BTreeMap::new());
static KPROC: Spinlock<Option<Arc<Process>>> = Spinlock::new(None);
pub static LIVE_THREADS: AtomicU32 = AtomicU32::new(0);
/// Set by the last-process-gone path of init: the machine powers off.
pub static INIT_EXIT: AtomicI32 = AtomicI32::new(-1);

fn default_rlimits() -> [(u64, u64); 16] {
    let mut r = [(RLIM_INF, RLIM_INF); 16];
    r[3] = (8 << 20, RLIM_INF); // RLIMIT_STACK
    r[4] = (0, RLIM_INF); // RLIMIT_CORE
    r[7] = (1024, 4096); // RLIMIT_NOFILE
    r[6] = (crate::cred::DEFAULT_NPROC, crate::cred::DEFAULT_NPROC); // RLIMIT_NPROC (root is exempt)
    r
}

pub fn kernel_process() -> Arc<Process> {
    let mut k = KPROC.lock();
    if let Some(p) = &*k {
        return p.clone();
    }
    let mm = Mm::new().expect("kernel mm");
    let p = Arc::new(Process::new_raw(0, 0, mm, FdTable::new(), 0));
    *k = Some(p.clone());
    p
}

impl Process {
    fn new_raw(pid: u32, ppid: u32, mm: Arc<Mm>, files: Arc<FdTable>, exit_signal: u32) -> Process {
        Process {
            pid,
            ppid: AtomicU32::new(ppid),
            pgid: AtomicU32::new(pid),
            sid: AtomicU32::new(pid),
            ctty: AtomicU32::new(1),
            mm: Spinlock::new(mm),
            files: Spinlock::new(files),
            fs: Spinlock::new(Arc::new(Spinlock::new(FsState { cwd: Arc::from("/"), root: Arc::from("/"), umask: 0o022 }))),
            sighand: Spinlock::new(Arc::new(SigHand::new())),
            sig_pending: AtomicU64::new(0),
            sig_info: Spinlock::new(Vec::new()),
            threads: Spinlock::new(Vec::new()),
            children: Spinlock::new(Vec::new()),
            child_wq: WaitQueue::new(),
            exiting: AtomicBool::new(false),
            stop_sig: AtomicU32::new(0),
            stop_unreported: AtomicBool::new(false),
            cont_unreported: AtomicBool::new(false),
            exit_status: AtomicI32::new(0),
            zombie: AtomicBool::new(false),
            exit_signal,
            comm: Spinlock::new(String::from("kernel")),
            cmdline: Spinlock::new(Vec::new()),
            exe: Spinlock::new(String::new()),
            rlimits: Spinlock::new(default_rlimits()),
            vfork_done: AtomicBool::new(false),
            itimer: Spinlock::new((0, 0)),
            itimer_gen: AtomicU64::new(0),
            start_ns: sched::now_ns(),
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            euid: AtomicU32::new(0),
            egid: AtomicU32::new(0),
            suid: AtomicU32::new(0),
            sgid: AtomicU32::new(0),
            groups: Spinlock::new(Vec::new()),
            no_new_privs: AtomicBool::new(false),
            cred: crate::cred::Cred::root(),
            seccomp: Spinlock::new(Vec::new()),
            seccomp_on: AtomicBool::new(false),
            seccomp_exec: Spinlock::new(None),
        }
    }

    pub fn mm(&self) -> Arc<Mm> {
        self.mm.lock().clone()
    }

    pub fn files(&self) -> Arc<FdTable> {
        self.files.lock().clone()
    }

    pub fn fs(&self) -> Arc<Spinlock<FsState>> {
        self.fs.lock().clone()
    }

    /// Run `f` on the fs state (cwd, root, umask) without cloning the `Arc` (lock order: `Process.fs` then the state; nothing
    /// takes them the other way round).
    pub fn with_fs<R>(&self, f: impl FnOnce(&mut FsState) -> R) -> R {
        let outer = self.fs.lock();
        let mut g = outer.lock();
        f(&mut g)
    }

    pub fn sighand(&self) -> Arc<SigHand> {
        self.sighand.lock().clone()
    }
}

pub fn find_task(tid: u32) -> Option<Arc<Task>> {
    TASKS.lock().get(&tid).cloned()
}

pub fn find_proc(pid: u32) -> Option<Arc<Process>> {
    PROCS.lock().get(&pid).cloned()
}

/// A task that never ran (a failed clone) or whose owner has already freed the stack: `free_kstack` is idempotent.
impl Drop for Task {
    fn drop(&mut self) {
        self.free_kstack();
    }
}

pub fn all_pids() -> Vec<u32> {
    PROCS.lock().keys().copied().collect()
}

pub fn process_count() -> usize {
    PROCS.lock().len()
}

fn new_kstack() -> Result<u64, Errno> {
    crate::mm::kstack::alloc(KSTACK_FRAMES).ok_or(ENOMEM)
}

/// Make a runnable user task that will return to user mode through `frame` (copied to the top of its stack).
fn make_user_task(tid: u32, proc: Arc<Process>, frame: &TrapFrame) -> Result<Arc<Task>, Errno> {
    let ks = new_kstack()?;
    let t = Task::alloc(tid, proc, true, ks);
    let top = t.kstack_top();
    let fp = (top - FRAME_SIZE) as *mut TrapFrame;
    unsafe {
        core::ptr::copy_nonoverlapping(frame as *const TrapFrame, fp, 1);
        let c = &mut *t.ctx.get();
        c.r[11] = ret_from_fork as *const () as u64; // x30
        c.r[12] = fp as u64; // sp
        crate::kprot::sign_ctx(c); // cpu_switch authenticates the saved LR (modifier: sp)
    }
    Ok(Arc::new(t))
}

/// Create pid 1: a process whose first (and only) thread starts executing `path` in user mode.
pub fn spawn_init(path: &str, argv: &[&str], envp: &[&str]) -> Result<Arc<Process>, Errno> {
    let mm = Mm::new()?;
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);
    let files = FdTable::new();
    let proc = Arc::new(Process::new_raw(tid, 0, mm, files, 17));
    fs::setup_stdio(&proc.files());
    let frame = TrapFrame { regs: [0; 31], elr: 0, spsr: 0, esr: 0, far: 0, sp: 0 };
    let t = make_user_task(tid, proc.clone(), &frame)?;
    proc.threads.lock().push(t.clone());
    PROCS.lock().insert(tid, proc.clone());
    TASKS.lock().insert(tid, t.clone());
    LIVE_THREADS.fetch_add(1, Ordering::Relaxed);
    // The loader runs in the new task's own context (it needs `current`): first run goes through exec.
    let args: Vec<String> = argv.iter().map(|s| String::from(*s)).collect();
    let env: Vec<String> = envp.iter().map(|s| String::from(*s)).collect();
    INIT_ARGS.lock().replace((String::from(path), args, env));
    unsafe {
        let c = &mut *t.ctx.get();
        c.r[0] = init_entry as *const () as u64; // x19
        c.r[11] = kthread_entry as *const () as u64;
        c.r[12] = t.kstack_top() - FRAME_SIZE - 16;
        crate::kprot::sign_ctx(c);
    }
    sched::spawn(t);
    Ok(proc)
}

/// A kernel thread: runs `entry` on its own kernel stack in the kernel process.
pub fn spawn_kthread(entry: extern "C" fn() -> !) -> Result<(), Errno> {
    let ks = new_kstack()?;
    let t = Task::alloc(0, kernel_process(), false, ks);
    unsafe {
        let c = &mut *t.ctx.get();
        c.r[0] = entry as *const () as u64; // x19
        c.r[11] = kthread_entry as *const () as u64;
        c.r[12] = t.kstack_top() - FRAME_SIZE - 16;
        crate::kprot::sign_ctx(c);
    }
    sched::spawn(Arc::new(t));
    Ok(())
}

static INIT_ARGS: Spinlock<Option<(String, Vec<String>, Vec<String>)>> = Spinlock::new(None);

/// Kernel entry of pid 1: exec the init program, then fall into user mode like any returning syscall.
extern "C" fn init_entry() -> ! {
    let (path, args, env) = INIT_ARGS.lock().take().expect("init arguments");
    let me = sched::cur();
    let frame = me.frame();
    match crate::exec::execve(frame, &path, &args, &env) {
        Ok(()) => {}
        Err(e) => {
            crate::println!("arm64: cannot execute {}: errno {}", path, e.0);
            crate::psci::system_off();
        }
    }
    unsafe { crate::trap::enter_user(frame) }
}

pub struct CloneArgs {
    pub flags: u64,
    pub stack: u64,
    pub ptid: u64,
    pub tls: u64,
    pub ctid: u64,
}

/// fork / vfork / clone: returns the child's tid.
/// clone / fork / thread creation, with RLIMIT_NPROC and the task-table policy (cred.rs) applied first.
pub fn do_clone(parent_frame: &TrapFrame, a: CloneArgs) -> Result<u32, Errno> {
    crate::cred::charge_task()?;
    let r = do_clone_inner(parent_frame, a);
    if r.is_err() {
        crate::cred::uncharge_task(&sched::cur().proc);
    }
    r
}

fn do_clone_inner(parent_frame: &TrapFrame, a: CloneArgs) -> Result<u32, Errno> {
    let flags = a.flags;
    if flags & CLONE_THREAD != 0 && flags & (CLONE_SIGHAND | CLONE_VM) != (CLONE_SIGHAND | CLONE_VM) {
        return Err(EINVAL);
    }
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0 {
        return Err(EINVAL);
    }
    // Namespaces and other things we do not have.
    if flags & 0x7e02_0000 & !(CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | CLONE_SETTLS | CLONE_THREAD | CLONE_PARENT) != 0
        && flags & (0x0002_0000 | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000) != 0
    {
        return Err(EINVAL);
    }
    let me = sched::current();
    let proc = me.proc.clone();
    me.sync_fp();
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);
    let mut frame = TrapFrame { regs: parent_frame.regs, elr: parent_frame.elr, spsr: parent_frame.spsr, esr: 0, far: 0, sp: parent_frame.sp };
    frame.regs[0] = 0;
    if a.stack != 0 {
        frame.sp = a.stack;
    }
    let new_proc;
    let target: Arc<Process> = if flags & CLONE_THREAD != 0 {
        proc.clone()
    } else {
        let mm = if flags & CLONE_VM != 0 { proc.mm() } else { proc.mm().fork()? };
        let files = if flags & CLONE_FILES != 0 { proc.files() } else { proc.files().dup_table() };
        let ppid = if flags & CLONE_PARENT != 0 { proc.ppid.load(Ordering::Relaxed) } else { proc.pid };
        let np = Process::new_raw(tid, ppid, mm, files, (flags & 0xff) as u32);
        *np.fs.lock() = if flags & CLONE_FS != 0 { proc.fs() } else { Arc::new(Spinlock::new({
            let f = proc.fs();
            let g = f.lock();
            FsState { cwd: g.cwd.clone(), root: g.root.clone(), umask: g.umask }
        })) };
        *np.sighand.lock() = if flags & CLONE_SIGHAND != 0 { proc.sighand() } else { Arc::new(proc.sighand().duplicate()) };
        *np.comm.lock() = proc.comm.lock().clone();
        *np.cmdline.lock() = proc.cmdline.lock().clone();
        *np.exe.lock() = proc.exe.lock().clone();
        *np.rlimits.lock() = *proc.rlimits.lock();
        np.pgid.store(proc.pgid.load(Ordering::Relaxed), Ordering::Relaxed);
        np.sid.store(proc.sid.load(Ordering::Relaxed), Ordering::Relaxed);
        np.ctty.store(proc.ctty.load(Ordering::Relaxed), Ordering::Relaxed);
        np.uid.store(proc.uid.load(Ordering::Relaxed), Ordering::Relaxed);
        np.gid.store(proc.gid.load(Ordering::Relaxed), Ordering::Relaxed);
        for (d, s) in [(&np.euid, &proc.euid), (&np.egid, &proc.egid), (&np.suid, &proc.suid), (&np.sgid, &proc.sgid)] {
            d.store(s.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        *np.groups.lock() = proc.groups.lock().clone();
        np.no_new_privs.store(proc.no_new_privs.load(Ordering::Relaxed), Ordering::Relaxed);
        np.cred.copy_from(&proc.cred);
        *np.seccomp.lock() = proc.seccomp.lock().clone();
        np.seccomp_on.store(proc.seccomp_on.load(Ordering::Relaxed), Ordering::Relaxed);
        *np.seccomp_exec.lock() = proc.seccomp_exec.lock().clone();
        new_proc = Arc::new(np);
        new_proc.clone()
    };
    let t = make_user_task(tid, target.clone(), &frame)?;
    t.tpidr.store(if flags & CLONE_SETTLS != 0 { a.tls } else { me.tpidr_now() }, Ordering::Relaxed);
    *t.fp_state() = FpState { v: me.fp_state().v, fpsr: me.fp_state().fpsr, fpcr: me.fp_state().fpcr };
    t.sig_blocked.store(me.sig_blocked.load(Ordering::Relaxed), Ordering::Relaxed);
    t.affinity.store(me.affinity.load(Ordering::Relaxed), Ordering::Relaxed);
    if flags & CLONE_CHILD_CLEARTID != 0 {
        t.clear_child_tid.store(a.ctid, Ordering::Relaxed);
    }
    if flags & CLONE_PARENT_SETTID != 0 {
        crate::uaccess::put_u32(a.ptid, tid)?;
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        let m = target.mm();
        m.write(a.ctid, &tid.to_le_bytes())?;
    }
    if flags & CLONE_THREAD == 0 {
        let parent = if flags & CLONE_PARENT != 0 { find_proc(proc.ppid.load(Ordering::Relaxed)).unwrap_or(proc.clone()) } else { proc.clone() };
        parent.children.lock().push(target.clone());
        PROCS.lock().insert(tid, target.clone());
    }
    target.threads.lock().push(t.clone());
    TASKS.lock().insert(tid, t.clone());
    LIVE_THREADS.fetch_add(1, Ordering::Relaxed);
    let vfork = flags & CLONE_VFORK != 0 && flags & CLONE_THREAD == 0;
    sched::spawn(t);
    if vfork {
        // The parent sleeps until the child execs or exits.
        let _ = target.child_wq.wait_until(None, || target.vfork_done.load(Ordering::Acquire).then_some(()));
    }
    Ok(tid)
}

impl Task {
    pub fn tpidr_now(&self) -> u64 {
        crate::sysreg_read!("tpidr_el0")
    }
}

/// Wake a vfork parent (exec or exit of the child).
pub fn vfork_release(p: &Process) {
    if !p.vfork_done.swap(true, Ordering::AcqRel) {
        p.child_wq.wake_all();
    }
}

/// Terminate the calling thread with wait status `status` (only used for the group when `group`).
pub fn do_exit(status: i32, group: bool) -> ! {
    let me = sched::current();
    let proc = me.proc.clone();
    if group {
        proc.exit_status.store(status, Ordering::Relaxed);
        proc.exiting.store(true, Ordering::Release);
        for t in proc.threads.lock().iter() {
            if !Arc::ptr_eq(t, &me) {
                sched::wake(t);
            }
        }
    }
    // Thread-level cleanup: robust futexes, CLONE_CHILD_CLEARTID.
    crate::futex::exit_robust_list(&me);
    let ctid = me.clear_child_tid.swap(0, Ordering::AcqRel);
    if ctid != 0 {
        let mm = proc.mm();
        if mm.write(ctid, &0u32.to_le_bytes()).is_ok() {
            crate::futex::wake_addr(&mm, ctid, 1);
        }
    }
    let last = {
        let mut th = proc.threads.lock();
        th.retain(|t| !Arc::ptr_eq(t, &me));
        th.is_empty()
    };
    if proc.exiting.load(Ordering::Acquire) == false && last {
        // A single exit() of the last thread: the group's status is that thread's.
        proc.exit_status.store(status, Ordering::Relaxed);
    }
    TASKS.lock().remove(&me.tid);
    LIVE_THREADS.fetch_sub(1, Ordering::Relaxed);
    crate::cred::uncharge_task(&proc);
    if last {
        process_exit(&proc);
    } else {
        // Wake an exec or exit_group initiator waiting for the thread count to drop.
        proc.child_wq.wake_all();
    }
    drop(proc);
    drop(me);
    sched::exit_current()
}

fn process_exit(proc: &Arc<Process>) {
    crate::fs::tty::session_leader_exit(proc);
    // Leave the address space before it can be freed.
    sched::kernel_mm_switch();
    // Close files (pipes get their EOF, ...).
    *proc.files.lock() = FdTable::new();
    {
        // The address space: replace by a fresh empty one so the old one is freed once the last user is gone.
        let dummy = kernel_process().mm();
        *proc.mm.lock() = dummy;
    }
    vfork_release(proc);
    let status = proc.exit_status.load(Ordering::Relaxed);
    // Log abnormal ends (a fatal signal other than the usual TERM/KILL/HUP/INT/PIPE, or an exit status of 1..=255 of a WebKit helper)
    // so a crash with no SIGSEGV/SIGILL line (abort, trap, bus error, a helper that gives up) is still visible on the console.
    {
        let sig = status & 0x7f;
        if sig != 0 && !matches!(sig, 1 | 2 | 9 | 13 | 15) {
            crate::println!("EXIT: pid {} ({}) killed by signal {} (wait status {:#x})", proc.pid, &*proc.comm.lock(), sig, status);
        } else if sig == 0 && (status >> 8) & 0xff != 0 && proc.comm.lock().starts_with("WebKit") {
            crate::println!("EXIT: pid {} ({}) exited with code {}", proc.pid, &*proc.comm.lock(), (status >> 8) & 0xff);
        }
    }
    // Children go to init.
    let kids = core::mem::take(&mut *proc.children.lock());
    if proc.pid == 1 {
        crate::println!("arm64: init (pid 1) exited, wait status {:#x}", status);
        INIT_EXIT.store(status, Ordering::Release);
        crate::psci::system_off();
    }
    if !kids.is_empty() {
        let init = find_proc(1);
        for k in kids {
            k.ppid.store(1, Ordering::Relaxed);
            if k.zombie.load(Ordering::Acquire) && init.is_none() {
                PROCS.lock().remove(&k.pid);
                continue;
            }
            if let Some(i) = &init {
                i.children.lock().push(k);
                i.child_wq.wake_all();
            }
        }
    }
    proc.zombie.store(true, Ordering::Release);
    let ppid = proc.ppid.load(Ordering::Relaxed);
    if let Some(parent) = find_proc(ppid) {
        if proc.exit_signal != 0 {
            crate::signal::send_proc(&parent, proc.exit_signal, SigInfo::child(proc.pid, status));
        }
        parent.child_wq.wake_all();
    }
}

/// wait4 / waitid: returns (pid, status) of a reaped child; Ok(None) = WNOHANG and nothing yet.
pub fn wait_child(want: i64, nohang: bool, peek: bool, opts: u32) -> Result<Option<(u32, i32)>, Errno> {
    let me = sched::current();
    let proc = me.proc.clone();
    let check = || -> Option<Result<(u32, i32), Errno>> {
        let mut ch = proc.children.lock();
        if ch.is_empty() {
            return Some(Err(ECHILD));
        }
        let mut matching = false;
        let mut found = None;
        for (i, c) in ch.iter().enumerate() {
            let ok = match want {
                -1 => true,
                0 => c.pgid.load(Ordering::Relaxed) == proc.pgid.load(Ordering::Relaxed),
                w if w > 0 => c.pid as i64 == w,
                w => c.pgid.load(Ordering::Relaxed) as i64 == -w,
            };
            if !ok {
                continue;
            }
            matching = true;
            if c.zombie.load(Ordering::Acquire) {
                found = Some(i);
                break;
            }
            // WUNTRACED (2): a stopped child, WCONTINUED (8): a continued one; each is reported once
            if opts & 2 != 0 && c.stop_sig.load(Ordering::Acquire) != 0 && c.stop_unreported.swap(false, Ordering::AcqRel) {
                return Some(Ok((c.pid, ((c.stop_sig.load(Ordering::Relaxed) as i32) << 8) | 0x7f)));
            }
            if opts & 8 != 0 && c.cont_unreported.swap(false, Ordering::AcqRel) {
                return Some(Ok((c.pid, 0xffff)));
            }
        }
        if !matching {
            return Some(Err(ECHILD));
        }
        found.map(|i| {
            let c = if peek { ch[i].clone() } else { ch.remove(i) };
            let st = c.exit_status.load(Ordering::Relaxed);
            if !peek {
                PROCS.lock().remove(&c.pid);
            }
            Ok((c.pid, st))
        })
    };
    if nohang {
        return match check() {
            Some(Ok(v)) => Ok(Some(v)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        };
    }
    match proc.child_wq.wait_until(None, check) {
        Ok(Ok(v)) => Ok(Some(v)),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e),
    }
}

/// Kill every other thread of the calling thread's group and wait until they are gone (execve).
pub fn kill_other_threads() -> Result<(), Errno> {
    let me = sched::current();
    let proc = me.proc.clone();
    let others: Vec<Arc<Task>> = proc.threads.lock().iter().filter(|t| !Arc::ptr_eq(t, &me)).cloned().collect();
    if others.is_empty() {
        return Ok(());
    }
    for t in &others {
        t.sig_pending.fetch_or(1 << 8, Ordering::AcqRel); // SIGKILL (9) -> bit 8
        crate::signal::kill_thread(t);
    }
    proc.child_wq.wait_until(None, || (proc.threads.lock().len() == 1).then_some(())).map(|_| ())
}

pub fn signal_all(sig: u32) {
    for p in all_pids() {
        if p > 1 {
            if let Some(pr) = find_proc(p) {
                crate::signal::send_proc(&pr, sig, SigInfo::user(0, 0));
            }
        }
    }
}

#[allow(dead_code)]
fn _keep(_: &Inode) {}
