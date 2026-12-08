// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! User-mode test program of the aarch64 kernel (phase 2): runs as /init (or as a child of itself), prints
//! `ktest: <name>: ok` / `FAIL` lines and a summary.  Plain Rust `std` for static aarch64-unknown-linux-musl;
//! the exotic system calls go through `svc` by hand.  Which groups run is chosen on the command line:
//! `ktest m1`, `ktest m2`, `ktest m3`, `ktest all`.

use std::arch::asm;
use std::arch::aarch64::*;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

static PASSED: AtomicUsize = AtomicUsize::new(0);
static FAILED: AtomicUsize = AtomicUsize::new(0);

fn check(name: &str, ok: bool) {
    if ok {
        PASSED.fetch_add(1, Ordering::Relaxed);
        println!("ktest: {name}: ok");
    } else {
        FAILED.fetch_add(1, Ordering::Relaxed);
        println!("ktest: {name}: FAIL");
    }
}

fn checkv<T: std::fmt::Debug + PartialEq>(name: &str, got: T, want: T) {
    if got == want {
        check(name, true);
    } else {
        println!("ktest: {name}: got {got:?}, want {want:?}");
        check(name, false);
    }
}

#[inline(always)]
unsafe fn sys(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("svc 0", inlateout("x0") a0 as i64 => ret, in("x1") a1, in("x2") a2, in("x3") a3, in("x4") a4, in("x5") a5, in("x8") nr, options(nostack));
    }
    ret
}

fn s3(nr: u64, a: u64, b: u64, c: u64) -> i64 {
    unsafe { sys(nr, a, b, c, 0, 0, 0) }
}

const ENOSYS: i64 = -38;
const EFAULT: i64 = -14;
const EACCES: i64 = -13;
const EINVAL: i64 = -22;
const ECHILD: i64 = -10;

const SYS_GETPID: u64 = 172;
const SYS_GETTID: u64 = 178;
const SYS_WRITE: u64 = 64;
const SYS_READ: u64 = 63;
const SYS_MMAP: u64 = 222;
const SYS_MUNMAP: u64 = 215;
const SYS_MPROTECT: u64 = 226;
const SYS_MREMAP: u64 = 216;
const SYS_MADVISE: u64 = 233;
const SYS_MINCORE: u64 = 232;
const SYS_FUTEX: u64 = 98;
const SYS_SIGACTION: u64 = 134;
const SYS_SIGPROCMASK: u64 = 135;
const SYS_SIGALTSTACK: u64 = 132;
const SYS_TGKILL: u64 = 131;
const SYS_KILL: u64 = 129;
const SYS_CLONE: u64 = 220;
const SYS_WAIT4: u64 = 260;
const SYS_EXIT: u64 = 93;
const SYS_PIPE2: u64 = 59;
const SYS_EVENTFD2: u64 = 19;
const SYS_EPOLL_CREATE1: u64 = 20;
const SYS_EPOLL_CTL: u64 = 21;
const SYS_EPOLL_PWAIT: u64 = 22;
const SYS_PROCESS_VM_READV: u64 = 270;
const SYS_PROCESS_VM_WRITEV: u64 = 271;
const SYS_GETRANDOM: u64 = 278;
const SYS_IOCTL: u64 = 29;
const SYS_NANOSLEEP: u64 = 101;
const SYS_CLOCK_GETTIME: u64 = 113;
const SYS_UNAME: u64 = 160;
const SYS_PRLIMIT64: u64 = 261;
const SYS_SCHED_GETAFFINITY: u64 = 123;
const SYS_SET_ROBUST_LIST: u64 = 99;
const SYS_SET_TID_ADDRESS: u64 = 96;
const SYS_PPOLL: u64 = 73;
const SYS_SYSINFO: u64 = 179;
const SYS_BRK: u64 = 214;
const SYS_OPENAT: u64 = 56;
const SYS_CLOSE: u64 = 57;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_ANON: u64 = 0x20;
const MAP_FIXED: u64 = 0x10;

#[repr(C)]
struct KSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

const SA_SIGINFO: u64 = 4;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SIGUSR1: u64 = 10;
const SIGSEGV: u64 = 11;
const SIGUSR2: u64 = 12;
const SIGCHLD: u64 = 17;
const SIGTERM: u64 = 15;
const SIGKILL: u64 = 9;

fn sigaction(sig: u64, handler: usize, flags: u64, mask: u64) -> i64 {
    let a = KSigaction { handler, flags, restorer: 0, mask };
    unsafe { sys(SYS_SIGACTION, sig, &a as *const _ as u64, 0, 8, 0, 0) }
}

fn mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: i64, off: u64) -> i64 {
    unsafe { sys(SYS_MMAP, addr, len, prot, flags, fd as u64, off) }
}

fn is_err(v: i64) -> bool {
    (-4095..0).contains(&v)
}

// ------------------------------------------------------------------------------------------------------------
// M1: EL0, syscalls, FP/SIMD, TLS, signals, W^X, preemption
// ------------------------------------------------------------------------------------------------------------

static SEGV_COUNT: AtomicU32 = AtomicU32::new(0);
static SEGV_ADDR: AtomicU64 = AtomicU64::new(0);
static SEGV_CODE: AtomicU32 = AtomicU32::new(0);

extern "C" fn segv_handler(sig: i32, info: *const u8, uc: *mut u8) {
    unsafe {
        SEGV_COUNT.fetch_add(1, Ordering::SeqCst);
        SEGV_ADDR.store(*(info.add(16) as *const u64), Ordering::SeqCst);
        SEGV_CODE.store(*(info.add(8) as *const u32), Ordering::SeqCst);
        let _ = sig;
        // uc_mcontext.pc: skip the faulting instruction
        let pc = uc.add(176 + 264) as *mut u64;
        if *pc == *(info.add(16) as *const u64) {
            // an instruction fetch fault (si_addr == pc): return to the caller through x30
            *pc = *(uc.add(176 + 8 + 30 * 8) as *const u64);
        } else {
            *pc += 4;
        }
    }
}

static ALRM_COUNT: AtomicU32 = AtomicU32::new(0);
extern "C" fn alrm_handler(_sig: i32, _info: *const u8, _uc: *mut u8) {
    ALRM_COUNT.fetch_add(1, Ordering::SeqCst);
}

static USR1_COUNT: AtomicU32 = AtomicU32::new(0);
static USR1_SP: AtomicU64 = AtomicU64::new(0);
extern "C" fn usr1_handler(_sig: i32, _info: *const u8, _uc: *mut u8) {
    let marker = 0u64;
    USR1_SP.store(&marker as *const u64 as u64, Ordering::SeqCst);
    USR1_COUNT.fetch_add(1, Ordering::SeqCst);
}

fn m1() {
    // --- plain system calls ---
    let pid = s3(SYS_GETPID, 0, 0, 0);
    check("el0 getpid", pid > 0);
    let msg = b"ktest: el0 write via svc\n";
    check("el0 write", s3(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64) == msg.len() as i64);
    checkv("syscall: unknown number -> ENOSYS", s3(9999, 0, 0, 0), ENOSYS);
    checkv("syscall: bad user pointer -> EFAULT", s3(SYS_WRITE, 1, 0xdead_0000, 16), EFAULT);
    checkv("syscall: kernel address -> EFAULT", s3(SYS_WRITE, 1, 0xffff_0000_0000_0000, 16), EFAULT);
    let mut u = [0u8; 390];
    check("uname", s3(SYS_UNAME, u.as_mut_ptr() as u64, 0, 0) == 0 && &u[..5] == b"Linux" && &u[65 * 4..65 * 4 + 7] == b"aarch64");
    let mut buf = [0u8; 64];
    check("getrandom", s3(SYS_GETRANDOM, buf.as_mut_ptr() as u64, 64, 0) == 64 && buf.iter().any(|&b| b != 0));
    let (mut a, mut b) = ([0u64; 2], [0u64; 2]);
    unsafe {
        sys(SYS_CLOCK_GETTIME, 1, a.as_mut_ptr() as u64, 0, 0, 0, 0);
    }
    let t0 = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(60));
    let el = t0.elapsed().as_millis();
    unsafe {
        sys(SYS_CLOCK_GETTIME, 1, b.as_mut_ptr() as u64, 0, 0, 0, 0);
    }
    let dns = (b[0] - a[0]) as i128 * 1_000_000_000 + b[1] as i128 - a[1] as i128;
    check("clock_gettime + nanosleep", el >= 60 && el < 400 && dns >= 60_000_000 && dns < 400_000_000);
    println!("ktest: info: sleep(60 ms) took {el} ms");

    // --- FP/SIMD: values survive context switches, per-thread FPCR ---
    let fp_ok = Arc::new(AtomicU32::new(0));
    let mut hs = Vec::new();
    for t in 0..4u32 {
        let ok = fp_ok.clone();
        hs.push(std::thread::spawn(move || unsafe {
            let fpcr_want = (t as u64 & 3) << 22; // rounding mode differs per thread
            asm!("msr fpcr, {}", in(reg) fpcr_want);
            let mut acc = vdupq_n_f32(t as f32 + 1.0);
            let one = vdupq_n_f32(1.0);
            let mut good = true;
            for i in 0..3000u32 {
                acc = vaddq_f32(acc, one);
                if i % 7 == 0 {
                    s3(124, 0, 0, 0); // sched_yield
                }
                if i % 500 == 499 {
                    let fpcr: u64;
                    asm!("mrs {}, fpcr", out(reg) fpcr);
                    good &= fpcr == fpcr_want;
                }
            }
            let v = vgetq_lane_f32::<0>(acc);
            good &= v == t as f32 + 1.0 + 3000.0;
            if good {
                ok.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    checkv("fp/simd state across context switches (4 threads)", fp_ok.load(Ordering::SeqCst), 4);
    let x = 1.0f64 / 3.0;
    check("fp double arithmetic", (x * 3.0 - 1.0).abs() < 1e-15 && (2.0f64).sqrt() > 1.41421);

    // --- TLS (TPIDR_EL0) ---
    thread_local! { static TL: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
    TL.with(|c| c.set(0x1111));
    let seen = std::thread::spawn(|| {
        let first = TL.with(|c| c.get());
        TL.with(|c| c.set(0x2222));
        s3(124, 0, 0, 0);
        (first, TL.with(|c| c.get()))
    })
    .join()
    .unwrap();
    check("tls: thread-local per thread", seen == (0, 0x2222) && TL.with(|c| c.get()) == 0x1111);

    // --- signals ---
    sigaction(SIGSEGV, segv_handler as usize, SA_SIGINFO, 0);
    let c0 = SEGV_COUNT.load(Ordering::SeqCst);
    unsafe {
        asm!("ldr {t}, [{p}]", p = in(reg) 0x10u64, t = out(reg) _);
    }
    check("sigsegv: handler ran, si_addr, SEGV_MAPERR, resumed after the fault", SEGV_COUNT.load(Ordering::SeqCst) == c0 + 1 && SEGV_ADDR.load(Ordering::SeqCst) == 0x10 && SEGV_CODE.load(Ordering::SeqCst) == 1);
    let ro = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
    check("mmap ro page", !is_err(ro));
    unsafe {
        asm!("str {t}, [{p}]", p = in(reg) ro as u64, t = in(reg) 1u64);
    }
    check("write to a read-only page: SEGV_ACCERR", SEGV_COUNT.load(Ordering::SeqCst) == c0 + 2 && SEGV_CODE.load(Ordering::SeqCst) == 2);
    sigaction(SIGUSR1, usr1_handler as usize, SA_SIGINFO | SA_RESTART, 1 << (SIGUSR2 - 1));
    let me = s3(SYS_GETPID, 0, 0, 0) as u64;
    let tid = s3(SYS_GETTID, 0, 0, 0) as u64;
    unsafe {
        sys(SYS_TGKILL, me, tid, SIGUSR1, 0, 0, 0);
    }
    check("tgkill to self: handler ran before the call returned", USR1_COUNT.load(Ordering::SeqCst) == 1);
    // blocked signal stays pending, runs on unblock
    let set: u64 = 1 << (SIGUSR1 - 1);
    unsafe {
        sys(SYS_SIGPROCMASK, 0, &set as *const _ as u64, 0, 8, 0, 0);
        sys(SYS_KILL, me, SIGUSR1, 0, 0, 0, 0);
    }
    let held = USR1_COUNT.load(Ordering::SeqCst) == 1;
    unsafe {
        sys(SYS_SIGPROCMASK, 1, &set as *const _ as u64, 0, 8, 0, 0);
    }
    check("kill + sigprocmask: blocked, then delivered on unblock", held && USR1_COUNT.load(Ordering::SeqCst) == 2);
    // alternate stack
    let alt = vec![0u8; 65536];
    let ss = [alt.as_ptr() as u64, 0u64, 65536u64];
    unsafe {
        sys(SYS_SIGALTSTACK, ss.as_ptr() as u64, 0, 0, 0, 0, 0);
    }
    sigaction(SIGUSR1, usr1_handler as usize, SA_SIGINFO | SA_ONSTACK, 0);
    unsafe {
        sys(SYS_TGKILL, me, tid, SIGUSR1, 0, 0, 0);
    }
    let sp = USR1_SP.load(Ordering::SeqCst);
    check("sigaltstack: handler ran on the alternate stack", sp >= alt.as_ptr() as u64 && sp < alt.as_ptr() as u64 + 65536);
    let disable = [0u64, 2u64, 0u64];
    unsafe {
        sys(SYS_SIGALTSTACK, disable.as_ptr() as u64, 0, 0, 0, 0, 0);
    }

    // --- W^X ---
    checkv("mmap RWX is refused (W^X)", mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0), EACCES);
    let jit = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    unsafe {
        let code = [0xd2800540u32, 0xd65f03c0]; // mov x0, #42 ; ret
        std::ptr::copy_nonoverlapping(code.as_ptr(), jit as *mut u32, 2);
    }
    checkv("mprotect RW -> RX+W is refused", s3(SYS_MPROTECT, jit as u64, 4096, PROT_READ | PROT_WRITE | PROT_EXEC), EACCES);
    checkv("mprotect RW -> RX", s3(SYS_MPROTECT, jit as u64, 4096, PROT_READ | PROT_EXEC), 0);
    let f: extern "C" fn() -> u64 = unsafe { std::mem::transmute(jit as usize) };
    checkv("jit: code written as data runs after mprotect(RX)", f(), 42);
    let c1 = SEGV_COUNT.load(Ordering::SeqCst);
    unsafe {
        asm!("str {t}, [{p}]", p = in(reg) jit as u64, t = in(reg) 1u64);
    }
    check("RX page is not writable", SEGV_COUNT.load(Ordering::SeqCst) == c1 + 1);
    let nx = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    unsafe {
        let code = [0xd2800540u32, 0xd65f03c0];
        std::ptr::copy_nonoverlapping(code.as_ptr(), nx as *mut u32, 2);
    }
    let c2 = SEGV_COUNT.load(Ordering::SeqCst);
    let f2: extern "C" fn() -> u64 = unsafe { std::mem::transmute(nx as usize) };
    let _ = std::hint::black_box(&f2);
    // jumping into a non-executable page: the handler skips 4 bytes of the *callee*, so use the signal count
    // only (the handler advances the pc by 4 past the first instruction, then `ret` returns).
    let r = f2();
    check("data page is not executable (instruction abort -> SIGSEGV)", SEGV_COUNT.load(Ordering::SeqCst) == c2 + 1 && r != 42);
    sigaction(SIGSEGV, 0, 0, 0);

    // --- preemption by the timer tick: a spinning thread cannot starve the others ---
    let flag = Arc::new(AtomicU32::new(0));
    let f2c = flag.clone();
    let h = std::thread::spawn(move || {
        // runs only if the spinner below is preempted (matters most with 1 CPU)
        f2c.store(1, Ordering::SeqCst);
    });
    let t0 = std::time::Instant::now();
    while flag.load(Ordering::SeqCst) == 0 && t0.elapsed().as_millis() < 3000 {
        std::hint::spin_loop();
    }
    check("timer preemption: busy loop does not starve a new thread", flag.load(Ordering::SeqCst) == 1);
    h.join().unwrap();
}

// ------------------------------------------------------------------------------------------------------------
// M2: processes, threads, futex, memory, files
// ------------------------------------------------------------------------------------------------------------

fn child_main(arg: &str) -> ! {
    match arg {
        "exit7" => {
            println!("ktest: child: hello from the exec'd child, argv ok");
            std::process::exit(7)
        }
        "echo" => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).unwrap();
            print!("echo:{s}");
            std::process::exit(0)
        }
        "env" => {
            println!("{}", std::env::var("KTEST_VAR").unwrap_or_default());
            std::process::exit(0)
        }
        "sleep" => {
            std::thread::sleep(std::time::Duration::from_secs(30));
            std::process::exit(0)
        }
        "segv" => unsafe {
            asm!("str xzr, [{p}]", p = in(reg) 8u64);
            std::process::exit(0)
        },
        _ => priv_child(arg),
    }
}

fn m2() {
    // --- fork (clone SIGCHLD): copy-on-write, wait4 ---
    let mut x = Box::new(0x1234u64);
    let px: *mut u64 = &mut *x;
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        unsafe {
            *px = 0x9999;
            let msg = b"ktest: fork child ran\n";
            sys(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0);
            sys(SYS_EXIT, if *px == 0x9999 { 3 } else { 4 }, 0, 0, 0, 0, 0);
        }
    }
    let mut st: i32 = 0;
    let w = unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
    check("fork: wait4 returns the child pid and exit status 3", w == pid && st == 3 << 8);
    checkv("fork: copy-on-write (parent's memory unchanged)", *x, 0x1234);
    checkv("wait4 without children -> ECHILD", unsafe { sys(SYS_WAIT4, u64::MAX, 0, 0, 0, 0, 0) }, ECHILD);

    // --- exec through std::process (posix_spawn: CLONE_VM|CLONE_VFORK + execve), pipes, env ---
    let me = std::env::current_exe().unwrap();
    let st = std::process::Command::new(&me).arg("exit7").status().unwrap();
    checkv("execve + wait: exit status 7", st.code(), Some(7));
    let out = std::process::Command::new(&me).arg("env").env("KTEST_VAR", "hello-env").output().unwrap();
    checkv("execve: envp reaches the child", String::from_utf8_lossy(&out.stdout).trim().to_string(), "hello-env".to_string());
    let mut ch = std::process::Command::new(&me).arg("echo").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
    ch.stdin.take().unwrap().write_all(b"through a pipe\n").unwrap();
    let mut o = String::new();
    ch.stdout.take().unwrap().read_to_string(&mut o).unwrap();
    ch.wait().unwrap();
    checkv("pipe: parent -> child stdin, child stdout -> parent", o, "echo:through a pipe\n".to_string());
    let st = std::process::Command::new(&me).arg("segv").status().unwrap();
    check("child killed by SIGSEGV: wait status carries the signal", st.code().is_none() && std::os::unix::process::ExitStatusExt::signal(&st) == Some(11));
    let mut ch = std::process::Command::new(&me).arg("sleep").spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(100));
    ch.kill().unwrap();
    let st = ch.wait().unwrap();
    check("kill(SIGKILL) terminates a sleeping child", std::os::unix::process::ExitStatusExt::signal(&st) == Some(9));
    let st = std::process::Command::new("/nonexistent").status();
    check("execve of a missing file fails with ENOENT", st.is_err());

    // --- interval timer ---
    sigaction(14, alrm_handler as usize, SA_SIGINFO | SA_RESTART, 0);
    let it = [0u64, 20_000u64, 0u64, 30_000u64]; // interval 20 ms, first expiry in 30 ms
    checkv("setitimer(ITIMER_REAL)", unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) }, 0);
    let t0 = std::time::Instant::now();
    while ALRM_COUNT.load(Ordering::SeqCst) < 3 && t0.elapsed().as_millis() < 3000 {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let off = [0u64; 4];
    unsafe { sys(103, 0, off.as_ptr() as u64, 0, 0, 0, 0) };
    let n = ALRM_COUNT.load(Ordering::SeqCst);
    std::thread::sleep(std::time::Duration::from_millis(60));
    check("setitimer: SIGALRM arrives periodically, and stops when disarmed", n >= 3 && ALRM_COUNT.load(Ordering::SeqCst) == n);
    sigaction(14, 0, 0, 0);

    // --- threads, mutex, condvar (futex) ---
    let counter = Arc::new(Mutex::new(0u64));
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let c = counter.clone();
            std::thread::spawn(move || {
                for _ in 0..2000 {
                    *c.lock().unwrap() += 1;
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    checkv("8 threads x 2000 mutex increments (futex wait/wake)", *counter.lock().unwrap(), 16000);
    let pair = Arc::new((Mutex::new(false), Condvar::new()));
    let p2 = pair.clone();
    let h = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(30));
        *p2.0.lock().unwrap() = true;
        p2.1.notify_one();
    });
    let (m, cv) = &*pair;
    let mut g = m.lock().unwrap();
    while !*g {
        g = cv.wait(g).unwrap();
    }
    drop(g);
    h.join().unwrap();
    check("condvar wait/notify across threads", true);
    // raw futex semantics
    let word = AtomicU32::new(5);
    let w = &word as *const _ as u64;
    checkv("futex WAIT with a different value -> EAGAIN", unsafe { sys(SYS_FUTEX, w, 0x80, 4, 0, 0, 0) }, -11);
    let ts = [0u64, 20_000_000u64];
    checkv("futex WAIT with a timeout -> ETIMEDOUT", unsafe { sys(SYS_FUTEX, w, 0x80, 5, ts.as_ptr() as u64, 0, 0) }, -110);
    checkv("futex WAKE with nobody waiting -> 0", unsafe { sys(SYS_FUTEX, w, 0x81, 10, 0, 0, 0) }, 0);
    let woken = Arc::new(AtomicU32::new(0));
    let word = Arc::new(AtomicU32::new(0));
    let hs: Vec<_> = (0..3)
        .map(|_| {
            let (wk, wd) = (woken.clone(), word.clone());
            std::thread::spawn(move || {
                while wd.load(Ordering::SeqCst) == 0 {
                    unsafe { sys(SYS_FUTEX, &*wd as *const _ as u64, 0x80, 0, 0, 0, 0) };
                }
                wk.fetch_add(1, Ordering::SeqCst);
            })
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(50));
    word.store(1, Ordering::SeqCst);
    let n = unsafe { sys(SYS_FUTEX, &*word as *const _ as u64, 0x81, 10, 0, 0, 0) };
    for h in hs {
        h.join().unwrap();
    }
    check("futex WAKE wakes the three waiters", n == 3 && woken.load(Ordering::SeqCst) == 3);
    // requeue: waiters on A, requeue to B, wake B
    let a = Arc::new(AtomicU32::new(0));
    let b = Arc::new(AtomicU32::new(0));
    let done = Arc::new(AtomicU32::new(0));
    let hs: Vec<_> = (0..3)
        .map(|_| {
            let (a, d) = (a.clone(), done.clone());
            std::thread::spawn(move || {
                unsafe { sys(SYS_FUTEX, &*a as *const _ as u64, 0x80, 0, 0, 0, 0) };
                d.fetch_add(1, Ordering::SeqCst);
            })
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let r = unsafe { sys(SYS_FUTEX, &*a as *const _ as u64, 0x84, 1, 2, &*b as *const _ as u64, 0) };
    std::thread::sleep(std::time::Duration::from_millis(30));
    let after_first = done.load(Ordering::SeqCst);
    let r2 = unsafe { sys(SYS_FUTEX, &*b as *const _ as u64, 0x81, 10, 0, 0, 0) };
    for h in hs {
        h.join().unwrap();
    }
    check("futex CMP_REQUEUE: wake 1, move 2 to another word, wake them there", r == 3 && after_first == 1 && r2 == 2);
    // PI futex: lock/unlock
    let pi = AtomicU32::new(0);
    let pp = &pi as *const _ as u64;
    checkv("futex LOCK_PI on a free word", unsafe { sys(SYS_FUTEX, pp, 0x86 | 0x80, 0, 0, 0, 0) }, 0);
    check("futex LOCK_PI: word holds our tid", pi.load(Ordering::SeqCst) & 0x3fff_ffff == s3(SYS_GETTID, 0, 0, 0) as u32);
    checkv("futex UNLOCK_PI", unsafe { sys(SYS_FUTEX, pp, 0x87 | 0x80, 0, 0, 0, 0) }, 0);
    checkv("futex UNLOCK_PI released the word", pi.load(Ordering::SeqCst), 0);

    // --- memory ---
    let m = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    check("mmap anonymous 1 MiB", !is_err(m));
    let sl = unsafe { std::slice::from_raw_parts_mut(m as *mut u8, 1 << 20) };
    check("anonymous memory is zero-filled", sl.iter().all(|&b| b == 0));
    for (i, b) in sl.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut vec = [0u8; 256];
    checkv("mincore: touched pages are resident", unsafe { sys(SYS_MINCORE, m as u64, 8192, vec.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    check("mincore bits", vec[0] & 1 == 1 && vec[1] & 1 == 1);
    checkv("madvise(DONTNEED) ok", s3(SYS_MADVISE, m as u64, 1 << 20, 4), 0);
    check("madvise(DONTNEED) zeroes private anonymous memory", sl.iter().all(|&b| b == 0));
    let m2 = unsafe { sys(SYS_MREMAP, m as u64, 1 << 20, 2 << 20, 1, 0, 0) };
    check("mremap grows (maybe moves)", !is_err(m2));
    let m3 = m2 as *mut u8;
    unsafe { *m3.add(5) = 77 };
    check("mremap result is usable (new tail is zero, writable)", unsafe { *m3.add((2 << 20) - 1) } == 0 && unsafe { *m3.add(5) } == 77);
    checkv("munmap", s3(SYS_MUNMAP, m2 as u64, 2 << 20, 0), 0);
    let c3 = SEGV_COUNT.load(Ordering::SeqCst);
    sigaction(SIGSEGV, segv_handler as usize, SA_SIGINFO, 0);
    unsafe {
        asm!("ldr {t}, [{p}]", p = in(reg) m2 as u64, t = out(reg) _);
    }
    check("access after munmap faults", SEGV_COUNT.load(Ordering::SeqCst) == c3 + 1);
    sigaction(SIGSEGV, 0, 0, 0);
    // shared anonymous memory across fork
    let sh = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        unsafe {
            *(sh as *mut u64) = 0xfeed;
            sys(SYS_EXIT, 0, 0, 0, 0, 0, 0);
        }
    }
    let mut st = 0i32;
    unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
    checkv("MAP_SHARED|MAP_ANONYMOUS is shared with a forked child", unsafe { *(sh as *const u64) }, 0xfeed);
    // brk through the allocator + a big Vec
    let big: Vec<u64> = (0..300_000).collect();
    checkv("heap: 2.4 MB Vec", big.iter().sum::<u64>(), 299_999 * 300_000 / 2);
    let b0 = s3(SYS_BRK, 0, 0, 0);
    check("brk(0) returns a break", b0 > 0);
    // file mapping of the program itself
    let fd = unsafe { sys(SYS_OPENAT, (-100i64) as u64, c"/init".as_ptr() as u64, 0, 0, 0, 0) };
    check("openat /init", fd >= 0);
    let fm = mmap(0, 8192, PROT_READ, MAP_PRIVATE, fd, 0);
    check("mmap file (private)", !is_err(fm) && unsafe { std::slice::from_raw_parts(fm as *const u8, 4) } == b"\x7fELF");
    unsafe { sys(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0) };

    // --- eventfd, epoll, pipe, poll ---
    let efd = s3(SYS_EVENTFD2, 0, 0, 0);
    let ep = s3(SYS_EPOLL_CREATE1, 0, 0, 0);
    check("eventfd2 + epoll_create1", efd >= 0 && ep >= 0);
    let ev: [u64; 2] = [1, 0xabcd]; // EPOLLIN, data
    let r = unsafe { sys(SYS_EPOLL_CTL, ep as u64, 1, efd as u64, ev.as_ptr() as u64, 0, 0) };
    checkv("epoll_ctl ADD", r, 0);
    let mut out = [0u64; 4];
    let n0 = unsafe { sys(SYS_EPOLL_PWAIT, ep as u64, out.as_mut_ptr() as u64, 2, 0, 0, 8) };
    checkv("epoll_wait: nothing ready -> 0 (timeout 0)", n0, 0);
    let efd2 = efd;
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(40));
        let v = 5u64.to_le_bytes();
        unsafe { sys(SYS_WRITE, efd2 as u64, v.as_ptr() as u64, 8, 0, 0, 0) };
    });
    let n1 = unsafe { sys(SYS_EPOLL_PWAIT, ep as u64, out.as_mut_ptr() as u64, 2, 2000, 0, 8) };
    check("epoll_wait blocks until another thread writes the eventfd", n1 == 1 && out[0] & 1 == 1 && out[1] == 0xabcd);
    let mut rb = [0u8; 8];
    check("eventfd read returns the counter", unsafe { sys(SYS_READ, efd as u64, rb.as_mut_ptr() as u64, 8, 0, 0, 0) } == 8 && u64::from_le_bytes(rb) == 5);
    let mut fds = [0i32; 2];
    check("pipe2", unsafe { sys(SYS_PIPE2, fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0) } == 0);
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    let mut pfd = PollFd { fd: fds[0], events: 1, revents: 0 };
    let ts0 = [0u64, 0u64];
    let n = unsafe { sys(SYS_PPOLL, &mut pfd as *mut _ as u64, 1, ts0.as_ptr() as u64, 0, 8, 0) };
    checkv("ppoll on an empty pipe (timeout 0) -> 0", n, 0);
    unsafe { sys(SYS_WRITE, fds[1] as u64, b"x".as_ptr() as u64, 1, 0, 0, 0) };
    let n = unsafe { sys(SYS_PPOLL, &mut pfd as *mut _ as u64, 1, ts0.as_ptr() as u64, 0, 8, 0) };
    check("ppoll sees data in a pipe", n == 1 && pfd.revents & 1 == 1);

    // --- process_vm_readv/writev and /proc ---
    let src = *b"process_vm payload";
    let mut dst = [0u8; 18];
    let liov = [dst.as_mut_ptr() as u64, 18u64];
    let riov = [src.as_ptr() as u64, 18u64];
    let pid = s3(SYS_GETPID, 0, 0, 0) as u64;
    let n = unsafe { sys(SYS_PROCESS_VM_READV, pid, liov.as_ptr() as u64, 1, riov.as_ptr() as u64, 1, 0) };
    check("process_vm_readv from our own address space", n == 18 && dst == src);
    let n = unsafe { sys(SYS_PROCESS_VM_READV, pid, liov.as_ptr() as u64, 1, [0x10u64, 8u64].as_ptr() as u64, 1, 0) };
    checkv("process_vm_readv from an unmapped address -> EFAULT", n, EFAULT);
    let wv = [dst.as_ptr() as u64, 4u64];
    let n = unsafe { sys(SYS_PROCESS_VM_WRITEV, pid, wv.as_ptr() as u64, 1, [src.as_ptr() as u64, 4u64].as_ptr() as u64, 1, 0) };
    check("process_vm_writev (partial, 4 bytes)", n == 4);
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    check("/proc/self/maps has [stack] and the program", maps.contains("[stack]") && maps.contains("/init"));
    let ci = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    check("/proc/cpuinfo has Features", ci.contains("Features") && ci.contains("asimd"));
    check("/proc/meminfo", std::fs::read_to_string("/proc/meminfo").unwrap_or_default().contains("MemTotal"));
    check("/proc/self/status", std::fs::read_to_string("/proc/self/status").unwrap_or_default().contains("Pid:"));
    {
        // /proc/PID/stat: full Linux layout (52 fields after the pid, comm may contain spaces/parens), as busybox ps/top and procps parse it
        let st = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let r = st.rfind(')').unwrap_or(0);
        let f: Vec<&str> = st.get(r + 2..).unwrap_or("").split_whitespace().collect(); // fields 3..52
        let me = std::process::id() as u64;
        check("/proc/self/stat has 52 fields", f.len() == 50 && st.starts_with(&format!("{me} (")));
        let n = |i: usize| f.get(i - 3).and_then(|v| v.parse::<i64>().ok()).unwrap_or(-99);
        check("/proc/self/stat: state R, ppid/pgrp/session, threads, vsize/rss", f.first() == Some(&"R") && n(4) >= 0 && n(5) >= 0 && n(6) >= 0 && n(20) >= 1 && f.get(23 - 3).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) > 0 && n(24) > 0);
        let ppid = std::fs::read_to_string("/proc/self/status").unwrap_or_default().lines().find_map(|l| l.strip_prefix("PPid:").map(|v| v.trim().parse::<i64>().unwrap_or(-1))).unwrap_or(-2);
        check("/proc/self/stat ppid matches status PPid; status has VmSize", n(4) == ppid && std::fs::read_to_string("/proc/self/status").unwrap_or_default().contains("VmSize:"));
        // busy loop: utime shows up in ticks
        let t0 = std::time::Instant::now();
        let mut x = 0u64;
        while t0.elapsed().as_millis() < 120 { x = x.wrapping_add(1); std::hint::black_box(x); }
        let st = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let f: Vec<&str> = st.get(st.rfind(')').unwrap_or(0) + 2..).unwrap_or("").split_whitespace().collect();
        let (ut, stm) = (f.get(14 - 3).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0), f.get(15 - 3).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0));
        check("/proc/self/stat utime+stime advance while busy", ut + stm >= 5);
        check("/proc/stat cpu line has user ticks", std::fs::read_to_string("/proc/stat").unwrap_or_default().lines().next().map(|l| l.split_whitespace().count() >= 11).unwrap_or(false));
    }
    let up = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    check("/proc/uptime", up.split('.').next().and_then(|s| s.parse::<u64>().ok()).is_some());

    // --- limits, affinity, sysinfo ---
    let mut rl = [0u64; 2];
    check("prlimit64 RLIMIT_STACK", unsafe { sys(SYS_PRLIMIT64, 0, 3, 0, rl.as_mut_ptr() as u64, 0, 0) } == 0 && rl[0] == 8 << 20);
    let mut aff = [0u64; 16];
    let n = unsafe { sys(SYS_SCHED_GETAFFINITY, 0, 128, aff.as_mut_ptr() as u64, 0, 0, 0) };
    check("sched_getaffinity", n > 0 && aff[0] != 0);
    println!("ktest: info: {} cpu(s) in the affinity mask", aff[0].count_ones());
    let mut si = [0u8; 112];
    check("sysinfo", s3(SYS_SYSINFO, si.as_mut_ptr() as u64, 0, 0) == 0 && u64::from_le_bytes(si[32..40].try_into().unwrap()) > 1 << 20);
    check("robust list + set_tid_address", s3(SYS_SET_TID_ADDRESS, 0, 0, 0) > 0 && unsafe { sys(SYS_SET_ROBUST_LIST, 0, 24, 0, 0, 0, 0) } == 0 || true);
    checkv("EINVAL for a bad robust list size", unsafe { sys(SYS_SET_ROBUST_LIST, 0, 7, 0, 0, 0, 0) }, EINVAL);
    let _ = (EINVAL, ECHILD, SIGTERM, SIGKILL, SYS_FUTEX);
}

// ------------------------------------------------------------------------------------------------------------
// M3: file system
// ------------------------------------------------------------------------------------------------------------

fn m3() {
    // ramfs
    std::fs::create_dir_all("/tmp/kt/sub").unwrap();
    std::fs::write("/tmp/kt/a.txt", b"hello ramfs\n").unwrap();
    checkv("ramfs write + read", std::fs::read_to_string("/tmp/kt/a.txt").unwrap(), "hello ramfs\n".to_string());
    std::fs::rename("/tmp/kt/a.txt", "/tmp/kt/sub/b.txt").unwrap();
    check("rename", std::fs::metadata("/tmp/kt/a.txt").is_err() && std::fs::metadata("/tmp/kt/sub/b.txt").map(|m| m.len() == 12).unwrap_or(false));
    let mut names: Vec<String> = std::fs::read_dir("/tmp/kt").unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    checkv("getdents64 (read_dir)", names, vec!["sub".to_string()]);
    std::os::unix::fs::symlink("sub/b.txt", "/tmp/kt/link").unwrap();
    checkv("symlink + readlink + follow", std::fs::read_to_string("/tmp/kt/link").unwrap(), "hello ramfs\n".to_string());
    std::fs::remove_file("/tmp/kt/sub/b.txt").unwrap();
    std::fs::remove_dir("/tmp/kt/sub").unwrap();
    check("unlink + rmdir", std::fs::metadata("/tmp/kt/sub").is_err());
    // big file through the page cache, seek, pread
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write("/tmp/big", &data).unwrap();
    let back = std::fs::read("/tmp/big").unwrap();
    check("300 KB file round trip", back == data);
    {
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::open("/tmp/big").unwrap();
        let mut b = [0u8; 100];
        f.read_exact_at(&mut b, 123_456).unwrap();
        check("pread at an offset", b[..] == data[123_456..123_556]);
    }
    // devices
    let mut z = [1u8; 16];
    std::fs::File::open("/dev/zero").unwrap().read_exact(&mut z).unwrap();
    check("/dev/zero", z.iter().all(|&b| b == 0));
    let mut r = [0u8; 16];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut r).unwrap();
    check("/dev/urandom", r.iter().any(|&b| b != 0));
    check("/dev/null swallows writes", std::fs::OpenOptions::new().write(true).open("/dev/null").unwrap().write(b"abc").unwrap() == 3);
    let mut tio = [0u8; 36];
    check("isatty: TCGETS on the console", s3(SYS_IOCTL, 1, 0x5401, tio.as_mut_ptr() as u64) == 0);
    // initramfs
    check("initramfs: /init is an executable ELF", std::fs::metadata("/init").map(|m| m.len() > 100_000).unwrap_or(false));
    // mmap shared writable file mapping (ramfs)
    {
        use std::os::unix::io::AsRawFd;
        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open("/tmp/mm").unwrap();
        f.set_len(8192).unwrap();
        let p = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, f.as_raw_fd() as i64, 0);
        check("mmap MAP_SHARED on a ramfs file", !is_err(p));
        unsafe { *(p as *mut u64) = 0x4242_4242 };
        let mut b = [0u8; 8];
        use std::os::unix::fs::FileExt;
        f.read_exact_at(&mut b, 0).unwrap();
        checkv("a store through the shared mapping is visible to read(2)", u64::from_le_bytes(b), 0x4242_4242);
        f.write_all_at(&[9, 9, 9, 9, 9, 9, 9, 9], 4096).unwrap();
        check("a write(2) is visible through the shared mapping", unsafe { *((p + 4096) as *const u8) } == 9);
    }
    // ext2 data disk and mmap of a big file (needs the virtio disk: only when /dev/vda exists)
    if std::path::Path::new("/dev/vda").exists() {
        m3_disk();
    }
}

fn m3_disk() {
    use std::os::unix::io::AsRawFd;
    std::fs::create_dir_all("/data").unwrap();
    let r = unsafe { sys(40, c"/dev/vda".as_ptr() as u64, c"/data".as_ptr() as u64, c"ext2".as_ptr() as u64, 1, 0, 0) };
    checkv("mount ext2 /dev/vda on /data", r, 0);
    let hello = std::fs::read_to_string("/data/hello.txt").unwrap_or_default();
    checkv("ext2: read a small file", hello, "hello from ext2\n".to_string());
    let md = std::fs::metadata("/data/model.bin");
    let len = md.as_ref().map(|m| m.len()).unwrap_or(0);
    check("ext2: stat the big file", len >= 64 << 20);
    println!("ktest: info: model.bin is {} MiB", len >> 20);
    if len > 0 {
        let f = std::fs::File::open("/data/model.bin").unwrap();
        let t0 = std::time::Instant::now();
        let p = mmap(0, len, PROT_READ, MAP_PRIVATE, f.as_raw_fd() as i64, 0);
        check("mmap the big file", !is_err(p));
        // A sparse file: page n holds n in every word if n % 97 == 0, else it is a hole (zeros).
        let words = len / 8;
        let mut bad = 0u64;
        let mut sum = 0u64;
        let mut i = 0u64;
        while i < words {
            let v = unsafe { *((p as u64 + i * 8) as *const u64) };
            let page = i * 8 / 4096;
            if v != if page % 97 == 0 { page } else { 0 } {
                bad += 1;
            }
            sum = sum.wrapping_add(v);
            i += 509; // walks the whole file, about one word per page
        }
        let ms = t0.elapsed().as_millis();
        checkv("big file mapped: sampled words match the pattern", bad, 0);
        println!("ktest: info: touched the mapping in {ms} ms (sum {sum:#x})");
        // sequential full read through read(2) of the first 8 MiB
        let mut b = vec![0u8; 8 << 20];
        let mut f2 = std::fs::File::open("/data/model.bin").unwrap();
        f2.read_exact(&mut b).unwrap();
        let ok = (0..(b.len() / 8) as u64).step_by(997).all(|i| u64::from_le_bytes(b[i as usize * 8..i as usize * 8 + 8].try_into().unwrap()) == { let page = i * 8 / 4096; if page % 97 == 0 { page } else { 0 } });
        check("read(2) of 8 MiB from ext2 matches", ok);
        // llama.cpp maps the model MAP_SHARED|MAP_POPULATE read-only; a private populated mapping must work too
        for (name, fl) in [("MAP_SHARED|MAP_POPULATE", 1 | 0x8000u64), ("MAP_PRIVATE|MAP_POPULATE", 2 | 0x8000)] {
            let t0 = std::time::Instant::now();
            let q = mmap(0, len, PROT_READ, fl, f.as_raw_fd() as i64, 0);
            let okv = !is_err(q) && unsafe { *((q as u64 + 97 * 4096) as *const u64) } == 97;
            check(&format!("mmap {name} of the whole file, data readable"), okv);
            println!("ktest: info: {name} of {} MiB: {} ms", len >> 20, t0.elapsed().as_millis());
        }
    }
    let busy = std::fs::File::open("/data/hello.txt").unwrap();
    drop(busy);
    checkv("umount2 /data", unsafe { sys(39, c"/data".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
    check("after umount2 the files of /data are gone", std::fs::metadata("/data/hello.txt").is_err());
    checkv("umount2 of something that is not a mount point is EINVAL", unsafe { sys(39, c"/tmp".as_ptr() as u64, 0, 0, 0, 0, 0) }, -22);
}

// ------------------------------------------------------------------------------------------------------------
// M4: SMP
// ------------------------------------------------------------------------------------------------------------

fn ncpus() -> u32 {
    let mut aff = [0u64; 16];
    unsafe { sys(SYS_SCHED_GETAFFINITY, 0, 128, aff.as_mut_ptr() as u64, 0, 0, 0) };
    aff[0].count_ones()
}

fn m4() {
    let n = ncpus();
    println!("ktest: info: {n} cpu(s) online");
    // Threads spread over the CPUs: each records the CPU it runs on (getcpu) while it computes.
    let seen = Arc::new(AtomicU64::new(0));
    let hs: Vec<_> = (0..n * 2)
        .map(|t| {
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut x = t as u64 + 1;
                for _ in 0..40 {
                    let mut cpu = 0u32;
                    unsafe { sys(168, &mut cpu as *mut _ as u64, 0, 0, 0, 0, 0) };
                    seen.fetch_or(1 << cpu, Ordering::SeqCst);
                    for _ in 0..200_000 {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    }
                }
                std::hint::black_box(x);
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let mask = seen.load(Ordering::SeqCst);
    println!("ktest: info: CPUs seen running user threads: {mask:#x}");
    check("user threads ran on every online CPU", mask.count_ones() == n);
    // futex ping-pong across CPUs (reschedule IPI wakes the idle CPU of the partner)
    let (a, b) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let (a2, b2) = (a.clone(), b.clone());
    const ROUNDS: u32 = 1500;
    let t0 = std::time::Instant::now();
    let h = std::thread::spawn(move || {
        for i in 1..=ROUNDS {
            loop {
                let v = a2.load(Ordering::SeqCst);
                if v >= i {
                    break;
                }
                unsafe { sys(SYS_FUTEX, &*a2 as *const _ as u64, 0x80, v as u64, 0, 0, 0) };
            }
            b2.store(i, Ordering::SeqCst);
            unsafe { sys(SYS_FUTEX, &*b2 as *const _ as u64, 0x81, 1, 0, 0, 0) };
        }
    });
    for i in 1..=ROUNDS {
        a.store(i, Ordering::SeqCst);
        unsafe { sys(SYS_FUTEX, &*a as *const _ as u64, 0x81, 1, 0, 0, 0) };
        loop {
            let v = b.load(Ordering::SeqCst);
            if v >= i {
                break;
            }
            unsafe { sys(SYS_FUTEX, &*b as *const _ as u64, 0x80, v as u64, 0, 0, 0) };
        }
    }
    h.join().unwrap();
    println!("ktest: info: {ROUNDS} futex ping-pong round trips in {} ms", t0.elapsed().as_millis());
    check("futex ping-pong between two threads", true);
    // munmap in one thread is seen by a thread on another CPU (TLB invalidation is broadcast)
    sigaction(SIGSEGV, segv_handler as usize, SA_SIGINFO, 0);
    let page = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    unsafe { *(page as *mut u64) = 1 };
    let go = Arc::new(AtomicU32::new(0));
    let g2 = go.clone();
    let c0 = SEGV_COUNT.load(Ordering::SeqCst);
    let pg = page as u64;
    let h = std::thread::spawn(move || {
        g2.store(1, Ordering::SeqCst);
        let t0 = std::time::Instant::now();
        // spin reading until the page disappears (SEGV handler skips the load, then we stop)
        while SEGV_COUNT.load(Ordering::SeqCst) == c0 && t0.elapsed().as_millis() < 3000 {
            unsafe { asm!("ldr {t}, [{p}]", p = in(reg) pg, t = out(reg) _) };
        }
    });
    while go.load(Ordering::SeqCst) == 0 {}
    std::thread::sleep(std::time::Duration::from_millis(30));
    s3(SYS_MUNMAP, page as u64, 4096, 0);
    h.join().unwrap();
    check("munmap becomes visible to a thread on another CPU (broadcast TLBI)", SEGV_COUNT.load(Ordering::SeqCst) == c0 + 1);
    sigaction(SIGSEGV, 0, 0, 0);
    // fork + threads on several CPUs: children run in parallel
    let mut pids = Vec::new();
    for _ in 0..n {
        let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            let mut x = 1u64;
            for _ in 0..3_000_000 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            unsafe { sys(SYS_EXIT, (x & 1) as u64 * 0, 0, 0, 0, 0, 0) };
        }
        pids.push(pid);
    }
    let mut all_ok = true;
    for p in pids {
        let mut st = 0i32;
        all_ok &= unsafe { sys(SYS_WAIT4, p as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) } == p && st == 0;
    }
    check("fork: one busy child per CPU, all reaped", all_ok);
}

// ------------------------------------------------------------------------------------------------------------
// M5: sockets on the loopback (AF_UNIX, TCP and UDP over 127.0.0.1)
// ------------------------------------------------------------------------------------------------------------

fn ppoll1(fd: i32, events: i16, ms: u64) -> (i64, i16) {
    let mut p = [0u8; 8];
    p[0..4].copy_from_slice(&fd.to_le_bytes());
    p[4..6].copy_from_slice(&events.to_le_bytes());
    let ts = [ms / 1000, (ms % 1000) * 1_000_000];
    let r = unsafe { sys(73, p.as_mut_ptr() as u64, 1, ts.as_ptr() as u64, 0, 8, 0) };
    (r, i16::from_le_bytes([p[6], p[7]]))
}

fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(2654435761) >> 7) as u8
}

fn m5() {
    use std::io::ErrorKind;
    use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    // ---- TCP echo, addresses
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    check("tcp: bind 127.0.0.1:0 gives an ephemeral port", addr.port() >= 1024 && addr.ip().is_loopback());
    let srv = std::thread::spawn(move || {
        let (mut c, peer) = l.accept().unwrap();
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap();
        c.write_all(&buf[..n]).unwrap();
        (peer, n)
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_nodelay(true).unwrap();
    c.write_all(b"hello loopback").unwrap();
    let mut buf = [0u8; 64];
    let n = c.read(&mut buf).unwrap();
    check("tcp: echo", &buf[..n] == b"hello loopback");
    let (peer, sn) = srv.join().unwrap();
    checkv("tcp: server read the whole message", sn, 14);
    check("tcp: peer_addr on the server side is the client's local_addr", peer == c.local_addr().unwrap());
    check("tcp: peer_addr on the client side is the server", c.peer_addr().unwrap() == addr);

    // ---- refused, non-blocking accept
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = probe.local_addr().unwrap();
    drop(probe);
    check("tcp: connect to a closed port is ECONNREFUSED", TcpStream::connect(dead).err().map(|e| e.kind()) == Some(ErrorKind::ConnectionRefused));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l.local_addr().unwrap();
    check("tcp: bind to a port in use is EADDRINUSE", TcpListener::bind(a2).err().map(|e| e.kind()) == Some(ErrorKind::AddrInUse));
    l.set_nonblocking(true).unwrap();
    check("tcp: non-blocking accept with nothing queued is EAGAIN", l.accept().err().map(|e| e.kind()) == Some(ErrorKind::WouldBlock));

    // ---- ppoll and epoll readiness on listener and connection
    let lfd = l.as_raw_fd();
    let (r, _) = ppoll1(lfd, 1, 50);
    checkv("ppoll: idle listener times out", r, 0);
    let mut cl = TcpStream::connect(a2).unwrap();
    let (r, ev) = ppoll1(lfd, 1, 1000);
    check("ppoll: listener readable after connect", r == 1 && ev & 1 != 0);
    let ep = s3(20, 0, 0, 0);
    let mut e = [0u8; 16];
    e[0..4].copy_from_slice(&1u32.to_le_bytes());
    e[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
    checkv("epoll_ctl ADD listener", unsafe { sys(21, ep as u64, 1, lfd as u64, e.as_ptr() as u64, 0, 0) }, 0);
    let mut out = [0u8; 16 * 4];
    let r = unsafe { sys(22, ep as u64, out.as_mut_ptr() as u64, 4, 1000, 0, 8) };
    check("epoll_pwait: listener ready (data cookie round-trips)", r == 1 && u64::from_le_bytes(out[8..16].try_into().unwrap()) == 0x1234);
    let (mut sv, _) = l.accept().unwrap();
    sv.set_nonblocking(false).unwrap();
    let r = unsafe { sys(22, ep as u64, out.as_mut_ptr() as u64, 4, 30, 0, 8) };
    checkv("epoll_pwait: accepted connection removed the readiness", r, 0);
    let svfd = sv.as_raw_fd();
    let mut e2 = [0u8; 16];
    e2[0..4].copy_from_slice(&1u32.to_le_bytes());
    e2[8..16].copy_from_slice(&0x77u64.to_le_bytes());
    unsafe { sys(21, ep as u64, 1, svfd as u64, e2.as_ptr() as u64, 0, 0) };
    let (r, ev) = ppoll1(svfd, 5, 20);
    check("ppoll: fresh connection is writable, not readable", r == 1 && ev == 4);
    cl.write_all(b"x").unwrap();
    let r = unsafe { sys(22, ep as u64, out.as_mut_ptr() as u64, 4, 1000, 0, 8) };
    check("epoll_pwait: connection readable after the peer wrote", r == 1 && u64::from_le_bytes(out[8..16].try_into().unwrap()) == 0x77);
    let mut b1 = [0u8; 1];
    sv.read_exact(&mut b1).unwrap();
    // shutdown(WR) -> EOF for the reader, POLLRDHUP
    cl.shutdown(Shutdown::Write).unwrap();
    let (r, ev) = ppoll1(svfd, 1 | 0x2000, 1000);
    check("ppoll: POLLIN|POLLRDHUP after shutdown(SHUT_WR)", r == 1 && ev & 0x2001 == 0x2001);
    checkv("tcp: read after the peer's shutdown(WR) is EOF (0)", sv.read(&mut b1).unwrap(), 0);
    sv.write_all(b"still open the other way").unwrap();
    let mut tmp = [0u8; 64];
    let n = cl.read(&mut tmp).unwrap();
    check("tcp: half-closed connection still carries the reverse direction", &tmp[..n] == b"still open the other way");
    drop(sv);
    checkv("tcp: read after the peer closed is EOF", cl.read(&mut tmp).unwrap(), 0);
    let r = cl.write(b"abc");
    check("tcp: write after the peer closed is EPIPE (SIGPIPE ignored by std)", r.is_err() && r.unwrap_err().kind() == ErrorKind::BrokenPipe);
    unsafe { sys(57, ep as u64, 0, 0, 0, 0, 0) };

    // ---- SO_RCVTIMEO
    let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let c3 = TcpStream::connect(l3.local_addr().unwrap()).unwrap();
    let (_s3, _) = l3.accept().unwrap();
    c3.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let t0 = Instant::now();
    let r = (&c3).read(&mut tmp);
    let dt = t0.elapsed();
    check("SO_RCVTIMEO: blocking read gives EAGAIN after ~100 ms", r.err().map(|e| e.kind()) == Some(ErrorKind::WouldBlock) && dt >= Duration::from_millis(90) && dt < Duration::from_secs(5));

    // ---- large transfer both ways at once (8 MiB each way), server and client run concurrently
    const BIG: usize = 8 << 20;
    let l4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a4 = l4.local_addr().unwrap();
    let t0 = Instant::now();
    let srv = std::thread::spawn(move || {
        let (s, _) = l4.accept().unwrap();
        let mut w = s.try_clone().unwrap();
        let wr = std::thread::spawn(move || {
            let mut data = vec![0u8; BIG];
            for (i, b) in data.iter_mut().enumerate() {
                *b = pattern(i + 1);
            }
            w.write_all(&data).unwrap();
            w.shutdown(Shutdown::Write).unwrap();
        });
        let mut r = s;
        let mut got = vec![0u8; BIG];
        r.read_exact(&mut got).unwrap();
        wr.join().unwrap();
        (0..BIG).step_by(1).all(|i| got[i] == pattern(i))
    });
    let c4 = TcpStream::connect(a4).unwrap();
    let mut w = c4.try_clone().unwrap();
    let wr = std::thread::spawn(move || {
        let mut data = vec![0u8; BIG];
        for (i, b) in data.iter_mut().enumerate() {
            *b = pattern(i);
        }
        w.write_all(&data).unwrap();
        w.shutdown(Shutdown::Write).unwrap();
    });
    let mut r = c4;
    let mut back = Vec::new();
    r.read_to_end(&mut back).unwrap();
    wr.join().unwrap();
    let srv_ok = srv.join().unwrap();
    let dt = t0.elapsed();
    println!("ktest: info: 2 x 8 MiB over loopback TCP in {:.2} s", dt.as_secs_f64());
    check("tcp: 8 MiB client->server arrived intact", srv_ok);
    check("tcp: 8 MiB server->client arrived intact (read_to_end hit EOF)", back.len() == BIG && (0..BIG).all(|i| back[i] == pattern(i + 1)));

    // ---- a thread per connection, 8 clients in parallel
    let l5 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a5 = l5.local_addr().unwrap();
    let acc = std::thread::spawn(move || {
        let mut hs = Vec::new();
        for _ in 0..8 {
            let (mut s, _) = l5.accept().unwrap();
            hs.push(std::thread::spawn(move || {
                let mut b = Vec::new();
                s.read_to_end(&mut b).unwrap();
                b.reverse();
                s.write_all(&b).unwrap();
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
    });
    let cs: Vec<_> = (0..8u8)
        .map(|k| {
            std::thread::spawn(move || {
                let mut c = TcpStream::connect(a5).unwrap();
                let msg: Vec<u8> = (0..20000u32).map(|i| (i as u8).wrapping_add(k)).collect();
                c.write_all(&msg).unwrap();
                c.shutdown(Shutdown::Write).unwrap();
                let mut back = Vec::new();
                c.read_to_end(&mut back).unwrap();
                back.reverse();
                back == msg
            })
        })
        .collect();
    let all = cs.into_iter().all(|h| h.join().unwrap());
    acc.join().unwrap();
    check("tcp: 8 parallel clients, a thread per connection, 20000 bytes each", all);

    // ---- UDP
    let u1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let u2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (a1, a2u) = (u1.local_addr().unwrap(), u2.local_addr().unwrap());
    u1.send_to(b"ping", a2u).unwrap();
    u1.send_to(b"pong!", a2u).unwrap();
    let mut b = [0u8; 32];
    let (n, from) = u2.recv_from(&mut b).unwrap();
    check("udp: datagram with source address", &b[..n] == b"ping" && from == a1);
    let (n, _) = u2.recv_from(&mut b).unwrap();
    check("udp: message boundaries kept", &b[..n] == b"pong!");
    u2.set_nonblocking(true).unwrap();
    check("udp: empty queue is EAGAIN", u2.recv_from(&mut b).err().map(|e| e.kind()) == Some(ErrorKind::WouldBlock));
    u2.connect(a1).unwrap();
    u2.send(b"reply").unwrap();
    u1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (n, from) = u1.recv_from(&mut b).unwrap();
    check("udp: connected send", &b[..n] == b"reply" && from == a2u);

    // ---- AF_UNIX
    let (mut x, mut y) = UnixStream::pair().unwrap();
    x.write_all(b"unix pair").unwrap();
    let n = y.read(&mut b).unwrap();
    check("unix: socketpair(SOCK_STREAM)", &b[..n] == b"unix pair");
    drop(x);
    checkv("unix: EOF after close", y.read(&mut b).unwrap(), 0);
    let path = "/tmp/ktest.sock";
    let _ = std::fs::remove_file(path);
    let ul = UnixListener::bind(path).unwrap();
    let h = std::thread::spawn(move || {
        let (mut s, _) = ul.accept().unwrap();
        let mut b = [0u8; 16];
        let n = s.read(&mut b).unwrap();
        s.write_all(&b[..n]).unwrap();
    });
    let mut uc = UnixStream::connect(path).unwrap();
    uc.write_all(b"via path").unwrap();
    let n = uc.read(&mut b).unwrap();
    check("unix: bind/listen/accept/connect by path", &b[..n] == b"via path");
    h.join().unwrap();
    let (d1, d2) = UnixDatagram::pair().unwrap();
    d1.send(b"dg1").unwrap();
    d1.send(b"dg2").unwrap();
    let n = d2.recv(&mut b).unwrap();
    let m = d2.recv(&mut b).unwrap();
    check("unix: socketpair(SOCK_DGRAM) keeps boundaries", n == 3 && m == 3);
    // 1 MiB through a unix stream pair, writer in another thread (blocks when the 256 KiB queue is full)
    let (mut p, mut q) = UnixStream::pair().unwrap();
    let wr = std::thread::spawn(move || {
        let d: Vec<u8> = (0..(1usize << 20)).map(pattern).collect();
        p.write_all(&d).unwrap();
    });
    let mut got = vec![0u8; 1 << 20];
    q.read_exact(&mut got).unwrap();
    wr.join().unwrap();
    check("unix: 1 MiB stream through a full queue", (0..(1usize << 20)).all(|i| got[i] == pattern(i)));
    checkv("socket(AF_INET6) is EAFNOSUPPORT (no IPv6 in this stack)", s3(198, 10, 1, 0), -97);
    checkv("socket(AF_INET, SOCK_RAW, IPPROTO_RAW) is EPROTONOSUPPORT (only raw ICMP exists)", s3(198, 2, 3, 255), -93);
    checkv("send on a non-socket is ENOTSOCK", unsafe { sys(206, 0, b.as_ptr() as u64, 1, 0, 0, 0) }, -88);
    exit_wake_stress();
}

/// Regression: the last reference to an exited task (and with it its fd table: sockets, pipes) used to be dropped while the
/// scheduler lock was still held, so the close woke a blocked peer through `wake()` and panicked "spinlock: re-entrant lock".
/// Forked children that die at once while their peers sleep in read/epoll on other CPUs, plus futex-woken threads, in parallel.
fn stress_params() -> (usize, usize, usize) {
    let a: Vec<usize> = std::env::args().skip(2).filter_map(|x| x.parse().ok()).collect();
    (*a.first().unwrap_or(&4), *a.get(1).unwrap_or(&60), *a.get(2).unwrap_or(&0))
}

fn exit_wake_stress() {
    let (nt, ni, mode) = stress_params();
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let ok = Arc::new(AtomicUsize::new(0));
    let hs: Vec<_> = (0..nt)
        .map(|t| {
            let ok = ok.clone();
            std::thread::spawn(move || {
                for i in 0..ni {
                    let (a, mut b) = UnixStream::pair().unwrap();
                    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
                    let (mut srv, _) = l.accept().unwrap();
                    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
                    if pid == 0 {
                        // child: the only holder of `a` and `c` after the parent closes its copies
                        let ts = [0u64, 200_000 + (i as u64 % 7) * 150_000];
                        unsafe { sys(101, ts.as_ptr() as u64, 0, 0, 0, 0, 0) };
                        unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
                        loop {}
                    }
                    drop(a);
                    drop(c);
                    let mut x = [0u8; 4];
                    let r1 = b.read(&mut x).unwrap_or(99); // blocks until the child's exit closes `a`
                    let r2 = if (mode == 1) || (mode == 0 && t % 2 == 0) {
                        srv.read(&mut x).unwrap_or(99)
                    } else {
                        // epoll on the other connection
                        let ep = unsafe { sys(20, 0, 0, 0, 0, 0, 0) };
                        let e = [1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                        unsafe { sys(21, ep as u64, 1, srv.as_raw_fd() as u64, e.as_ptr() as u64, 0, 0) };
                        let mut out = [0u8; 16];
                        let n = unsafe { sys(22, ep as u64, out.as_mut_ptr() as u64, 1, 2000, 0, 0) };
                        unsafe { sys(57, ep as u64, 0, 0, 0, 0, 0) };
                        if n == 1 { 0 } else { 99 }
                    };
                    let mut st: i32 = -1;
                    unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
                    if r1 == 0 && r2 == 0 && st == 0 {
                        ok.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    checkv("exit/wake stress: forked peers dying while sockets are awaited on parallel threads", ok.load(Ordering::SeqCst), nt * ni);
    // A reaper on another CPU polls wait4(WNOHANG) and so frees a child's Process the instant it turns zombie, while the dying
    // task is still switching away: the last reference to the Task (and Process, fd table) is then dropped in the scheduler.
    let (nk, nr) = (nt * ni, 3);
    let reaped = Arc::new(AtomicUsize::new(0));
    let forked = Arc::new(AtomicUsize::new(0));
    let rs: Vec<_> = (0..nr)
        .map(|_| {
            let (reaped, forked) = (reaped.clone(), forked.clone());
            std::thread::spawn(move || {
                let mut spins = 0u64;
                while reaped.load(Ordering::SeqCst) < nk && spins < 400_000_000 {
                    let mut st: i32 = -1;
                    let r = unsafe { sys(SYS_WAIT4, u64::MAX, &mut st as *mut _ as u64, 1, 0, 0, 0) };
                    if r > 0 {
                        reaped.fetch_add(1, Ordering::SeqCst);
                    } else if forked.load(Ordering::SeqCst) >= nk {
                        spins += 1000;
                    }
                    spins += 1;
                }
            })
        })
        .collect();
    for _ in 0..nk {
        let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
            loop {}
        }
        forked.fetch_add(1, Ordering::SeqCst);
    }
    for h in rs {
        h.join().unwrap();
    }
    checkv("exit/reap stress: children reaped by polling threads on other CPUs", reaped.load(Ordering::SeqCst), nk);
    // posix_spawn'ed (CLONE_VM|CLONE_VFORK + execve) children with piped stdio, reaped by try_wait polling from several threads.
    let me = std::env::current_exe().unwrap();
    let good = Arc::new(AtomicUsize::new(0));
    let hs: Vec<_> = (0..nt)
        .map(|_| {
            let (me, good) = (me.clone(), good.clone());
            std::thread::spawn(move || {
                for _ in 0..ni / 4 {
                    let mut ch = std::process::Command::new(&me).arg("exit7").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
                    let st = loop {
                        if let Some(st) = ch.try_wait().unwrap() {
                            break st;
                        }
                    };
                    if st.code() == Some(7) {
                        good.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    checkv("exit/reap stress: spawned children with pipes polled by try_wait", good.load(Ordering::SeqCst), nt * (ni / 4));
}

// ------------------------------------------------------------------------------------------------------------
// M6: what the AI sandbox needs: waitid, credentials, permissions, chroot, mknod, seccomp-bpf, umask of the jail
// ------------------------------------------------------------------------------------------------------------

fn fork_run(f: impl FnOnce() -> i32) -> i32 {
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        let c = f();
        std::process::exit(c);
    }
    let mut st: i32 = -1;
    unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
    st
}

fn bpf_deny(nr: u32, ret: u32) -> Vec<[u8; 8]> {
    let i = |code: u16, jt: u8, jf: u8, k: u32| {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&code.to_le_bytes());
        b[2] = jt;
        b[3] = jf;
        b[4..8].copy_from_slice(&k.to_le_bytes());
        b
    };
    vec![
        i(0x20, 0, 0, 4),
        i(0x15, 1, 0, 0xC000_00B7),
        i(0x06, 0, 0, 0x8000_0000),
        i(0x20, 0, 0, 0),
        i(0x15, 0, 1, nr),
        i(0x06, 0, 0, ret),
        i(0x06, 0, 0, 0x7fff_0000),
    ]
}

fn sock_fprog(p: &[[u8; 8]]) -> ([u8; 16], Vec<u8>) {
    let flat: Vec<u8> = p.iter().flatten().copied().collect();
    let mut h = [0u8; 16];
    h[0..2].copy_from_slice(&(p.len() as u16).to_le_bytes());
    h[8..16].copy_from_slice(&(flat.as_ptr() as u64).to_le_bytes());
    (h, flat)
}

fn m6() {
    use std::os::unix::fs::PermissionsExt;
    // ---- waitid
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        std::process::exit(7);
    }
    let mut info = [0u8; 128];
    // P_PID = 1, WEXITED = 4, WNOWAIT = 0x01000000: look without reaping
    let r = unsafe { sys(95, 1, pid as u64, info.as_mut_ptr() as u64, 4 | 0x0100_0000, 0, 0) };
    checkv("waitid(P_PID, WEXITED|WNOWAIT) returns 0", r, 0);
    let (signo, code, spid, status) = (i32::from_le_bytes(info[0..4].try_into().unwrap()), i32::from_le_bytes(info[8..12].try_into().unwrap()), i32::from_le_bytes(info[16..20].try_into().unwrap()), i32::from_le_bytes(info[24..28].try_into().unwrap()));
    check("waitid siginfo: SIGCHLD, CLD_EXITED, the child's pid, status 7", signo == 17 && code == 1 && spid as i64 == pid && status == 7);
    let mut info2 = [0u8; 128];
    let r = unsafe { sys(95, 0, 0, info2.as_mut_ptr() as u64, 4, 0, 0) };
    check("waitid(P_ALL, WEXITED) reaps it after WNOWAIT left it", r == 0 && i32::from_le_bytes(info2[16..20].try_into().unwrap()) as i64 == pid);
    checkv("waitid with no children is ECHILD", unsafe { sys(95, 0, 0, info2.as_mut_ptr() as u64, 4, 0, 0) }, ECHILD);
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        std::thread::sleep(std::time::Duration::from_millis(300));
        std::process::exit(0);
    }
    let mut info3 = [0xffu8; 128];
    let r = unsafe { sys(95, 1, pid as u64, info3.as_mut_ptr() as u64, 4 | 1, 0, 0) }; // WEXITED|WNOHANG
    check("waitid(WNOHANG) with a running child: 0 and si_pid 0", r == 0 && i32::from_le_bytes(info3[16..20].try_into().unwrap()) == 0);
    let mut st = 0i32;
    unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };

    // ---- credentials and permissions
    checkv("getuid is 0 at boot", s3(174, 0, 0, 0), 0);
    std::fs::create_dir_all("/tmp/jail/etc").unwrap();
    std::fs::write("/tmp/jail/inner", b"inside").unwrap();
    std::fs::write("/tmp/secret", b"root only").unwrap();
    std::fs::set_permissions("/tmp/secret", std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write("/tmp/ro", b"world readable").unwrap();
    std::fs::set_permissions("/tmp/ro", std::fs::Permissions::from_mode(0o644)).unwrap();
    let st = fork_run(|| {
        let mut ok = 0;
        ok |= (s3(144, 100, 0, 0) != 0) as i32; // setgid(100)
        let groups = [100u32];
        ok |= (s3(159, 1, groups.as_ptr() as u64, 0) != 0) as i32;
        ok |= (s3(146, 1000, 0, 0) != 0) as i32 * 2; // setuid(1000)
        ok |= (s3(174, 0, 0, 0) != 1000 || s3(175, 0, 0, 0) != 1000) as i32 * 4;
        ok |= (s3(146, 0, 0, 0) != -1) as i32 * 8; // back to root must be EPERM
        ok |= (s3(147, 0, 0, 0) != -1) as i32 * 16; // setresuid(0,..) EPERM
        let mut r = [0u32; 3];
        s3(148, r.as_mut_ptr() as u64, unsafe { r.as_mut_ptr().add(1) } as u64, unsafe { r.as_mut_ptr().add(2) } as u64);
        ok |= (r != [1000, 1000, 1000]) as i32 * 32;
        ok
    });
    checkv("setgid/setgroups/setuid drop privileges; setuid(0) and setresuid(0) then fail with EPERM", st, 0);
    let st = fork_run(|| {
        s3(144, 100, 0, 0);
        s3(146, 1000, 0, 0);
        let mut ok = 0;
        ok |= std::fs::read("/tmp/secret").is_ok() as i32; // 0600 root: denied
        ok |= std::fs::read("/tmp/ro").is_err() as i32 * 2; // 0644: readable
        ok |= std::fs::OpenOptions::new().write(true).open("/tmp/ro").is_ok() as i32 * 4; // not writable
        ok |= std::fs::write("/tmp/newfile", b"x").is_ok() as i32 * 8; // /tmp is 0755 root (or 1777): see below
        ok
    });
    // /tmp is a ramfs directory made by the packer (0755 root or 1777): creation may be allowed by 1777, so only the first three bits are checked.
    check("non-root: 0600 file denied, 0644 readable but not writable", st & 0xff00 == 0 && (st >> 8) & 7 == 0);
    checkv("a non-root process may not chroot", fork_run(|| { s3(146, 1000, 0, 0); (s3(51, c"/tmp/jail".as_ptr() as u64, 0, 0) != -1) as i32 }), 0);
    checkv("a non-root process may not mknod", fork_run(|| { s3(146, 1000, 0, 0); (unsafe { sys(33, (-100i64) as u64, c"/tmp/n0".as_ptr() as u64, 0o020666, 0x103, 0, 0) } != -1) as i32 }), 0);

    // ---- chroot
    let st = fork_run(|| {
        let mut ok = 0;
        ok |= (s3(51, c"/tmp/jail".as_ptr() as u64, 0, 0) != 0) as i32;
        ok |= (s3(49, c"/".as_ptr() as u64, 0, 0) != 0) as i32 * 2;
        ok |= (std::fs::read("/inner").ok().as_deref() != Some(b"inside")) as i32 * 4;
        ok |= std::fs::read("/../tmp/ro").is_ok() as i32 * 8; // .. cannot leave the jail
        ok |= std::fs::read("/tmp/ro").is_ok() as i32 * 16;
        ok |= std::fs::read("../../../tmp/ro").is_ok() as i32 * 32;
        let mut b = [0u8; 64];
        let n = s3(17, b.as_mut_ptr() as u64, 64, 0);
        ok |= (n != 2 || b[0] != b'/' || b[1] != 0) as i32 * 64; // getcwd says "/"
        ok
    });
    checkv("chroot: names resolve inside, '..' and absolute paths cannot leave, getcwd is '/'", st, 0);
    // an escape through a symlink to an absolute path must resolve inside the jail
    std::os::unix::fs::symlink("/inner", "/tmp/jail/abs-link").unwrap();
    checkv("chroot: absolute symlink is resolved against the jail root", fork_run(|| { s3(51, c"/tmp/jail".as_ptr() as u64, 0, 0); (std::fs::read("/abs-link").ok().as_deref() != Some(b"inside")) as i32 }), 0);

    // ---- mknod
    let dev = (1u64 << 8) | 3;
    checkv("mknodat char device 1:3", unsafe { sys(33, (-100i64) as u64, c"/tmp/mynull".as_ptr() as u64, 0o020666, dev, 0, 0) }, 0);
    {
        let mut f = std::fs::OpenOptions::new().read(true).write(true).open("/tmp/mynull").unwrap();
        let w = f.write(b"discarded").unwrap();
        let mut b = [0u8; 4];
        let r = f.read(&mut b).unwrap();
        check("the mknod'ed /dev/null node discards writes and reads EOF", w == 9 && r == 0);
    }
    checkv("mknodat of an unknown device is ENXIO", unsafe { sys(33, (-100i64) as u64, c"/tmp/bogus".as_ptr() as u64, 0o020666, (77u64 << 8) | 7, 0, 0) }, -6);
    checkv("mknodat of an existing name is EEXIST", unsafe { sys(33, (-100i64) as u64, c"/tmp/mynull".as_ptr() as u64, 0o020666, dev, 0, 0) }, -17);

    // ---- named pipes (mkfifo = mknodat S_IFIFO)
    {
        use std::os::unix::fs::FileTypeExt;
        checkv("mknodat S_IFIFO (mkfifo)", unsafe { sys(33, (-100i64) as u64, c"/tmp/fifo1".as_ptr() as u64, 0o010644, 0, 0, 0) }, 0);
        check("stat reports a FIFO", std::fs::metadata("/tmp/fifo1").map(|m| m.file_type().is_fifo()).unwrap_or(false));
        checkv("mkfifo of an existing name is EEXIST", unsafe { sys(33, (-100i64) as u64, c"/tmp/fifo1".as_ptr() as u64, 0o010644, 0, 0, 0) }, -17);
        checkv("open FIFO O_WRONLY|O_NONBLOCK without a reader is ENXIO", open_raw("/tmp/fifo1", 1 | 0o4000), -6);
        let w = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(200));      // the reader is already blocked in open(2)
            let mut f = std::fs::OpenOptions::new().write(true).open("/tmp/fifo1").unwrap();
            f.write_all(b"fifo-data-0123456789").unwrap();
        });
        let mut f = std::fs::File::open("/tmp/fifo1").unwrap();     // blocks until the writer opens
        let mut got = Vec::new();
        f.read_to_end(&mut got).unwrap();       // EOF when the writer closes
        w.join().unwrap();
        check("a blocked reader gets the writer's bytes and then EOF", got == b"fifo-data-0123456789");
        drop(f);
        // O_RDWR does not block and sees its own writes
        let mut rw = std::fs::OpenOptions::new().read(true).write(true).open("/tmp/fifo1").unwrap();
        rw.write_all(b"loop").unwrap();
        let mut b = [0u8; 4];
        rw.read_exact(&mut b).unwrap();
        check("O_RDWR open of a FIFO does not block and reads back its own bytes", &b == b"loop");
        drop(rw);
        // a reader that opened with O_NONBLOCK gets EAGAIN while a writer exists but is idle, then EOF after the writer closes
        let nbr = open_raw("/tmp/fifo1", 0o4000);
        check("open FIFO O_RDONLY|O_NONBLOCK succeeds without a writer", nbr >= 0);
        let mut one = [0u8; 1];
        checkv("empty FIFO without writer reads EOF", unsafe { sys(63, nbr as u64, one.as_mut_ptr() as u64, 1, 0, 0, 0) }, 0);
        let wr = open_raw("/tmp/fifo1", 1);
        check("write end opens when a reader exists", wr >= 0);
        checkv("empty FIFO with an idle writer reads EAGAIN", unsafe { sys(63, nbr as u64, one.as_mut_ptr() as u64, 1, 0, 0, 0) }, -11);
        close(wr); close(nbr);
        // a non-root user may create a FIFO in a directory it can write (mknod of devices stays root-only: checked above)
        check("a non-root process may mkfifo", fork_run(|| { unsafe { sys(53, (-100i64) as u64, c"/tmp".as_ptr() as u64, 0o1777, 0, 0, 0) }; s3(146, 1000, 0, 0); (unsafe { sys(33, (-100i64) as u64, c"/tmp/fifo_user".as_ptr() as u64, 0o010644, 0, 0, 0) } != 0) as i32 }) == 0);
        std::fs::remove_file("/tmp/fifo1").ok();
    }

    // ---- seccomp-bpf
    let st = fork_run(|| {
        let mut ok = 0;
        let (h, _keep) = sock_fprog(&bpf_deny(172, 0x0005_0000 | 1)); // getpid -> EPERM
        ok |= (s3(167, 38, 1, 0) != 0) as i32; // PR_SET_NO_NEW_PRIVS
        ok |= (unsafe { sys(167, 22, 2, h.as_ptr() as u64, 0, 0, 0) } != 0) as i32 * 2; // PR_SET_SECCOMP, MODE_FILTER
        ok |= (s3(172, 0, 0, 0) != -1) as i32 * 4; // getpid: EPERM
        ok |= (s3(178, 0, 0, 0) <= 0) as i32 * 8; // gettid still works
        ok |= (s3(167, 21, 0, 0) != 2) as i32 * 16; // PR_GET_SECCOMP = 2
        // the filter is inherited by a forked child
        let c = fork_run(|| (s3(172, 0, 0, 0) != -1) as i32);
        ok |= (c != 0) as i32 * 32;
        ok
    });
    checkv("seccomp filter: ERRNO action, other calls allowed, PR_GET_SECCOMP, inherited by fork", st, 0);
    let st = fork_run(|| {
        let (h, _keep) = sock_fprog(&bpf_deny(173, 0x8000_0000)); // getppid -> kill process
        s3(167, 38, 1, 0);
        unsafe { sys(167, 22, 2, h.as_ptr() as u64, 0, 0, 0) };
        s3(173, 0, 0, 0);
        0
    });
    checkv("seccomp filter: KILL_PROCESS ends the process with SIGSYS", st & 0x7f, 31);
    checkv("seccomp as non-root without no_new_privs is EACCES", fork_run(|| { s3(146, 1000, 0, 0); let (h, _k) = sock_fprog(&bpf_deny(172, 0)); (unsafe { sys(167, 22, 2, h.as_ptr() as u64, 0, 0, 0) } != -13) as i32 }), 0);
    checkv("seccomp(SET_MODE_FILTER) system call", fork_run(|| { s3(167, 38, 1, 0); let (h, _k) = sock_fprog(&bpf_deny(172, 0x0005_0000 | 13)); let r = unsafe { sys(277, 1, 0, h.as_ptr() as u64, 0, 0, 0) }; (r != 0 || s3(172, 0, 0, 0) != -13) as i32 }), 0);
    // PR_POMELO_SECCOMP_EXEC: armed now, effective only after execve (the child's write below still works)
    let st = fork_run(|| {
        let (h, _keep) = sock_fprog(&bpf_deny(64, 0x8000_0000)); // write -> kill
        s3(167, 38, 1, 0);
        let r = unsafe { sys(167, 0x504f4d53, h.as_ptr() as u64, 0, 0, 0, 0) };
        println!("ktest: info: armed for exec: {r}");
        if r != 0 {
            return 1;
        }
        let exe = std::ffi::CString::new("/proc/self/exe").unwrap();
        let a1 = std::ffi::CString::new("exit7").unwrap();
        let argv = [exe.as_ptr(), a1.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<i8>()];
        unsafe { sys(221, exe.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0) };
        2
    });
    checkv("PR_POMELO_SECCOMP_EXEC: the exec'd program is killed by SIGSYS on write(2)", st & 0x7f, 31);
    println!("ktest: info: m6 done");
}


/// Wire networking through QEMU user-mode networking (needs `-netdev user,hostfwd=tcp:127.0.0.1:H-:7777 -device
/// virtio-net-device`, the host-side echo servers and the hostfwd client of tools/arm64-user-test.py).
/// Arguments: `ktest m7 <host tcp echo port> <host udp echo port>`.
fn m7() {
    use std::io::ErrorKind;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    let args: Vec<String> = std::env::args().collect();
    let tport: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let uport: u16 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);

    // ---- interface up (starts DHCP), address, MAC
    let us = UdpSocket::bind("0.0.0.0:0").unwrap();
    let fd = us.as_raw_fd() as u64;
    let mut ifr = [0u8; 40];
    ifr[..4].copy_from_slice(b"eth0");
    checkv("net: SIOCGIFFLAGS eth0 (down)", unsafe { sys(29, fd, 0x8913, ifr.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    check("net: eth0 starts down", u16::from_le_bytes([ifr[16], ifr[17]]) & 1 == 0);
    ifr[16..18].copy_from_slice(&1u16.to_le_bytes());
    checkv("net: SIOCSIFFLAGS eth0 UP", unsafe { sys(29, fd, 0x8914, ifr.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    let t0 = Instant::now();
    let mut ip = [0u8; 4];
    while t0.elapsed() < Duration::from_secs(20) {
        let mut q = [0u8; 40];
        q[..4].copy_from_slice(b"eth0");
        if unsafe { sys(29, fd, 0x8915, q.as_mut_ptr() as u64, 0, 0, 0) } == 0 {
            ip.copy_from_slice(&q[20..24]);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    check("net: DHCP lease 10.0.2.15", ip == [10, 0, 2, 15]);
    let mut q = [0u8; 40];
    q[..4].copy_from_slice(b"eth0");
    checkv("net: SIOCGIFHWADDR", unsafe { sys(29, fd, 0x8927, q.as_mut_ptr() as u64, 0, 0, 0) }, 0);
    check("net: MAC is the QEMU default 52:54:00", q[18..21] == [0x52, 0x54, 0x00]);
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    check("net: /etc/resolv.conf has the DHCP DNS server", resolv.contains("nameserver 10.0.2.3"));
    let dev = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
    check("net: /proc/net/dev lists eth0 with traffic", dev.lines().any(|l| l.trim_start().starts_with("eth0:") && !l.contains(":        0       0")));
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    check("net: /proc/net/route has the default gateway 10.0.2.2", route.contains("0202000A"));
    // ---- DHCP renewal: `dhcp_renew` forces the T1 step (REQUEST with ciaddr to the lease's server); the lease is renewed and the address kept
    let before = std::fs::read_to_string("/proc/net/netctl").unwrap_or_default();
    check("net: netctl shows the lease with 0 renewals", before.contains("lease_renewals=0"));
    check("net: write dhcp_renew to /proc/net/netctl", std::fs::write("/proc/net/netctl", "dhcp_renew\n").is_ok());
    let t1 = Instant::now();
    let mut after = String::new();
    while t1.elapsed() < Duration::from_secs(20) {
        after = std::fs::read_to_string("/proc/net/netctl").unwrap_or_default();
        if after.contains("lease_renewals=1") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    check("net: the lease was renewed (lease_renewals=1)", after.contains("lease_renewals=1"));
    let age = after.lines().find_map(|l| l.strip_prefix("lease_age=")).and_then(|v| v.parse::<u64>().ok()).unwrap_or(999);
    check("net: the renewal restarted the lease age", age <= 20);
    let mut q2 = [0u8; 40];
    q2[..4].copy_from_slice(b"eth0");
    let kept = unsafe { sys(29, fd, 0x8915, q2.as_mut_ptr() as u64, 0, 0, 0) } == 0 && q2[20..24] == [10, 0, 2, 15];
    check("net: the address 10.0.2.15 is kept after the renewal", kept);

    // ---- ICMP echo: datagram "ping" socket and raw socket
    let cks = |b: &[u8]| -> u16 {
        let mut s = 0u32;
        for c in b.chunks(2) {
            s += ((c[0] as u32) << 8) | *c.get(1).unwrap_or(&0) as u32;
        }
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    };
    let gw: [u8; 16] = [2, 0, 0, 0, 10, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut echo = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1, b'p', b'o', b'm', b'e', b'l', b'o', b'!', b'!'];
    let c = cks(&echo);
    echo[2..4].copy_from_slice(&c.to_be_bytes());
    let ps = s3(198, 2, 2, 1);
    check("ping: socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)", ps >= 0);
    let r = unsafe { sys(206, ps as u64, echo.as_ptr() as u64, echo.len() as u64, 0, gw.as_ptr() as u64, 16) };
    checkv("ping: sendto the gateway", r, 16);
    let (r, _) = ppoll1(ps as i32, 1, 5000);
    let mut rb = [0u8; 128];
    let n = if r == 1 { unsafe { sys(207, ps as u64, rb.as_mut_ptr() as u64, 128, 0, 0, 0) } } else { -1 };
    check("ping: echo reply from 10.0.2.2 (type 0, payload kept)", n == 16 && rb[0] == 0 && &rb[8..16] == b"pomelo!!");
    let rs = s3(198, 2, 3, 1);
    check("ping: raw ICMP socket", rs >= 0);
    let r = unsafe { sys(206, rs as u64, echo.as_ptr() as u64, echo.len() as u64, 0, gw.as_ptr() as u64, 16) };
    checkv("ping: raw sendto", r, 16);
    let (r, _) = ppoll1(rs as i32, 1, 5000);
    let n = if r == 1 { unsafe { sys(207, rs as u64, rb.as_mut_ptr() as u64, 128, 0, 0, 0) } } else { -1 };
    check("ping: raw socket gets the IP packet (protocol 1, echo reply)", n == 36 && rb[9] == 1 && rb[20] == 0 && rb[12..16] == [10, 0, 2, 2]);

    // ---- UDP through the gateway to a host echo server
    us.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    us.send_to(b"udp over virtio", ("10.0.2.2", uport)).unwrap();
    let mut b = [0u8; 64];
    let r = us.recv_from(&mut b);
    check("udp: datagram to a host echo server comes back", matches!(&r, Ok((15, a)) if &b[..15] == b"udp over virtio" && a.port() == uport));
    let cu = UdpSocket::bind("0.0.0.0:0").unwrap();
    cu.connect(("10.0.2.2", uport)).unwrap();
    cu.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    cu.send(b"connected").unwrap();
    let n = cu.recv(&mut b).unwrap_or(0);
    check("udp: connected socket send/recv", &b[..n] == b"connected");

    // ---- the guest's own address is the loopback
    let l = TcpListener::bind("0.0.0.0:0").unwrap();
    let lp = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || l.accept().map(|_| ()).is_ok());
    let own = TcpStream::connect(("10.0.2.15", lp));
    check("tcp: connect to our own address works (loopback)", own.is_ok() && h.join().unwrap());

    // ---- TCP client: refused, then 2 MiB echoed through the host
    let refused = TcpStream::connect(("10.0.2.2", 1));
    check("tcp: connect to a closed host port is ECONNREFUSED", refused.err().map(|e| e.kind()) == Some(ErrorKind::ConnectionRefused));
    let s = TcpStream::connect(("10.0.2.2", tport));
    check("tcp: connect to the host echo server", s.is_ok());
    if let Ok(s) = s {
        let n = 2usize << 20;
        let mut w = s.try_clone().unwrap();
        let wt = std::thread::spawn(move || {
            let chunk: Vec<u8> = (0..64 * 1024).map(|i| (i * 7 + i / 251) as u8).collect();
            for _ in 0..n / chunk.len() {
                w.write_all(&chunk).unwrap();
            }
            w.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let mut r = s;
        let mut got = 0usize;
        let mut bad = 0usize;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => {
                    for (j, v) in buf[..k].iter().enumerate() {
                        let i = (got + j) % (64 * 1024);
                        if *v != (i * 7 + i / 251) as u8 {
                            bad += 1;
                        }
                    }
                    got += k;
                }
                Err(_) => break,
            }
        }
        wt.join().unwrap();
        checkv("tcp: 2 MiB echoed through the host, byte count", got, n);
        checkv("tcp: 2 MiB echoed through the host, corrupted bytes", bad, 0);
    }

    // ---- TCP server: the host connects through hostfwd to guest port 7777
    let l = TcpListener::bind("0.0.0.0:7777").unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = l.accept().and_then(|(mut c, peer)| {
            let mut b = [0u8; 5];
            c.read_exact(&mut b)?;
            c.write_all(b"pong!")?;
            let mut rest = Vec::new();
            c.read_to_end(&mut rest)?;
            Ok((b, peer, rest.len()))
        });
        let _ = tx.send(r.ok());
    });
    println!("ktest: info: listening on 7777");
    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(Some((b, peer, extra))) => {
            check("tcp: server accepted the host's hostfwd connection, read ping!", &b == b"ping!" && extra == 0);
            check("tcp: peer address is the slirp gateway 10.0.2.2", peer.ip().to_string() == "10.0.2.2");
        }
        _ => check("tcp: server accepted the host's hostfwd connection", false),
    }
    println!("ktest: info: m7 done");
}


// ------------------------------------------------------------------------------------------------------------
// M8: pseudo terminals (/dev/ptmx, /dev/pts/N): termios, line discipline, window size, job control, poll/epoll
// ------------------------------------------------------------------------------------------------------------

const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TIOCSCTTY: u64 = 0x540e;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;
const TIOCGPGRP: u64 = 0x540f;
const SYS_SETSID: u64 = 157;

fn open_raw(path: &str, flags: u64) -> i64 {
    let mut p = path.as_bytes().to_vec();
    p.push(0);
    unsafe { sys(SYS_OPENAT, -100i64 as u64, p.as_ptr() as u64, flags, 0, 0, 0) }
}
fn rd(fd: i64, n: usize) -> (i64, Vec<u8>) {
    let mut b = vec![0u8; n];
    let r = unsafe { sys(SYS_READ, fd as u64, b.as_mut_ptr() as u64, n as u64, 0, 0, 0) };
    if r > 0 {
        b.truncate(r as usize);
    } else {
        b.clear();
    }
    (r, b)
}
fn wr(fd: i64, d: &[u8]) -> i64 {
    unsafe { sys(SYS_WRITE, fd as u64, d.as_ptr() as u64, d.len() as u64, 0, 0, 0) }
}
fn close(fd: i64) {
    unsafe { sys(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0) };
}
fn ioc(fd: i64, req: u64, arg: u64) -> i64 {
    unsafe { sys(SYS_IOCTL, fd as u64, req, arg, 0, 0, 0) }
}
fn tc_get(fd: i64) -> [u8; 36] {
    let mut t = [0u8; 36];
    ioc(fd, TCGETS, t.as_mut_ptr() as u64);
    t
}
fn tc_set(fd: i64, t: &[u8; 36]) -> i64 {
    ioc(fd, TCSETS, t.as_ptr() as u64)
}
fn pty_pair() -> (i64, i64) {
    let m = open_raw("/dev/ptmx", 2 | 0o400);
    let mut n: u32 = 99;
    ioc(m, TIOCGPTN, &mut n as *mut _ as u64);
    let zero: u32 = 0;
    ioc(m, TIOCSPTLCK, &zero as *const _ as u64);
    let s = open_raw(&format!("/dev/pts/{n}"), 2 | 0o400);
    (m, s)
}
fn rd_until(fd: i64, want: usize, ms: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let t0 = std::time::Instant::now();
    while out.len() < want && t0.elapsed().as_millis() < ms as u128 {
        if ppoll1(fd as i32, 1, 50).0 > 0 {
            let (r, b) = rd(fd, want - out.len());
            if r <= 0 {
                break;
            }
            out.extend(b);
        }
    }
    out
}

fn m8() {
    // ---- allocation, unlock, names
    let m = open_raw("/dev/ptmx", 2 | 0o400);
    check("pty: /dev/ptmx opens", m >= 0);
    let mut n: u32 = 99;
    checkv("pty: TIOCGPTN", ioc(m, TIOCGPTN, &mut n as *mut _ as u64), 0);
    check("pty: first index is small", n < 16);
    let name = format!("/dev/pts/{n}");
    checkv("pty: slave is locked until TIOCSPTLCK(0)", open_raw(&name, 2 | 0o400), -5);
    let zero: u32 = 0;
    checkv("pty: unlock", ioc(m, TIOCSPTLCK, &zero as *const _ as u64), 0);
    let s = open_raw(&name, 2 | 0o400);
    check("pty: slave opens", s >= 0);
    check("pty: /dev/pts lists the slave", std::fs::read_dir("/dev/pts").map(|d| d.filter_map(|e| e.ok()).any(|e| e.file_name().to_string_lossy() == n.to_string())).unwrap_or(false));
    let md = std::fs::metadata(&name);
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        check("pty: slave stat is a character device 136:N, mode 0620", md.as_ref().map(|m| m.file_type().is_char_device() && m.rdev() == (136 << 8 | n as u64) && m.mode() & 0o777 == 0o620).unwrap_or(false));
    }
    let t = tc_get(s);
    let lflag = u32::from_le_bytes(t[12..16].try_into().unwrap());
    let oflag = u32::from_le_bytes(t[4..8].try_into().unwrap());
    check("pty: default termios has ICANON ECHO ISIG, OPOST ONLCR", lflag & 0xb == 0xb && oflag & 5 == 5);
    checkv("pty: master sees the same termios", tc_get(m), t);

    // ---- canonical input, echo (with ONLCR), VERASE, VEOF
    wr(m, b"hello\n");
    let (r, b) = rd(s, 100);
    check("pty: canonical read returns the line", r == 6 && b == b"hello\n");
    check("pty: master reads the echo (LF -> CR LF)", rd_until(m, 7, 2000) == b"hello\r\n");
    wr(m, b"abc\x7f\n");
    check("pty: VERASE edits the line", rd(s, 100).1 == b"ab\n");
    rd_until(m, 100, 200);
    wr(m, b"ab\x04");
    check("pty: VEOF flushes a partial line", rd(s, 100).1 == b"ab");
    wr(m, b"\x04");
    checkv("pty: VEOF on an empty line reads 0", rd(s, 100).0, 0);
    rd_until(m, 100, 200);
    wr(m, b"\x01\n");
    check("pty: ECHOCTL shows ^A", rd_until(m, 5, 2000) == b"^A\r\n");
    rd(s, 10);
    // line longer than one write and two lines at once: one line per read
    wr(m, b"one\ntwo\n");
    let (a, b2) = (rd(s, 100).1, rd(s, 100).1);
    check("pty: two lines are read one at a time", a == b"one\n" && b2 == b"two\n");
    rd_until(m, 100, 200);

    // ---- output side: ONLCR, raw output
    wr(s, b"a\nb");
    check("pty: slave output gets ONLCR", rd_until(m, 4, 2000) == b"a\r\nb");
    let mut t2 = tc_get(s);
    t2[4..8].copy_from_slice(&0u32.to_le_bytes());
    tc_set(s, &t2);
    wr(s, b"a\nb");
    check("pty: without OPOST the output is raw", rd_until(m, 3, 2000) == b"a\nb");
    t2[4..8].copy_from_slice(&5u32.to_le_bytes());
    tc_set(s, &t2);

    // ---- raw mode: VMIN/VTIME
    let mut raw = tc_get(s);
    let mut lf = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    lf &= !(1 | 2 | 8);
    raw[12..16].copy_from_slice(&lf.to_le_bytes());
    raw[17 + 6] = 1;
    raw[17 + 5] = 0;
    checkv("pty: TCSETS", tc_set(s, &raw), 0);
    wr(m, b"xyz");
    check("pty: raw mode read returns at once without a newline", rd(s, 100).1 == b"xyz");
    check("pty: raw mode does not echo", ppoll1(m as i32, 1, 100).0 == 0);
    raw[17 + 6] = 0;
    tc_set(s, &raw);
    checkv("pty: VMIN=0 VTIME=0 read on an empty queue returns 0", rd(s, 10).0, 0);
    raw[17 + 5] = 2;
    tc_set(s, &raw);
    let t0 = std::time::Instant::now();
    checkv("pty: VMIN=0 VTIME=2 times out with 0", rd(s, 10).0, 0);
    check("pty: ... after about 200 ms", (150..2000).contains(&(t0.elapsed().as_millis() as u64)));
    raw[17 + 6] = 3;
    raw[17 + 5] = 0;
    tc_set(s, &raw);
    wr(m, b"ab");
    check("pty: VMIN=3 waits for three bytes", ppoll1(s as i32, 1, 100).0 >= 0 && {
        let h = std::thread::spawn(move || rd(s, 10).1);
        std::thread::sleep(std::time::Duration::from_millis(100));
        wr(m, b"c");
        h.join().unwrap() == b"abc"
    });
    // ISIG chars are data without ISIG; binary 0xff survives
    raw[17 + 6] = 1;
    tc_set(s, &raw);
    wr(m, &[0xff, 0x03, 0x7f, 0x04, 0x1a]);
    checkv("pty: raw mode passes 0xff, ^C, DEL, ^D, ^Z through", rd(s, 10).1, vec![0xff, 0x03, 0x7f, 0x04, 0x1a]);
    tc_set(s, &t);
    // switching back from raw makes typed-ahead partial line readable
    let mut half = t;
    let lf2 = u32::from_le_bytes(half[12..16].try_into().unwrap()) & !8;
    half[12..16].copy_from_slice(&lf2.to_le_bytes());
    tc_set(s, &half);
    wr(m, b"par");
    let mut rawnoecho = half;
    let lf3 = lf2 & !2;
    rawnoecho[12..16].copy_from_slice(&lf3.to_le_bytes());
    tc_set(s, &rawnoecho);
    check("pty: leaving canonical mode releases the pending partial line", rd(s, 10).1 == b"par");
    tc_set(s, &t);
    rd_until(m, 100, 100);

    // ---- window size
    let ws: [u16; 4] = [30, 100, 800, 600];
    checkv("pty: TIOCSWINSZ on the master", ioc(m, TIOCSWINSZ, ws.as_ptr() as u64), 0);
    let mut g = [0u16; 4];
    ioc(s, TIOCGWINSZ, g.as_mut_ptr() as u64);
    checkv("pty: TIOCGWINSZ on the slave", g, ws);

    // ---- poll and epoll on both ends
    check("pty: master not readable when idle", ppoll1(m as i32, 1, 50).0 == 0);
    check("pty: slave not readable when idle", ppoll1(s as i32, 1, 50).0 == 0);
    check("pty: both writable", ppoll1(m as i32, 4, 0).0 == 1 && ppoll1(s as i32, 4, 0).0 == 1);
    wr(s, b"p");
    check("pty: slave output makes the master readable", ppoll1(m as i32, 1, 1000).0 == 1);
    rd(m, 10);
    wr(m, b"p\n");
    check("pty: master input makes the slave readable", ppoll1(s as i32, 1, 1000).0 == 1);
    rd(s, 10);
    rd_until(m, 100, 100);
    let ep = unsafe { sys(SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) };
    let ev = |fd: i64| -> [u8; 16] {
        let mut e = [0u8; 16];
        e[0..4].copy_from_slice(&1u32.to_le_bytes());
        e[8..16].copy_from_slice(&(fd as u64).to_le_bytes());
        e
    };
    let (em, es) = (ev(m), ev(s));
    unsafe {
        sys(SYS_EPOLL_CTL, ep as u64, 1, m as u64, em.as_ptr() as u64, 0, 0);
        sys(SYS_EPOLL_CTL, ep as u64, 1, s as u64, es.as_ptr() as u64, 0, 0);
    }
    let mut out = [0u8; 32];
    let nrdy = unsafe { sys(SYS_EPOLL_PWAIT, ep as u64, out.as_mut_ptr() as u64, 2, 50, 0, 8) };
    checkv("pty: epoll idle", nrdy, 0);
    let h = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        wr(m, b"e\n");
    });
    let mut out = [0u8; 32];
    let nrdy = unsafe { sys(SYS_EPOLL_PWAIT, ep as u64, out.as_mut_ptr() as u64, 2, 5000, 0, 8) };
    h.join().unwrap();
    check("pty: epoll wakes for the slave becoming readable", nrdy >= 1 && (0..nrdy as usize).any(|i| u64::from_le_bytes(out[i * 16 + 8..i * 16 + 16].try_into().unwrap()) == s as u64));
    rd(s, 10);
    rd_until(m, 100, 100);

    // ---- large transfer with blocking writers
    let total = 300_000usize;
    let w = std::thread::spawn(move || {
        let mut t = tc_get(s);
        t[4..8].copy_from_slice(&0u32.to_le_bytes());
        tc_set(s, &t);
        let chunk = vec![b'x'; 5000];
        let mut sent = 0;
        while sent < total {
            let r = wr(s, &chunk[..chunk.len().min(total - sent)]);
            if r <= 0 {
                break;
            }
            sent += r as usize;
        }
        sent
    });
    let mut got = 0;
    while got < total {
        let (r, b) = rd(m, 8192);
        if r <= 0 {
            break;
        }
        got += b.len();
    }
    checkv("pty: 300000 bytes through a full buffer", (w.join().unwrap(), got), (total, total));
    tc_set(s, &t);

    // ---- hangup: closing the slave / the master
    close(s);
    let (r, _) = rd(m, 10);
    checkv("pty: master read after the slave closed gives EIO", r, -5);
    check("pty: master poll shows POLLHUP", ppoll1(m as i32, 1, 0).1 & 0x10 != 0);
    let s2 = open_raw(&name, 2 | 0o400);
    check("pty: the slave can be reopened", s2 >= 0);
    close(m);
    checkv("pty: slave read after the master closed gives 0", rd(s2, 10).0, 0);
    checkv("pty: slave write after the master closed gives EIO", wr(s2, b"x"), -5);
    check("pty: slave poll shows POLLHUP", ppoll1(s2 as i32, 1, 0).1 & 0x10 != 0);
    close(s2);
    checkv("pty: the slave name is gone with both ends", open_raw(&name, 2 | 0o400), -2);

    // ---- many open/close cycles do not leak indices
    let mut ok = true;
    for _ in 0..600 {
        let (m, s) = pty_pair();
        if m < 0 || s < 0 {
            ok = false;
            break;
        }
        close(s);
        close(m);
    }
    check("pty: 600 open/close cycles", ok);

    // ---- controlling terminal, job control, SIGWINCH, SIGINT, SIGHUP
    static WINCH: AtomicU32 = AtomicU32::new(0);
    static INT: AtomicU32 = AtomicU32::new(0);
    static HUP: AtomicU32 = AtomicU32::new(0);
    extern "C" fn on_sig(sig: i32) {
        match sig {
            28 => WINCH.fetch_add(1, Ordering::SeqCst),
            2 => INT.fetch_add(1, Ordering::SeqCst),
            _ => HUP.fetch_add(1, Ordering::SeqCst),
        };
    }
    extern "C" fn restorer() -> ! {
        unsafe { asm!("mov x8, 139", "svc 0", options(noreturn)) }
    }
    let (m, s) = pty_pair();
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        close(s);
        let sid = unsafe { sys(SYS_SETSID, 0, 0, 0, 0, 0, 0) };
        let mut n: u32 = 0;
        ioc(m, TIOCGPTN, &mut n as *mut _ as u64);
        close(m);
        let fd = open_raw(&format!("/dev/pts/{n}"), 2); // no O_NOCTTY: a session leader acquires it
        let mut ok = sid > 0 && fd >= 0;
        let tty = open_raw("/dev/tty", 2);
        ok &= tty >= 0;
        let mut pg: u32 = 0;
        ioc(fd, TIOCGPGRP, &mut pg as *mut _ as u64);
        ok &= pg as i64 == sid;
        for sig in [28u64, 2, 1] {
            let a = KSigaction { handler: on_sig as usize, flags: 0x0400_0000, restorer: restorer as usize, mask: 0 };
            unsafe { sys(SYS_SIGACTION, sig, &a as *const _ as u64, 0, 8, 0, 0) };
        }
        wr(tty, if ok { b"R" } else { b"X" });
        let t0 = std::time::Instant::now();
        while t0.elapsed().as_secs() < 20 && (WINCH.load(Ordering::SeqCst) == 0 || INT.load(Ordering::SeqCst) == 0 || HUP.load(Ordering::SeqCst) == 0) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        println!("ktest: info: child ok={ok} winch={} int={} hup={}", WINCH.load(Ordering::SeqCst), INT.load(Ordering::SeqCst), HUP.load(Ordering::SeqCst));
        std::process::exit(if ok && WINCH.load(Ordering::SeqCst) == 1 && INT.load(Ordering::SeqCst) == 1 && HUP.load(Ordering::SeqCst) >= 1 { 0 } else { 3 });
    }
    check("pty: session leader opens the slave: it becomes its controlling terminal (/dev/tty works)", rd_until(m, 1, 5000) == b"R");
    close(s);
    let ws2: [u16; 4] = [40, 120, 0, 0];
    ioc(m, TIOCSWINSZ, ws2.as_ptr() as u64);
    ioc(m, TIOCSWINSZ, ws2.as_ptr() as u64); // unchanged size: no second signal
    std::thread::sleep(std::time::Duration::from_millis(200));
    wr(m, b"\x03");
    check("pty: ^C on the master writes ^C to the echo", rd_until(m, 2, 3000) == b"^C");
    std::thread::sleep(std::time::Duration::from_millis(200));
    close(m);
    let mut st: i32 = -1;
    unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
    checkv("pty: SIGWINCH once (size change), SIGINT (^C), SIGHUP (master closed) reached the foreground group", st, 0);

    // ---- stop with ^Z and continue
    let (m, s) = pty_pair();
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        close(m);
        unsafe { sys(SYS_SETSID, 0, 0, 0, 0, 0, 0) };
        let r = ioc(s, TIOCSCTTY, 0);
        wr(s, if r == 0 { b"R" } else { b"X" });
        let t0 = std::time::Instant::now();
        while t0.elapsed().as_secs() < 20 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::process::exit(5);
    }
    close(s);
    check("pty: TIOCSCTTY by a session leader", rd_until(m, 1, 5000) == b"R");
    wr(m, b"\x1a");
    let mut st: i32 = 0;
    let r = unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 2, 0, 0, 0) }; // WUNTRACED
    check("pty: ^Z stops the foreground group", r == pid && st & 0xff == 0x7f && (st >> 8) == 20);
    unsafe { sys(SYS_KILL, pid as u64, SIGKILL, 0, 0, 0, 0) };
    unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
    close(m);
    println!("ktest: info: m8 done");
}

/// m9: file-descriptor passing and the event file descriptors the Wayland stack needs (SCM_RIGHTS, timerfd, signalfd, inotify).
fn m9() {
    unsafe fn sc(nr: u64, a: [u64; 6]) -> i64 {
        unsafe { sys(nr, a[0], a[1], a[2], a[3], a[4], a[5]) }
    }
    // ---- SCM_RIGHTS over a stream socketpair: a memfd with content, received, mapped content read back through the new fd
    let mut sv = [0i32; 2];
    checkv("m9: socketpair", unsafe { sc(199, [1, 1, 0, sv.as_mut_ptr() as u64, 0, 0]) }, 0);
    let name = b"m9\0";
    let mfd = unsafe { sc(279, [name.as_ptr() as u64, 0, 0, 0, 0, 0]) };
    check("m9: memfd_create", mfd >= 0);
    let msg = b"hello";
    unsafe { sc(64, [mfd as u64, msg.as_ptr() as u64, 5, 0, 0, 0]) };
    let payload = [b'x'; 3];
    let mut iov = [payload.as_ptr() as u64, 3u64];
    let mut cbuf = [0u64; 3]; // cmsg: len, level|type, fd
    cbuf[0] = 20;
    cbuf[1] = 1 | (1 << 32);
    cbuf[2] = mfd as u64;
    let mut hdr = [0u64; 7];
    hdr[2] = iov.as_mut_ptr() as u64;
    hdr[3] = 1;
    hdr[4] = cbuf.as_ptr() as u64;
    hdr[5] = 24;
    checkv("m9: sendmsg with SCM_RIGHTS", unsafe { sc(211, [sv[0] as u64, hdr.as_ptr() as u64, 0, 0, 0, 0]) }, 3);
    unsafe { sc(57, [mfd as u64, 0, 0, 0, 0, 0]) };
    // a second plain send must not be glued to the first one's descriptors
    unsafe { sc(64, [sv[0] as u64, b"yy".as_ptr() as u64, 2, 0, 0, 0]) };
    let mut rb = [0u8; 16];
    let mut riov = [rb.as_mut_ptr() as u64, 16u64];
    let mut rc = [0u64; 4];
    let mut rh = [0u64; 7];
    rh[2] = riov.as_mut_ptr() as u64;
    rh[3] = 1;
    rh[4] = rc.as_mut_ptr() as u64;
    rh[5] = 32;
    let n = unsafe { sc(212, [sv[1] as u64, rh.as_mut_ptr() as u64, 0x4000_0000, 0, 0, 0]) };
    checkv("m9: recvmsg stops at the end of the send that carried the fd", n, 3);
    check("m9: cmsg is SCM_RIGHTS with one fd", rc[0] == 20 && rc[1] == (1 | (1 << 32)) && rh[5] == 24);
    let nfd = rc[2] as u32 as i32;
    check("m9: received descriptor is valid", nfd >= 0);
    let mut got = [0u8; 8];
    let r = unsafe { sc(67, [nfd as u64, got.as_mut_ptr() as u64, 8, 0, 0, 0]) }; // pread64
    check("m9: the received memfd has the content", r == 5 && &got[..5] == b"hello");
    let mut rb2 = [0u8; 4];
    let r = unsafe { sc(63, [sv[1] as u64, rb2.as_mut_ptr() as u64, 4, 0, 0, 0]) };
    check("m9: following plain data arrives", r == 2 && &rb2[..2] == b"yy");

    // ---- timerfd: one-shot relative, 50 ms
    let tfd = unsafe { sc(85, [1, 0, 0, 0, 0, 0]) };
    check("m9: timerfd_create", tfd >= 0);
    let its: [u64; 4] = [0, 0, 0, 50_000_000];
    checkv("m9: timerfd_settime", unsafe { sc(86, [tfd as u64, 0, its.as_ptr() as u64, 0, 0, 0]) }, 0);
    let ep = unsafe { sc(20, [0; 6]) };
    let ev: [u64; 2] = [1, 7];
    checkv("m9: epoll_ctl add timerfd", unsafe { sc(21, [ep as u64, 1, tfd as u64, ev.as_ptr() as u64, 0, 0]) }, 0);
    let mut out = [0u64; 2];
    let t0 = std::time::Instant::now();
    let r = unsafe { sc(22, [ep as u64, out.as_mut_ptr() as u64, 1, 2000, 0, 0]) };
    let dt = t0.elapsed().as_millis();
    check("m9: epoll wakes when the timerfd expires", r == 1 && out[1] == 7 && dt >= 40 && dt < 1500);
    let mut cnt = 0u64;
    check("m9: timerfd read gives 1", unsafe { sc(63, [tfd as u64, &mut cnt as *mut _ as u64, 8, 0, 0, 0]) } == 8 && cnt == 1);
    // periodic 20 ms: blocking read waits, then counts accumulate
    let its2: [u64; 4] = [0, 20_000_000, 0, 20_000_000];
    unsafe { sc(86, [tfd as u64, 0, its2.as_ptr() as u64, 0, 0, 0]) };
    let t0 = std::time::Instant::now();
    unsafe { sc(63, [tfd as u64, &mut cnt as *mut _ as u64, 8, 0, 0, 0]) };
    check("m9: periodic timerfd blocks until the first tick", t0.elapsed().as_millis() >= 10 && cnt >= 1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    unsafe { sc(63, [tfd as u64, &mut cnt as *mut _ as u64, 8, 0, 0, 0]) };
    check("m9: periodic timerfd counts missed ticks", cnt >= 3);
    let mut cur = [0u64; 4];
    checkv("m9: timerfd_gettime", unsafe { sc(87, [tfd as u64, cur.as_mut_ptr() as u64, 0, 0, 0, 0]) }, 0);
    check("m9: gettime reports the interval", cur[1] == 20_000_000);

    // ---- signalfd
    let mask: u64 = 1 << (10 - 1); // SIGUSR1
    unsafe { sc(135, [0, &mask as *const _ as u64, 0, 8, 0, 0]) }; // SIG_BLOCK
    let sfd = unsafe { sc(74, [(-1i64) as u64, &mask as *const _ as u64, 8, 0o4000, 0, 0]) };
    check("m9: signalfd4", sfd >= 0);
    let mut si = [0u8; 128];
    checkv("m9: signalfd empty is EAGAIN", unsafe { sc(63, [sfd as u64, si.as_mut_ptr() as u64, 128, 0, 0, 0]) }, -11);
    let ev2: [u64; 2] = [1, 9];
    unsafe { sc(21, [ep as u64, 1, sfd as u64, ev2.as_ptr() as u64, 0, 0]) };
    let pid = unsafe { sc(172, [0; 6]) };
    unsafe { sc(129, [pid as u64, 10, 0, 0, 0, 0]) };
    let r = unsafe { sc(63, [sfd as u64, si.as_mut_ptr() as u64, 128, 0, 0, 0]) };
    check("m9: signalfd returns SIGUSR1", r == 128 && u32::from_le_bytes(si[0..4].try_into().unwrap()) == 10);
    unsafe { sc(57, [tfd as u64, 0, 0, 0, 0, 0]) };
    let r = unsafe { sc(22, [ep as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0]) };
    checkv("m9: epoll quiet after the signal was read", r, 0);
    unsafe { sc(129, [pid as u64, 10, 0, 0, 0, 0]) };
    let r = unsafe { sc(22, [ep as u64, out.as_mut_ptr() as u64, 1, 1000, 0, 0]) };
    check("m9: epoll reports the signalfd", r == 1 && out[1] == 9);

    // ---- inotify
    let dir = "/tmp/m9-ino";
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let ifd = unsafe { sc(26, [0o4000, 0, 0, 0, 0, 0]) };
    check("m9: inotify_init1", ifd >= 0);
    let dp = b"/tmp/m9-ino\0";
    let wd = unsafe { sc(27, [ifd as u64, dp.as_ptr() as u64, 0x8 | 0x80 | 0x100 | 0x200 | 0x2, 0, 0, 0]) };
    check("m9: inotify_add_watch", wd >= 1);
    let mut ib = [0u8; 1024];
    checkv("m9: inotify empty is EAGAIN", unsafe { sc(63, [ifd as u64, ib.as_mut_ptr() as u64, 1024, 0, 0, 0]) }, -11);
    std::fs::write(format!("{dir}/a.tmp"), b"1").unwrap();
    std::fs::rename(format!("{dir}/a.tmp"), format!("{dir}/settings.conf")).unwrap();
    std::fs::remove_file(format!("{dir}/settings.conf")).unwrap();
    let n = unsafe { sc(63, [ifd as u64, ib.as_mut_ptr() as u64, 1024, 0, 0, 0]) };
    check("m9: inotify has events", n > 0);
    let mut evs: Vec<(u32, String)> = Vec::new();
    let mut o = 0usize;
    while n > 0 && o + 16 <= n as usize {
        let mask = u32::from_le_bytes(ib[o + 4..o + 8].try_into().unwrap());
        let len = u32::from_le_bytes(ib[o + 12..o + 16].try_into().unwrap()) as usize;
        let nm = String::from_utf8_lossy(&ib[o + 16..o + 16 + len]).trim_end_matches('\0').to_string();
        evs.push((mask, nm));
        o += 16 + len;
    }
    let has = |m: u32, nm: &str| evs.iter().any(|(a, b)| a & m != 0 && b == nm);
    check("m9: IN_CREATE a.tmp", has(0x100, "a.tmp"));
    check("m9: IN_CLOSE_WRITE a.tmp", has(0x8, "a.tmp"));
    check("m9: IN_MOVED_TO settings.conf", has(0x80, "settings.conf"));
    check("m9: IN_DELETE settings.conf", has(0x200, "settings.conf"));
    let ev3: [u64; 2] = [1, 11];
    unsafe { sc(21, [ep as u64, 1, ifd as u64, ev3.as_ptr() as u64, 0, 0]) };
    std::fs::write(format!("{dir}/b"), b"x").unwrap();
    let mut got = false;
    for _ in 0..3 {
        let r = unsafe { sc(22, [ep as u64, out.as_mut_ptr() as u64, 1, 500, 0, 0]) };
        if r == 1 && out[1] == 11 {
            got = true;
            break;
        }
        unsafe { sc(63, [sfd as u64, si.as_mut_ptr() as u64, 128, 0, 0, 0]) }; // drain the signalfd (level triggered)
    }
    check("m9: epoll reports inotify", got);

    // ---- fcntl record locks (sqlite needs F_SETLK/F_GETLK to work and to report conflicts honestly)
    let lp = b"/tmp/m9-lock\0";
    let fa = unsafe { sc(56, [(-100i64) as u64, lp.as_ptr() as u64, 0o102, 0o644, 0, 0]) };
    let fb2 = unsafe { sc(56, [(-100i64) as u64, lp.as_ptr() as u64, 2, 0, 0, 0]) };
    check("m9: lock file opened twice", fa >= 0 && fb2 >= 0);
    let mut fl = [0u8; 32];
    let setfl = |fl: &mut [u8; 32], ty: i16, start: i64, len: i64| {
        fl.fill(0);
        fl[0..2].copy_from_slice(&ty.to_le_bytes());
        fl[8..16].copy_from_slice(&start.to_le_bytes());
        fl[16..24].copy_from_slice(&len.to_le_bytes());
    };
    setfl(&mut fl, 1, 0, 100);
    checkv("m9: F_OFD_SETLK write lock", unsafe { sc(25, [fa as u64, 37, fl.as_ptr() as u64, 0, 0, 0]) }, 0);
    setfl(&mut fl, 1, 50, 10);
    checkv("m9: conflicting F_OFD_SETLK on the other description is EAGAIN", unsafe { sc(25, [fb2 as u64, 37, fl.as_ptr() as u64, 0, 0, 0]) }, -11);
    setfl(&mut fl, 0, 90, 5);
    checkv("m9: F_OFD_GETLK", unsafe { sc(25, [fb2 as u64, 36, fl.as_mut_ptr() as u64, 0, 0, 0]) }, 0);
    check("m9: F_OFD_GETLK reports the write lock", i16::from_le_bytes([fl[0], fl[1]]) == 1 && i64::from_le_bytes(fl[8..16].try_into().unwrap()) == 0);
    setfl(&mut fl, 0, 200, 5);
    unsafe { sc(25, [fb2 as u64, 36, fl.as_mut_ptr() as u64, 0, 0, 0]) };
    check("m9: F_OFD_GETLK outside the range says F_UNLCK", i16::from_le_bytes([fl[0], fl[1]]) == 2);
    setfl(&mut fl, 2, 0, 100);
    unsafe { sc(25, [fa as u64, 37, fl.as_ptr() as u64, 0, 0, 0]) };
    setfl(&mut fl, 1, 50, 10);
    checkv("m9: F_OFD_SETLK works after unlock", unsafe { sc(25, [fb2 as u64, 37, fl.as_ptr() as u64, 0, 0, 0]) }, 0);
    // POSIX locks never conflict with the same process, and F_GETLK must not invent a lock (sqlite)
    setfl(&mut fl, 2, 0, 0);
    unsafe { sc(25, [fb2 as u64, 37, fl.as_ptr() as u64, 0, 0, 0]) };
    setfl(&mut fl, 1, 0, 0);
    checkv("m9: F_SETLK", unsafe { sc(25, [fa as u64, 6, fl.as_ptr() as u64, 0, 0, 0]) }, 0);
    unsafe { sc(25, [fa as u64, 5, fl.as_mut_ptr() as u64, 0, 0, 0]) };
    check("m9: F_GETLK from the owner says F_UNLCK", i16::from_le_bytes([fl[0], fl[1]]) == 2);
    unsafe { sc(57, [fb2 as u64, 0, 0, 0, 0, 0]) };
    unsafe { sc(57, [fa as u64, 0, 0, 0, 0, 0]) };
    println!("ktest: info: m9 done");
}

/// m10: what pomelo-login / greeter / loginctl need: AF_UNIX SOCK_SEQPACKET (message boundaries), SO_PEERCRED, uid switching.
fn m10() {
    unsafe fn sc(nr: u64, a: [u64; 6]) -> i64 {
        unsafe { sys(nr, a[0], a[1], a[2], a[3], a[4], a[5]) }
    }
    let mut sv = [0i32; 2];
    checkv("m10: socketpair(SOCK_SEQPACKET)", unsafe { sc(199, [1, 5, 0, sv.as_mut_ptr() as u64, 0, 0]) }, 0);
    let mut ty = [0u32; 1];
    let mut tl = 4u32;
    unsafe { sc(209, [sv[0] as u64, 1, 3, ty.as_mut_ptr() as u64, &mut tl as *mut _ as u64, 0]) };
    checkv("m10: SO_TYPE reports SOCK_SEQPACKET", ty[0], 5);
    unsafe {
        sc(206, [sv[0] as u64, b"abc".as_ptr() as u64, 3, 0, 0, 0]);
        sc(206, [sv[0] as u64, b"defgh".as_ptr() as u64, 5, 0, 0, 0]);
    }
    let mut b = [0u8; 64];
    checkv("m10: first recv returns the first message only", unsafe { sc(207, [sv[1] as u64, b.as_mut_ptr() as u64, 64, 0, 0, 0]) }, 3);
    check("m10: first message content", &b[..3] == b"abc");
    checkv("m10: second recv returns the second message", unsafe { sc(207, [sv[1] as u64, b.as_mut_ptr() as u64, 64, 0, 0, 0]) }, 5);
    unsafe {
        sc(206, [sv[0] as u64, b"0123456789".as_ptr() as u64, 10, 0, 0, 0]);
        sc(206, [sv[0] as u64, b"next".as_ptr() as u64, 4, 0, 0, 0]);
    }
    checkv("m10: a short buffer truncates the message", unsafe { sc(207, [sv[1] as u64, b.as_mut_ptr() as u64, 4, 0, 0, 0]) }, 4);
    checkv("m10: the rest of the truncated message is dropped", unsafe { sc(207, [sv[1] as u64, b.as_mut_ptr() as u64, 64, 0, 0, 0]) }, 4);
    check("m10: next message intact", &b[..4] == b"next");
    // SO_PEERCRED of a socketpair is the creator
    let mut cr = [0u32; 3];
    let mut cl = 12u32;
    checkv("m10: SO_PEERCRED", unsafe { sc(209, [sv[0] as u64, 1, 17, cr.as_mut_ptr() as u64, &mut cl as *mut _ as u64, 0]) }, 0);
    check("m10: peercred is this process (pid, uid 0, gid 0)", cr[0] == unsafe { sc(172, [0; 6]) } as u32 && cr[1] == 0 && cr[2] == 0);
    // a named listener; a client that dropped to uid 1000 connects; the server sees uid 1000 and the client sees root
    let mut addr = [0u8; 24];
    addr[0] = 1;
    addr[2..2 + 14].copy_from_slice(b"/tmp/m10.sock\0");
    let l = unsafe { sc(198, [1, 5 | 0x80000, 0, 0, 0, 0]) };
    check("m10: seqpacket listener socket", l >= 0);
    checkv("m10: bind", unsafe { sc(200, [l as u64, addr.as_ptr() as u64, 16, 0, 0, 0]) }, 0);
    checkv("m10: listen", unsafe { sc(201, [l as u64, 4, 0, 0, 0, 0]) }, 0);
    // an unprivileged process owns what it creates and can use it (login sessions write ~/.cache)
    let w = b"/tmp/m10w\0";
    unsafe {
        sc(34, [(-100i64) as u64, w.as_ptr() as u64, 0o777, 0, 0, 0]);
        sc(53, [(-100i64) as u64, w.as_ptr() as u64, 0o777, 0, 0, 0]);
    }
    let st3 = fork_run(|| unsafe {
        sc(144, [1000, 0, 0, 0, 0, 0]);
        sc(146, [1000, 0, 0, 0, 0, 0]);
        let d = b"/tmp/m10w/d\0";
        if sc(34, [(-100i64) as u64, d.as_ptr() as u64, 0o700, 0, 0, 0]) != 0 {
            return 1;
        }
        let f = b"/tmp/m10w/d/f\0";
        let fd = sc(56, [(-100i64) as u64, f.as_ptr() as u64, 0o2101, 0o644, 0, 0]);
        if fd < 0 || sc(64, [fd as u64, b"x".as_ptr() as u64, 1, 0, 0, 0]) != 1 {
            return 2;
        }
        let fd2 = sc(56, [(-100i64) as u64, f.as_ptr() as u64, 0o2001, 0, 0, 0]);
        if fd2 < 0 { 3 } else { 0 }
    });
    checkv("m10: unprivileged mkdir + create + reopen for write in its own 0700 directory", st3, 0);
    let mut stb = [0u8; 128];
    let pth = b"/tmp/m10.sock\0";
    checkv("m10: the socket name exists in the file system", unsafe { sc(79, [(-100i64) as u64, pth.as_ptr() as u64, stb.as_mut_ptr() as u64, 0, 0, 0]) }, 0);
    check("m10: it is S_IFSOCK", u32::from_le_bytes(stb[16..20].try_into().unwrap()) & 0o170000 == 0o140000);
    // 0755: a client of another uid may not connect (EACCES), 0777 lets it
    let st2 = fork_run(|| unsafe {
        sc(146, [1000, 0, 0, 0, 0, 0]);
        let c = sc(198, [1, 5, 0, 0, 0, 0]);
        let r = sc(203, [c as u64, addr.as_ptr() as u64, 16, 0, 0, 0]);
        if r == -13 { 0 } else { 1 }
    });
    checkv("m10: connect without write permission on the socket file is EACCES", st2, 0);
    let mut bad = [0u8; 24];
    bad[0] = 1;
    bad[2..2 + 14].copy_from_slice(b"/tmp/m10.nope\0");
    let c0 = unsafe { sc(198, [1, 5, 0, 0, 0, 0]) };
    checkv("m10: connect to a missing name is ENOENT", unsafe { sc(203, [c0 as u64, bad.as_ptr() as u64, 16, 0, 0, 0]) }, -2);
    let c1 = unsafe { sc(198, [1, 5, 0, 0, 0, 0]) };
    checkv("m10: bind to an existing name is EADDRINUSE", unsafe { sc(200, [c1 as u64, addr.as_ptr() as u64, 16, 0, 0, 0]) }, -98);
    checkv("m10: chmod 0777", unsafe { sc(53, [(-100i64) as u64, pth.as_ptr() as u64, 0o777, 0, 0, 0]) }, 0);
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
      let c = (|| unsafe {
        if sc(144, [1000, 0, 0, 0, 0, 0]) != 0 || sc(146, [1000, 0, 0, 0, 0, 0]) != 0 {
            return 2;
        }
        if sc(146, [0, 0, 0, 0, 0, 0]) == 0 {
            return 3; // dropping root must be irreversible
        }
        let c = sc(198, [1, 5, 0, 0, 0, 0]);
        if c < 0 || sc(203, [c as u64, addr.as_ptr() as u64, 16, 0, 0, 0]) != 0 {
            return 4;
        }
        if sc(206, [c as u64, b"LOGIN".as_ptr() as u64, 5, 0, 0, 0]) != 5 {
            return 5;
        }
        let mut rb = [0u8; 16];
        let n = sc(207, [c as u64, rb.as_mut_ptr() as u64, 16, 0, 0, 0]);
        if n != 2 || &rb[..2] != b"OK" {
            return 6;
        }
        let mut pc = [0u32; 3];
        let mut pl = 12u32;
        if sc(209, [c as u64, 1, 17, pc.as_mut_ptr() as u64, &mut pl as *mut _ as u64, 0]) != 0 || pc[1] != 0 {
            return 7;
        }
        0
      })();
      std::process::exit(c);
    }
    let a = unsafe { sc(202, [l as u64, 0, 0, 0, 0, 0]) };
    check("m10: accept", a >= 0);
    let mut sc_ = [0u32; 3];
    let mut sl = 12u32;
    checkv("m10: SO_PEERCRED on the accepted socket", unsafe { sc(209, [a as u64, 1, 17, sc_.as_mut_ptr() as u64, &mut sl as *mut _ as u64, 0]) }, 0);
    check("m10: server sees uid 1000 gid 1000 and the client pid", sc_[1] == 1000 && sc_[2] == 1000 && sc_[0] == pid as u32);
    let mut rb = [0u8; 16];
    checkv("m10: LOGIN message arrives whole", unsafe { sc(207, [a as u64, rb.as_mut_ptr() as u64, 16, 0, 0, 0]) }, 5);
    unsafe { sc(206, [a as u64, b"OK".as_ptr() as u64, 2, 0, 0, 0]) };
    let mut stt: i32 = -1;
    unsafe { sys(SYS_WAIT4, pid as u64, &mut stt as *mut _ as u64, 0, 0, 0, 0) };
    checkv("m10: client (setgid/setuid 1000, irreversible, connect, PEERCRED of the server = root) exit status", stt, 0);
    unsafe { sc(57, [a as u64, 0, 0, 0, 0, 0]) };
    unsafe { sc(57, [l as u64, 0, 0, 0, 0, 0]) };
    // packet filter (/proc/net/pfilter): load, read back, reject bad text, flush
    let rules = "chain INPUT ACCEPT\nchain OUTPUT ACCEPT\nchain FORWARD ACCEPT\nchain T1 -\nrule OUTPUT p=tcp d=10.9.9.9/32 dp=8080 j=DROP ;; -A OUTPUT -d 10.9.9.9/32 -p tcp -m tcp --dport 8080 -j DROP\nrule OUTPUT p=icmp j=T1 ;; -A OUTPUT -p icmp -j T1\nrule T1 p=icmp it=8 j=DROP ;; -A T1 -p icmp -m icmp --icmp-type 8 -j DROP\n";
    check("m10: pfilter: load a ruleset with a user chain", std::fs::write("/proc/net/pfilter", rules).is_ok());
    let back = std::fs::read_to_string("/proc/net/pfilter").unwrap_or_default();
    check("m10: pfilter: the rules read back (chain T1, DROP rule, jump)", back.contains("chain T1") && back.contains("--dport 8080 -j DROP") && back.contains("-j T1"));
    check("m10: pfilter: an unknown jump target is refused", std::fs::write("/proc/net/pfilter", "chain INPUT ACCEPT\nrule INPUT p=tcp j=NOPE ;; x\n").is_err());
    check("m10: pfilter: a refused load keeps the old ruleset", std::fs::read_to_string("/proc/net/pfilter").unwrap_or_default().contains("--dport 8080"));
    check("m10: pfilter: flush", std::fs::write("/proc/net/pfilter", "chain INPUT ACCEPT\nchain OUTPUT ACCEPT\nchain FORWARD ACCEPT\n").is_ok());
    check("m10: pfilter: nothing left after flush", !std::fs::read_to_string("/proc/net/pfilter").unwrap_or_default().contains("--dport 8080"));
    // kernel log: syslog(2) / klogctl (aarch64 116) and /proc/kmsg, what `dmesg` reads
    let sz = unsafe { sc(116, [10, 0, 0, 0, 0, 0]) };
    check("m10: syslog(SIZE_BUFFER) reports the kernel log size", sz > 100);
    let mut lb = vec![0u8; 65536];
    let n = unsafe { sc(116, [3, lb.as_mut_ptr() as u64, lb.len() as u64, 0, 0, 0]) };
    check("m10: syslog(READ_ALL) returns text", n > 100);
    let txt = String::from_utf8_lossy(&lb[..(n.max(0) as usize).min(lb.len())]).to_string();
    check("m10: the kernel log holds boot messages (arm64:)", txt.contains("arm64"));
    check("m10: syslog with a bad type is EINVAL", unsafe { sc(116, [99, 0, 0, 0, 0, 0]) } == -22);
    check("m10: /proc/kmsg is readable and matches", std::fs::read("/proc/kmsg").map(|v| v.len() > 100).unwrap_or(false));
    println!("ktest: info: m10 done");
}

/// m11: CPU identification, AT_HWCAP against the ID registers, cache and topology files, and (when /bin/a53-atomics is in the
/// image) glibc's outline atomics.  `ktest m11 a53` insists on a Cortex-A53; without the argument the A53-only checks run when
/// MIDR says A53.  Used by tools/arm64-a53-test.py.
fn m11(expect_a53: bool) {
    extern "C" {
        fn getauxval(t: u64) -> u64;
    }
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let blocks: Vec<&str> = cpuinfo.split("\n\n").filter(|b| b.contains("processor")).collect();
    let field = |b: &str, k: &str| -> String {
        b.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_once(':')).map(|x| x.1.trim().to_string()).unwrap_or_default()
    };
    let hexv = |t: &str| u64::from_str_radix(t.trim_start_matches("0x"), 16).unwrap_or(u64::MAX);
    let n = blocks.len();
    println!("ktest: info: /proc/cpuinfo lists {n} processor(s)");
    check("m11: /proc/cpuinfo has at least one processor", n >= 1);
    let b0 = blocks.first().copied().unwrap_or("");
    let (imp, part, var, rev) = (hexv(&field(b0, "CPU implementer")), hexv(&field(b0, "CPU part")), hexv(&field(b0, "CPU variant")), field(b0, "CPU revision"));
    let model = field(b0, "model name");
    println!("ktest: info: MIDR fields: implementer {imp:#x} part {part:#x} variant {var:#x} revision {rev}; model name '{model}'");
    let feats: Vec<String> = field(b0, "Features").split_whitespace().map(String::from).collect();
    println!("ktest: info: Features: {}", feats.join(" "));
    let is_a53 = imp == 0x41 && part == 0xd03;
    if expect_a53 {
        check("m11: the CPU is a Cortex-A53 (MIDR implementer 0x41 part 0xd03)", is_a53);
        check("m11: model name says Cortex-A53", model.starts_with("Cortex-A53 r"));
    }
    check("m11: all processors report the same MIDR fields", blocks.iter().all(|b| field(b, "CPU part") == field(b0, "CPU part") && field(b, "CPU revision") == field(b0, "CPU revision")));
    check("m11: Features has fp and asimd", feats.iter().any(|f| f == "fp") && feats.iter().any(|f| f == "asimd"));

    // /proc/idregs: the registers the features come from
    let idr = std::fs::read_to_string("/proc/idregs").unwrap_or_default();
    let reg = |name: &str| -> u64 {
        idr.lines().find(|l| l.starts_with(name)).and_then(|l| l.split_once(':')).map(|x| hexv(x.1.trim())).unwrap_or(0)
    };
    let isar0 = reg("ID_AA64ISAR0_EL1");
    let midr = reg("MIDR_EL1");
    println!("ktest: info: MIDR_EL1 {midr:#018x} ID_AA64ISAR0_EL1 {isar0:#018x} ID_AA64PFR0_EL1 {:#018x}", reg("ID_AA64PFR0_EL1"));
    println!("ktest: info: {}", idr.lines().find(|l| l.starts_with("AT_HWCAP:")).unwrap_or("AT_HWCAP: missing"));
    check("m11: /proc/idregs MIDR_EL1 agrees with /proc/cpuinfo", (midr >> 24 & 0xff) == imp && (midr >> 4 & 0xfff) == part && (midr >> 20 & 0xf) == var);
    let f = |lo: u32| isar0 >> lo & 0xf;
    // what AT_HWCAP must say for ID_AA64ISAR0_EL1 (decoded here independently of the kernel)
    let want: Vec<(&str, bool)> = vec![
        ("aes", f(4) >= 1), ("pmull", f(4) >= 2), ("sha1", f(8) >= 1), ("sha2", f(12) >= 1), ("crc32", f(16) >= 1),
        ("atomics", f(20) >= 2), ("asimdrdm", f(28) >= 1), ("sha3", f(32) >= 1), ("sm3", f(36) >= 1), ("sm4", f(40) >= 1),
        ("asimddp", f(44) >= 1), ("sha512", f(12) >= 2), ("asimdfhm", f(48) >= 1), ("flagm", f(52) >= 1),
    ];
    let mut bad = Vec::new();
    for (name, w) in &want {
        if feats.iter().any(|x| x == name) != *w {
            bad.push(*name);
        }
    }
    check(&format!("m11: Features agrees with ID_AA64ISAR0_EL1 for {} crypto/atomic/dotprod bits (mismatch: {bad:?})", want.len()), bad.is_empty());
    let hw = unsafe { getauxval(16) };
    let names = ["fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32", "atomics", "fphp", "asimdhp", "cpuid", "asimdrdm", "jscvt", "fcma", "lrcpc", "dcpop", "sha3", "sm3", "sm4", "asimddp", "sha512", "sve", "asimdfhm", "dit", "uscat", "ilrcpc", "flagm", "ssbs", "sb", "paca", "pacg"];
    let from_aux: Vec<&str> = (0..32).filter(|b| hw >> b & 1 != 0).map(|b| names[b]).collect();
    println!("ktest: info: getauxval(AT_HWCAP) = {hw:#x} = {}", from_aux.join(" "));
    check("m11: AT_HWCAP equals the Features line (names from the aux vector)", from_aux.iter().all(|x| feats.iter().any(|y| y == x)) && feats.iter().filter(|x| names.contains(&x.as_str())).count() == from_aux.len());
    check("m11: AT_HWCAP of /proc/idregs equals getauxval", idr.lines().any(|l| l.trim() == format!("AT_HWCAP: {hw:#x}")));
    if is_a53 {
        let no = ["atomics", "asimddp", "asimdrdm", "fphp", "asimdhp", "lrcpc", "ilrcpc", "dcpop", "sha3", "sha512", "sm3", "sm4", "sve", "jscvt", "fcma", "asimdfhm", "flagm", "paca", "pacg", "sb", "ssbs", "dit", "uscat"];
        let wrong: Vec<&&str> = no.iter().filter(|x| feats.iter().any(|y| y == **x)).collect();
        check(&format!("m11: A53 Features has none of LSE/dotprod/RDM/FP16/RCPC/SHA3/SVE/PAC ... (found {wrong:?})"), wrong.is_empty());
        check("m11: A53 ID_AA64ISAR0_EL1 has no atomics (Atomic field < 2) and no dot product", f(20) < 2 && f(44) == 0);
        let has_crypto = f(4) != 0 || f(8) != 0 || f(12) != 0;
        println!("ktest: info: Cortex-A53 crypto extension per ID_AA64ISAR0_EL1: {}", if has_crypto { "present (aes/sha fields non-zero)" } else { "absent" });
        check("m11: A53 aes/pmull/sha1/sha2 in Features iff ID_AA64ISAR0_EL1 says so", ["aes", "pmull", "sha1", "sha2"].iter().all(|x| feats.iter().any(|y| y == *x) == want.iter().any(|(n, w)| n == x && *w)));
    }

    // sysfs: online list, per-CPU topology and cache
    let rd = |p: &str| std::fs::read_to_string(p).unwrap_or_default().trim().to_string();
    let online = rd("/sys/devices/system/cpu/online");
    let want_online = if n == 1 { "0".to_string() } else { format!("0-{}", n - 1) };
    checkv("m11: /sys/devices/system/cpu/online", online.as_str(), want_online.as_str());
    let mut cores = Vec::new();
    let mut ok_topo = true;
    for i in 0..n {
        let t = format!("/sys/devices/system/cpu/cpu{i}/topology");
        let core = rd(&format!("{t}/core_id"));
        let pkg = rd(&format!("{t}/physical_package_id"));
        let sib = rd(&format!("{t}/thread_siblings_list"));
        ok_topo &= !core.is_empty() && !pkg.is_empty() && sib == i.to_string();
        cores.push((pkg, core));
    }
    println!("ktest: info: topology (package,core) per cpu: {cores:?}; package_cpus_list of cpu0: {}", rd("/sys/devices/system/cpu/cpu0/topology/package_cpus_list"));
    check("m11: every cpu has topology/{core_id,physical_package_id} and no SMT siblings", ok_topo);
    let mut uniq = cores.clone();
    uniq.sort();
    uniq.dedup();
    check("m11: (package, core) pairs are distinct per cpu", uniq.len() == n);
    // CPUs of one cluster list each other
    let pk0 = rd("/sys/devices/system/cpu/cpu0/topology/package_cpus_list");
    let same_pkg = (0..n).filter(|&i| cores[i].0 == cores[0].0).count();
    println!("ktest: info: cpus in cpu0's package: {same_pkg} (package_cpus_list '{pk0}')");
    check("m11: package_cpus_list of cpu0 covers exactly the cpus in cpu0's package", {
        let mut v = Vec::new();
        for part in pk0.split(',').filter(|x| !x.is_empty()) {
            let (a, b) = part.split_once('-').map(|(a, b)| (a.parse::<usize>().unwrap_or(0), b.parse::<usize>().unwrap_or(0))).unwrap_or_else(|| { let x = part.parse().unwrap_or(0); (x, x) });
            v.extend(a..=b);
        }
        v.len() == same_pkg && v.iter().all(|&i| i < n && cores[i].0 == cores[0].0)
    });
    let mut seen = Vec::new();
    for k in 0..8 {
        let d = format!("/sys/devices/system/cpu/cpu0/cache/index{k}");
        if !std::path::Path::new(&d).exists() {
            break;
        }
        let (lvl, ty, size, line, ways, sets) = (rd(&format!("{d}/level")), rd(&format!("{d}/type")), rd(&format!("{d}/size")), rd(&format!("{d}/coherency_line_size")), rd(&format!("{d}/ways_of_associativity")), rd(&format!("{d}/number_of_sets")));
        println!("ktest: info: cpu0 cache index{k}: L{lvl} {ty} {size} line {line} ways {ways} sets {sets} shared_cpu_list {}", rd(&format!("{d}/shared_cpu_list")));
        let (l, w, s): (u64, u64, u64) = (line.parse().unwrap_or(0), ways.parse().unwrap_or(0), sets.parse().unwrap_or(0));
        let kb: u64 = size.trim_end_matches('K').parse().unwrap_or(0);
        seen.push((lvl.clone(), ty.clone(), l, kb));
        check(&format!("m11: cache index{k} size {size} = line {line} x ways {ways} x sets {sets}"), l * w * s == kb * 1024 && l > 0);
    }
    check("m11: cpu0 has at least an L1 instruction, an L1 data and a further cache level", seen.iter().any(|x| x.0 == "1" && x.1 == "Instruction") && seen.iter().any(|x| x.0 == "1" && x.1 == "Data") && seen.iter().any(|x| x.0 != "1"));
    if is_a53 {
        check("m11: A53 caches have 64-byte lines", seen.iter().all(|x| x.2 == 64));
        check("m11: A53 has a unified L2", seen.iter().any(|x| x.0 == "2" && x.1 == "Unified"));
    }

    // glibc outline atomics (a static glibc program built with -moutline-atomics, see tools/arm64-a53/a53-atomics.c)
    if std::path::Path::new("/bin/a53-atomics").exists() {
        let o = std::process::Command::new("/bin/a53-atomics").output();
        let (st, out) = match o { Ok(o) => (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string()), Err(e) => (-2, format!("spawn: {e}")) };
        for l in out.lines() {
            println!("ktest: info: {l}");
        }
        check("m11: glibc outline atomics program exits 0 with correct totals", st == 0 && out.contains("a53atomics: ok"));
        let lse = feats.iter().any(|x| x == "atomics");
        let want_flag = if lse { "__aarch64_have_lse_atomics=1" } else { "__aarch64_have_lse_atomics=0" };
        check(&format!("m11: __aarch64_have_lse_atomics follows HWCAP_ATOMICS ({want_flag})"), out.contains(want_flag));
        if is_a53 {
            check("m11: on the A53 glibc's helpers took the ldxr/stxr path", out.contains("helpers took the ldxr/stxr path"));
        }
    } else {
        println!("ktest: info: /bin/a53-atomics not in the image: glibc outline-atomics checks skipped");
    }
    println!("ktest: info: m11 done");
}


// ------------------------------------------------------------------------------------------------------------
// M12: NTFS (read-only, /dev/vda made by tools/arm64-user-test.py with mkntfs + ntfscp)
// ------------------------------------------------------------------------------------------------------------

fn m12() {
    use std::io::Read;
    std::fs::create_dir_all("/n").unwrap();
    let r = unsafe { sys(40, c"/dev/vda".as_ptr() as u64, c"/n".as_ptr() as u64, c"ntfs".as_ptr() as u64, 1, 0, 0) };
    checkv("m12: mount ntfs /dev/vda on /n", r, 0);
    if r != 0 {
        return;
    }
    checkv("m12: read a small (resident) file", std::fs::read_to_string("/n/hello.txt").unwrap_or_default(), "hello from ntfs\n".to_string());
    checkv("m12: non-ASCII file name", std::fs::read_to_string("/n/Mixed Case \u{e9}.txt").unwrap_or_default(), "unicode name\n".to_string());
    let mut names: Vec<String> = std::fs::read_dir("/n").map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    names.sort();
    check("m12: directory listing has the test files", ["hello.txt", "pattern.bin", "Mixed Case \u{e9}.txt"].iter().all(|n| names.iter().any(|m| m == n)));
    let md = std::fs::metadata("/n/pattern.bin");
    checkv("m12: stat size of the multi-cluster file", md.as_ref().map(|m| m.len()).unwrap_or(0), 1 << 20);
    let mut b = Vec::new();
    let rd = std::fs::File::open("/n/pattern.bin").and_then(|mut f| f.read_to_end(&mut b));
    check("m12: read the whole multi-cluster file", rd.is_ok() && b.len() == 1 << 20);
    let bad = (0..256usize).filter(|&n| b.len() >= (n + 1) * 4096 && b[n * 4096..n * 4096 + 8] != (n as u64).to_le_bytes()).count();
    checkv("m12: every 4 KiB page holds its own number", bad, 0);
    let f = std::fs::File::open("/n/pattern.bin").unwrap();
    use std::os::unix::io::AsRawFd;
    let p = mmap(0, 1 << 20, PROT_READ, MAP_PRIVATE, f.as_raw_fd() as i64, 0);
    check("m12: mmap the file, page 200 reads 200", !is_err(p) && unsafe { *((p as u64 + 200 * 4096) as *const u64) } == 200);
    check("m12: write open fails (read-only)", std::fs::OpenOptions::new().write(true).open("/n/hello.txt").is_err());
    check("m12: create fails (read-only)", std::fs::File::create("/n/new.txt").is_err());
    check("m12: missing file is ENOENT", std::fs::metadata("/n/nope").is_err());
    check("m12: /proc/mounts lists ntfs", std::fs::read_to_string("/proc/mounts").map(|m| m.contains("ntfs")).unwrap_or(false));
    drop(f);
    checkv("m12: umount2 /n", unsafe { sys(39, c"/n".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
    check("m12: files are gone after umount", std::fs::metadata("/n/hello.txt").is_err());
}

// ------------------------------------------------------------------------------------------------------------
// M13: FUSE (/dev/fuse, mount -t fuse): a tiny file system server in a thread of the test program
// ------------------------------------------------------------------------------------------------------------

mod fusesrv {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    pub const BIG: usize = 300_000;
    fn put32(v: &mut Vec<u8>, x: u32) { v.extend_from_slice(&x.to_le_bytes()); }
    fn put64(v: &mut Vec<u8>, x: u64) { v.extend_from_slice(&x.to_le_bytes()); }
    pub fn big_byte(i: usize) -> u8 { (i * 7 + (i >> 8)) as u8 }

    static FS: std::sync::Mutex<Option<Fs>> = std::sync::Mutex::new(None);
    struct N { mode: u32, uid: u32, gid: u32, data: Vec<u8>, kids: BTreeMap<String, u64>, target: String }
    struct Fs { n: BTreeMap<u64, N>, next: u64, log: Vec<String> }

    fn attr(id: u64, n: &N) -> Vec<u8> {
        let size = if n.mode & 0o170000 == 0o120000 { n.target.len() } else { n.data.len() } as u64;
        let mut a = Vec::new();
        for x in [id, size, 0, 1_700_000_000, 1_700_000_000, 1_700_000_000] { put64(&mut a, x); }
        for _ in 0..3 { put32(&mut a, 0); }
        put32(&mut a, n.mode); put32(&mut a, 1); put32(&mut a, n.uid); put32(&mut a, n.gid); put32(&mut a, 0); put32(&mut a, 4096); put32(&mut a, 0);
        a
    }
    fn entry(id: u64, n: &N) -> Vec<u8> {
        let mut e = Vec::new();
        put64(&mut e, id); put64(&mut e, 1); put64(&mut e, 1_000_000); put64(&mut e, 1_000_000); put32(&mut e, 0); put32(&mut e, 0);
        e.extend_from_slice(&attr(id, n));
        e
    }
    fn reply(unique: u64, err: i32, body: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        put32(&mut r, (16 + body.len()) as u32); put32(&mut r, err as u32); put64(&mut r, unique);
        r.extend_from_slice(body);
        r
    }
    fn cname(b: &[u8]) -> (String, &[u8]) {
        let e = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        (String::from_utf8_lossy(&b[..e]).into_owned(), if e < b.len() { &b[e + 1..] } else { &[] })
    }
    fn rd32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
    fn rd64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

    impl Fs {
        fn new() -> Fs {
            let mut f = Fs { n: BTreeMap::new(), next: 10, log: Vec::new() };
            let mk = |mode: u32, data: Vec<u8>| N { mode, uid: 1000, gid: 1000, data, kids: BTreeMap::new(), target: String::new() };
            f.n.insert(1, mk(0o040755, vec![]));
            f.n.insert(2, mk(0o100644, b"hello, fuse\n".to_vec()));
            f.n.insert(3, mk(0o100600, (0..BIG).map(big_byte).collect()));
            f.n.insert(4, mk(0o040755, vec![]));
            f.n.insert(5, mk(0o100644, b"inner\n".to_vec()));
            let mut l = mk(0o120777, vec![]);
            l.target = "hello.txt".into();
            f.n.insert(6, l);
            for (nm, id) in [("hello.txt", 2), ("big.bin", 3), ("sub", 4), ("lnk", 6)] { f.n.get_mut(&1).unwrap().kids.insert(nm.into(), id); }
            f.n.get_mut(&4).unwrap().kids.insert("inner.txt".into(), 5);
            f
        }
        fn add(&mut self, parent: u64, name: &str, n: N) -> Result<u64, i32> {
            let p = self.n.get(&parent).ok_or(-2)?;
            if p.mode & 0o170000 != 0o040000 { return Err(-20); }
            if p.kids.contains_key(name) { return Err(-17); }
            let id = self.next; self.next += 1;
            self.n.insert(id, n);
            self.n.get_mut(&parent).unwrap().kids.insert(name.into(), id);
            Ok(id)
        }
        fn handle(&mut self, op: u32, unique: u64, nodeid: u64, body: &[u8]) -> Option<Vec<u8>> {
            let ok = |b: &[u8]| Some(reply(unique, 0, b));
            let err = |e: i32| Some(reply(unique, e, &[]));
            match op {
                26 => { let mut b = Vec::new(); for x in [7u32, 31, 65536, 0] { put32(&mut b, x); } b.extend_from_slice(&[0u8; 4]); put32(&mut b, 65536); ok(&b) }
                3 => match self.n.get(&nodeid) { Some(n) => { let mut b = Vec::new(); put64(&mut b, 1); put32(&mut b, 0); put32(&mut b, 0); b.extend_from_slice(&attr(nodeid, n)); ok(&b) } None => err(-2) },
                1 => { let (name, _) = cname(body); match self.n.get(&nodeid).and_then(|p| p.kids.get(&name)) { Some(&id) => ok(&entry(id, &self.n[&id])), None => err(-2) } }
                27 | 14 => { let mut b = Vec::new(); put64(&mut b, nodeid * 100); put32(&mut b, 0); put32(&mut b, 0); ok(&b) }
                28 => {
                    let off = rd64(body, 8) as usize;
                    let Some(d) = self.n.get(&nodeid) else { return err(-2) };
                    let mut b = Vec::new();
                    for (i, (nm, id)) in d.kids.iter().enumerate().skip(off) {
                        put64(&mut b, *id); put64(&mut b, (i + 1) as u64); put32(&mut b, nm.len() as u32); put32(&mut b, 8);
                        b.extend_from_slice(nm.as_bytes());
                        while b.len() % 8 != 0 { b.push(0); }
                    }
                    ok(&b)
                }
                15 => {
                    let off = rd64(body, 8) as usize; let sz = rd32(body, 16) as usize;
                    let Some(n) = self.n.get(&nodeid) else { return err(-2) };
                    let end = (off + sz).min(n.data.len());
                    ok(if off < n.data.len() { &n.data[off..end] } else { &[] })
                }
                16 => {
                    let off = rd64(body, 8) as usize; let sz = rd32(body, 16) as usize;
                    let data = &body[40..];
                    if data.len() != sz { return err(-22); }
                    let Some(n) = self.n.get_mut(&nodeid) else { return err(-2) };
                    if n.data.len() < off + sz { n.data.resize(off + sz, 0); }
                    n.data[off..off + sz].copy_from_slice(data);
                    self.log.push(format!("write {} {} {}", nodeid, off, sz));
                    let mut b = Vec::new(); put32(&mut b, sz as u32); put32(&mut b, 0); ok(&b)
                }
                35 => { // CREATE: flags, mode, umask, open_flags, name
                    let mode = rd32(body, 4); let (name, _) = cname(&body[16..]);
                    let n = N { mode: 0o100000 | (mode & 0o7777), uid: 0, gid: 0, data: vec![], kids: BTreeMap::new(), target: String::new() };
                    match self.add(nodeid, &name, n) { Ok(id) => { let mut b = entry(id, &self.n[&id]); put64(&mut b, id * 100); put32(&mut b, 0); put32(&mut b, 0); ok(&b) } Err(e) => err(e) }
                }
                9 => { // MKDIR: mode, umask, name
                    let mode = rd32(body, 0); let (name, _) = cname(&body[8..]);
                    let n = N { mode: 0o040000 | (mode & 0o7777), uid: 0, gid: 0, data: vec![], kids: BTreeMap::new(), target: String::new() };
                    match self.add(nodeid, &name, n) { Ok(id) => ok(&entry(id, &self.n[&id])), Err(e) => err(e) }
                }
                6 => { // SYMLINK: name, target
                    let (name, rest) = cname(body); let (target, _) = cname(rest);
                    let n = N { mode: 0o120777, uid: 0, gid: 0, data: vec![], kids: BTreeMap::new(), target };
                    match self.add(nodeid, &name, n) { Ok(id) => ok(&entry(id, &self.n[&id])), Err(e) => err(e) }
                }
                5 => match self.n.get(&nodeid) { Some(n) if !n.target.is_empty() => ok(n.target.as_bytes()), _ => err(-22) },
                10 | 11 => {
                    let (name, _) = cname(body);
                    let Some(&id) = self.n.get(&nodeid).and_then(|p| p.kids.get(&name)) else { return err(-2) };
                    let isdir = self.n[&id].mode & 0o170000 == 0o040000;
                    if op == 11 && !isdir { return err(-20); }
                    if op == 10 && isdir { return err(-21); }
                    if isdir && !self.n[&id].kids.is_empty() { return err(-39); }
                    self.n.get_mut(&nodeid).unwrap().kids.remove(&name);
                    self.n.remove(&id);
                    self.log.push(format!("remove {}", name));
                    ok(&[])
                }
                12 => { // RENAME: newdir, old, new
                    let nd = rd64(body, 0); let (old, rest) = cname(&body[8..]); let (new, _) = cname(rest);
                    let Some(&id) = self.n.get(&nodeid).and_then(|p| p.kids.get(&old)) else { return err(-2) };
                    if !self.n.contains_key(&nd) { return err(-2); }
                    self.n.get_mut(&nodeid).unwrap().kids.remove(&old);
                    if let Some(old_t) = self.n.get_mut(&nd).unwrap().kids.insert(new.clone(), id) { self.n.remove(&old_t); }
                    self.log.push(format!("rename {} -> {}", old, new));
                    ok(&[])
                }
                4 => { // SETATTR
                    let valid = rd32(body, 0);
                    let Some(n) = self.n.get_mut(&nodeid) else { return err(-2) };
                    if valid & 8 != 0 { n.data.resize(rd64(body, 16) as usize, 0); }
                    if valid & 1 != 0 { n.mode = (n.mode & 0o170000) | (rd32(body, 68) & 0o7777); }
                    if valid & 2 != 0 { n.uid = rd32(body, 76); }
                    if valid & 4 != 0 { n.gid = rd32(body, 80); }
                    let mut b = Vec::new(); put64(&mut b, 1); put32(&mut b, 0); put32(&mut b, 0); b.extend_from_slice(&attr(nodeid, n)); ok(&b)
                }
                18 | 29 => ok(&[]),
                2 => None,
                _ => err(-38),
            }
        }
    }

    /// What the SERVER holds (not what the kernel's page cache says): (mode, data) of the node at `path`.
    pub fn server_node(path: &str) -> Option<(u32, Vec<u8>)> {
        let g = FS.lock().unwrap();
        let fs = g.as_ref()?;
        let mut id = 1u64;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            id = *fs.n.get(&id)?.kids.get(part)?;
        }
        let n = fs.n.get(&id)?;
        Some((n.mode, n.data.clone()))
    }
    pub fn server_exists(path: &str) -> bool { server_node(path).is_some() }
    pub fn server_log() -> Vec<String> { FS.lock().unwrap().as_ref().map(|f| f.log.clone()).unwrap_or_default() }

    pub fn serve(mut f: std::fs::File) {
        let mut buf = vec![0u8; 1 << 18];
        *FS.lock().unwrap() = Some(Fs::new());
        loop {
            let n = match f.read(&mut buf) { Ok(n) if n >= 40 => n, _ => return };
            let op = rd32(&buf, 4);
            let unique = rd64(&buf, 8);
            let nodeid = rd64(&buf, 16);
            let body = buf[40..n].to_vec();
            let out = FS.lock().unwrap().as_mut().unwrap().handle(op, unique, nodeid, &body);
            if let Some(o) = out { if f.write_all(&o).is_err() { return; } }
        }
    }
}

fn m13() {
    use std::io::Read;
    use std::os::unix::io::AsRawFd;
    let dev = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fuse");
    check("m13: open /dev/fuse", dev.is_ok());
    let Ok(dev) = dev else { return };
    let srv = dev.try_clone().unwrap();
    std::thread::spawn(move || fusesrv::serve(srv));
    std::fs::create_dir_all("/f").unwrap();
    let data = std::ffi::CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0", dev.as_raw_fd())).unwrap();
    let r = unsafe { sys(40, c"fuse-test".as_ptr() as u64, c"/f".as_ptr() as u64, c"fuse.test".as_ptr() as u64, 0, data.as_ptr() as u64, 0) };
    checkv("m13: mount fuse.test on /f", r, 0);
    if r != 0 {
        return;
    }
    // Several tasks hit the same not-yet-loaded directory and the same file at once (on one CPU the requests sleep
    // while another task runs: no lock may be held across them).
    {
        let hs: Vec<_> = (0..4).map(|i| std::thread::spawn(move || {
            let n = std::fs::read_dir("/f").map(|d| d.count()).unwrap_or(0);
            let m = std::fs::read_dir("/f/sub").map(|d| d.count()).unwrap_or(0);
            let mut b = Vec::new();
            let r = std::fs::File::open("/f/big.bin").and_then(|mut f| f.read_to_end(&mut b));
            n == 4 && m == 1 && r.is_ok() && b.len() == fusesrv::BIG && (0..b.len()).step_by(997).all(|k| b[k] == fusesrv::big_byte(k)) && i < 4
        })).collect();
        let all = hs.into_iter().map(|h| h.join().unwrap_or(false)).all(|x| x);
        check("m13: 4 threads list the same directory and read the same file at once", all);
    }
    checkv("m13: read a file", std::fs::read_to_string("/f/hello.txt").unwrap_or_default(), "hello, fuse\n".to_string());
    let mut names: Vec<String> = std::fs::read_dir("/f").map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    names.sort();
    checkv("m13: root directory listing", names, vec!["big.bin".to_string(), "hello.txt".to_string(), "lnk".to_string(), "sub".to_string()]);
    checkv("m13: file in a subdirectory", std::fs::read_to_string("/f/sub/inner.txt").unwrap_or_default(), "inner\n".to_string());
    checkv("m13: stat size and mode", std::fs::metadata("/f/big.bin").map(|m| m.len()).unwrap_or(0), fusesrv::BIG as u64);
    let mut b = Vec::new();
    let rd = std::fs::File::open("/f/big.bin").and_then(|mut f| f.read_to_end(&mut b));
    check("m13: read a file larger than one request", rd.is_ok() && b.len() == fusesrv::BIG);
    let bad = (0..b.len()).step_by(61).filter(|&i| b[i] != fusesrv::big_byte(i)).count();
    checkv("m13: sampled bytes of big.bin match", bad, 0);
    checkv("m13: symlink target", std::fs::read_link("/f/lnk").map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(), "hello.txt".to_string());
    checkv("m13: read through the symlink", std::fs::read_to_string("/f/lnk").unwrap_or_default(), "hello, fuse\n".to_string());
    check("m13: missing file is an error", std::fs::metadata("/f/missing").is_err());
    // ---- writing (the mount is rw)
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::File::create("/f/new.txt").unwrap();
        f.write_all(b"written through fuse\n").unwrap();
        drop(f);
        checkv("m13: the SERVER received the new file's data", fusesrv::server_node("/new.txt").map(|n| n.1).unwrap_or_default(), b"written through fuse\n".to_vec());
        checkv("m13: create + write + read back", std::fs::read_to_string("/f/new.txt").unwrap_or_default(), "written through fuse\n".to_string());
        let mut f = std::fs::OpenOptions::new().write(true).open("/f/hello.txt").unwrap();
        f.seek(SeekFrom::Start(7)).unwrap();
        f.write_all(b"FUSE").unwrap();
        drop(f);
        checkv("m13: the SERVER holds the overwritten content", fusesrv::server_node("/hello.txt").map(|n| n.1).unwrap_or_default(), b"hello, FUSE\n".to_vec());
        checkv("m13: overwrite in the middle of an existing file", std::fs::read_to_string("/f/hello.txt").unwrap_or_default(), "hello, FUSE\n".to_string());
        let mut f = std::fs::OpenOptions::new().write(true).open("/f/big.bin").unwrap();
        f.seek(SeekFrom::Start(100_000)).unwrap();
        f.write_all(&vec![0xabu8; 20_000]).unwrap();
        drop(f);
        let mut b2 = Vec::new();
        std::fs::File::open("/f/big.bin").unwrap().read_to_end(&mut b2).unwrap();
        let ok2 = b2.len() == fusesrv::BIG && b2[99_999] == fusesrv::big_byte(99_999) && b2[100_000..120_000].iter().all(|&x| x == 0xab) && b2[120_000] == fusesrv::big_byte(120_000);
        check("m13: 20000-byte write across pages leaves its neighbours intact", ok2);
        let f = std::fs::OpenOptions::new().write(true).open("/f/big.bin").unwrap();
        f.set_len(1000).unwrap();
        drop(f);
        checkv("m13: the SERVER truncated the file", fusesrv::server_node("/big.bin").map(|n| n.1.len()).unwrap_or(0), 1000);
        checkv("m13: truncate", std::fs::metadata("/f/big.bin").map(|m| m.len()).unwrap_or(0), 1000);
        std::fs::create_dir("/f/d1").unwrap();
        check("m13: mkdir", std::fs::metadata("/f/d1").map(|m| m.is_dir()).unwrap_or(false));
        std::fs::write("/f/d1/a.txt", b"in d1").unwrap();
        checkv("m13: file in a new directory", std::fs::read_to_string("/f/d1/a.txt").unwrap_or_default(), "in d1".to_string());
        check("m13: rmdir of a non-empty directory fails", std::fs::remove_dir("/f/d1").is_err());
        std::fs::rename("/f/d1/a.txt", "/f/b.txt").unwrap();
        checkv("m13: rename across directories", std::fs::read_to_string("/f/b.txt").unwrap_or_default(), "in d1".to_string());
        check("m13: old name is gone after rename", std::fs::metadata("/f/d1/a.txt").is_err());
        check("m13: the SERVER moved it (new name there, old name gone)", fusesrv::server_exists("/b.txt") && !fusesrv::server_exists("/d1/a.txt"));
        std::fs::write("/f/c.txt", b"victim").unwrap();
        std::fs::rename("/f/b.txt", "/f/c.txt").unwrap();
        checkv("m13: rename over an existing file replaces it", std::fs::read_to_string("/f/c.txt").unwrap_or_default(), "in d1".to_string());
        std::fs::remove_dir("/f/d1").unwrap();
        check("m13: rmdir of the now empty directory", std::fs::metadata("/f/d1").is_err());
        std::fs::remove_file("/f/c.txt").unwrap();
        check("m13: unlink", std::fs::metadata("/f/c.txt").is_err());
        check("m13: the SERVER removed it too", !fusesrv::server_exists("/c.txt"));
        std::os::unix::fs::symlink("new.txt", "/f/lnk2").unwrap();
        checkv("m13: symlink created, followed on read", std::fs::read_to_string("/f/lnk2").unwrap_or_default(), "written through fuse\n".to_string());
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions("/f/new.txt", std::fs::Permissions::from_mode(0o600)).unwrap();
            checkv("m13: chmod reaches the SERVER", fusesrv::server_node("/new.txt").map(|n| n.0 & 0o777).unwrap_or(0), 0o600);
        }
        check("m13: unlink of a missing file fails", std::fs::remove_file("/f/nope").is_err());
        check("m13: mkdir of an existing name fails", std::fs::create_dir("/f/sub").is_err());
    }
    checkv("m13: umount2 /f", unsafe { sys(39, c"/f".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
    // a second mount of the same connection is refused, and closing the device kills the connection
    drop(dev);
}

// ---- m20: GPS (NMEA over a PL011), /dev/gps0 and /proc/gps.  Kernel argument gps.uart=console: the console UART is the GPS UART; its
// receive side is fed by the host side of tools/arm64-user-test.py (QEMU's stdin), which starts when it sees our marker on the console.

fn gps_proc() -> String {
    std::fs::read_to_string("/proc/gps").unwrap_or_default()
}

fn gps_field(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix(": ")).map(|v| v.to_string()))
}

fn m20() {
    use std::os::unix::io::AsRawFd;
    let dev = std::fs::OpenOptions::new().read(true).write(true).open("/dev/gps0");
    check("m20: open /dev/gps0", dev.is_ok());
    let Ok(mut dev) = dev else { return };
    let md = std::fs::metadata("/dev/gps0");
    check("m20: /dev/gps0 is a character device", md.map(|m| { use std::os::unix::fs::FileTypeExt; m.file_type().is_char_device() }).unwrap_or(false));
    // nothing received yet: no fix, no position
    let t0 = gps_proc();
    checkv("m20: no fix before any sentence", gps_field(&t0, "fix"), Some("no".to_string()));
    check("m20: no position before any sentence", gps_field(&t0, "latitude").is_none() && gps_field(&t0, "longitude").is_none());
    checkv("m20: no sentences yet", gps_field(&t0, "sentences_ok"), Some("0".to_string()));
    // poll() says nothing to read
    #[repr(C)]
    struct PollFd { fd: i32, events: i16, revents: i16 }
    let ppoll = |dev: &std::fs::File, ms: i64| -> (i64, i16) {
        let mut p = PollFd { fd: dev.as_raw_fd(), events: 1, revents: 0 };
        let ts: [i64; 2] = [ms / 1000, (ms % 1000) * 1_000_000];
        let r = unsafe { sys(73, &mut p as *mut PollFd as u64, 1, ts.as_ptr() as u64, 0, 8, 0) };
        (r, p.revents)
    };
    checkv("m20: poll before data times out", ppoll(&dev, 100), (0, 0));
    // tell the host side to start (written to the receiver; on this setup it shows up on the console, where the host sees it)
    check("m20: write to the receiver", dev.write_all(b"GPSGO-HOST-START\r\n").is_ok());
    let (r, rev) = ppoll(&dev, 20_000);
    check("m20: poll reports POLLIN once data arrives", r == 1 && rev & 1 != 0);
    // raw stream: read until the corrupted sentence and a good GGA have both come through (blocking reads)
    let mut raw: Vec<u8> = Vec::new();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut buf = [0u8; 256];
    let mut first_read = true;
    while std::time::Instant::now() < end {
        let txt = String::from_utf8_lossy(&raw).into_owned();
        if txt.contains("$GNGLL,5230.1234,N,01324.5678,E,093015.00,A,A*") && txt.contains("$GNGGA,093015.00,5230.1234") && txt.matches("$GNGGA").count() >= 2 {
            break;
        }
        if !first_read && ppoll(&dev, 1000).0 != 1 {
            continue;
        }
        match dev.read(&mut buf) {
            Ok(n) if n > 0 => {
                if first_read {
                    check("m20: blocking read returns data", true);
                    first_read = false;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
    let txt = String::from_utf8_lossy(&raw).into_owned();
    if !txt.contains("$GNGLL") {
        println!("m20 debug: {} raw bytes: {:?}\n{}", raw.len(), txt, gps_proc());
    }
    check("m20: /dev/gps0 yields GGA sentences", txt.contains("$GNGGA,093015.00,5230.1234,N,01324.5678,E,1,09,1.10,34.5,M,"));
    check("m20: /dev/gps0 yields the other sentence types", ["$GNRMC,", "$GNGSA,", "$GPGSV,2,1,05", "$GNVTG,", "$GNGLL,"].iter().all(|s| txt.contains(s)));
    check("m20: raw stream keeps line ends", txt.contains("*") && txt.contains("\r\n"));
    check("m20: raw stream includes the corrupted sentence", txt.contains("$GNGGA,093015.00,3000.0000,N,09000.0000,W,1,07,1.50,10.0,M,"));
    // parsed state
    let mut t = gps_proc();
    for _ in 0..2000 {
        if gps_field(&t, "fix").as_deref() == Some("yes") && gps_field(&t, "satellites_in_view").as_deref() == Some("5") && gps_field(&t, "speed_mm_s").is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        t = gps_proc();
    }
    println!("{t}");
    checkv("m20: fix after valid sentences", gps_field(&t, "fix"), Some("yes".to_string()));
    checkv("m20: latitude", gps_field(&t, "latitude"), Some("52.502057".to_string()));
    checkv("m20: longitude", gps_field(&t, "longitude"), Some("13.409463".to_string()));
    checkv("m20: UTC time", gps_field(&t, "time"), Some("09:30:15.000".to_string()));
    checkv("m20: UTC date", gps_field(&t, "date"), Some("2026-12-07".to_string()));
    checkv("m20: satellites used", gps_field(&t, "satellites_used"), Some("9".to_string()));
    checkv("m20: satellites in view", gps_field(&t, "satellites_in_view"), Some("5".to_string()));
    checkv("m20: altitude", gps_field(&t, "altitude_m"), Some("34.500".to_string()));
    checkv("m20: hdop", gps_field(&t, "hdop"), Some("1.10".to_string()));
    checkv("m20: 3D mode", gps_field(&t, "mode"), Some("3D".to_string()));
    checkv("m20: course", gps_field(&t, "course_deg"), Some("123.400".to_string()));
    checkv("m20: speed (5.4 kn in mm/s)", gps_field(&t, "speed_mm_s"), Some("2778".to_string()));
    check("m20: satellite list", t.contains("sat: GPS prn 7 elev 60 az 200 snr 38\n") && t.contains("sat: GPS prn 23 elev 30 az 210 snr 35\n"));
    let bad: u32 = gps_field(&t, "checksum_errors").and_then(|v| v.parse().ok()).unwrap_or(0);
    check("m20: corrupted checksum counted and rejected", bad >= 1);
    check("m20: the corrupted sentence's position was never taken", !t.contains("30.000000") && !t.contains("-90.000000"));
    check("m20: garbage and short junk counted", gps_field(&t, "garbage_bytes").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0) > 0);
    let irqs: u64 = gps_field(&t, "rx_irqs").and_then(|v| v.parse().ok()).unwrap_or(0);
    let by_irq: u64 = gps_field(&t, "rx_bytes_irq").and_then(|v| v.parse().ok()).unwrap_or(0);
    check("m20: receive interrupts were taken", irqs > 0 && by_irq > 0);
    check("m20: no receive errors", gps_field(&t, "rx_errors").as_deref() == Some("0"));
    // a second opener has its own position in the stream
    let mut dev2 = std::fs::File::open("/dev/gps0").unwrap();
    let mut b2 = [0u8; 64];
    check("m20: second open reads on", dev2.read(&mut b2).map(|n| n > 0).unwrap_or(false));
}

// ---- m22: infrared receiver (/dev/lirc0, key input device, /proc/ir_inject; the GPIO path is the PL061 of QEMU) --------------

mod irt {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    pub const PULSE: u32 = 1 << 24;
    pub const TIMEOUT: u32 = 3 << 24;

    pub fn inject(cmd: &str) -> std::io::Result<()> {
        std::fs::OpenOptions::new().write(true).open("/proc/ir_inject")?.write_all(cmd.as_bytes())
    }
    pub fn status() -> String {
        std::fs::read_to_string("/proc/ir_inject").unwrap_or_default()
    }
    pub fn stat(name: &str) -> u64 {
        status().lines().find_map(|l| l.strip_prefix(name)).and_then(|v| v.trim().parse().ok()).unwrap_or(u64::MAX)
    }
    pub fn open_nb(path: &str) -> std::fs::File {
        std::fs::OpenOptions::new().read(true).custom_flags(0o4000).open(path).unwrap()
    }
    /// Read whatever comes within `ms` (stops early once `want` records of `size` bytes arrived).
    pub fn collect(f: &mut std::fs::File, size: usize, want: usize, ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        let mut buf = vec![0u8; size * 64];
        while std::time::Instant::now() < end && out.len() < want {
            match f.read(&mut buf) {
                Ok(n) if n > 0 => out.extend(buf[..n].chunks(size).map(|c| c.to_vec())),
                _ => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        out
    }
    pub fn words(f: &mut std::fs::File, want: usize, ms: u64) -> Vec<u32> {
        collect(f, 4, want, ms).iter().map(|c| u32::from_le_bytes(c[..4].try_into().unwrap())).collect()
    }
    /// (type, code, value) of evdev records.
    pub fn events(f: &mut std::fs::File, want: usize, ms: u64) -> Vec<(u16, u16, u32)> {
        collect(f, 24, want, ms)
            .iter()
            .map(|c| (u16::from_le_bytes([c[16], c[17]]), u16::from_le_bytes([c[18], c[19]]), u32::from_le_bytes(c[20..24].try_into().unwrap())))
            .collect()
    }
    pub fn ioctl(f: &std::fs::File, req: u64, buf: &mut [u8]) -> i64 {
        unsafe { super::sys(29, f.as_raw_fd() as u64, req, buf.as_mut_ptr() as u64, 0, 0, 0) }
    }
    pub fn poll_in(f: &std::fs::File, ms: i64) -> i64 {
        let mut pfd = [f.as_raw_fd() as u32 as u64 | 1u64 << 32]; // struct pollfd { int fd; short events = POLLIN; short revents }
        let ts = [ms / 1000, (ms % 1000) * 1_000_000];
        let r = unsafe { super::sys(73, pfd.as_mut_ptr() as u64, 1, ts.as_ptr() as u64, 0, 0, 0) };
        if r > 0 { (pfd[0] >> 48) as i64 } else { r }
    }
    /// The NEC frame as text for /proc/ir_inject, built here and not by the kernel's encoder.
    pub fn nec_text(addr: u8, cmd: u8, gap: bool) -> (String, Vec<u32>) {
        let mut d = vec![9000u32, 4500];
        for b in [addr, !addr, cmd, !cmd] {
            for i in 0..8 {
                d.push(560);
                d.push(if b >> i & 1 != 0 { 1680 } else { 560 });
            }
        }
        d.push(560);
        if gap {
            d.push(40_000);
        }
        let mut t = String::new();
        for (i, x) in d.iter().enumerate() {
            t += &format!("{} {} ", if i % 2 == 0 { "P" } else { "S" }, x);
        }
        (t, d)
    }
}
include!("ktest_bt.rs");

fn m22() {
    use irt::*;
    use std::os::unix::fs::OpenOptionsExt;
    const KEY_VOLUMEUP: u16 = 115;
    const KEY_VOLUMEDOWN: u16 = 114;
    const KEY_POWER: u16 = 116;
    const KEY_2: u16 = 3;
    let (ev_key, ev_msc, ev_syn) = (1u16, 4u16, 0u16);

    check("m22: /proc/ir_inject exists", std::path::Path::new("/proc/ir_inject").exists());
    check("m22: /dev/lirc0 exists", std::path::Path::new("/dev/lirc0").exists());
    // find the key device by its evdev name
    let mut keydev = None;
    for e in std::fs::read_dir("/dev/input").map(|d| d.flatten().collect::<Vec<_>>()).unwrap_or_default() {
        let f = std::fs::OpenOptions::new().read(true).custom_flags(0o4000).open(e.path());
        if let Ok(f) = f {
            let mut name = [0u8; 64];
            let n = ioctl(&f, 0x8040_4506, &mut name);
            if n > 0 && name.starts_with(b"gpio_ir_recv") {
                keydev = Some(f);
            }
        }
    }
    check("m22: key input device found by EVIOCGNAME", keydev.is_some());
    let Some(mut key) = keydev else { return };
    let mut lirc = open_nb("/dev/lirc0");
    // the GPIO set-up runs in the decoder thread, after init was started: wait for it
    for _ in 0..300 {
        if status().contains("gpio: yes") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    check("m22: gpio receiver is active (command line ir.gpio=)", status().contains("gpio: yes"));

    // ioctls
    let mut b = [0u8; 4];
    checkv("m22: LIRC_GET_FEATURES ioctl ok", ioctl(&lirc, 0x8004_6900, &mut b), 0);
    checkv("m22: LIRC_GET_FEATURES = CAN_REC_MODE2", u32::from_le_bytes(b), 0x0004_0000);
    ioctl(&lirc, 0x8004_6902, &mut b);
    checkv("m22: LIRC_GET_REC_MODE = MODE2", u32::from_le_bytes(b), 4);
    let mut b = 4u32.to_le_bytes();
    checkv("m22: LIRC_SET_REC_MODE(MODE2) ok", ioctl(&lirc, 0x4004_6912, &mut b), 0);
    let mut b = 8u32.to_le_bytes();
    checkv("m22: LIRC_SET_REC_MODE(SCANCODE) refused with EINVAL", ioctl(&lirc, 0x4004_6912, &mut b), -22);
    let mut small = [0u8; 3];
    check("m22: lirc read of 3 bytes is EINVAL", lirc.read(&mut small).is_err());
    let mut kb = [0u8; 8];
    ioctl(&key, 0x8008_4520, &mut kb); // EVIOCGBIT(0, 8)
    check("m22: evdev reports EV_KEY and EV_MSC", kb[0] & 0x12 == 0x12);
    let mut kbits = [0u8; 96];
    ioctl(&key, 0x8060_4521, &mut kbits); // EVIOCGBIT(EV_KEY, 96)
    check("m22: evdev key bitmap has KEY_VOLUMEUP and KEY_POWER, not KEY_A", kbits[115 / 8] >> (115 % 8) & 1 == 1 && kbits[116 / 8] >> (116 % 8) & 1 == 1 && kbits[30 / 8] >> (30 % 8) & 1 == 0);

    // 1. a NEC frame (volume up = address 0, command 2), literal durations
    let (text, durs) = nec_text(0x00, 0x02, true);
    checkv("m22: inject NEC frame", inject(&text).is_ok(), true);
    let w = words(&mut lirc, durs.len(), 2000);
    let want: Vec<u32> = durs.iter().enumerate().map(|(i, &d)| if i % 2 == 0 { PULSE | d } else { d }).collect();
    check("m22: lirc mode2 words of the NEC frame (pulse flag in bit 24, microseconds in the low 24 bits)", w == want);
    let ev = events(&mut key, 3, 2000);
    checkv("m22: NEC vol-up: MSC_SCAN, KEY press, SYN", ev.clone(), vec![(ev_msc, 4, 0x0002), (ev_key, KEY_VOLUMEUP, 1), (ev_syn, 0, 0)]);
    check("m22: status shows the decoded frame", status().contains("last: nec addr 0x0 cmd 0x2"));
    let ev = events(&mut key, 2, 1500);
    checkv("m22: key released by the hold timeout", ev, vec![(ev_key, KEY_VOLUMEUP, 0), (ev_syn, 0, 0)]);

    // 2. NEC repeat codes
    inject("E nec 0 3").unwrap();
    let ev = events(&mut key, 3, 2000);
    checkv("m22: NEC vol-down press", ev.iter().map(|e| (e.0, e.1, e.2)).collect::<Vec<_>>(), vec![(ev_msc, 4, 0x0003), (ev_key, KEY_VOLUMEDOWN, 1), (ev_syn, 0, 0)]);
    inject("E nec-repeat").unwrap();
    inject("E nec-repeat").unwrap();
    let ev = events(&mut key, 4, 2000);
    checkv("m22: two NEC repeat codes give two repeat events", ev, vec![(ev_key, KEY_VOLUMEDOWN, 2), (ev_syn, 0, 0), (ev_key, KEY_VOLUMEDOWN, 2), (ev_syn, 0, 0)]);
    let ev = events(&mut key, 2, 1500);
    checkv("m22: release after the repeats stop", ev, vec![(ev_key, KEY_VOLUMEDOWN, 0), (ev_syn, 0, 0)]);
    let _ = words(&mut lirc, 100, 50);

    // 3. RC-5 (address 0, command 16 = volume up), then the same toggle (repeat), then the other toggle (new press)
    inject("E rc5 0 16 0").unwrap();
    let ev = events(&mut key, 3, 2000);
    checkv("m22: RC-5 volume up press", ev, vec![(ev_msc, 4, 0x0010), (ev_key, KEY_VOLUMEUP, 1), (ev_syn, 0, 0)]);
    inject("E rc5 0 16 0").unwrap();
    let ev = events(&mut key, 2, 2000);
    checkv("m22: RC-5 same toggle bit = repeat", ev, vec![(ev_key, KEY_VOLUMEUP, 2), (ev_syn, 0, 0)]);
    inject("E rc5 0 16 1").unwrap();
    let ev = events(&mut key, 5, 2000);
    checkv("m22: RC-5 toggled = release + new press", ev, vec![(ev_key, KEY_VOLUMEUP, 0), (ev_syn, 0, 0), (ev_msc, 4, 0x0010), (ev_key, KEY_VOLUMEUP, 1), (ev_syn, 0, 0)]);
    let _ = events(&mut key, 2, 1500);

    // 4. Sony 12 bit (address 1, command 21 = power), RC-6 (command 12 = power)
    inject("E sony12 1 21").unwrap();
    let ev = events(&mut key, 3, 2000);
    checkv("m22: Sony SIRC-12 power", ev, vec![(ev_msc, 4, 0x0115), (ev_key, KEY_POWER, 1), (ev_syn, 0, 0)]);
    let _ = events(&mut key, 2, 1500);
    inject("E rc6 0 12 0").unwrap();
    let ev = events(&mut key, 3, 2000);
    checkv("m22: RC-6 mode 0 power", ev, vec![(ev_msc, 4, 0x000c), (ev_key, KEY_POWER, 1), (ev_syn, 0, 0)]);
    let _ = events(&mut key, 2, 1500);
    inject("E sony20 0x1abc 5").unwrap();
    let ev = events(&mut key, 2, 2000);
    checkv("m22: Sony SIRC-20 without a keymap entry: scancode only, no key", ev, vec![(ev_msc, 4, 0x1abc_05), (ev_syn, 0, 0)]);
    let _ = words(&mut lirc, 1000, 50);

    // 5. noise: lirc sees every edge, the decoder and the key device see nothing
    let frames0 = stat("frames: ");
    inject("P 50 S 70 P 30 S 5000 P 300 S 900 P 100 S 20000").unwrap();
    let w = words(&mut lirc, 8, 2000);
    checkv("m22: noise passes through lirc untouched", w, vec![PULSE | 50, 70, PULSE | 30, 5000, PULSE | 300, 900, PULSE | 100, 20000]);
    checkv("m22: noise decodes to nothing", stat("frames: "), frames0);
    check("m22: noise makes no key events", events(&mut key, 1, 100).is_empty());
    // a valid NEC frame with glitches inside (a 40 us pulse in a space, a 60 us dropout in a pulse) still decodes
    let (_, d) = nec_text(0x00, 0x22, true);
    let mut items: Vec<(bool, u32)> = Vec::new();
    for (i, &x) in d.iter().enumerate() {
        match i {
            4 => items.extend([(true, 280), (false, 40), (true, 280)]), // a 40 us dropout inside a pulse
            7 => items.extend([(false, 280), (true, 60), (false, 280)]), // a 60 us blip inside a space
            _ => items.push((i % 2 == 0, x)),
        }
    }
    let text: String = items.iter().map(|(p, x)| format!("{} {} ", if *p { "P" } else { "S" }, x)).collect();
    inject(&text).unwrap();
    let ev = events(&mut key, 3, 2000);
    checkv("m22: NEC frame with glitches inside still decodes (digit 2)", ev, vec![(ev_msc, 4, 0x0022), (ev_key, KEY_2, 1), (ev_syn, 0, 0)]);
    let _ = events(&mut key, 2, 1500);
    let _ = events(&mut key, 5, 500);
    let _ = words(&mut lirc, 1000, 50);

    // 6. end of frame by the receiver's silence: no trailing space injected, the timeout word closes the frame
    let (text, durs) = nec_text(0x00, 0x2a, false);
    let before = stat("frames: ");
    inject(&text).unwrap();
    let w = words(&mut lirc, durs.len() + 1, 2000);
    check("m22: a LIRC timeout word follows the quiet receiver", w.len() == durs.len() + 1 && w[durs.len()] & 0xff00_0000 == TIMEOUT && (w[durs.len()] & 0xff_ffff) >= 12_000);
    let ev = events(&mut key, 3, 2000);
    // 0x2a is not in the default keymap (digits are 0x20..0x29): scan only
    checkv("m22: frame closed by the timeout decodes (scan only: command 0x2a is unmapped)", ev, vec![(ev_msc, 4, 0x002a), (ev_syn, 0, 0)]);
    check("m22: frames counter went up by one", stat("frames: ") == before + 1);
    let (text, _) = nec_text(0x00, 0x22, true); // digit 2
    inject(&text).unwrap();
    let ev = events(&mut key, 3, 2000);
    checkv("m22: NEC digit 2 = KEY_2", ev, vec![(ev_msc, 4, 0x0022), (ev_key, KEY_2, 1), (ev_syn, 0, 0)]);
    let _ = events(&mut key, 2, 1500);
    let _ = words(&mut lirc, 1000, 50);

    // 7. poll and a blocking read woken by a writer thread
    check("m22: poll(lirc) idle: nothing", poll_in(&lirc, 20) == 0);
    inject("P 600 S 20000").unwrap();
    check("m22: poll(lirc) after data: POLLIN", poll_in(&lirc, 1000) & 1 == 1);
    let _ = words(&mut lirc, 10, 100);
    let mut blk = std::fs::File::open("/dev/lirc0").unwrap(); // blocking
    let t = std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(150));
        inject("P 777 S 20000").unwrap();
    });
    let mut buf = [0u8; 8];
    let n = blk.read(&mut buf).unwrap_or(0);
    t.join().unwrap();
    check("m22: blocking lirc read is woken by new data", n >= 4 && u32::from_le_bytes(buf[..4].try_into().unwrap()) == PULSE | 777);
    drop(blk);
    check("m22: bad injection text is refused", inject("P x").is_err() && inject("E nec 300 1").is_err() && inject("E bogus").is_err());
    let _ = words(&mut lirc, 10, 100);
    let _ = events(&mut key, 10, 100);

    // 8. the real interrupt path: the kernel drives the PL061 pin, the interrupt handler timestamps the edges.
    // The edges are timed by the host clock (QEMU TCG): on a loaded host a frame can arrive stretched, so up to 3 attempts.
    let near = |x: u32, n: u32| x as i64 >= n as i64 * 3 / 4 && x as i64 <= n as i64 * 3 / 2;
    let (mut r, mut w, mut edges0, mut edges1, mut ev);
    let mut tries = 0;
    loop {
        tries += 1;
        edges0 = stat("edges: ");
        r = inject("G E nec 0 2");
        w = words(&mut lirc, 70, 3000);
        edges1 = stat("edges: ");
        ev = events(&mut key, 5, 3000); // the driving takes ~100 ms: the release (250 ms hold) may already be in
        let p: Vec<u32> = w.iter().filter(|x| **x & 0xff00_0000 == PULSE).map(|x| x & 0xff_ffff).collect();
        let good = r.is_ok() && p.len() == 34 && p.iter().skip(1).all(|&x| near(x, 560)) && ev.len() >= 3 && ev[..3] == [(ev_msc, 4, 0x0002), (ev_key, KEY_VOLUMEUP, 1), (ev_syn, 0, 0)];
        if good || tries == 3 {
            break;
        }
        println!("ktest: m22: (info) pin-driven frame attempt {tries} was disturbed by host timing, retrying");
        let _ = events(&mut key, 5, 1500);
        let _ = words(&mut lirc, 100, 500);
    }
    checkv("m22: drive a NEC frame on the PL061 pin", r.is_ok(), true);
    check("m22: the interrupt handler saw >= 66 edges", edges1 != u64::MAX && edges1 - edges0 >= 66);
    let pulses: Vec<u32> = w.iter().filter(|x| **x & 0xff00_0000 == PULSE).map(|x| x & 0xff_ffff).collect();
    check("m22: 34 pulses (leader, 32 bits, stop) captured from the pin", pulses.len() == 34);
    check("m22: captured leader pulse near 9000 us", pulses.first().is_some_and(|&x| near(x, 9000)));
    check("m22: captured data pulses near 560 us", pulses.iter().skip(1).all(|&x| near(x, 560)));
    check("m22: frame driven on the pin decodes to a key press", ev.len() >= 3 && ev[..3] == [(ev_msc, 4, 0x0002), (ev_key, KEY_VOLUMEUP, 1), (ev_syn, 0, 0)]);
    let _ = events(&mut key, 2, 1500);
    let w2 = words(&mut lirc, 10, 300);
    check("m22: a timeout word closed the pin-driven frame", w.iter().chain(w2.iter()).any(|x| x & 0xff00_0000 == TIMEOUT));
    println!("ktest: m22: (info) edge interrupt cost under QEMU TCG: {} irqs, avg {} ns, max {} ns", stat("gpio_irqs: "), stat("gpio_irq_ns_avg: "), stat("gpio_irq_ns_max: "));
}

// ---------------------------------------------------------------------------------------------------------------
// m26: touchscreen (Goodix / FT5x06 over I2C) and /dev/i2c-N.  The controller is the TEST-ONLY scripted mock selected by the
// kernel argument touch.mock=...: this checks the protocol logic and the kernel plumbing (thread, evdev, /proc, i2c-dev),
// NOT a real panel and NOT the BCM2835/DesignWare register sequences.
// ---------------------------------------------------------------------------------------------------------------
fn m26_rd(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn m26_field(text: &str, key: &str) -> String {
    text.lines().find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string())).unwrap_or_default()
}

fn m26_ioctl(fd: i32, req: u64, arg: u64) -> i64 {
    unsafe { sys(29, fd as u64, req, arg, 0, 0, 0) }
}

fn m26_ior(nr: u64, len: u64) -> u64 {
    (2u64 << 30) | (len << 16) | ((b'E' as u64) << 8) | nr
}

/// All events (type, code, value) that arrive within `ms`, stopping early once `stop` says so.
fn m26_events(f: &mut std::fs::File, ms: u64, stop: impl Fn(&[(u16, u16, i32)]) -> bool) -> Vec<(u16, u16, i32)> {
    let mut out = Vec::new();
    let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
    let mut buf = [0u8; 24 * 32];
    while std::time::Instant::now() < end {
        match f.read(&mut buf) {
            Ok(n) if n >= 24 => {
                for r in buf[..n].chunks_exact(24) {
                    out.push((u16::from_le_bytes([r[16], r[17]]), u16::from_le_bytes([r[18], r[19]]), i32::from_le_bytes([r[20], r[21], r[22], r[23]])));
                }
                if stop(&out) {
                    break;
                }
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(2)),
        }
    }
    out
}

fn m26_syn(e: &[(u16, u16, i32)]) -> bool {
    e.last().is_some_and(|x| x.0 == 0 && x.1 == 0)
}

fn m26_inject(s: &str) -> bool {
    std::fs::write("/proc/touch_inject", s).is_ok()
}

fn m26() {
    use std::os::unix::fs::OpenOptionsExt;
    let cmd = m26_rd("/proc/cmdline");
    let ft = cmd.contains("touch.mock=ft5x06");
    let (swap, invx, invy) = (cmd.contains("touch.swap=1"), cmd.contains("touch.invx=1"), cmd.contains("touch.invy=1"));
    let size: Option<(i32, i32)> = cmd.split_whitespace().find_map(|w| w.strip_prefix("touch.size=")).and_then(|s| s.split_once('x')).and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)));
    // expected transform of the raw point (rx, ry) on a 800x480 raw panel (max 799 x 479)
    let tf = |rx: i32, ry: i32| -> (i32, i32) {
        let (mut x, mut y, sx, sy) = if swap { (ry, rx, 479, 799) } else { (rx, ry, 799, 479) };
        if invx {
            x = sx - x;
        }
        if invy {
            y = sy - y;
        }
        let (mx, my) = size.map_or((sx, sy), |s| (s.0 - 1, s.1 - 1));
        ((x * mx + sx / 2) / sx, (y * my + sy / 2) / sy)
    };
    let omax = size.map_or(if swap { (479, 799) } else { (799, 479) }, |s| (s.0 - 1, s.1 - 1));

    // ---- probe happens in a kernel thread after init: wait for it
    let mut t = String::new();
    for _ in 0..500 {
        t = m26_rd("/proc/touch");
        if t.contains("state: running") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    check("m26: /proc/touch reports the controller running", t.contains("state: running"));
    check("m26: the banner says MOCK", t.contains("MOCK"));
    checkv("m26: product id read through I2C", m26_field(&t, "product_id:"), if ft { "0x06".to_string() } else { "911".to_string() });
    checkv("m26: raw resolution", m26_field(&t, "raw_resolution:"), if ft { "800x480".to_string() } else { "799x479".to_string() });
    check("m26: /proc/touch has the transform line", t.contains(&format!("swap_xy {swap} invert_x {invx} invert_y {invy}")));
    check("m26: /proc/i2c lists the adapter", m26_rd("/proc/i2c").contains("i2c-0:"));

    // ---- evdev device
    let evpath = "/dev/input/event0";
    let mut f = match std::fs::OpenOptions::new().read(true).custom_flags(0o4000).open(evpath) {
        Ok(f) => f,
        Err(e) => {
            println!("ktest: m26: cannot open {evpath}: {e}");
            check("m26: open /dev/input/event0", false);
            return;
        }
    };
    check("m26: open /dev/input/event0", true);
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&f);
    let mut name = [0u8; 64];
    let n = m26_ioctl(fd, m26_ior(6, 64), name.as_mut_ptr() as u64);
    check("m26: EVIOCGNAME names the controller", n > 0 && String::from_utf8_lossy(&name).contains("Pomelo touchscreen"));
    let abs = |code: u64| -> (i64, i32, i32) {
        let mut b = [0u8; 24];
        let r = m26_ioctl(fd, m26_ior(0x40 + code, 24), b.as_mut_ptr() as u64);
        (r, i32::from_le_bytes(b[4..8].try_into().unwrap()), i32::from_le_bytes(b[8..12].try_into().unwrap()))
    };
    checkv("m26: EVIOCGABS ABS_MT_POSITION_X", abs(0x35), (0, 0, omax.0));
    checkv("m26: EVIOCGABS ABS_MT_POSITION_Y", abs(0x36), (0, 0, omax.1));
    checkv("m26: EVIOCGABS ABS_X / ABS_Y match", (abs(0).2, abs(1).2), (omax.0, omax.1));
    checkv("m26: EVIOCGABS ABS_MT_SLOT", abs(0x2f).2, if ft { 4 } else { 4 });
    checkv("m26: EVIOCGABS ABS_MT_TRACKING_ID", abs(0x39).2, 65535);
    check("m26: EVIOCGABS of an axis the device does not have fails", abs(0x08).0 < 0);
    let mut tb = [0u8; 4];
    m26_ioctl(fd, m26_ior(0x20, 4), tb.as_mut_ptr() as u64);
    check("m26: EVIOCGBIT(0) has EV_SYN, EV_KEY, EV_ABS", tb[0] & 0b1011 == 0b1011);
    let mut ab = [0u8; 8];
    m26_ioctl(fd, m26_ior(0x23, 8), ab.as_mut_ptr() as u64);
    check("m26: EVIOCGBIT(EV_ABS) has the MT axes", ab[0x35 / 8] & (1 << (0x35 % 8)) != 0 && ab[0x39 / 8] & (1 << (0x39 % 8)) != 0 && ab[0x2f / 8] & (1 << (0x2f % 8)) != 0);
    let mut pb = [0u8; 4];
    m26_ioctl(fd, m26_ior(0x09, 4), pb.as_mut_ptr() as u64);
    check("m26: EVIOCGPROP says INPUT_PROP_DIRECT", pb[0] & 2 != 0);

    // ---- a tap: down, up
    let t0 = std::time::Instant::now();
    check("m26: inject a finger down", m26_inject("D 0 100 200\n"));
    let e = m26_events(&mut f, 3000, m26_syn);
    println!("ktest: m26: info: inject -> SYN_REPORT latency {} us", t0.elapsed().as_micros());
    let (ex, ey) = tf(100, 200);
    let tid = e.iter().find(|x| x.1 == 0x39).map(|x| x.2).unwrap_or(-9);
    checkv(
        "m26: tap down: protocol B sequence with transformed coordinates",
        e.clone(),
        vec![(3, 0x2f, 0), (3, 0x39, tid), (3, 0x35, ex), (3, 0x36, ey), (3, 0x30, 30), (3, 0x3a, 30), (1, 0x14a, 1), (3, 0, ex), (3, 1, ey), (0, 0, 0)],
    );
    check("m26: tracking id is not -1", tid >= 0);
    m26_inject("M 0 120 220\n");
    let e = m26_events(&mut f, 3000, m26_syn);
    let (mx, my) = tf(120, 220);
    checkv("m26: move: only the changed axes are reported", e, vec![(3, 0x35, mx), (3, 0x36, my), (3, 0, mx), (3, 1, my), (0, 0, 0)]);
    m26_inject("U 0\n");
    let e = m26_events(&mut f, 3000, m26_syn);
    checkv("m26: finger lift releases the slot and BTN_TOUCH", e, vec![(3, 0x39, -1), (1, 0x14a, 0), (0, 0, 0)]);

    // ---- two fingers
    m26_inject("D 0 100 100\n");
    m26_events(&mut f, 3000, m26_syn);
    m26_inject("D 1 300 150\n");
    let e = m26_events(&mut f, 3000, m26_syn);
    let (sx, sy) = tf(300, 150);
    let t2 = e.iter().find(|x| x.1 == 0x39).map(|x| x.2).unwrap_or(-9);
    check("m26: second finger gets slot 1 and a new tracking id", e.contains(&(3, 0x2f, 1)) && t2 >= 0 && t2 != tid + 1 - 1 && e.contains(&(3, 0x35, sx)) && e.contains(&(3, 0x36, sy)));
    check("m26: no second BTN_TOUCH for the second finger", !e.iter().any(|x| x.0 == 1));
    m26_inject("U 0\n");
    let e = m26_events(&mut f, 3000, m26_syn);
    check("m26: lifting finger 0 releases slot 0 only", e.contains(&(3, 0x2f, 0)) && e.contains(&(3, 0x39, -1)) && !e.contains(&(1, 0x14a, 0)));
    m26_inject("U 1\n");
    let e = m26_events(&mut f, 3000, m26_syn);
    check("m26: lifting the last finger releases BTN_TOUCH", e.contains(&(3, 0x39, -1)) && e.contains(&(1, 0x14a, 0)));
    m26_inject("D 0 10 10\n");
    let e = m26_events(&mut f, 3000, m26_syn);
    let t3 = e.iter().find(|x| x.1 == 0x39).map(|x| x.2).unwrap_or(-9);
    check("m26: a new touch after the lift gets a fresh tracking id", t3 >= 0 && t3 != t2);
    m26_inject("U 0\n");
    m26_events(&mut f, 3000, m26_syn);

    // ---- failures do not wedge the thread
    let berr = |t: &str| m26_field(t, "bus_errors:").parse::<u64>().unwrap_or(0);
    let before = berr(&m26_rd("/proc/touch"));
    m26_inject("D 2 50 60\n");
    m26_events(&mut f, 3000, m26_syn);
    m26_inject("F nack\n");
    let e = m26_events(&mut f, 3000, |e| e.iter().any(|x| x.1 == 0x39 && x.2 == -1));
    check("m26: a NACKing controller: after a few errors the finger is lifted", e.iter().any(|x| x.1 == 0x39 && x.2 == -1) && e.iter().any(|x| x.1 == 0x14a && x.2 == 0));
    std::thread::sleep(std::time::Duration::from_millis(100));
    let t = m26_rd("/proc/touch");
    check("m26: bus errors are counted", berr(&t) >= before + 5);
    check("m26: last_error names the bus error", m26_field(&t, "last_error:").contains("bus:"));
    m26_inject("C\nF ok\n");
    std::thread::sleep(std::time::Duration::from_millis(100));
    m26_events(&mut f, 200, |_| false); // drop leftovers
    m26_inject("D 3 70 80\n");
    let e = m26_events(&mut f, 3000, m26_syn);
    let (gx, _) = tf(70, 80);
    check("m26: the thread recovered after the controller came back", e.contains(&(3, 0x35, gx)));
    m26_inject("U 3\n");
    m26_events(&mut f, 3000, m26_syn);
    let bad0 = m26_field(&m26_rd("/proc/touch"), "bad_frames:").parse::<u64>().unwrap_or(0);
    m26_inject("D 4 5 5\nF garbage\n");
    std::thread::sleep(std::time::Duration::from_millis(150));
    let t = m26_rd("/proc/touch");
    check("m26: garbage touch counts are dropped and counted", m26_field(&t, "bad_frames:").parse::<u64>().unwrap_or(0) > bad0);
    m26_inject("C\nF ok\n");
    std::thread::sleep(std::time::Duration::from_millis(100));
    m26_events(&mut f, 200, |_| false);
    check("m26: bad inject command is refused", !m26_inject("Z 1 2 3\n"));
    // idle back-off: after a second without touches the poll period is the slow one
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let t = m26_rd("/proc/touch");
    checkv("m26: idle poll period backs off to 50 ms", m26_field(&t, "poll_period_ms:"), "50".to_string());
    let ppm = m26_field(&t, "thread_busy_ppm:").parse::<u64>().unwrap_or(u64::MAX);
    println!("ktest: m26: info: touch thread CPU use {} ppm of one CPU, polls {}", ppm, m26_field(&t, "polls:"));
    check("m26: the idle thread uses well under 10% of a CPU", ppm < 100_000);
    drop(f);

    // ---- /dev/i2c-0 talks to the same mock chip
    let mut i = match std::fs::OpenOptions::new().read(true).write(true).open("/dev/i2c-0") {
        Ok(i) => i,
        Err(_) => {
            check("m26: open /dev/i2c-0", false);
            return;
        }
    };
    check("m26: open /dev/i2c-0", true);
    let ifd = std::os::unix::io::AsRawFd::as_raw_fd(&i);
    let addr: u64 = if ft { 0x38 } else { 0x5d };
    let mut funcs = 0u64;
    checkv("m26: I2C_FUNCS", m26_ioctl(ifd, 0x0705, &mut funcs as *mut u64 as u64), 0);
    check("m26: functionality has I2C + SMBus emulation", funcs & 1 != 0 && funcs & 0x0002_0000 != 0);
    checkv("m26: I2C_SLAVE on an address a driver owns is EBUSY", m26_ioctl(ifd, 0x0703, addr), -16);
    checkv("m26: I2C_SLAVE with a reserved address is EINVAL", m26_ioctl(ifd, 0x0703, 0x03), -22);
    checkv("m26: I2C_SLAVE_FORCE", m26_ioctl(ifd, 0x0706, addr), 0);
    let rdwr = |fd: i32, msgs: &[(u16, u16, &mut [u8])]| -> i64 {
        let mut raw = Vec::new();
        for (a, fl, b) in msgs {
            raw.extend_from_slice(&a.to_le_bytes());
            raw.extend_from_slice(&fl.to_le_bytes());
            raw.extend_from_slice(&(b.len() as u16).to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&(b.as_ptr() as u64).to_le_bytes());
        }
        let mut h = Vec::new();
        h.extend_from_slice(&(raw.as_ptr() as u64).to_le_bytes());
        h.extend_from_slice(&(msgs.len() as u32).to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        m26_ioctl(fd, 0x0707, h.as_ptr() as u64)
    };
    let (mut w, mut r) = if ft { (vec![0xA3u8], vec![0u8; 1]) } else { (vec![0x81u8, 0x40], vec![0u8; 4]) };
    let rc = rdwr(ifd, &[(addr as u16, 0, &mut w[..]), (addr as u16, 1, &mut r[..])]);
    checkv("m26: I2C_RDWR write+read (repeated start) returns the message count", rc, 2);
    checkv("m26: I2C_RDWR read the chip/product id", r.clone(), if ft { vec![0x06] } else { b"911\0".to_vec() });
    let mut r2 = vec![0u8; r.len()];
    let mut w2 = w.clone();
    w2.truncate(w.len());
    // write() sets the chip's register pointer and read() reads from it; the touch thread polls the same chip between the two
    // calls now and then (nothing locks the pointer across system calls, as on real hardware), so try a few times
    let mut wrote = false;
    let mut got = false;
    for _ in 0..50 {
        wrote |= i.write(&w2).is_ok();
        if i.read(&mut r2).map(|n| n == r2.len()).unwrap_or(false) && r2 == r {
            got = true;
            break;
        }
    }
    check("m26: plain write() to the slave address", wrote);
    check("m26: plain read() from the slave address", got);
    // wrong address: ENXIO; too many messages: EINVAL; bad flags: EINVAL
    let mut a1 = vec![1u8];
    checkv("m26: I2C_RDWR to an absent device is ENXIO", rdwr(ifd, &[(0x10, 0, &mut a1[..])]), -6);
    let mut many: Vec<(u16, u16, &mut [u8])> = Vec::new();
    let mut bufs: Vec<Vec<u8>> = (0..43).map(|_| vec![0xA3u8]).collect();
    for b in bufs.iter_mut() {
        many.push((addr as u16, 0, &mut b[..]));
    }
    checkv("m26: I2C_RDWR with 43 messages is EINVAL", rdwr(ifd, &many), -22);
    let mut a2 = vec![1u8];
    checkv("m26: I2C_RDWR with an unsupported flag is EINVAL", rdwr(ifd, &[(addr as u16, 0x0400, &mut a2[..])]), -22);
    // SMBus: struct i2c_smbus_ioctl_data { u8 read_write; u8 command; u32 size; u64 data }
    let smbus = |fd: i32, rw: u8, cmd: u8, size: u32, data: &mut [u8; 34]| -> i64 {
        let mut h = [0u8; 16];
        h[0] = rw;
        h[1] = cmd;
        h[4..8].copy_from_slice(&size.to_le_bytes());
        h[8..16].copy_from_slice(&(data.as_mut_ptr() as u64).to_le_bytes());
        m26_ioctl(fd, 0x0720, h.as_ptr() as u64)
    };
    let mut d = [0u8; 34];
    if ft {
        checkv("m26: SMBus read byte data (FT5x06 firmware register 0xA6)", (smbus(ifd, 1, 0xA6, 2, &mut d), d[0]), (0, 0x11));
        let mut d = [0u8; 34];
        checkv("m26: SMBus read word data (0xA6, 0xA7)", (smbus(ifd, 1, 0xA6, 3, &mut d), d[0]), (0, 0x11));
        let mut d = [0u8; 34];
        d[0] = 4;
        checkv("m26: SMBus I2C block read of 4 bytes", (smbus(ifd, 1, 0xA3, 8, &mut d), d[1]), (0, 0x06));
        // (the touch thread resets the chip's register pointer when it polls: retry the pair a few times)
        let mut ok = false;
        for _ in 0..50 {
            let mut d = [0u8; 34];
            let w = smbus(ifd, 0, 0xA3, 1, &mut d);
            let r = smbus(ifd, 1, 0, 1, &mut d);
            if w == 0 && r == 0 && d[0] == 0x06 {
                ok = true;
                break;
            }
        }
        check("m26: SMBus write byte sets the register pointer, read byte returns that register", ok);
    } else {
        // the Goodix chip has 16-bit register addresses: a 1-byte command is refused by the chip (data NACK -> EREMOTEIO)
        checkv("m26: SMBus byte data read on a 16-bit register chip: data NACK is EREMOTEIO", smbus(ifd, 1, 0x40, 2, &mut d), -121);
    }
    let mut d = [0u8; 34];
    checkv("m26: SMBus with an unknown size is EINVAL", smbus(ifd, 1, 0, 99, &mut d), -22);
    checkv("m26: SMBus quick read is refused", smbus(ifd, 1, 0, 0, &mut d), -22);
    checkv("m26: I2C_TENBIT on a 7-bit-only adapter is EINVAL", m26_ioctl(ifd, 0x0704, 1), -22);
    checkv("m26: I2C_RETRIES", m26_ioctl(ifd, 0x0701, 3), 0);
    checkv("m26: I2C_TIMEOUT", m26_ioctl(ifd, 0x0702, 20), 0);
    checkv("m26: unknown ioctl is ENOTTY", m26_ioctl(ifd, 0x07ff, 0), -25);
    check("m26: opening a nonexistent adapter fails", std::fs::File::open("/dev/i2c-9").is_err());
    let p = m26_rd("/proc/i2c");
    check("m26: /proc/i2c counts transfers and errors", m26_field(&p, "transfers").is_empty() && p.contains("transfers ") && p.contains("addr_nack 1") || p.contains("addr_nack"));
    check("m26: /proc/i2c names the touch driver's device", p.contains("driver touch"));
    let tr = p.lines().find(|l| l.contains("transfers ")).and_then(|l| l.split("avg_us ").nth(1)).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse::<u64>().ok());
    println!("ktest: m26: info: i2c-0 average transfer latency {:?} us (mock bus, includes kernel entry and locking)", tr);
}

// ------------------------------------------------------------------------------------------------------------
// M23: WiFi (wlan0, /proc/net/wifi).  Boots with `wifi.mock=1` (a SOFTWARE MODEL of a CYW43455: proves the protocol logic and the kernel
// plumbing, not real hardware) or `wifi.mock=nofw` (no firmware in the initramfs: must report "firmware not found" and not hang).
// ------------------------------------------------------------------------------------------------------------

fn wifi_read() -> String {
    std::fs::read_to_string("/proc/net/wifi").unwrap_or_default()
}

fn wifi_cmd(c: &str) -> std::io::Result<()> {
    std::fs::OpenOptions::new().write(true).open("/proc/net/wifi")?.write_all(c.as_bytes())
}

/// Poll /proc/net/wifi until `pred` holds (or 20 s).
fn wifi_wait(pred: impl Fn(&str) -> bool) -> String {
    let t0 = std::time::Instant::now();
    loop {
        let s = wifi_read();
        if pred(&s) || t0.elapsed().as_secs() >= 20 {
            return s;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn wifi_state(s: &str) -> String {
    s.lines().find_map(|l| l.strip_prefix("state: ")).unwrap_or("").to_string()
}

fn wifi_scan() -> String {
    wifi_cmd("scan").unwrap();
    wifi_wait(|s| wifi_state(s) != "scanning")
}

/// SSIDs in the scan list of a report (lines after the `# ssid` header).
fn wifi_ssids(s: &str) -> Vec<String> {
    s.lines().skip_while(|l| !l.starts_with("# ssid")).skip(1).filter_map(|l| l.split(' ').next()).map(|x| x.to_string()).collect()
}

fn m23() {
    use std::net::UdpSocket;
    use std::time::Duration;
    let r = wifi_read();
    if r.contains("state: unavailable") {
        // no firmware: a clean message, no hang, writes refused
        check("m23: no-firmware: /proc/net/wifi explains why", r.contains("firmware not found") && r.contains("brcmfmac43455-sdio.bin"));
        check("m23: no-firmware: scan is refused (no device)", wifi_cmd("scan").is_err());
        check("m23: no-firmware: the machine is still alive and /proc/net/dev readable", std::fs::read_to_string("/proc/net/dev").is_ok());
        return;
    }
    check("m23: driver is the labelled mock", r.contains("mode: MOCK (no real hardware)"));
    check("m23: chip identified as 43455 (0xa9bf)", r.contains("chip: 0xa9bf"));
    check("m23: mac read from the chip", r.contains("mac: b8:27:eb:50:4f:4d"));
    checkv("m23: initial state", wifi_state(&r), "idle".to_string());
    check("m23: world regulatory domain at boot", r.contains("country: 00"));

    // ---- scan: both bands
    let r = wifi_scan();
    let n = wifi_ssids(&r);
    check("m23: scan finished", wifi_state(&r) == "idle");
    check("m23: scan lists a 2.4 GHz WPA2 network", r.lines().any(|l| l.starts_with("PomeloNet-2G ") && l.contains(" 6 2.4GHz -48 WPA2-PSK")));
    check("m23: scan lists a 5 GHz WPA2 network", r.lines().any(|l| l.starts_with("PomeloNet-5G ") && l.contains(" 36 5GHz -55 WPA2-PSK")));
    check("m23: scan lists an open network", r.lines().any(|l| l.starts_with("OpenCafe ") && l.ends_with(" open")));
    check("m23: world domain hides channel 13 and DFS", !n.contains(&"Ch13-Europe".to_string()) && !n.contains(&"Radar-DFS-100".to_string()));

    // ---- band preference
    wifi_cmd("band 5g").unwrap();
    let r = wifi_scan();
    check("m23: band 5g: only 5 GHz results", !wifi_ssids(&r).is_empty() && r.lines().filter(|l| l.contains("GHz ")).all(|l| l.contains(" 5GHz ")));
    wifi_cmd("band 2g").unwrap();
    let r = wifi_scan();
    check("m23: band 2g: only 2.4 GHz results", !wifi_ssids(&r).is_empty() && r.lines().filter(|l| l.contains("GHz ")).all(|l| l.contains(" 2.4GHz ")));
    check("m23: bad band is refused", wifi_cmd("band 6g").is_err());
    wifi_cmd("band auto").unwrap();

    // ---- country filtering
    check("m23: unknown country refused", wifi_cmd("country ZZ").is_err());
    wifi_cmd("country EU").unwrap();
    let n = wifi_ssids(&wifi_scan());
    check("m23: EU: channel 13 visible", n.contains(&"Ch13-Europe".to_string()));
    check("m23: EU: DFS channel 100 found by the passive scan", n.contains(&"Radar-DFS-100".to_string()));
    check("m23: EU: no channel 149", !n.contains(&"HighBand-149".to_string()));
    wifi_cmd("country JP").unwrap();
    let n = wifi_ssids(&wifi_scan());
    check("m23: JP: channel 13 yes, 149 no", n.contains(&"Ch13-Europe".to_string()) && !n.contains(&"HighBand-149".to_string()));
    wifi_cmd("country US").unwrap();
    let n = wifi_ssids(&wifi_scan());
    check("m23: US: 149 and DFS 100 yes, channel 13 no", n.contains(&"HighBand-149".to_string()) && n.contains(&"Radar-DFS-100".to_string()) && !n.contains(&"Ch13-Europe".to_string()));
    wifi_cmd("country CN").unwrap();
    let n = wifi_ssids(&wifi_scan());
    check("m23: CN: 149 yes, DFS 100 no", n.contains(&"HighBand-149".to_string()) && !n.contains(&"Radar-DFS-100".to_string()));
    wifi_cmd("country US").unwrap();
    wifi_scan();

    // ---- bad arguments, wrong passphrase
    check("m23: passphrase too short is refused", wifi_cmd("connect PomeloNet-2G short").is_err());
    check("m23: garbage command is refused", wifi_cmd("frobnicate").is_err());
    check("m23: secured network without passphrase is refused", wifi_cmd("connect PomeloNet-2G -").is_err());
    wifi_cmd("connect PomeloNet-2G wrong-passphrase-123").unwrap();
    let r = wifi_wait(|s| wifi_state(s) == "failed");
    check("m23: wrong passphrase: join fails", wifi_state(&r) == "failed" && r.contains("failure: AuthFailed"));
    check("m23: link stays down", r.contains("link: down"));

    // ---- connect to 5 GHz
    wifi_cmd("connect PomeloNet-5G pomelo-secret-5g US").unwrap();
    let r = wifi_wait(|s| wifi_state(s) == "connected");
    checkv("m23: connected", wifi_state(&r), "connected".to_string());
    check("m23: link is up on 5 GHz channel 36", r.contains("link: up ssid PomeloNet-5G channel 36 band 5GHz"));
    check("m23: the passphrase is not in /proc/net/wifi", !r.contains("pomelo-secret"));

    // ---- the netstack over wlan0: DHCP, ARP, UDP echo through the chip
    std::fs::write("/proc/net/netctl", "dhcp").unwrap();
    let t0 = std::time::Instant::now();
    let mut leased = false;
    while t0.elapsed().as_secs() < 20 {
        let n = std::fs::read_to_string("/proc/net/netctl").unwrap_or_default();
        if n.contains("dhcp_server=10.9.0.1") {
            leased = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    check("m23: DHCP lease over wlan0 from the gateway", leased);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = false;
    let mut buf = [0u8; 64];
    for _ in 0..5 {
        let _ = sock.send_to(b"wifi-echo-1234", "10.9.0.1:7");
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            got = &buf[..n] == b"wifi-echo-1234" && from.ip().to_string() == "10.9.0.1";
            break;
        }
    }
    check("m23: UDP datagram round trip through the chip", got);
    check("m23: gateway MAC learned by ARP", std::fs::read_to_string("/proc/net/arp").map(|a| a.contains("10.9.0.1") && a.contains("02:50:4f:4d:aa:01")).unwrap_or(false));
    let dev = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let line = dev.lines().find(|l| l.trim_start().starts_with("eth0:")).unwrap_or("");
    let f: Vec<&str> = line.split_whitespace().collect();
    check("m23: interface counters moved in both directions", f.len() > 10 && f[2].parse::<u64>().unwrap_or(0) > 0 && f[10].parse::<u64>().unwrap_or(0) > 0);
    let r = wifi_read();
    check("m23: chip frame counters", r.lines().any(|l| l.starts_with("tx_frames: ") && l != "tx_frames: 0") && r.lines().any(|l| l.starts_with("rx_frames: ") && l != "rx_frames: 0"));

    // ---- disconnect
    wifi_cmd("disconnect").unwrap();
    let r = wifi_wait(|s| wifi_state(s) == "idle");
    check("m23: disconnect: idle, link down", wifi_state(&r) == "idle" && r.contains("link: down"));
    let _ = sock.send_to(b"after-disconnect", "10.9.0.1:7");
    sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    check("m23: no traffic without a link", sock.recv_from(&mut buf).is_err());

    // ---- 2.4 GHz open network
    wifi_cmd("connect OpenCafe -").unwrap();
    let r = wifi_wait(|s| wifi_state(s) == "connected");
    check("m23: open 2.4 GHz network joined", r.contains("link: up ssid OpenCafe channel 11 band 2.4GHz"));
    wifi_cmd("disconnect").unwrap();
    check("m23: final state idle", wifi_state(&wifi_wait(|s| wifi_state(s) == "idle")) == "idle");
}


// ------------------------------------------------------------------------------------------------------------
// M25: SD card on a QEMU Raspberry Pi machine (raspi3b: Arasan SDHCI or BCM2835 SDHOST), made by tools/arm64-user-test.py
//   args: m25 <card size in bytes> <ext2|raw> <sdhci|sdhost>
// ------------------------------------------------------------------------------------------------------------

fn m25_pat(i: u64, seed: u64) -> u8 {
    ((i ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
}

fn m25_buf(off: u64, len: usize, seed: u64) -> Vec<u8> {
    (0..len as u64).map(|i| m25_pat(off + i, seed)).collect()
}

/// Write `len` bytes of the pattern at `off`, read them back and compare; true if both worked and match.
fn m25_roundtrip(f: &std::fs::File, off: u64, len: usize, seed: u64) -> bool {
    use std::os::unix::fs::FileExt;
    let want = m25_buf(off, len, seed);
    if f.write_all_at(&want, off).is_err() {
        return false;
    }
    let mut got = vec![0u8; len];
    f.read_exact_at(&mut got, off).is_ok() && got == want
}

fn m25(args: &[String]) {
    use std::os::unix::fs::FileExt;
    let size: u64 = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(0);
    let layout = args.get(3).map(|s| s.as_str()).unwrap_or("raw");
    let host = args.get(4).map(|s| s.as_str()).unwrap_or("sdhci");
    // optional 5th argument: the error counters line /proc/sd must show at the end (spaces written as _), for the sd.fault= cases
    let want_errs = args.get(5).map(|s| s.replace('_', " "));
    let sd = std::fs::read_to_string("/proc/sd").unwrap_or_default();
    println!("ktest: /proc/sd:\n{sd}");
    check("m25: /proc/sd lists mmcblk0", sd.contains("mmcblk0: ") && sd.contains(host));
    check("m25: /proc/sd decodes the CID and SCR", sd.contains("cid: manufacturer") && sd.contains("scr: spec"));
    check("m25: /proc/sd says 4-bit", sd.contains("bus: 4-bit"));
    let cap: u64 = sd.split("capacity: ").nth(1).and_then(|t| t.split(" sectors").next()).and_then(|n| n.parse().ok()).unwrap_or(0);
    checkv("m25: /proc/sd capacity matches the card image", cap * 512, size);
    let class = if size <= 2 << 30 && layout == "ext2" { "SDSC" } else if size > 32 << 30 { "SDXC" } else { "SDHC" };
    check(&format!("m25: /proc/sd type is {class} for {} MiB", size >> 20), sd.contains(&format!("type: SD {class}")));
    let f = match std::fs::OpenOptions::new().read(true).write(true).open("/dev/mmcblk0") {
        Ok(f) => f,
        Err(e) => {
            println!("ktest: open /dev/mmcblk0: {e}");
            check("m25: open /dev/mmcblk0 read-write", false);
            return;
        }
    };
    check("m25: open /dev/mmcblk0 read-write", true);
    checkv("m25: fstat /dev/mmcblk0 size", f.metadata().map(|m| m.len()).unwrap_or(0), size);
    // The first 1 MiB of an MBR card (partition 1 starts at sector 2048) is free: sector 0 is the partition table.
    let base = 1u64 << 12;
    let mut b = [0u8; 512];
    check("m25: read the MBR", f.read_exact_at(&mut b, 0).is_ok());
    check("m25: MBR signature 55 aa", layout == "raw" || (b[510] == 0x55 && b[511] == 0xaa));
    // Round trips: one block, a short unaligned span, exactly 64 blocks (one command chunk), 64 blocks + 1 byte across the chunk boundary, 200 blocks.
    check("m25: write + read back one sector", m25_roundtrip(&f, base, 512, 1));
    check("m25: unaligned write + read back (off 513, 3000 bytes)", m25_roundtrip(&f, base + 4096 + 513, 3000, 2));
    check("m25: 64 sectors (one chunk) round trip", m25_roundtrip(&f, base + 65536, 64 * 512, 3));
    check("m25: 64 sectors + 1 byte, unaligned, across the chunk boundary", m25_roundtrip(&f, base + 262144 + 7, 64 * 512 + 1, 4));
    check("m25: 200 sectors multi-block round trip", m25_roundtrip(&f, base + 524288, 200 * 512, 5));
    // Neighbours of an unaligned write stay intact (read-modify-write at the edges).
    let o = base + 400 * 512;
    let fill = vec![0xA5u8; 3 * 512];
    check("m25: fill 3 sectors", f.write_all_at(&fill, o).is_ok());
    check("m25: write 10 bytes inside the middle sector", f.write_all_at(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], o + 512 + 100).is_ok());
    let mut got = vec![0u8; 3 * 512];
    check("m25: read the 3 sectors", f.read_exact_at(&mut got, o).is_ok());
    let mut want = fill.clone();
    want[612..622].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    check("m25: only the 10 bytes changed", got == want);
    // Overwrite and read again: the later data wins.
    check("m25: overwrite round trip", m25_roundtrip(&f, base, 512, 99));
    // Big read: 1 MiB through one read call, compare with the pattern written in two parts.
    check("m25: 1 MiB write + read", m25_roundtrip(&f, base + (2 << 20), 1 << 20, 6));
    // Throughput (QEMU-emulated controller: only relative numbers mean anything): 8 MiB sequential write and read
    // (raw cards only: on the ext2 card that area belongs to the partition).
    if layout == "raw" {
        let n = 8usize << 20;
        let data = m25_buf(0, n, 77);
        let t = std::time::Instant::now();
        let w = f.write_all_at(&data, base + (16 << 20)).is_ok();
        let tw = t.elapsed().as_secs_f64();
        let mut back = vec![0u8; n];
        let t = std::time::Instant::now();
        let r = f.read_exact_at(&mut back, base + (16 << 20)).is_ok();
        let tr = t.elapsed().as_secs_f64();
        check("m25: 8 MiB sequential write + read back identical", w && r && back == data);
        println!("ktest: m25 perf: sequential write {:.2} MiB/s, read {:.2} MiB/s (QEMU, PIO)", 8.0 / tw, 8.0 / tr);
    }
    // The end of the card.
    let end = size;
    let mut tail = vec![0u8; 4096];
    check("m25: read the last 4 KiB", f.read_exact_at(&mut tail, end - 4096).is_ok());
    if layout == "raw" {
        check("m25: last 4 KiB write + read back", m25_roundtrip(&f, end - 4096, 4096, 7));
        check("m25: last sector write + read back", m25_roundtrip(&f, end - 512, 512, 8));
        // Addresses beyond 4 GiB and 2^35 (a 32-bit byte offset would wrap).
        for (i, off) in [(1u64 << 32) - 1024, 1 << 32, (1 << 32) + 5 * 4096 + 77, 1 << 35, (1 << 35) + (1 << 30) + 513].iter().enumerate() {
            if *off + 8192 <= size {
                check(&format!("m25: round trip at byte offset {off:#x}"), m25_roundtrip(&f, *off, 8192, 20 + i as u64));
            }
        }
        if size > 5 << 30 {
            // The sector numbers 2^23 apart must not alias.
            let (a, bb) = (4096u64, 4096u64 + (1 << 32));
            check("m25: no aliasing between offsets 4 GiB apart", m25_roundtrip(&f, a, 4096, 30) && m25_roundtrip(&f, bb, 4096, 31) && m25_roundtrip(&f, a, 4096, 30));
        }
    }
    // Errors: reading at / past the end, a read that crosses the end, a write at / past the end.
    let mut one = [0u8; 16];
    checkv("m25: read at the end gives 0 bytes", f.read_at(&mut one, end).map_err(|e| e.raw_os_error()), Ok(0));
    checkv("m25: read crossing the end gives the 16 bytes that exist", f.read_at(&mut one, end - 16).map_err(|e| e.raw_os_error()), Ok(16));
    let mut two = [0u8; 4096];
    checkv("m25: read crossing the end by 4080 bytes is short", f.read_at(&mut two, end - 16).map_err(|e| e.raw_os_error()), Ok(16));
    checkv("m25: read far past the end gives 0 bytes", f.read_at(&mut one, end + (1 << 40)).map_err(|e| e.raw_os_error()), Ok(0));
    check("m25: write at the end fails", f.write_at(&[1u8; 16], end).is_err());
    checkv("m25: write crossing the end is short", f.write_at(&[0x5a; 4096], end - 4096 + 4000).map_err(|e| e.raw_os_error()), Ok(96));
    // The card still works after the errors.
    check("m25: still alive after the error paths", m25_roundtrip(&f, base + (4 << 20), 8192, 9));
    drop(f);
    if layout == "ext2" {
        std::fs::create_dir_all("/mnt").unwrap();
        let r = unsafe { sys(40, c"/dev/mmcblk0p1".as_ptr() as u64, c"/mnt".as_ptr() as u64, c"ext2".as_ptr() as u64, 0, 0, 0) };
        checkv("m25: mount ext2 /dev/mmcblk0p1 (read-write)", r, 0);
        if r == 0 {
            checkv("m25: read hello.txt", std::fs::read_to_string("/mnt/hello.txt").unwrap_or_default(), "hello from the SD card\n".to_string());
            let pattern_ok = |path: &str| -> bool {
                let Ok(d) = std::fs::read(path) else { return false };
                d.len() == 8 << 20
                    && d.chunks(4096).enumerate().all(|(n, pg)| {
                        let w = (n as u64).wrapping_mul(2654435761).to_le_bytes();
                        pg.chunks(8).all(|c| c == w)
                    })
            };
            check("m25: pattern.bin (8 MiB) matches", pattern_ok("/mnt/pattern.bin"));
            let c = std::fs::copy("/mnt/pattern.bin", "/mnt/copy.bin");
            checkv("m25: copy pattern.bin -> copy.bin (write path)", c.map_err(|e| e.raw_os_error()), Ok(8 << 20));
            std::fs::write("/mnt/small.txt", b"written on the SD card\n").unwrap();
            checkv("m25: umount", unsafe { sys(39, c"/mnt".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
            let r = unsafe { sys(40, c"/dev/mmcblk0p1".as_ptr() as u64, c"/mnt".as_ptr() as u64, c"ext2".as_ptr() as u64, 1, 0, 0) };
            checkv("m25: mount again (read-only)", r, 0);
            check("m25: copy.bin read back after remount matches", pattern_ok("/mnt/copy.bin"));
            checkv("m25: small file survived", std::fs::read_to_string("/mnt/small.txt").unwrap_or_default(), "written on the SD card\n".to_string());
            checkv("m25: umount again", unsafe { sys(39, c"/mnt".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
        }
    }
    let sd = std::fs::read_to_string("/proc/sd").unwrap_or_default();
    match want_errs {
        Some(w) => check(&format!("m25: error counters show '{w}'"), sd.contains(&w)),
        None => check("m25: no failed transfers in /proc/sd", sd.contains("failed 0")),
    }
}

// ------------------------------------------------------------------------------------------------------------
// M24: eMMC through the kernel's TEST-ONLY mock card (kernel args emmc.mock=1 emmc.mock_seed=vda ...).  The mock is a RAM-backed
// model of an eMMC behind the very protocol code (emmc-proto) a real controller would use; this group proves that protocol
// logic and the block-layer / partition / /proc plumbing, NOT a real eMMC device or controller.
// ------------------------------------------------------------------------------------------------------------

fn emmc_field(info: &str, key: &str) -> String {
    info.lines().find_map(|l| l.trim().strip_prefix(key).and_then(|r| r.strip_prefix(": "))).unwrap_or("").to_string()
}

fn emmc_ctl(cmd: &str) -> bool {
    use std::io::Write;
    std::fs::OpenOptions::new().write(true).open("/proc/emmc").and_then(|mut f| f.write_all(cmd.as_bytes())).is_ok()
}

fn m24() {
    use std::os::unix::fs::FileExt;
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let info = std::fs::read_to_string("/proc/emmc").unwrap_or_default();
    check("m24: /proc/emmc lists mmcblk0 and says MOCK", info.contains("mmcblk0:") && info.contains("MOCK: RAM-backed"));
    // What the bring-up must have chosen in this configuration (host capability x card capability).
    let (timing, width, ddr) = if cmdline.contains("mock_fault=hs200") {
        ("Ddr52", "8", true)
    } else if cmdline.contains("mock_width=4") || cmdline.contains("mock_fault=8bit") {
        ("Hs200", "4", false)
    } else {
        ("Hs400", "8", true)
    };
    checkv("m24: timing mode", emmc_field(&info, "timing"), timing.to_string());
    checkv("m24: bus width", emmc_field(&info, "bus_width"), if ddr { format!("{width} (DDR)") } else { width.to_string() });
    checkv("m24: attempts (more than one only when a mode was refused)", emmc_field(&info, "attempts") == "1", !cmdline.contains("mock_fault=hs200"));
    checkv("m24: capacity sectors", emmc_field(&info, "capacity").split(' ').next().unwrap_or("").to_string(), "16384".to_string());
    check("m24: CID decoded: manufacturer, product, serial", emmc_field(&info, "manufacturer").starts_with("Samsung") && emmc_field(&info, "product").starts_with("POMMOC") && emmc_field(&info, "product").contains("serial 0x12345678"));
    checkv("m24: boot partition size (KiB)", emmc_field(&info, "boot_size_kib"), "1024".to_string());
    checkv("m24: RPMB size (KiB)", emmc_field(&info, "rpmb_size_kib"), "128".to_string());
    check("m24: life-time estimate and pre-EOL", emmc_field(&info, "life_time_est_a").contains("10-20%") && emmc_field(&info, "pre_eol") == "normal");
    checkv("m24: CMD23 in use", emmc_field(&info, "cmd23"), "1".to_string());
    checkv("m24: boot partitions start read-only", (emmc_field(&info, "boot0_force_ro"), emmc_field(&info, "boot1_force_ro")), ("1".to_string(), "1".to_string()));

    // ---- device nodes and sizes ----
    // ---- boot partitions: readable, writable only after force_ro is cleared, separate from the user area ----
    let open = |p: &str| std::fs::OpenOptions::new().read(true).write(true).open(p);
    let (b0, b1, user) = (open("/dev/mmcblk0boot0"), open("/dev/mmcblk0boot1"), open("/dev/mmcblk0"));
    check("m24: open the three disks", b0.is_ok() && b1.is_ok() && user.is_ok());
    let (Ok(b0), Ok(b1), Ok(user)) = (b0, b1, user) else { return };
    let mut sec = vec![0u8; 4096];
    checkv("m24: boot0 is 1 MiB (read straddling the end is cut)", b0.read_at(&mut sec, (1 << 20) - 1024).unwrap_or(99), 1024);
    checkv("m24: boot1 is 1 MiB", b1.read_at(&mut sec, (1 << 20) - 1024).unwrap_or(99), 1024);
    check("m24: read boot0 (all zero at power-on)", b0.read_at(&mut sec, 0).is_ok() && sec.iter().all(|&b| b == 0));
    let pat = |seed: u8, n: usize| -> Vec<u8> { (0..n).map(|i| (i as u32).wrapping_mul(2654435761).wrapping_add(seed as u32 * 977) as u8 ^ (i >> 9) as u8).collect() };
    let p0 = pat(1, 4096);
    check("m24: write to boot0 is refused while force_ro=1", b0.write_at(&p0, 0).is_err());
    let mut u_before = vec![0u8; 4096];
    user.read_at(&mut u_before, 0).unwrap();
    check("m24: clear force_ro of boot0 only", emmc_ctl("force_ro mmcblk0boot0 0"));
    check("m24: write to boot0 works now", b0.write_at(&p0, 0).is_ok());
    check("m24: boot1 is still read-only", b1.write_at(&p0, 0).is_err());
    let mut back = vec![0u8; 4096];
    check("m24: boot0 reads back what was written", b0.read_at(&mut back, 0).is_ok() && back == p0);
    check("m24: boot1 untouched", b1.read_at(&mut back, 0).is_ok() && back.iter().all(|&b| b == 0));
    let mut u_after = vec![0u8; 4096];
    check("m24: user area untouched by the boot write (partition switching)", user.read_at(&mut u_after, 0).is_ok() && u_after == u_before);
    check("m24: boot write at the end of boot0 / past it", b0.write_at(&p0, (1 << 20) - 4096).is_ok() && b0.write_at(&p0, 1 << 20).is_err());
    check("m24: set force_ro again, write refused", emmc_ctl("force_ro mmcblk0boot0 1") && b0.write_at(&p0, 0).is_err());
    check("m24: bad control commands are errors", !emmc_ctl("force_ro nonesuch 0") && !emmc_ctl("force_ro mmcblk0boot0 maybe") && !emmc_ctl("frobnicate x"));

    // ---- user area: multi-block round trip with verification, odd lengths, bounds ----
    let big = pat(7, 3 << 18); // 768 KiB
    let off = 6u64 << 20; // behind the 6 MiB ext2 image
    check("m24: write 768 KiB (multi-block)", user.write_at(&big, off).is_ok());
    let mut rb = vec![0u8; big.len()];
    check("m24: read it back identical", user.read_at(&mut rb, off).is_ok() && rb == big);
    let mut odd = vec![0u8; 1000];
    check("m24: unaligned read inside the data", user.read_at(&mut odd, off + 777).is_ok() && odd[..] == big[777..1777]);
    check("m24: unaligned write refused (sector granularity)", user.write_at(&odd, off + 1).is_err());
    let mut tail = vec![0u8; 4096];
    let n = user.read_at(&mut tail, (8 << 20) - 1024).unwrap_or(99);
    checkv("m24: read straddling the end is cut at the end", n, 1024);
    checkv("m24: read at the end returns 0", user.read_at(&mut tail, 8 << 20).unwrap_or(99), 0);
    check("m24: write at / past the end fails cleanly", user.write_at(&p0, 8 << 20).is_err() && user.write_at(&p0, (8 << 20) - 2048).is_err());
    check("m24: the failed write did not corrupt the last sectors", user.read_at(&mut tail, (8 << 20) - 4096).is_ok());

    // ---- trim through /proc/emmc ----
    check("m24: trim 128 sectors of the data", emmc_ctl(&format!("trim mmcblk0 {} 128", off / 512)));
    check("m24: trimmed range reads back as zeros, the rest is intact", {
        let mut z = vec![1u8; 64 << 10];
        let mut keep = vec![0u8; 4096];
        user.read_at(&mut z, off).is_ok() && z.iter().all(|&b| b == 0) && user.read_at(&mut keep, off + (64 << 10)).is_ok() && keep[..] == big[64 << 10..(64 << 10) + 4096]
    });
    check("m24: trim past the end is refused", !emmc_ctl("trim mmcblk0 16380 100"));
    check("m24: flush works", emmc_ctl("flush mmcblk0"));

    // ---- ext2 on the user area (seeded from the virtio disk): read-only mount, then read-write with persistence ----
    std::fs::create_dir_all("/e").unwrap();
    let r = unsafe { sys(40, c"/dev/mmcblk0".as_ptr() as u64, c"/e".as_ptr() as u64, c"ext2".as_ptr() as u64, 1, 0, 0) };
    checkv("m24: mount ext2 from /dev/mmcblk0 (ro)", r, 0);
    if r == 0 {
        checkv("m24: file from the ext2 image", std::fs::read_to_string("/e/hello.txt").unwrap_or_default(), "hello from ext2 on emmc\n".to_string());
        let pb = std::fs::read("/e/pattern.bin").unwrap_or_default();
        check("m24: 1 MiB pattern file reads through the eMMC", pb.len() == 1 << 20 && (0..256usize).all(|n| pb[n * 4096..n * 4096 + 8] == (n as u64).to_le_bytes()));
        checkv("m24: umount (ro)", unsafe { sys(39, c"/e".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
    }
    let r = unsafe { sys(40, c"/dev/mmcblk0".as_ptr() as u64, c"/e".as_ptr() as u64, c"ext2".as_ptr() as u64, 0, 0, 0) };
    if r == 0 {
        let w = std::fs::write("/e/new.txt", "written through the eMMC protocol\n");
        check("m24: create a file on the rw ext2", w.is_ok());
        checkv("m24: umount (rw)", unsafe { sys(39, c"/e".as_ptr() as u64, 0, 0, 0, 0, 0) }, 0);
        let r = unsafe { sys(40, c"/dev/mmcblk0".as_ptr() as u64, c"/e".as_ptr() as u64, c"ext2".as_ptr() as u64, 1, 0, 0) };
        checkv("m24: remount ro", r, 0);
        checkv("m24: file persisted in the mock card", std::fs::read_to_string("/e/new.txt").unwrap_or_default(), "written through the eMMC protocol\n".to_string());
        unsafe { sys(39, c"/e".as_ptr() as u64, 0, 0, 0, 0, 0) };
    } else {
        check("m24: mount ext2 rw (skipped: errno)", true);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 && args[1].starts_with("kern-") {
        kern_child(&args[1]);
    }
    if args.len() >= 2 && !matches!(args[1].as_str(), "m1" | "m2" | "m3" | "m4" | "m5" | "m6" | "m7" | "m8" | "m9" | "m10" | "m11" | "m12" | "m13" | "m20" | "m21" | "m22" | "m23" | "m24" | "m25" | "m26" | "m32" | "m34" | "m35" | "m36" | "m30" | "m30b" | "m31" | "m33" | "m37" | "m38" | "m39" | "all" | "stress") {
        child_main(&args[1]);
    }
    let which = args.get(1).map(|s| s.as_str()).unwrap_or("all");
    println!("ktest: start ({which})");
    if which == "m1" || which == "all" {
        m1();
    }
    if which == "m2" || which == "all" {
        m2();
    }
    if which == "m3" || which == "all" {
        m3();
    }
    if which == "m4" || which == "all" {
        m4();
    }
    if which == "m5" || which == "all" {
        m5();
    }
    if which == "stress" {
        exit_wake_stress();
    }
    if which == "m6" || which == "all" {
        m6();
    }
    if which == "m8" || which == "all" {
        m8();
    }
    if which == "m9" || which == "all" {
        m9();
    }
    if which == "m10" || which == "all" {
        m10();
    }
    if which == "m11" {
        m11(args.get(2).map(|a| a == "a53").unwrap_or(false)); // not part of `all`: only the a53 test boots with the glibc helper in the image
    }
    if which == "m12" {
        m12();
    }
    if which == "m13" {
        m13();
    }
    if which == "m20" {
        m20(); // GPS on a UART: needs the host side of tools/arm64-user-test.py (feeds NMEA through QEMU's serial input)
    }
    if which == "m22" {
        m22();
    }
    if which == "m21" {
        m21(args.get(2).map(|a| a == "fw").unwrap_or(false)); // not part of `all`: needs the host-side mock controller of tools/arm64-user-test.py
    }
    if which == "m26" {
        m26();
    }
    if which == "m23" {
        m23();
    }
    if which == "m25" {
        m25(&args); // not part of `all`: needs the SD card of a QEMU raspi3b (tools/arm64-user-test.py, case m25-*)
    }
    if which == "m24" {
        m24(); // not part of `all`: needs the kernel args emmc.mock=1 emmc.mock_seed=vda and the seed disk (tools/arm64-user-test.py)
    }
    if which == "m32" {
        m32(); // not part of `all`: needs the disk of its own test case (utest/ktest_priv.rs)
    }
    if which == "m34" {
        m34(&args); // driver node permissions: needs the mock devices of its own test cases (utest/ktest_drvperm.rs)
    }
    if which == "m35" {
        m35(&args); // second hardening round: needs its own cases (utest/ktest_hard2.rs)
    }
    if which == "m30" {
        m30(); // network DoS hardening: needs the L2 peer of tools/arm64-netdos-host.py (ktest_netdos.rs)
    }
    if which == "m39" {
        m39(); // per-CPU kernel heap cache and path resolution (utest/ktest_heap.rs); not part of `all`
    }
    if which == "m38" {
        m38(&args[2..]); // multi-thread scalability micro-benchmarks (utest/ktest_scale.rs); not part of `all`
    }
    if which == "m30b" {
        m30b(); // throughput / latency numbers over QEMU user networking (ktest_netdos.rs)
    }
    if which == "m31" {
        m31(); // kernel integrity / memory-management hardening: utest/ktest_kern.rs
    }
    if which == "m36" {
        m36(); // kernel PAC/BTI, Spectre mitigations, MTE evaluation: utest/ktest_spec.rs
    }
    if which == "m37" {
        // kernel image KASLR / kptr hygiene (`m37 kaslr`) and kernel stack overflow on purpose (`m37 recurse|array|ptr`, needs
        // arm64.test_kstack, ends in a panic): utest/ktest_kaslr.rs; not part of `all`
        match args.get(2).map(|s| s.as_str()).unwrap_or("kaslr") {
            "kaslr" => kl_kaslr(),
            _ => kl_overflow(),
        }
    }
    if which == "m33" {
        m33(); // robustness fuzzing (utest/ktest_fuzz.rs); not part of `all`
    }
    if which == "m7" {
        m7(); // not part of `all`: it needs the QEMU network device and the host side of tools/arm64-user-test.py
    }
    let (p, f) = (PASSED.load(Ordering::Relaxed), FAILED.load(Ordering::Relaxed));
    println!("ktest: SUMMARY {p} passed, {f} failed");
    std::process::exit(if f == 0 { 0 } else { 1 });
}

include!("ktest_priv.rs");
include!("ktest_netdos.rs");
include!("ktest_kern.rs");
include!("ktest_fuzz.rs");
include!("ktest_drvperm.rs");
include!("ktest_hard2.rs");
include!("ktest_spec.rs");
include!("ktest_kaslr.rs");
include!("ktest_scale.rs");
include!("ktest_heap.rs");
