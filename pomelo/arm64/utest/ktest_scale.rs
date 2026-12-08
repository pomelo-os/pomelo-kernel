// SPDX-License-Identifier: GPL-2.0-only
// Group m38 of ktest (included by ktest.rs with `include!`): multi-thread scalability micro-benchmarks.
//
//   ktest m38 [ops=a,b,..] [ns=1,2,4] [div=K] [it=NAME:COUNT,..]
//
// For every op and every N in `ns` it starts N units (one unit = 1 thread, or 2 threads for the *_pp ping-pong ops) that
// each run `iters` iterations of the op after a common barrier, and prints
//   m38: OP N=<units> thr=<threads> iters=<per unit> wall_ms=<..> ops_s=<total iterations / wall seconds>
// Wall time is max(end) - min(start) over the timed threads.  No checks; the group only reports numbers.
// `div` divides all default iteration counts (quick runs), `it=` overrides single ops.

use std::sync::Barrier;
use std::time::Instant;

const SC_AT_FDCWD: u64 = (-100i64) as u64;

struct ScShared {
    path: std::ffi::CString,
    fd: i64,
    fd2: i64,
    a: AtomicU32,
    b: AtomicU32,
}

fn sc_sh(path: &str) -> ScShared {
    ScShared { path: std::ffi::CString::new(path).unwrap(), fd: -1, fd2: -1, a: AtomicU32::new(0), b: AtomicU32::new(0) }
}

/// Run `n` units of `threads_per_unit` threads; thread `role` of unit `u` runs `f(&shared[u], role, iters)`.
/// Role 0 is timed; helper roles (>0) run the same count and are not part of the wall time.
fn sc_run(n: usize, tpu: usize, iters: u64, shared: &[ScShared], f: &(dyn Fn(&ScShared, usize, u64) + Sync)) -> f64 {
    if SC_PROC.load(Ordering::Relaxed) && tpu == 1 {
        return sc_run_procs(n, iters, shared, f);
    }
    let bar = Barrier::new(n * tpu + 1);
    let ends: Vec<std::sync::Mutex<Option<(Instant, Instant)>>> = (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    let mut t0 = Instant::now();
    std::thread::scope(|s| {
        for u in 0..n {
            for role in 0..tpu {
                let (bar, sh, ends) = (&bar, &shared[u], &ends[u]);
                std::thread::Builder::new().stack_size(64 * 1024).spawn_scoped(s, move || {
                    bar.wait();
                    let a = Instant::now();
                    f(sh, role, iters);
                    let b = Instant::now();
                    if role == 0 {
                        *ends.lock().unwrap() = Some((a, b));
                    }
                }).unwrap();
            }
        }
        bar.wait();
        t0 = Instant::now();
    });
    let _ = t0;
    let (mut lo, mut hi) = (None::<Instant>, None::<Instant>);
    for e in &ends {
        if let Some((a, b)) = *e.lock().unwrap() {
            lo = Some(lo.map_or(a, |x| x.min(a)));
            hi = Some(hi.map_or(b, |x| x.max(b)));
        }
    }
    (hi.unwrap() - lo.unwrap()).as_secs_f64()
}

static SC_PROC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn sc_now_ns() -> u64 {
    let mut ts = [0u64; 2];
    unsafe { sys(113, 1, ts.as_mut_ptr() as u64, 0, 0, 0, 0) };
    ts[0] * 1_000_000_000 + ts[1]
}

/// `mode=proc`: the same units as separate processes (fork; the shared objects are inherited), so the per-process locks
/// (address space, descriptor table, cwd, rlimits) are not shared and only the global ones remain.
fn sc_run_procs(n: usize, iters: u64, shared: &[ScShared], f: &(dyn Fn(&ScShared, usize, u64) + Sync)) -> f64 {
    let pg = unsafe { sys(SYS_MMAP, 0, 4096, 3, 0x21, (-1i64) as u64, 0) } as *mut AtomicU64; // MAP_SHARED|MAP_ANONYMOUS
    let slot = |i: usize| unsafe { &*pg.add(i) };
    let mut pids = vec![];
    for u in 0..n {
        let pid = unsafe { sys(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
        if pid == 0 {
            while slot(0).load(Ordering::Acquire) == 0 {
                unsafe { sys(124, 0, 0, 0, 0, 0, 0) };
            }
            slot(1 + 2 * u).store(sc_now_ns(), Ordering::Relaxed);
            f(&shared[u], 0, iters);
            slot(2 + 2 * u).store(sc_now_ns(), Ordering::Relaxed);
            unsafe { sys(SYS_EXIT, 0, 0, 0, 0, 0, 0) };
            loop {}
        }
        pids.push(pid);
    }
    slot(0).store(1, Ordering::Release);
    for p in pids {
        let mut st = 0i32;
        unsafe { sys(SYS_WAIT4, p as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
    }
    let lo = (0..n).map(|u| slot(1 + 2 * u).load(Ordering::Relaxed)).min().unwrap();
    let hi = (0..n).map(|u| slot(2 + 2 * u).load(Ordering::Relaxed)).max().unwrap();
    unsafe { sys(SYS_MUNMAP, pg as u64, 4096, 0, 0, 0, 0) };
    (hi - lo) as f64 / 1e9
}

fn sc_open(path: &std::ffi::CStr, flags: u64) -> i64 {
    unsafe { sys(SYS_OPENAT, SC_AT_FDCWD, path.as_ptr() as u64, flags, 0o644, 0, 0) }
}

fn sc_futex_wait(w: &AtomicU32, val: u32) {
    unsafe { sys(SYS_FUTEX, w as *const _ as u64, 128, val as u64, 0, 0, 0) };
}

fn sc_futex_wake(w: &AtomicU32) {
    unsafe { sys(SYS_FUTEX, w as *const _ as u64, 129, 1, 0, 0, 0) };
}

type ScOp = (&'static str, usize, u64, fn(usize) -> Vec<ScShared>, fn(&ScShared, usize, u64));

fn sc_mk_files(shared_file: bool, n: usize) -> Vec<ScShared> {
    (0..n).map(|u| {
        let p = if shared_file { "/scale/shared".to_string() } else { format!("/scale/f{u}") };
        let mut s = sc_sh(&p);
        let fd = sc_open(&s.path, 0o2 | 0o100); // O_RDWR|O_CREAT
        s.fd = fd;
        unsafe { sys(SYS_WRITE, fd as u64, b"0123456789abcdef0123456789abcdef".as_ptr() as u64, 32, 0, 0, 0) };
        s
    }).collect()
}

fn sc_mk_pipes(n: usize) -> Vec<ScShared> {
    (0..n).map(|_| {
        let mut s = sc_sh("");
        let (mut p1, mut p2) = ([0i32; 2], [0i32; 2]);
        unsafe {
            sys(SYS_PIPE2, p1.as_mut_ptr() as u64, 0, 0, 0, 0, 0);
            sys(SYS_PIPE2, p2.as_mut_ptr() as u64, 0, 0, 0, 0, 0);
        }
        // fd = p1 read | p1 write << 16 ; fd2 = p2 read | p2 write << 16
        s.fd = p1[0] as i64 | (p1[1] as i64) << 16;
        s.fd2 = p2[0] as i64 | (p2[1] as i64) << 16;
        s
    }).collect()
}

fn sc_mk_socks(n: usize) -> Vec<ScShared> {
    (0..n).map(|_| {
        let mut s = sc_sh("");
        let mut sv = [0i32; 2];
        unsafe { sys(199, 1, 1, 0, sv.as_mut_ptr() as u64, 0, 0) }; // socketpair(AF_UNIX, SOCK_STREAM)
        s.fd = sv[0] as i64;
        s.fd2 = sv[1] as i64;
        s
    }).collect()
}

fn sc_none(n: usize) -> Vec<ScShared> {
    (0..n).map(|_| sc_sh("")).collect()
}

fn sc_ops() -> Vec<ScOp> {
    vec![
        // control: pure user-mode arithmetic, no system call (host/QEMU scaling floor)
        ("spin", 1, 200_000, sc_none, |_, _, it| {
            let mut a = 1u64;
            for _ in 0..it {
                for _ in 0..200 {
                    a = std::hint::black_box(a.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407));
                }
            }
            std::hint::black_box(a);
        }),
        ("getpid", 1, 200_000, sc_none, |_, _, it| {
            for _ in 0..it {
                unsafe { sys(SYS_GETPID, 0, 0, 0, 0, 0, 0) };
            }
        }),
        ("open_sep", 1, 200_000, |n| sc_mk_files(false, n), |s, _, it| {
            for _ in 0..it {
                let fd = sc_open(&s.path, 0);
                unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
            }
        }),
        ("open_same", 1, 200_000, |n| sc_mk_files(true, n), |s, _, it| {
            for _ in 0..it {
                let fd = sc_open(&s.path, 0);
                unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
            }
        }),
        ("stat_sep", 1, 200_000, |n| sc_mk_files(false, n), |s, _, it| {
            let mut st = [0u64; 32];
            for _ in 0..it {
                unsafe { sys(79, SC_AT_FDCWD, s.path.as_ptr() as u64, st.as_mut_ptr() as u64, 0, 0, 0) };
            }
        }),
        ("stat_same", 1, 200_000, |n| sc_mk_files(true, n), |s, _, it| {
            let mut st = [0u64; 32];
            for _ in 0..it {
                unsafe { sys(79, SC_AT_FDCWD, s.path.as_ptr() as u64, st.as_mut_ptr() as u64, 0, 0, 0) };
            }
        }),
        ("rw_sep", 1, 200_000, |n| sc_mk_files(false, n), |s, _, it| {
            let mut b = [7u8; 16];
            for _ in 0..it {
                unsafe {
                    sys(68, s.fd as u64, b.as_ptr() as u64, 16, 0, 0, 0);
                    sys(67, s.fd as u64, b.as_mut_ptr() as u64, 16, 0, 0, 0);
                }
            }
        }),
        ("rw_same", 1, 200_000, |n| { let mut v = sc_mk_files(true, 1); let fd = v[0].fd; (1..n).for_each(|_| { let mut s = sc_sh("/scale/shared"); s.fd = fd; v.push(s); }); v }, |s, _, it| {
            let mut b = [7u8; 16];
            for _ in 0..it {
                unsafe {
                    sys(68, s.fd as u64, b.as_ptr() as u64, 16, 0, 0, 0);
                    sys(67, s.fd as u64, b.as_mut_ptr() as u64, 16, 0, 0, 0);
                }
            }
        }),
        ("pipe_self", 1, 200_000, sc_mk_pipes, |s, _, it| {
            let (r, w) = ((s.fd & 0xffff) as u64, (s.fd >> 16) as u64);
            let mut b = [1u8; 1];
            for _ in 0..it {
                unsafe {
                    sys(SYS_WRITE, w, b.as_ptr() as u64, 1, 0, 0, 0);
                    sys(SYS_READ, r, b.as_mut_ptr() as u64, 1, 0, 0, 0);
                }
            }
        }),
        ("pipe_pp", 2, 200_000, sc_mk_pipes, |s, role, it| {
            let (r1, w1) = ((s.fd & 0xffff) as u64, (s.fd >> 16) as u64);
            let (r2, w2) = ((s.fd2 & 0xffff) as u64, (s.fd2 >> 16) as u64);
            let mut b = [1u8; 1];
            for _ in 0..it {
                unsafe {
                    if role == 0 {
                        sys(SYS_WRITE, w1, b.as_ptr() as u64, 1, 0, 0, 0);
                        sys(SYS_READ, r2, b.as_mut_ptr() as u64, 1, 0, 0, 0);
                    } else {
                        sys(SYS_READ, r1, b.as_mut_ptr() as u64, 1, 0, 0, 0);
                        sys(SYS_WRITE, w2, b.as_ptr() as u64, 1, 0, 0, 0);
                    }
                }
            }
        }),
        ("mmap", 1, 200_000, sc_none, |_, _, it| {
            for _ in 0..it {
                // PROT_READ|WRITE, MAP_PRIVATE|MAP_ANONYMOUS
                let p = unsafe { sys(SYS_MMAP, 0, 4096, 3, 0x22, (-1i64) as u64, 0) };
                unsafe { sys(SYS_MUNMAP, p as u64, 4096, 0, 0, 0, 0) };
            }
        }),
        ("mmap_touch", 1, 200_000, sc_none, |_, _, it| {
            for _ in 0..it {
                let p = unsafe { sys(SYS_MMAP, 0, 4096, 3, 0x22, (-1i64) as u64, 0) };
                unsafe { (p as *mut u8).write_volatile(1) };
                unsafe { sys(SYS_MUNMAP, p as u64, 4096, 0, 0, 0, 0) };
            }
        }),
        ("futex_nowait", 1, 200_000, sc_none, |s, _, it| {
            for _ in 0..it {
                sc_futex_wake(&s.a); // no waiter: only the futex table lock
            }
        }),
        ("futex_pp", 2, 200_000, sc_none, |s, role, it| {
            for _ in 0..it {
                if role == 0 {
                    s.a.store(1, Ordering::SeqCst);
                    sc_futex_wake(&s.a);
                    while s.b.load(Ordering::SeqCst) == 0 {
                        sc_futex_wait(&s.b, 0);
                    }
                    s.b.store(0, Ordering::SeqCst);
                } else {
                    while s.a.load(Ordering::SeqCst) == 0 {
                        sc_futex_wait(&s.a, 0);
                    }
                    s.a.store(0, Ordering::SeqCst);
                    s.b.store(1, Ordering::SeqCst);
                    sc_futex_wake(&s.b);
                }
            }
        }),
        ("sock_self", 1, 200_000, sc_mk_socks, |s, _, it| {
            let mut b = [1u8; 1];
            for _ in 0..it {
                unsafe {
                    sys(206, s.fd as u64, b.as_ptr() as u64, 1, 0, 0, 0);
                    sys(207, s.fd2 as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0);
                }
            }
        }),
        ("sock_pp", 2, 200_000, sc_mk_socks, |s, role, it| {
            let mut b = [1u8; 1];
            for _ in 0..it {
                unsafe {
                    if role == 0 {
                        sys(206, s.fd as u64, b.as_ptr() as u64, 1, 0, 0, 0);
                        sys(207, s.fd as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0);
                    } else {
                        sys(207, s.fd2 as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0);
                        sys(206, s.fd2 as u64, b.as_ptr() as u64, 1, 0, 0, 0);
                    }
                }
            }
        }),
        ("thread_cs", 1, 20_000, sc_none, |_, _, it| {
            for _ in 0..it {
                std::thread::Builder::new().stack_size(16 * 1024).spawn(|| {}).unwrap().join().unwrap();
            }
        }),
        ("fork", 1, 20_000, sc_none, |_, _, it| {
            for _ in 0..it {
                let pid = unsafe { sys(SYS_CLONE, 17, 0, 0, 0, 0, 0) }; // SIGCHLD
                if pid == 0 {
                    unsafe { sys(SYS_EXIT, 0, 0, 0, 0, 0, 0) };
                    loop {}
                }
                let mut st = 0i32;
                unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
            }
        }),
    ]
}

fn m38(args: &[String]) {
    let (mut only, mut ns, mut div, mut over): (Option<Vec<String>>, Vec<usize>, u64, Vec<(String, u64)>) = (None, vec![1, 2, 4], 1, vec![]);
    for a in args {
        if let Some(v) = a.strip_prefix("ops=") {
            only = Some(v.split(',').map(|s| s.to_string()).collect());
        } else if let Some(v) = a.strip_prefix("ns=") {
            ns = v.split(',').filter_map(|s| s.parse().ok()).collect();
        } else if let Some(v) = a.strip_prefix("div=") {
            div = v.parse().unwrap_or(1);
        } else if a == "mode=proc" {
            SC_PROC.store(true, Ordering::Relaxed);
        } else if let Some(v) = a.strip_prefix("it=") {
            over = v.split(',').filter_map(|s| { let (k, c) = s.split_once(':')?; Some((k.to_string(), c.parse().ok()?)) }).collect();
        }
    }
    unsafe { sys(34, SC_AT_FDCWD, c"/scale".as_ptr() as u64, 0o755, 0, 0, 0) }; // mkdirat
    for (name, tpu, iters0, mk, f) in sc_ops() {
        if let Some(o) = &only {
            if !o.iter().any(|x| x == name) {
                continue;
            }
        }
        let iters = over.iter().find(|(k, _)| k == name).map(|x| x.1).unwrap_or((iters0 / div).max(1));
        for &n in &ns {
            let shared = mk(n);
            let wall = sc_run(n, tpu, iters, &shared, &f);
            println!("m38: {name}{} N={n} thr={} iters={iters} wall_ms={:.1} ops_s={:.0}", if SC_PROC.load(Ordering::Relaxed) && tpu == 1 { "/proc" } else { "" }, n * tpu, wall * 1e3, (n as u64 * iters) as f64 / wall);
        }
    }
    println!("m38: done");
}
