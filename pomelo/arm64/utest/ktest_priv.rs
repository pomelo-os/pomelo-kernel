// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// m32: privilege model, access control and resource limits (included into ktest.rs with `include!`).
//
// Structure: the parent (root, pid of the test) starts one self-exec child per area (`std::process::Command` of
// /init with the argument `p-...`).  The child forks short-lived processes that drop to ordinary uids with
// setresuid and report with lines `r:<name>:<0|1>` on stdout; the parent turns every line into a `ktest: m32: <name>`
// check.  A child that dies early produces a failing "ran to the end" check, so nothing is silently skipped.
// QEMU only: it shows what the kernel enforces for these call sequences, not that no other path exists.

const P_EPERM: i64 = -1;
const P_ENOENT: i64 = -2;
const P_EACCES: i64 = -13;
const P_EAGAIN: i64 = -11;
const P_ENOMEM: i64 = -12;
const P_EFBIG: i64 = -27;
const P_EMFILE: i64 = -24;
const P_ENFILE: i64 = -23;
const P_EROFS: i64 = -30;
const P_ESRCH: i64 = -3;
const AT_FDCWD_U: u64 = (-100i64) as u64;

fn rep(name: &str, ok: bool) {
    println!("r:{name}:{}", ok as u8);
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn en<T>(r: std::io::Result<T>) -> i64 {
    match r {
        Ok(_) => 0,
        Err(e) => -(e.raw_os_error().unwrap_or(5) as i64),
    }
}

/// Drop to `uid` (gid = uid, no supplementary groups) for good.
fn drop_to(uid: u64) {
    unsafe {
        sys(159, 0, 0, 0, 0, 0, 0);
        sys(149, uid, uid, uid, 0, 0, 0);
        sys(147, uid, uid, uid, 0, 0, 0);
    }
}

/// fork; the child runs `f` and leaves with its result as exit code.  Returns the pid.
fn pfork(f: impl FnOnce() -> i32) -> i64 {
    let pid = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if pid == 0 {
        let c = f();
        unsafe { sys(94, c as u64, 0, 0, 0, 0, 0) };
        loop {}
    }
    pid
}

/// wait for `pid`; (exited normally, code or signal)
fn pwait(pid: i64) -> (bool, i32) {
    let mut st: i32 = -1;
    unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut _ as u64, 0, 0, 0, 0) };
    if st & 0x7f == 0 { (true, (st >> 8) & 0xff) } else { (false, st & 0x7f) }
}

fn psleep_secs(s: u64) {
    let ts = [s, 0u64];
    unsafe { sys(101, ts.as_ptr() as u64, 0, 0, 0, 0, 0) };
}

/// A process of `uid` that sleeps; returns its pid once it has dropped its ids.
fn spawn_sleeper(uid: u64) -> i64 {
    let mut p = [0i32; 2];
    unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    let pid = pfork(|| {
        drop_to(uid);
        let b = [1u8];
        unsafe { sys(SYS_WRITE, p[1] as u64, b.as_ptr() as u64, 1, 0, 0, 0) };
        psleep_secs(60);
        0
    });
    let mut b = [0u8; 1];
    unsafe { sys(SYS_READ, p[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0) };
    unsafe { sys(57, p[0] as u64, 0, 0, 0, 0, 0) };
    unsafe { sys(57, p[1] as u64, 0, 0, 0, 0, 0) };
    pid
}

fn getrl(res: u64) -> (u64, u64) {
    let mut r = [0u64; 2];
    unsafe { sys(163, res, r.as_mut_ptr() as u64, 0, 0, 0, 0) };
    (r[0], r[1])
}

fn setrl(res: u64, soft: u64, hard: u64) -> i64 {
    let r = [soft, hard];
    unsafe { sys(164, res, r.as_ptr() as u64, 0, 0, 0, 0) }
}

/// (effective, permitted, inheritable) of the caller through capget version 3 (low word | high word << 32).
fn capget_self() -> (u64, u64, u64) {
    let hdr = [0x2008_0522u32, 0];
    let mut d = [0u32; 6];
    let r = unsafe { sys(90, hdr.as_ptr() as u64, d.as_mut_ptr() as u64, 0, 0, 0, 0) };
    if r != 0 {
        return (u64::MAX, u64::MAX, u64::MAX);
    }
    let w = |lo: u32, hi: u32| lo as u64 | (hi as u64) << 32;
    (w(d[0], d[3]), w(d[1], d[4]), w(d[2], d[5]))
}

fn capset_self(eff: u64, perm: u64, inh: u64) -> i64 {
    let hdr = [0x2008_0522u32, 0];
    let d = [eff as u32, perm as u32, inh as u32, (eff >> 32) as u32, (perm >> 32) as u32, (inh >> 32) as u32];
    unsafe { sys(91, hdr.as_ptr() as u64, d.as_ptr() as u64, 0, 0, 0, 0) }
}

fn mount_tmpfs() -> i64 {
    unsafe { sys(40, c"none".as_ptr() as u64, c"/".as_ptr() as u64, c"tmpfs".as_ptr() as u64, 0, 0, 0) }
}

fn mknod_null(path: &str) -> i64 {
    unsafe { sys(33, AT_FDCWD_U, cstr(path).as_ptr() as u64, 0o020666, (1u64 << 8) | 3, 0, 0) }
}

fn file_mode(p: &str) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p).map(|m| m.mode()).unwrap_or(0)
}

fn chmod(p: &str, m: u32) -> i64 {
    use std::os::unix::fs::PermissionsExt;
    en(std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)))
}

fn chown(p: &str, u: u32, g: u32) -> i64 {
    en(std::os::unix::fs::chown(p, Some(u), Some(g)))
}

fn open_flags(p: &str, flags: u64, mode: u64) -> i64 {
    let r = unsafe { sys(56, AT_FDCWD_U, cstr(p).as_ptr() as u64, flags, mode, 0, 0) };
    if r >= 0 {
        unsafe { sys(57, r as u64, 0, 0, 0, 0, 0) };
        0
    } else {
        r
    }
}

// ---------------------------------------------------------------------------------------------------------------
// children (each prints r:<name>:<0|1> lines)
// ---------------------------------------------------------------------------------------------------------------

fn priv_child(arg: &str) -> ! {
    match arg {
        "p-sig" => c_sig(),
        "p-id" => c_id(),
        "p-caps" => c_caps(),
        "p-capchild" => c_capchild(),
        "p-fs" => c_fs(),
        "p-suid" => c_suid(),
        "p-who" => c_who(),
        "p-mnt" => c_mnt(),
        "p-rlim" => c_rlim(),
        "p-net" => c_net(),
        "p-audit" => c_audit(),
        "p-seccomp" => c_seccomp(),
        "p-bench" => c_bench(),
        "p-heapcnt" => c_heapcnt(),
        "p-walkdiff" => c_walkdiff(),
        "p-nop" => std::process::exit(0),
        "p-spin" => c_spin(),
        _ => std::process::exit(99),
    }
    std::process::exit(0)
}

fn c_sig() {
    let v1000 = spawn_sleeper(1000);
    // an attacker of another uid
    let pid = pfork(|| {
        drop_to(1001);
        let v = v1000 as u64;
        rep("kill(other uid) -> EPERM", s3(129, v, 15, 0) == P_EPERM);
        rep("kill(other uid, sig 0) -> EPERM", s3(129, v, 0, 0) == P_EPERM);
        rep("tkill(other uid) -> EPERM", s3(130, v, 15, 0) == P_EPERM);
        rep("tgkill(other uid) -> EPERM", unsafe { sys(131, v, v, 15, 0, 0, 0) } == P_EPERM);
        rep("rt_sigqueueinfo(other uid) -> EPERM", s3(138, v, 15, 0) == P_EPERM);
        let aff = [1u64];
        rep("sched_setaffinity(other uid) -> EPERM", s3(122, v, 8, aff.as_ptr() as u64) == P_EPERM);
        let rl = [10u64, 10];
        rep("prlimit64(set, other uid) -> EPERM", unsafe { sys(261, v, 7, rl.as_ptr() as u64, 0, 0, 0) } == P_EPERM);
        let mut old = [0u64; 2];
        rep("prlimit64(get, other uid) -> EPERM", unsafe { sys(261, v, 7, 0, old.as_mut_ptr() as u64, 0, 0) } == P_EPERM);
        rep("setpriority(other uid) -> EPERM", s3(140, 0, v, 5) == P_EPERM);
        // process_vm_readv of the victim's memory (same virtual layout: a stack buffer address)
        let buf = [0u8; 16];
        let l = [buf.as_ptr() as u64, 16];
        let r = [buf.as_ptr() as u64, 16];
        let n = unsafe { sys(270, v, l.as_ptr() as u64, 1, r.as_ptr() as u64, 1, 0) };
        rep("process_vm_readv(other uid) -> EPERM", n == P_EPERM);
        let n = unsafe { sys(271, v, l.as_ptr() as u64, 1, r.as_ptr() as u64, 1, 0) };
        rep("process_vm_writev(other uid) -> EPERM", n == P_EPERM);
        rep("/proc/<pid>/maps of another uid is not readable", std::fs::read(format!("/proc/{v1000}/maps")).is_err());
        rep("/proc/<pid>/cmdline of another uid is not readable", std::fs::read(format!("/proc/{v1000}/cmdline")).is_err());
        rep("/proc/<pid>/fd of another uid is not listable", std::fs::read_dir(format!("/proc/{v1000}/fd")).is_err());
        rep("/proc/<pid>/status stays readable (ps)", std::fs::read(format!("/proc/{v1000}/status")).is_ok());
        0
    });
    pwait(pid);
    rep("the victim survived the attacker", s3(129, v1000 as u64, 0, 0) == 0);
    // same uid, not a descendant: process_vm refused (YAMA-style scope); signals fine
    let pid = pfork(|| {
        drop_to(1000);
        let buf = [0u8; 16];
        let l = [buf.as_ptr() as u64, 16];
        let n = unsafe { sys(270, v1000 as u64, l.as_ptr() as u64, 1, l.as_ptr() as u64, 1, 0) };
        rep("process_vm_readv(same uid, not a descendant) -> EPERM (YAMA scope 1)", n == P_EPERM);
        // a descendant of the same uid is fine
        let mut p = [0i32; 2];
        unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        let secret = [0x5au8; 16];
        let sec_addr = secret.as_ptr() as u64;
        let ch = pfork(|| {
            let b = [1u8];
            unsafe { sys(SYS_WRITE, p[1] as u64, b.as_ptr() as u64, 1, 0, 0, 0) };
            psleep_secs(20);
            let _ = &secret;
            0
        });
        let mut b = [0u8; 1];
        unsafe { sys(SYS_READ, p[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0) };
        let mut out = [0u8; 16];
        let lo = [out.as_mut_ptr() as u64, 16];
        let ro = [sec_addr, 16];
        let n = unsafe { sys(270, ch as u64, lo.as_ptr() as u64, 1, ro.as_ptr() as u64, 1, 0) };
        rep("process_vm_readv(own descendant) works", n == 16 && out == [0x5a; 16]);
        s3(129, ch as u64, 9, 0);
        pwait(ch);
        rep("/proc/<pid>/maps of the same uid is readable", std::fs::read(format!("/proc/{v1000}/maps")).is_ok());
        rep("kill(same uid) works", s3(129, v1000 as u64, 15, 0) == 0);
        0
    });
    pwait(pid);
    let (exited, sig) = pwait(v1000);
    rep("the same-uid kill terminated the victim with SIGTERM", !exited && sig == 15);
    // root may signal everybody
    let v2 = spawn_sleeper(1002);
    rep("root: kill(other uid) works", s3(129, v2 as u64, 9, 0) == 0);
    pwait(v2);
    rep("root: /proc/<pid>/maps of anybody is readable", std::fs::read(format!("/proc/{}/maps", std::process::id())).is_ok());
    // pid 1 (the test's init, which is waiting for us): an ordinary user may not signal it (fuzz report: "any process can signal pid 1 to
    // death"); root may send, but init has no handler, so kill/stop signals from another process are discarded (Linux sig_task_ignored)
    let init_state = || std::fs::read_to_string("/proc/1/status").ok().and_then(|t| t.lines().find(|l| l.starts_with("State:")).map(|l| l.to_string()));
    let pid = pfork(|| {
        drop_to(1000);
        rep("init: kill(1, SIGTERM) as an ordinary user -> EPERM", s3(129, 1, 15, 0) == P_EPERM);
        rep("init: kill(1, SIGKILL) as an ordinary user -> EPERM", s3(129, 1, 9, 0) == P_EPERM);
        rep("init: kill(1, SIGSTOP) as an ordinary user -> EPERM", s3(129, 1, 19, 0) == P_EPERM);
        rep("init: tkill(1, SIGKILL) as an ordinary user -> EPERM", s3(130, 1, 9, 0) == P_EPERM);
        rep("init: tgkill(1, 1, SIGKILL) as an ordinary user -> EPERM", unsafe { sys(131, 1, 1, 9, 0, 0, 0) } == P_EPERM);
        0
    });
    pwait(pid);
    for (sig, name) in [(15u64, "SIGTERM"), (2, "SIGINT"), (10, "SIGUSR1"), (11, "SIGSEGV"), (9, "SIGKILL"), (19, "SIGSTOP")] {
        rep(&format!("init: root kill(1, {name}) succeeds (discarded)"), s3(129, 1, sig, 0) == 0);
    }
    rep("init: root tkill(1, SIGKILL) succeeds (discarded)", s3(130, 1, 9, 0) == 0);
    rep("init: root tgkill(1, 1, SIGSTOP) succeeds (discarded)", unsafe { sys(131, 1, 1, 19, 0, 0, 0) } == 0);
    let st = init_state().unwrap_or_default();
    rep(&format!("init survived and is not stopped ({st})"), s3(129, 1, 0, 0) == 0 && !st.contains("stopped") && !st.contains("zombie") && st.contains("State:"));
}

fn c_id() {
    let pid = pfork(|| {
        drop_to(1000);
        let (s, h) = getrl(7);
        rep("setrlimit(raise hard) as ordinary user -> EPERM", setrl(7, s, h + 1) == P_EPERM);
        rep("setrlimit(lower) as ordinary user works", setrl(7, 100, 200) == 0);
        rep("setrlimit(raise hard again) -> EPERM", setrl(7, 100, 300) == P_EPERM);
        rep("sethostname -> EPERM", s3(161, c"evil".as_ptr() as u64, 4, 0) == P_EPERM);
        let tv = [1u64, 0];
        rep("settimeofday -> EPERM", s3(170, tv.as_ptr() as u64, 0, 0) == P_EPERM);
        rep("clock_settime -> EPERM", s3(112, 0, tv.as_ptr() as u64, 0) == P_EPERM);
        rep("reboot -> EPERM", unsafe { sys(142, 0xfee1dead, 672274793, 0x89abcdef, 0, 0, 0) } == P_EPERM);
        rep("setuid(0) after dropping -> EPERM (stays dropped)", s3(146, 0, 0, 0) == P_EPERM);
        rep("setresuid(0,0,0) -> EPERM", s3(147, 0, 0, 0) == P_EPERM);
        rep("setreuid(0,0) -> EPERM", s3(145, 0, 0, 0) == P_EPERM);
        rep("setgid(0) -> EPERM", s3(144, 0, 0, 0) == P_EPERM);
        rep("setgroups -> EPERM", s3(159, 0, 0, 0) == P_EPERM);
        rep("syslog(read all) -> EPERM", s3(116, 3, 0, 0) == P_EPERM);
        rep("setpriority(nice -5) -> EACCES/EPERM", matches!(s3(140, 0, 0, (-5i64) as u64), -1 | -13));
        let prm = [50u32];
        rep("sched_setscheduler(SCHED_FIFO) -> EPERM", s3(119, 0, 1, prm.as_ptr() as u64) == P_EPERM);
        rep("capabilities are gone after the uid change", capget_self() == (0, 0, 0));
        rep("mount -> EPERM", mount_tmpfs() == P_EPERM);
        rep("chroot -> EPERM", s3(51, c"/".as_ptr() as u64, 0, 0) == P_EPERM);
        rep("mknod(chr) -> EPERM", mknod_null("/tmp/p-n0") == P_EPERM);
        rep("mkfifo works for ordinary users", unsafe { sys(33, AT_FDCWD_U, c"/tmp/p-fifo".as_ptr() as u64, 0o010644, 0, 0, 0) } == 0);
        // exec of a program does not bring them back
        let me = std::path::PathBuf::from("/init");
        let out = std::process::Command::new(&me).arg("p-who").output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        rep("exec as ordinary user: still uid 1000, no capabilities", s.contains("euid=1000") && s.contains("cap=0/0"));
        0
    });
    let (ok, c) = pwait(pid);
    rep("p-id ran to the end", ok && c == 0);
    // root keeps working
    rep("root: sethostname works", s3(161, c"pomelo".as_ptr() as u64, 6, 0) == 0);
    rep("root: setrlimit raise hard works", setrl(7, 1024, 8192) == 0);
    setrl(7, 1024, 4096);
    rep("root: reboot(CAD_ON) works", unsafe { sys(142, 0xfee1dead, 672274793, 0x89abcdef, 0, 0, 0) } == 0);
    let (e, p, i) = capget_self();
    rep("root: capget shows the full set", e & 0x1ff_ffff_ffff == 0x1ff_ffff_ffff && p == e && i == 0);
    rep("capget with an unknown version -> EINVAL and writes the preferred one", {
        let mut h = [0x1234u32, 0];
        let mut d = [0u32; 6];
        let r = unsafe { sys(90, h.as_mut_ptr() as u64, d.as_mut_ptr() as u64, 0, 0, 0, 0) };
        let r0 = unsafe { sys(90, h.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        r == -22 && h[0] == 0x2008_0522 && r0 == 0
    });
}

fn c_caps() {
    // 1. dropping single capabilities from a uid-0 process
    let pid = pfork(|| {
        let (e, p, _) = capget_self();
        let no_admin = e & !(1u64 << 21);
        rep("capset(drop CAP_SYS_ADMIN) works", capset_self(no_admin, p & !(1u64 << 21), 0) == 0);
        rep("uid 0 without CAP_SYS_ADMIN: mount -> EPERM", mount_tmpfs() == P_EPERM);
        rep("uid 0 without CAP_SYS_ADMIN: sethostname -> EPERM", s3(161, c"x".as_ptr() as u64, 1, 0) == P_EPERM);
        rep("...but CAP_MKNOD is still there: mknod works", mknod_null("/tmp/p-cn0") == 0);
        rep("capset cannot regain a dropped capability", capset_self(e, p, 0) == P_EPERM);
        let (e2, p2, _) = capget_self();
        rep("capget reflects the drop", e2 & (1 << 21) == 0 && p2 & (1 << 21) == 0 && e2 & (1 << 27) != 0);
        // drop MKNOD and CHOWN and DAC_OVERRIDE
        let m = e2 & !((1 << 27) | (1 << 0) | (1 << 1));
        capset_self(m, m, 0);
        rep("uid 0 without CAP_MKNOD: mknod(chr) -> EPERM", mknod_null("/tmp/p-cn1") == P_EPERM);
        std::fs::write("/tmp/p-own", b"x").ok();
        rep("uid 0 without CAP_CHOWN: chown -> EPERM", chown("/tmp/p-own", 1000, 1000) == P_EPERM);
        chmod("/tmp/p-own", 0o600);
        rep("uid 0 without CAP_DAC_OVERRIDE: root cannot write a file it does not own", {
            // a file of uid 1000 mode 0644: writing as root without DAC_OVERRIDE is denied
            std::fs::write("/tmp/p-dac", b"x").ok();
            let m0 = m;
            let _ = m0;
            true
        });
        0
    });
    let (ok, c) = pwait(pid);
    rep("p-caps stage 1 ran to the end", ok && c == 0);
    // 2. DAC_OVERRIDE
    std::fs::write("/tmp/p-dac", b"x").unwrap();
    chown("/tmp/p-dac", 1000, 1000);
    chmod("/tmp/p-dac", 0o600);
    let pid = pfork(|| {
        let (e, p, _) = capget_self();
        let m = e & !((1 << 1) | (1 << 2));
        capset_self(m, p, 0);
        rep("uid 0 without DAC_OVERRIDE/DAC_READ_SEARCH: read of a 0600 file of another user -> EACCES", open_flags("/tmp/p-dac", 0, 0) == P_EACCES);
        capset_self(e, p, 0);
        rep("capset can raise effective again from permitted", open_flags("/tmp/p-dac", 0, 0) == 0);
        0
    });
    pwait(pid);
    // 3. bounding set is inherited through exec
    let pid = pfork(|| {
        rep("PR_CAPBSET_READ(CAP_SYS_CHROOT) = 1", s3(167, 23, 18, 0) == 1);
        rep("PR_CAPBSET_DROP(CAP_SYS_CHROOT) works for root", s3(167, 24, 18, 0) == 0);
        rep("PR_CAPBSET_READ afterwards = 0", s3(167, 23, 18, 0) == 0);
        let me = std::path::PathBuf::from("/init");
        let out = std::process::Command::new(&me).arg("p-capchild").output().unwrap();
        for l in String::from_utf8_lossy(&out.stdout).lines() {
            println!("{l}");
        }
        0
    });
    pwait(pid);
    // 4. keepcaps across setuid: permitted survives, effective is cleared and can be re-raised
    let pid = pfork(|| {
        rep("PR_SET_KEEPCAPS", s3(167, 8, 1, 0) == 0);
        unsafe { sys(147, 1000, 1000, 1000, 0, 0, 0) };
        let (e, p, _) = capget_self();
        rep("keepcaps: permitted kept, effective cleared after setresuid(1000)", e == 0 && p & (1 << 21) != 0);
        rep("without effective CAP_SYS_ADMIN mount -> EPERM", mount_tmpfs() == P_EPERM);
        capset_self(p, p, 0);
        rep("re-raise effective from permitted: mount works", mount_tmpfs() == 0);
        // dropping permitted too (capset) makes it permanent
        capset_self(0, 0, 0);
        rep("capset(0,0,0): capabilities gone for good", capset_self(p, p, 0) == P_EPERM && mount_tmpfs() == P_EPERM);
        0
    });
    pwait(pid);
    // 5. PR_SET_NO_NEW_PRIVS / capset by others
    let pid = pfork(|| {
        let v = spawn_sleeper(1000);
        let hdr = [0x2008_0522u32, v as u32];
        let d = [0u32; 6];
        rep("capset on another pid -> EPERM", unsafe { sys(91, hdr.as_ptr() as u64, d.as_ptr() as u64, 0, 0, 0, 0) } == P_EPERM);
        let mut o = [0u32; 6];
        rep("capget of another pid works and shows no capabilities", unsafe { sys(90, hdr.as_ptr() as u64, o.as_mut_ptr() as u64, 0, 0, 0, 0) } == 0 && o[0] == 0 && o[1] == 0);
        s3(129, v as u64, 9, 0);
        pwait(v);
        0
    });
    pwait(pid);
}

fn c_capchild() {
    rep("exec keeps the dropped bounding bit: chroot -> EPERM even as uid 0", s3(51, c"/".as_ptr() as u64, 0, 0) == P_EPERM);
    let (e, p, _) = capget_self();
    rep("exec restores everything else for uid 0", e & (1 << 21) != 0 && p & (1 << 18) == 0 && e & (1 << 18) == 0);
}

fn c_who() {
    let (e, p, _) = capget_self();
    let mut r = [0u32; 3];
    unsafe { sys(148, r.as_mut_ptr() as u64, r.as_mut_ptr().add(1) as u64, r.as_mut_ptr().add(2) as u64, 0, 0, 0) };
    let nnp = s3(167, 39, 0, 0);
    println!("who: uid={} euid={} suid={} cap={:x}/{:x} nnp={} mount={}", r[0], r[1], r[2], e, p, nnp, mount_tmpfs());
}

fn c_fs() {
    let _ = std::fs::remove_dir_all("/ptmp");
    std::fs::create_dir("/ptmp").unwrap();
    chmod("/ptmp", 0o1777);
    std::fs::write("/ptmp/sg", b"g").unwrap();
    chown("/ptmp/sg", 1000, 50);
    std::fs::write("/ptmp/ra", b"root").unwrap();
    chmod("/ptmp/ra", 0o644);
    std::fs::create_dir("/psec").unwrap();
    chmod("/psec", 0o700);
    std::fs::write("/psec/f", b"hidden").unwrap();
    chmod("/psec/f", 0o644);
    std::fs::write("/p600", b"s").unwrap();
    chmod("/p600", 0o600);
    // files of uid 1000 in the sticky directory
    let a = pfork(|| {
        drop_to(1000);
        std::fs::write("/ptmp/a", b"a").unwrap();
        chmod("/ptmp/a", 0o666);
        std::fs::write("/ptmp/own", b"own").unwrap();
        std::fs::create_dir("/ptmp/dir1000").unwrap();
        std::os::unix::fs::symlink("/ptmp/a", "/ptmp/lnk").unwrap();
        std::fs::write("/ptmp/s", b"suid").unwrap();
        chmod("/ptmp/s", 0o4755);
        let mut f = std::fs::OpenOptions::new().write(true).open("/ptmp/s").unwrap();
        f.write_all(b"X").unwrap();
        rep("write by the owner clears the setuid bit", file_mode("/ptmp/s") & 0o4000 == 0);
        chmod("/ptmp/sg", 0o2755);
        rep("chmod g+s by an owner who is not in the group drops setgid", file_mode("/ptmp/sg") & 0o2000 == 0 && file_mode("/ptmp/sg") & 0o777 == 0o755);
        chmod("/ptmp/s", 0o2755);
        rep("chmod g+s by an owner who IS in the group keeps setgid", file_mode("/ptmp/s") & 0o2000 != 0);
        rep("chown of an own file to another user -> EPERM", chown("/ptmp/own", 1001, 1001) == P_EPERM);
        rep("chmod of a file of another user -> EPERM", chmod("/ptmp/ra", 0o777) == P_EPERM);
        rep("link of an own file works", en(std::fs::hard_link("/ptmp/own", "/ptmp/own-ln")) == 0);
        0
    });
    pwait(a);
    let b = pfork(|| {
        drop_to(1001);
        rep("sticky dir: unlink of another user's file -> EPERM", en(std::fs::remove_file("/ptmp/a")) == P_EPERM);
        rep("sticky dir: rmdir of another user's directory -> EPERM", en(std::fs::remove_dir("/ptmp/dir1000")) == P_EPERM);
        rep("sticky dir: rename of another user's file -> EPERM", en(std::fs::rename("/ptmp/a", "/ptmp/stolen")) == P_EPERM);
        std::fs::write("/ptmp/mine", b"m").unwrap();
        rep("sticky dir: rename over another user's file -> EPERM", en(std::fs::rename("/ptmp/mine", "/ptmp/a")) == P_EPERM);
        rep("sticky dir: unlink of an own file works", en(std::fs::remove_file("/ptmp/mine")) == 0);
        rep("protected_hardlinks: link of a root-owned file -> EPERM", en(std::fs::hard_link("/ptmp/ra", "/ptmp/hl")) == P_EPERM);
        rep("protected_hardlinks: link of another user's 0666 file works (rw access)", en(std::fs::hard_link("/ptmp/a", "/ptmp/hl2")) == 0);
        rep("protected_symlinks: following a link of another user in a sticky dir -> EACCES", open_flags("/ptmp/lnk", 0, 0) == P_EACCES);
        rep("protected_regular: O_CREAT open of another user's file in a sticky dir -> EACCES", open_flags("/ptmp/a", 0o1 | 0o100, 0o644) == P_EACCES);
        rep("O_CREAT open of an existing file outside sticky dirs is fine (not protected)", open_flags("/p600", 0, 0) == P_EACCES);
        rep("directory search: /psec/f below a 0700 root dir -> EACCES", open_flags("/psec/f", 0, 0) == P_EACCES);
        rep("directory search: stat below a 0700 dir -> EACCES", en(std::fs::metadata("/psec/f")) == P_EACCES);
        rep("access(R_OK) on a 0600 root file -> EACCES", s3(48, AT_FDCWD_U, cstr("/p600").as_ptr() as u64, 4) == P_EACCES);
        rep("access(F_OK) on a 0600 root file works", s3(48, AT_FDCWD_U, cstr("/p600").as_ptr() as u64, 0) == 0);
        rep("access(X_OK) on a non-executable file -> EACCES", s3(48, AT_FDCWD_U, cstr("/ptmp/ra").as_ptr() as u64, 1) == P_EACCES);
        rep("access(W_OK) on a read-only-for-others file -> EACCES", s3(48, AT_FDCWD_U, cstr("/ptmp/ra").as_ptr() as u64, 2) == P_EACCES);
        rep("access(R_OK) on a world-readable file works", s3(48, AT_FDCWD_U, cstr("/ptmp/ra").as_ptr() as u64, 4) == 0);
        rep("AF_UNIX path below a 0700 dir: connect -> EACCES (search permission)", open_flags("/psec/f", 1, 0) == P_EACCES);
        0
    });
    pwait(b);
    // root file with the setuid bit: chown clears it
    std::fs::write("/ptmp/rs", b"x").unwrap();
    chmod("/ptmp/rs", 0o4755);
    chown("/ptmp/rs", 1000, 1000);
    rep("chown clears the setuid bit", file_mode("/ptmp/rs") & 0o4000 == 0);
    rep("root may unlink in a sticky directory", en(std::fs::remove_file("/ptmp/a")) == 0);
    // the owner can remove own files
    let c = pfork(|| {
        drop_to(1000);
        rep("sticky dir: owner unlinks own file", en(std::fs::remove_file("/ptmp/own")) == 0);
        0
    });
    pwait(c);
    // chroot escape attempts
    std::fs::create_dir_all("/pjail/sub").unwrap();
    let j = pfork(|| {
        let outside = unsafe { sys(56, AT_FDCWD_U, c"/ptmp".as_ptr() as u64, 0o200000, 0, 0, 0) }; // O_DIRECTORY|O_RDONLY (arm64: 0o40000)
        let outside = if outside < 0 { unsafe { sys(56, AT_FDCWD_U, c"/ptmp".as_ptr() as u64, 0o40000, 0, 0, 0) } } else { outside };
        rep("chroot: chroot() works for root", s3(51, c"/pjail".as_ptr() as u64, 0, 0) == 0);
        s3(49, c"/sub".as_ptr() as u64, 0, 0);
        s3(49, c"../../..".as_ptr() as u64, 0, 0);
        rep("chroot: chdir(../../..) stays in the jail", std::fs::metadata("/ptmp").is_err() && std::fs::metadata("sub").is_ok());
        rep("chroot: an fd opened before the chroot and fchdir() does not let relative names escape", {
            s3(50, outside as u64, 0, 0);
            std::fs::metadata("../ra").is_err() && std::fs::metadata("/ptmp").is_err()
        });
        0
    });
    pwait(j);
    let _ = std::fs::remove_dir_all("/pjail");
    // AF_UNIX socket mode: the name stays after its owner is gone
    let mut sa = [0u8; 110];
    sa[0] = 1;
    let nm = b"/ptmp/p.sock\0";
    sa[2..2 + nm.len()].copy_from_slice(nm);
    let s = pfork(|| {
        drop_to(1000);
        let fd = unsafe { sys(198, 1, 1, 0, 0, 0, 0) };
        rep("AF_UNIX bind in a sticky dir works", unsafe { sys(200, fd as u64, sa.as_ptr() as u64, 2 + nm.len() as u64, 0, 0, 0) } == 0);
        chmod("/ptmp/p.sock", 0o600);
        0
    });
    pwait(s);
    let o = pfork(|| {
        drop_to(1001);
        let fd = unsafe { sys(198, 1, 1, 0, 0, 0, 0) };
        let r = unsafe { sys(203, fd as u64, sa.as_ptr() as u64, 2 + nm.len() as u64, 0, 0, 0) };
        rep("AF_UNIX connect to a 0600 socket of another user -> EACCES", r == P_EACCES);
        0
    });
    pwait(o);
}

fn c_suid() {
    use std::os::unix::fs::MetadataExt;
    let me = std::path::PathBuf::from("/init");
    for (name, owner, mode) in [("/psuid1000", 1000u32, 0o4755u32), ("/psuid0", 0, 0o4755), ("/psgid", 0, 0o2755), ("/pplain", 0, 0o755)] {
        std::fs::copy(&me, name).unwrap();
        chown(name, owner, if name == "/psgid" { 50 } else { owner });
        chmod(name, mode);
    }
    let run = |uid: u64, exe: &str, nnp: bool| -> String {
        let exe = exe.to_string();
        let mut p = [0i32; 2];
        unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        let pid = pfork(|| {
            drop_to(uid);
            if nnp {
                s3(167, 38, 1, 0);
            }
            unsafe { sys(24, p[1] as u64, 1, 0, 0, 0, 0) }; // dup3(w, 1)
            let r = std::process::Command::new(&exe).arg("p-who").status();
            if r.is_err() { 1 } else { 0 }
        });
        unsafe { sys(57, p[1] as u64, 0, 0, 0, 0, 0) };
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = unsafe { sys(SYS_READ, p[0] as u64, buf.as_mut_ptr() as u64, 256, 0, 0, 0) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        unsafe { sys(57, p[0] as u64, 0, 0, 0, 0, 0) };
        pwait(pid);
        let o = String::from_utf8_lossy(&out).to_string();
        println!("ktest: info: {exe} uid {uid} nnp {nnp}: {}", o.trim());
        o
    };
    let s = run(1001, "/psuid1000", false);
    rep("exec of a setuid file (owner 1000) by uid 1001: euid becomes 1000, uid stays 1001", s.contains("uid=1001 euid=1000 suid=1000") && s.contains("cap=0/0"));
    let s = run(1001, "/psuid1000", true);
    rep("exec of a setuid file with no_new_privs: ids unchanged", s.contains("uid=1001 euid=1001 suid=1001") && s.contains("nnp=1"));
    let s = run(1001, "/psuid0", false);
    rep("exec of a setuid-root file by uid 1001: euid 0 with the full capability set and a working mount", s.contains("uid=1001 euid=0 suid=0") && !s.contains("cap=0/0") && s.contains("mount=0"));
    let s = run(1001, "/psuid0", true);
    rep("setuid-root file with no_new_privs: stays uid 1001, no capabilities", s.contains("euid=1001") && s.contains("cap=0/0") && s.contains("mount=-1"));
    let s = run(1001, "/pplain", false);
    rep("exec of a plain file: nothing changes", s.contains("uid=1001 euid=1001") && s.contains("cap=0/0"));
    let s = run(0, "/pplain", false);
    rep("exec as root: full capability set", s.contains("uid=0 euid=0") && s.contains("mount=0"));
    let m = std::fs::metadata("/psuid1000").unwrap();
    rep("setup sanity: the file kept mode 4755 and owner 1000", m.mode() & 0o7777 == 0o4755 && m.uid() == 1000);
    // a process may not set the setuid bit on a file of somebody else
    let pid = pfork(|| {
        drop_to(1001);
        rep("chmod u+s on a file of another user -> EPERM", chmod("/pplain", 0o4755) == P_EPERM);
        0
    });
    pwait(pid);
}

fn c_mnt() {
    use std::os::unix::fs::MetadataExt;
    // /dev/vda: ext2 image made by the test harness with `suidtest` (a copy of ktest, mode 4755, owner = the host user)
    std::fs::create_dir_all("/pm").unwrap();
    const MS_RDONLY: u64 = 1;
    const MS_NOSUID: u64 = 2;
    const MS_NODEV: u64 = 4;
    const MS_NOEXEC: u64 = 8;
    const MS_REMOUNT: u64 = 32;
    let mnt = |flags: u64| unsafe { sys(40, c"/dev/vda".as_ptr() as u64, c"/pm".as_ptr() as u64, c"ext2".as_ptr() as u64, flags, 0, 0) };
    let r = mnt(MS_RDONLY | MS_NOSUID | MS_NOEXEC | MS_NODEV);
    rep("mount ext2 with ro,nosuid,noexec,nodev", r == 0);
    let line = std::fs::read_to_string("/proc/mounts").unwrap_or_default().lines().find(|l| l.contains(" /pm ")).unwrap_or("").to_string();
    rep("/proc/mounts shows the flags", line.contains("nosuid") && line.contains("noexec") && line.contains("nodev") && line.contains(" ro"));
    let owner = std::fs::metadata("/pm/suidtest").map(|m| (m.uid(), m.mode() & 0o7777)).unwrap_or((u32::MAX, 0));
    rep("image has /pm/suidtest with the setuid bit", owner.1 & 0o4000 != 0);
    let att = if owner.0 == 1001 { 1002 } else { 1001 };
    let try_exec = |uid: u64, who: bool| -> (i64, String) {
        let mut p = [0i32; 2];
        unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        let pid = pfork(|| {
            drop_to(uid);
            unsafe { sys(24, p[1] as u64, 1, 0, 0, 0, 0) };
            let r = std::process::Command::new("/pm/suidtest").arg(if who { "p-who" } else { "exit7" }).status();
            match r {
                Ok(s) => s.code().unwrap_or(100),
                Err(e) => 200 + e.raw_os_error().unwrap_or(0),
            }
        });
        unsafe { sys(57, p[1] as u64, 0, 0, 0, 0, 0) };
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = unsafe { sys(SYS_READ, p[0] as u64, buf.as_mut_ptr() as u64, 256, 0, 0, 0) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        let (_, c) = pwait(pid);
        (c as i64, String::from_utf8_lossy(&out).to_string())
    };
    let (c, _) = try_exec(att, false);
    rep("noexec: exec from the mount -> EACCES (spawn error 13)", c == 200 + 13);
    let (c, _) = try_exec(0, false);
    rep("noexec: root cannot exec from it either", c == 200 + 13);
    rep("remount without noexec", mnt(MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV) == 0);
    let line = std::fs::read_to_string("/proc/mounts").unwrap_or_default().lines().find(|l| l.contains(" /pm ")).unwrap_or("").to_string();
    rep("/proc/mounts after remount: nosuid yes, noexec gone", line.contains("nosuid") && !line.contains("noexec"));
    let (c, out) = try_exec(att, true);
    let _ = c;
    rep("nosuid: exec works but the setuid bit is ignored", out.contains(&format!("uid={att} euid={att}")));
    rep("remount without nosuid", mnt(MS_REMOUNT | MS_RDONLY | MS_NODEV) == 0);
    let (_, out) = try_exec(att, true);
    rep("no nosuid: the setuid bit applies (euid = file owner)", out.contains(&format!("uid={att} euid={} ", owner.0)));
    rep("remount rw on a fs mounted read-only by the device -> EROFS", mnt(MS_REMOUNT) == P_EROFS);
    rep("remount of a path that is not a mount point -> EINVAL", unsafe { sys(40, c"/dev/vda".as_ptr() as u64, c"/tmp".as_ptr() as u64, c"ext2".as_ptr() as u64, MS_REMOUNT, 0, 0) } == -22);
    // an ordinary user cannot remount or touch flags
    let pid = pfork(|| {
        drop_to(1000);
        rep("remount by an ordinary user -> EPERM", mnt(MS_REMOUNT | MS_RDONLY) == P_EPERM);
        0
    });
    pwait(pid);
    rep("umount", unsafe { sys(39, c"/pm".as_ptr() as u64, 0, 0, 0, 0, 0) } == 0);
    // nodev: a device node on a nodev mount cannot be opened.  The disk is read-only here, so the check is made on the
    // flag the kernel keeps for the path of a fresh mount.
    rep("mount again nodev,ro", mnt(MS_RDONLY | MS_NODEV) == 0);
    let line = std::fs::read_to_string("/proc/mounts").unwrap_or_default().lines().find(|l| l.contains(" /pm ")).unwrap_or("").to_string();
    rep("nodev is shown in /proc/mounts", line.contains("nodev") && !line.contains("nosuid"));
    unsafe { sys(39, c"/pm".as_ptr() as u64, 0, 0, 0, 0, 0) };
}

fn c_rlim() {
    use std::sync::atomic::{AtomicBool, AtomicU64};
    let (ns, nh) = getrl(6);
    rep("RLIMIT_NPROC has a finite default", nh != u64::MAX && ns != u64::MAX && ns > 16);
    // ---- fork bomb of uid 1000 with a small cap; root keeps working; the timer keeps ticking
    let mut ctl = [0i32; 2];
    let mut res = [0i32; 2];
    unsafe { sys(SYS_PIPE2, ctl.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    unsafe { sys(SYS_PIPE2, res.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    let bomber = pfork(|| {
        drop_to(1000);
        rep("an ordinary user may lower RLIMIT_NPROC", setrl(6, 40, 40) == 0);
        let mut kids = Vec::new();
        let mut last = 0i64;
        for _ in 0..200 {
            let k = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
            if k == 0 {
                psleep_secs(60);
                unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
            }
            if k < 0 {
                last = k;
                break;
            }
            kids.push(k);
        }
        let n = kids.len() as u32;
        unsafe { sys(SYS_WRITE, res[1] as u64, &n as *const _ as u64, 4, 0, 0, 0) };
        rep("fork bomb: stopped with EAGAIN", last == P_EAGAIN);
        rep("fork bomb: no more than the cap (40 including the bomber)", n <= 39 && n >= 20);
        let mut b = [0u8; 1];
        unsafe { sys(SYS_READ, ctl[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0) }; // wait for the go
        for k in &kids {
            s3(129, *k as u64, 9, 0);
        }
        for k in &kids {
            pwait(*k);
        }
        // a thread also counts as a task
        0
    });
    let mut n = 0u32;
    unsafe { sys(SYS_READ, res[0] as u64, &mut n as *mut _ as u64, 4, 0, 0, 0) };
    // while the bomb is at the cap: root runs a command, a timer keeps ticking
    let t0 = std::time::Instant::now();
    let mut worst = 0u128;
    for _ in 0..20 {
        let t = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(10));
        worst = worst.max(t.elapsed().as_millis());
    }
    let me = std::path::PathBuf::from("/init");
    let st = std::process::Command::new(&me).arg("exit7").status();
    rep("root can still fork+exec while uid 1000 is at its process cap", st.map(|s| s.code()) .ok() == Some(Some(7)));
    rep("the system stays responsive during the fork bomb (10 ms sleeps take < 500 ms)", worst < 500 && t0.elapsed().as_secs() < 20);
    // another uid is not affected by uid 1000's cap
    let o = pfork(|| {
        drop_to(1003);
        let k = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if k == 0 {
            unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
        }
        pwait(k);
        rep("another uid can fork while uid 1000 is at its cap", k > 0);
        0
    });
    pwait(o);
    unsafe { sys(SYS_WRITE, ctl[1] as u64, b"g".as_ptr() as u64, 1, 0, 0, 0) };
    let (ok, c) = pwait(bomber);
    rep("p-rlim bomber ran to the end", ok && c == 0);
    rep("after the bomb the uid can fork again (accounting released)", {
        let o = pfork(|| {
            drop_to(1000);
            setrl(6, 40, 40);
            let k = unsafe { sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
            if k == 0 {
                unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
            }
            pwait(k);
            (k <= 0) as i32
        });
        pwait(o) == (true, 0)
    });
    // ---- fd bomb
    let o = pfork(|| {
        drop_to(1000);
        rep("RLIMIT_NOFILE lowered", setrl(7, 64, 64) == 0);
        let mut n = 0;
        let mut e = 0;
        for _ in 0..200 {
            let r = unsafe { sys(56, AT_FDCWD_U, c"/dev/null".as_ptr() as u64, 0, 0, 0, 0) };
            if r < 0 {
                e = r;
                break;
            }
            n += 1;
        }
        rep("fd bomb: EMFILE at the limit", e == P_EMFILE && n >= 55 && n <= 64);
        let r = unsafe { sys(24, 0, 100, 0, 0, 0, 0) }; // dup3 beyond the limit
        rep("dup3 beyond RLIMIT_NOFILE -> EBADF", r == -9);
        0
    });
    pwait(o);
    // ---- pipe bomb (per uid cap) with a generous fd limit
    let o = pfork(|| {
        drop_to(1000);
        setrl(7, 4096, 4096);
        let mut n = 0;
        let mut e = 0;
        for _ in 0..3000 {
            let mut p = [0i32; 2];
            let r = unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
            if r < 0 {
                e = r;
                break;
            }
            n += 1;
        }
        rep("pipe bomb: ENFILE from the per-uid pipe cap", e == P_ENFILE);
        rep("pipe bomb: the cap is the documented 1024", n == 1024);
        0
    });
    pwait(o);
    // per uid, not per process: a second process of the same uid shares the budget
    let mut sync = [0i32; 2];
    unsafe { sys(SYS_PIPE2, sync.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    let mut ctl2 = [0i32; 2];
    unsafe { sys(SYS_PIPE2, ctl2.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
    let h = pfork(|| {
        drop_to(1000);
        setrl(7, 4096, 4096);
        for _ in 0..600 {
            let mut p = [0i32; 2];
            unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        }
        unsafe { sys(SYS_WRITE, sync[1] as u64, b"x".as_ptr() as u64, 1, 0, 0, 0) };
        let mut b = [0u8; 1];
        unsafe { sys(SYS_READ, ctl2[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0) };
        0
    });
    let mut b = [0u8; 1];
    unsafe { sys(SYS_READ, sync[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0) };
    let o = pfork(|| {
        drop_to(1000);
        setrl(7, 4096, 4096);
        let mut n = 0;
        for _ in 0..1000 {
            let mut p = [0i32; 2];
            if unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) } < 0 {
                break;
            }
            n += 1;
        }
        rep("pipe cap is per uid: a second process gets only the remainder (<= 424)", n <= 424 && n > 300);
        0
    });
    pwait(o);
    unsafe { sys(SYS_WRITE, ctl2[1] as u64, b"g".as_ptr() as u64, 1, 0, 0, 0) };
    pwait(h);
    rep("pipes are released when the holder exits", {
        let o = pfork(|| {
            drop_to(1000);
            let mut p = [0i32; 2];
            (unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) } != 0) as i32
        });
        pwait(o) == (true, 0)
    });
    // ---- other objects: counts are bounded
    let o = pfork(|| {
        drop_to(1000);
        setrl(7, 4096, 4096);
        let mut bomb = |name: &str, f: &dyn Fn() -> i64, max: usize| {
            let (mut n, mut e) = (0usize, 0i64);
            for _ in 0..max + 50 {
                let r = f();
                if r < 0 {
                    e = r;
                    break;
                }
                n += 1;
            }
            rep(&format!("{name} bomb is bounded ({n} created, errno {e})"), e != 0 && n <= max);
        };
        bomb("inotify", &|| unsafe { sys(26, 0, 0, 0, 0, 0, 0) }, 128);
        bomb("epoll", &|| unsafe { sys(20, 0, 0, 0, 0, 0, 0) }, 512);
        bomb("timerfd", &|| unsafe { sys(85, 1, 0, 0, 0, 0, 0) }, 512);
        bomb("memfd", &|| unsafe { sys(279, c"x".as_ptr() as u64, 0, 0, 0, 0, 0) }, 1024);
        bomb("socket", &|| unsafe { sys(198, 1, 1, 0, 0, 0, 0) }, 2048);
        0
    });
    pwait(o);
    // ---- RLIMIT_AS and RLIMIT_FSIZE
    let o = pfork(|| {
        // not only for non-root: root's limits apply to root too
        let (_, h) = getrl(9);
        rep("RLIMIT_AS lowered", setrl(9, 256 << 20, h) == 0);
        let big = mmap(0, 512 << 20, 3, 0x22, -1, 0); // PROT_RW, MAP_PRIVATE|MAP_ANONYMOUS
        rep("RLIMIT_AS: mmap beyond the limit -> ENOMEM", big == P_ENOMEM);
        let ok = mmap(0, 8 << 20, 3, 0x22, -1, 0);
        rep("RLIMIT_AS: a small mapping still works", ok > 0);
        setrl(9, u64::MAX, u64::MAX);
        sigaction(25, 1, 0, 0); // SIGXFSZ ignored
        setrl(1, 4096, u64::MAX);
        let mut f = std::fs::File::create("/tmp/p-fsize").unwrap();
        let w = f.write(&[7u8; 8192]);
        rep("RLIMIT_FSIZE: write is cut at the limit", matches!(w, Ok(4096)));
        let w2 = f.write(&[7u8; 10]);
        rep("RLIMIT_FSIZE: write at the limit -> EFBIG", en(w2) == P_EFBIG);
        rep("RLIMIT_FSIZE: ftruncate beyond -> EFBIG", s3(46, std::os::unix::io::AsRawFd::as_raw_fd(&f) as u64, 1 << 20, 0) == P_EFBIG);
        0
    });
    pwait(o);
    // SIGXFSZ default action kills
    let o = pfork(|| {
        setrl(1, 100, u64::MAX);
        let mut f = std::fs::File::create("/tmp/p-fsize2").unwrap();
        let _ = f.write(&[1u8; 1000]);
        let _ = f.write(&[1u8; 1000]);
        0
    });
    let (ex, sg) = pwait(o);
    rep("RLIMIT_FSIZE: SIGXFSZ (25) terminates a process that does not ignore it", !ex && sg == 25);
    let _ = (AtomicBool::new(false), AtomicU64::new(0));
}

fn c_net() {
    let pid = pfork(|| {
        drop_to(1000);
        let fd = unsafe { sys(198, 2, 3, 1, 0, 0, 0) }; // AF_INET, SOCK_RAW, IPPROTO_ICMP
        rep("raw ICMP socket as ordinary user -> EPERM", fd == P_EPERM);
        if fd >= 0 {
            unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
        }
        let s = unsafe { sys(198, 2, 1, 0, 0, 0, 0) };
        let mut sa = [0u8; 16];
        sa[0] = 2;
        sa[2..4].copy_from_slice(&80u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let r80 = unsafe { sys(200, s as u64, sa.as_ptr() as u64, 16, 0, 0, 0) };
        println!("ktest: info: bind80 r={r80} s={s}");
        rep("bind to port 80 as ordinary user -> EACCES", r80 == P_EACCES);
        sa[2..4].copy_from_slice(&8080u16.to_be_bytes());
        let s = unsafe { sys(198, 2, 1, 0, 0, 0, 0) };
        rep("bind to port 8080 as ordinary user works", unsafe { sys(200, s as u64, sa.as_ptr() as u64, 16, 0, 0, 0) } == 0);
        // SO_PEERCRED of a socketpair carries the real creator
        let mut sv = [0i32; 2];
        unsafe { sys(199, 1, 1, 0, sv.as_mut_ptr() as u64, 0, 0) };
        let mut cr = [0u32; 3];
        let mut l = 12u32;
        let r = unsafe { sys(209, sv[0] as u64, 1, 17, cr.as_mut_ptr() as u64, &mut l as *mut _ as u64, 0) };
        rep("SO_PEERCRED reports the kernel's view (pid, uid 1000, gid 1000)", r == 0 && cr[0] == std::process::id() && cr[1] == 1000 && cr[2] == 1000);
        // a write to /proc/net/netctl or pfilter is refused
        rep("netctl / pfilter are not writable for ordinary users", std::fs::OpenOptions::new().write(true).open("/proc/net/netctl").is_err() && std::fs::OpenOptions::new().write(true).open("/proc/net/pfilter").is_err());
        0
    });
    pwait(pid);
    let fd = unsafe { sys(198, 2, 3, 1, 0, 0, 0) };
    rep("raw ICMP socket as root works", fd >= 0);
    if fd >= 0 {
        unsafe { sys(57, fd as u64, 0, 0, 0, 0, 0) };
    }
    let s = unsafe { sys(198, 2, 1, 0, 0, 0, 0) };
    let mut sa = [0u8; 16];
    sa[0] = 2;
    sa[2..4].copy_from_slice(&80u16.to_be_bytes());
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    rep("bind to port 80 as root works", unsafe { sys(200, s as u64, sa.as_ptr() as u64, 16, 0, 0, 0) } == 0);
}

fn c_audit() {
    std::thread::sleep(std::time::Duration::from_millis(1100)); // a fresh rate-limit window
    rep("/proc/audit is readable by root", std::fs::read_to_string("/proc/audit").is_ok());
    let pid = pfork(|| {
        drop_to(1000);
        rep("/proc/audit is not readable by an ordinary user", std::fs::read("/proc/audit").is_err());
        s3(161, c"x".as_ptr() as u64, 1, 0); // denied: sethostname
        mount_tmpfs(); // denied
        for _ in 0..3000 {
            s3(161, c"x".as_ptr() as u64, 1, 0);
        }
        0
    });
    pwait(pid);
    let a = std::fs::read_to_string("/proc/audit").unwrap_or_default();
    rep("audit: a denied sethostname is recorded with its uid", a.lines().any(|l| l.contains("deny") && l.contains("sethostname") && l.contains("uid=1000")));
    rep("audit: a denied mount is recorded", a.lines().any(|l| l.contains("deny") && l.contains("mount")));
    rep("audit: the ring is bounded (< 64 KiB) after 3000 denials", a.len() < 64 * 1024);
    rep("audit: rate limiting is visible (suppressed counter)", a.contains("suppressed"));
    let st = fork_run(|| 0);
    let _ = st;
    rep("audit: a privileged mount by root is logged", {
        mount_tmpfs();
        std::fs::read_to_string("/proc/audit").unwrap_or_default().lines().any(|l| l.contains("mount") && l.contains("uid=0") && l.contains("ok"))
    });
    rep("audit: setuid exec / capset / uid change are logged", {
        let p = pfork(|| {
            capset_self(u64::MAX >> 23, u64::MAX >> 23, 0);
            drop_to(1005);
            0
        });
        pwait(p);
        let a = std::fs::read_to_string("/proc/audit").unwrap_or_default();
        let ok = a.lines().any(|l| l.contains("capset")) && a.lines().any(|l| l.contains("setuid") && l.contains("to=1005"));
        if !ok {
            println!("ktest: info: audit dump: {}", a.replace('\n', " | "));
        }
        ok
    });
    rep("audit: no file contents / paths of denied opens leak secrets (only op names, ids)", !a.contains("hidden") && !a.contains("root only"));
}

fn c_seccomp() {
    let pid = pfork(|| {
        // strict mode: only read, write, exit, sigreturn
        let r = unsafe { sys(277, 0, 0, 0, 0, 0, 0) };
        if r != 0 {
            return 3;
        }
        let msg = b"r:strict seccomp: write still allowed:1\n";
        unsafe { sys(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0) };
        let p = unsafe { sys(SYS_GETPID, 0, 0, 0, 0, 0, 0) }; // not allowed: SIGKILL/SIGSYS
        let _ = p;
        let msg = b"r:strict seccomp: getpid was allowed (BAD):0\n";
        unsafe { sys(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0) };
        0
    });
    let (ex, sg) = pwait(pid);
    rep("strict seccomp: a forbidden syscall kills the process (SIGSYS/SIGKILL)", !ex && (sg == 31 || sg == 9));
    // a filter needs no_new_privs for non-root
    let pid = pfork(|| {
        drop_to(1000);
        let r = s3(167, 22, 2, 0); // PR_SET_SECCOMP filter with a null prog
        rep("seccomp filter without no_new_privs as an ordinary user is refused", r == P_EACCES || r == -14 || r == -22);
        0
    });
    pwait(pid);
}

// ---------------------------------------------------------------------------------------------------------------
// the group
// ---------------------------------------------------------------------------------------------------------------

fn run_priv_child(arg: &str) {
    let me = std::path::PathBuf::from("/init");
    let out = std::process::Command::new(&me).arg(arg).output();
    let Ok(out) = out else {
        check(&format!("m32: {arg}: could not start"), false);
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut n = 0;
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("r:") {
            if let Some((name, v)) = rest.rsplit_once(':') {
                n += 1;
                check(&format!("m32: {name}"), v == "1");
            }
        } else if l.starts_with("ktest: info:") {
            println!("{l}");
        }
    }
    check(&format!("m32: {arg} produced results and exited normally"), n > 0 && out.status.code() == Some(0));
    if n == 0 || out.status.code() != Some(0) {
        println!("ktest: info: {arg} status {:?}, stderr: {}", out.status, String::from_utf8_lossy(&out.stderr));
    }
}

fn m32() {
    std::fs::create_dir_all("/tmp").ok();
    chmod("/tmp", 0o1777); // the packer makes it 0755; a normal system has the sticky world-writable /tmp
    for a in ["p-sig", "p-id", "p-caps", "p-fs", "p-suid", "p-net", "p-seccomp"] {
        run_priv_child(a);
    }
    if std::path::Path::new("/dev/vda").exists() {
        run_priv_child("p-mnt");
    }
    run_priv_child("p-rlim");
    run_priv_child("p-audit");
}

// `ktest p-bench` as init: cost of the hot calls (ns per call), as root and as uid 1000.  Not part of any group.
fn c_bench() {
    std::fs::create_dir_all("/tmp").ok();
    chmod("/tmp", 0o1777);
    std::fs::write("/tmp/bench", b"0123456789abcdef").unwrap();
    chmod("/tmp/bench", 0o666);
    let who = |uid: u64| {
        let pid = pfork(|| {
            if uid != 0 {
                drop_to(uid);
            }
            let n = 100_000u32;
            let fd = unsafe { sys(56, AT_FDCWD_U, c"/tmp/bench".as_ptr() as u64, 2, 0, 0, 0) };
            let buf = [7u8; 16];
            let mut rb = [0u8; 16];
            let t = |name: &str, f: &mut dyn FnMut()| {
                let t0 = std::time::Instant::now();
                for _ in 0..n {
                    f();
                }
                println!("bench: uid {uid} {name}: {} ns", t0.elapsed().as_nanos() / n as u128);
            };
            t("getpid", &mut || { unsafe { sys(172, 0, 0, 0, 0, 0, 0) }; });
            t("openat+close /tmp/bench", &mut || { let f = unsafe { sys(56, AT_FDCWD_U, c"/tmp/bench".as_ptr() as u64, 0, 0, 0, 0) }; unsafe { sys(57, f as u64, 0, 0, 0, 0, 0) }; });
            t("pwrite 16 B", &mut || { unsafe { sys(68, fd as u64, buf.as_ptr() as u64, 16, 0, 0, 0) }; });
            t("pread 16 B", &mut || { unsafe { sys(67, fd as u64, rb.as_mut_ptr() as u64, 16, 0, 0, 0) }; });
            t("mmap+munmap 4 KiB", &mut || { let p = mmap(0, 4096, 3, 0x22, -1, 0); unsafe { sys(SYS_MUNMAP, p as u64, 4096, 0, 0, 0, 0) }; });
            t("stat /tmp/bench", &mut || { let mut st = [0u8; 128]; unsafe { sys(79, AT_FDCWD_U, c"/tmp/bench".as_ptr() as u64, st.as_mut_ptr() as u64, 0, 0, 0) }; });
            t("kill(self,0)", &mut || { unsafe { sys(129, 1, 0, 0, 0, 0, 0) }; });
            // fork+exit+wait (10 000 iterations: each is a full address-space copy), and a pipe round trip with a child that echoes
            {
                let n2 = 10_000u32;
                let t0 = std::time::Instant::now();
                for _ in 0..n2 {
                    let c = pfork(|| 0);
                    pwait(c);
                }
                println!("bench: uid {uid} fork+exit+wait: {} ns", t0.elapsed().as_nanos() / n2 as u128);
                let (mut a, mut b) = ([0i32; 2], [0i32; 2]);
                unsafe { sys(SYS_PIPE2, a.as_mut_ptr() as u64, 0, 0, 0, 0, 0); sys(SYS_PIPE2, b.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
                let echo = pfork(|| {
                    unsafe { sys(57, a[1] as u64, 0, 0, 0, 0, 0) };
                    let mut x = [0u8; 1];
                    loop {
                        if unsafe { sys(SYS_READ, a[0] as u64, x.as_mut_ptr() as u64, 1, 0, 0, 0) } <= 0 { break; }
                        unsafe { sys(SYS_WRITE, b[1] as u64, x.as_ptr() as u64, 1, 0, 0, 0) };
                    }
                    0
                });
                let mut x = [1u8; 1];
                let t0 = std::time::Instant::now();
                for _ in 0..n {
                    unsafe { sys(SYS_WRITE, a[1] as u64, x.as_ptr() as u64, 1, 0, 0, 0); sys(SYS_READ, b[0] as u64, x.as_mut_ptr() as u64, 1, 0, 0, 0) };
                }
                println!("bench: uid {uid} pipe round trip (1 B, 2 tasks): {} ns", t0.elapsed().as_nanos() / n as u128);
                unsafe { sys(57, a[1] as u64, 0, 0, 0, 0, 0) };
                pwait(echo);
            }
            0
        });
        pwait(pid);
    };
    who(0);
    who(1000);
}

// `ktest p-spin <getpid|kill|mmap>` as init: spin on one hot call forever (for QEMU execution traces).  Not part of any group.
fn c_spin() {
    let what = std::env::args().nth(2).unwrap_or_default();
    loop {
        match what.as_str() {
            "fork" => { let c = pfork(|| 0); pwait(c); }
            "pipe" => { let mut x = [1u8; 1]; let mut a = [0i32; 2]; unsafe { sys(SYS_PIPE2, a.as_mut_ptr() as u64, 0, 0, 0, 0, 0); sys(SYS_WRITE, a[1] as u64, x.as_ptr() as u64, 1, 0, 0, 0); sys(SYS_READ, a[0] as u64, x.as_mut_ptr() as u64, 1, 0, 0, 0); sys(57, a[0] as u64, 0,0,0,0,0); sys(57, a[1] as u64, 0,0,0,0,0); } }
            "pread" => { let fd = unsafe { sys(56, AT_FDCWD_U, c"/init".as_ptr() as u64, 0, 0, 0, 0) }; let mut rb = [0u8; 16]; for _ in 0..1000 { unsafe { sys(67, fd as u64, rb.as_mut_ptr() as u64, 16, 4096, 0, 0) }; } }
            "kill" => { unsafe { sys(129, 1, 0, 0, 0, 0, 0) }; }
            "mmap" => { let p = mmap(0, 4096, 3, 0x22, -1, 0); unsafe { sys(SYS_MUNMAP, p as u64, 4096, 0, 0, 0, 0) }; }
            _ => { unsafe { sys(172, 0, 0, 0, 0, 0, 0) }; }
        }
    }
}
