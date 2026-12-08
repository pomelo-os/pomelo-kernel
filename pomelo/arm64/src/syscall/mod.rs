// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The Linux aarch64 system call interface: `svc #0`, number in x8, arguments in x0..x5, result in x0
//! (negative errno on failure), the asm-generic numbering (no `open`, `fork`, `stat`, `poll`, ...).
//!
//! Unimplemented numbers return -ENOSYS; with `arm64.log_unimpl` on the kernel command line each distinct
//! number is logged once (like the x86 kernel's LOG_UNIMPLEMENTED).

mod fsops;
mod procops;

use crate::errno::*;
use crate::sched;
use crate::signal::ERESTARTSYS;
use crate::trap::TrapFrame;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub type SysResult = Result<u64, Errno>;

pub static LOG_UNIMPLEMENTED: AtomicBool = AtomicBool::new(false);
static LOGGED: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn log_unimplemented(nr: u64) {
    if !LOG_UNIMPLEMENTED.load(Ordering::Relaxed) || nr >= 511 {
        return;
    }
    let bit = 1u64 << (nr % 64);
    if LOGGED[(nr / 64) as usize].fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        crate::println!("arm64: unimplemented system call {} (pid {})", nr, sched::cur().proc.pid);
    }
}

/// Entry from the SVC exception: the frame is the caller's saved context.
#[inline(always)]
pub fn dispatch(frame: &mut TrapFrame) {
    let me = sched::cur();
    let nr = frame.regs[8];
    // Spectre v1: whatever the bounds checks of the dispatch below speculate, the number that selects the arm is below 512 (anything
    // out of range becomes 511: no such system call, so the `_` arm).
    let nr_spec = crate::spec::index_nospec_or(nr as usize, 511, 511) as u64;
    let a = [frame.regs[0], frame.regs[1], frame.regs[2], frame.regs[3], frame.regs[4], frame.regs[5]];
    { let c = &sched::percpu().syscalls; c.store(c.load(Ordering::Relaxed).wrapping_add(1), Ordering::Relaxed); } // per-CPU statistic: a lost increment (IRQ in between) does not matter
    me.syscall_x0.store(a[0], Ordering::Relaxed);
    me.cur_nr.store(nr, Ordering::Relaxed);
    if me.proc.seccomp_on.load(Ordering::Acquire) {
        let f = me.proc.seccomp.lock().clone();
        match crate::seccomp::check(&f, nr, &a, frame.elr) {
            crate::seccomp::Verdict::Allow => {}
            crate::seccomp::Verdict::Errno(e) => {
                frame.regs[0] = -(e as i64) as u64;
                return;
            }
            crate::seccomp::Verdict::Kill => {
                drop(f); // do_exit never returns: release the filter Arc first
                crate::println!("arm64: seccomp: pid {} killed by SIGSYS on system call {}", me.proc.pid, nr);
                crate::task::do_exit(crate::signal::SIGSYS as i32, true)
            }
        }
    }
    let r = match nr_spec {
        139 => {
            // rt_sigreturn restores the whole frame itself, including x0.
            match crate::signal::sigreturn(frame) {
                Ok(()) => return,
                Err(_) => crate::task::do_exit(crate::signal::SIGSEGV as i32, true),
            }
        }
        220 => procops::sys_clone(frame, &a),
        221 => procops::sys_execve(frame, a[0], a[1], a[2]),
        281 => procops::sys_execveat(frame, &a),
        _ => call(nr_spec, &a),
    };
    frame.regs[0] = match r {
        Ok(v) => v,
        Err(e) if e == ERESTARTSYS => {
            me.in_syscall.store(true, Ordering::Release);
            -(ERESTARTSYS.0 as i64) as u64
        }
        Err(e) => -(e.0 as i64) as u64,
    };
}

#[inline(always)]
fn call(nr: u64, a: &[u64; 6]) -> SysResult {
    match nr {
        // ---- files ------------------------------------------------------------------------------------------
        17 => fsops::getcwd(a[0], a[1]),
        // extended attributes: no file system here has any (PyInstaller programs such as yt-dlp ask before they start)
        5..=7 | 14..=16 => Err(EOPNOTSUPP),
        8..=10 => Err(Errno(61)), // ENODATA
        11..=13 => Ok(0),
        19 => fsops::eventfd2(a[0], a[1]),
        20 => fsops::epoll_create1(a[0]),
        21 => fsops::epoll_ctl(a),
        22 | 441 => fsops::epoll_pwait(a, nr == 441),
        23 => fsops::dup(a[0]),
        24 => fsops::dup3(a[0], a[1], a[2]),
        25 => fsops::fcntl(a[0], a[1], a[2]),
        29 => fsops::ioctl(a[0], a[1], a[2]),
        32 => fsops::flock(a[0]),
        33 => fsops::mknodat(a[0], a[1], a[2], a[3]),
        34 => fsops::mkdirat(a[0], a[1], a[2]),
        35 => fsops::unlinkat(a[0], a[1], a[2]),
        36 => fsops::symlinkat(a[0], a[1], a[2]),
        37 => fsops::linkat(a),
        38 => fsops::renameat(a[0], a[1], a[2], a[3]),
        276 => fsops::renameat(a[0], a[1], a[2], a[3]),
        39 => fsops::umount2(a[0], a[1]),
        40 => fsops::mount(a),
        43 => fsops::statfs(a[0], a[1], false),
        44 => fsops::statfs(a[0], a[1], true),
        45 => fsops::truncate(a[0], a[1]),
        46 => fsops::ftruncate(a[0], a[1]),
        47 => fsops::fallocate(a[0], a[1], a[2], a[3]),
        48 => fsops::faccessat(a[0], a[1], a[2], 0),
        439 => fsops::faccessat(a[0], a[1], a[2], a[3]),
        49 => fsops::chdir(a[0]),
        50 => fsops::fchdir(a[0]),
        51 => fsops::chroot(a[0]),
        52..=55 => fsops::chmod_chown(nr, a),
        88 => fsops::utimensat(a[0], a[1], a[2], a[3]),
        56 => fsops::openat(a[0], a[1], a[2], a[3]),
        57 => fsops::close(a[0]),
        436 => fsops::close_range(a[0], a[1], a[2]),
        59 => fsops::pipe2(a[0], a[1]),
        61 => fsops::getdents64(a[0], a[1], a[2]),
        62 => fsops::lseek(a[0], a[1], a[2]),
        63 => fsops::read(a[0], a[1], a[2]),
        64 => fsops::write(a[0], a[1], a[2]),
        65 => fsops::readv(a[0], a[1], a[2], None),
        66 => fsops::writev(a[0], a[1], a[2], None),
        67 => fsops::pread64(a[0], a[1], a[2], a[3]),
        68 => fsops::pwrite64(a[0], a[1], a[2], a[3]),
        69 | 286 => fsops::readv(a[0], a[1], a[2], Some(a[3])),
        70 | 287 => fsops::writev(a[0], a[1], a[2], Some(a[3])),
        71 => fsops::sendfile(a),
        72 => fsops::pselect6(a),
        73 => fsops::ppoll(a),
        78 => fsops::readlinkat(a[0], a[1], a[2], a[3]),
        79 => fsops::newfstatat(a[0], a[1], a[2], a[3]),
        80 => fsops::fstat(a[0], a[1]),
        291 => fsops::statx(a),
        81 | 267 => {
            crate::fs::ext2::sync_all();
            Ok(0)
        }
        82 | 83 => fsops::fsync(a[0]),
        84 => Ok(0), // sync_file_range
        85 => fsops::timerfd_create(a[0], a[1]),
        86 => fsops::timerfd_settime(a[0], a[1], a[2], a[3]),
        87 => fsops::timerfd_gettime(a[0], a[1]),
        74 => fsops::signalfd4(a[0], a[1], a[2], a[3]),
        26 => fsops::inotify_init1(a[0]),
        27 => fsops::inotify_add_watch(a[0], a[1], a[2]),
        28 => fsops::inotify_rm_watch(a[0], a[1]),
        223 => Ok(0), // fadvise64
        213 => Ok(0), // readahead
        279 => fsops::memfd_create(a[0], a[1]),
        // ---- processes, threads, signals ---------------------------------------------------------------------
        90 => crate::cred::capget(a[0], a[1]),
        91 => crate::cred::capset(a[0], a[1]),
        92 => Ok(0),
        93 => procops::exit(a[0]),
        94 => procops::exit_group(a[0]),
        95 => procops::waitid(a),
        96 => procops::set_tid_address(a[0]),
        97 => Ok(0),
        98 => procops::futex(a),
        99 => procops::set_robust_list(a[0], a[1]),
        100 => procops::get_robust_list(a[0], a[1], a[2]),
        101 => procops::nanosleep(a[0], a[1]),
        113 => procops::clock_gettime(a[0], a[1]),
        114 => procops::clock_getres(a[0], a[1]),
        115 => procops::clock_nanosleep(a),
        112 | 170 => crate::cred::require_for(crate::cred::Cap::SysTime, "settime").map(|_| 0), // clock_settime, settimeofday: privileged, the clock itself is not settable
        102 | 103 => procops::itimer(nr, a),
        116 => sys_syslog(a[0], a[1], a[2]),
        117 => Err(EPERM), // ptrace
        118..=121 | 140 | 141 => crate::cred::sched_perm(nr, a),
        122 => procops::sched_setaffinity(a[0], a[1], a[2]),
        123 => procops::sched_getaffinity(a[0], a[1], a[2]),
        124 => {
            sched::yield_now();
            Ok(0)
        }
        125 => Ok(0),
        126 => Ok(0),
        127 => procops::sched_rr_get_interval(a[1]),
        129 => procops::kill(a[0], a[1]),
        130 => procops::tkill(a[0], a[1]),
        131 => procops::tgkill(a[0], a[1], a[2]),
        132 => procops::sigaltstack(a[0], a[1]),
        133 => procops::rt_sigsuspend(a[0], a[1]),
        134 => procops::rt_sigaction(a[0], a[1], a[2], a[3]),
        135 => procops::rt_sigprocmask(a[0], a[1], a[2], a[3]),
        136 => procops::rt_sigpending(a[0], a[1]),
        137 => procops::rt_sigtimedwait(a),
        138 => procops::rt_sigqueueinfo(a[0], a[1], a[2]),
        142 => procops::reboot(a[2]),
        148 | 150 => procops::getres(nr, a),
        143..=147 | 149 | 151 | 152 => procops::setid(nr, a),
        153 => procops::times(a[0]),
        154 => procops::setpgid(a[0], a[1]),
        155 => procops::getpgid(a[0]),
        156 => procops::getsid(a[0]),
        157 => procops::setsid(),
        158 => procops::getgroups(a[0], a[1]),
        159 => procops::setgroups(a[0], a[1]),
        160 => procops::uname(a[0]),
        161 => procops::sethostname(a[0], a[1]),
        162 => Ok(0),
        163 => procops::getrlimit(a[0], a[1]),
        164 => procops::setrlimit(a[0], a[1]),
        165 => procops::getrusage(a[1]),
        166 => procops::umask(a[0]),
        167 => procops::prctl(a),
        168 => procops::getcpu(a[0], a[1]),
        169 => procops::gettimeofday(a[0]),
        172 => Ok(sched::cur().proc.pid as u64),
        173 => Ok(sched::cur().proc.ppid.load(Ordering::Relaxed) as u64),
        174..=177 => procops::getid(nr),
        178 => Ok(sched::cur().tid as u64),
        179 => procops::sysinfo(a[0]),
        260 => procops::wait4(a[0], a[1], a[2], a[3]),
        261 => procops::prlimit64(a),
        270 | 271 => procops::process_vm(nr == 270, a),
        278 => procops::getrandom(a[0], a[1], a[2]),
        277 => procops::seccomp(a[0], a[1], a[2]),
        283 => Ok(0), // membarrier
        // ---- memory -------------------------------------------------------------------------------------------
        214 => procops::brk(a[0]),
        215 => procops::munmap(a[0], a[1]),
        216 => procops::mremap(a),
        222 => procops::mmap(a),
        226 => procops::mprotect(a[0], a[1], a[2]),
        227 => Ok(0), // msync
        228..=231 | 284 => Ok(0), // mlock family
        232 => procops::mincore(a[0], a[1], a[2]),
        233 => procops::madvise(a[0], a[1], a[2]),
        // ---- sockets: the network stack plugs in through net::NetOps ------------------------------------------
        198..=212 => fsops::socket_call(nr, a),
        242 | 243 | 269 => fsops::socket_call(nr, a), // accept4, recvmmsg, sendmmsg
        // Everything else.
        _ => {
            log_unimplemented(nr);
            Err(ENOSYS)
        }
    }
}

/// syslog(2) / klogctl: read the kernel log ring (what `dmesg` uses; see console::kmsg).  Port of x86 sys_syslog.
fn sys_syslog(kind: u64, buf: u64, len: u64) -> SysResult {
    let root = crate::cred::capable(crate::cred::Cap::Syslog);
    match kind {
        // dmesg_restrict: the kernel log is for root (it carries addresses, device and boot details)
        2 | 3 | 4 | 5 if !root => Err(EPERM),
        2 | 3 | 4 => {
            let data = crate::console::kmsg((len as usize).min(1 << 20));
            crate::uaccess::copy_to_user(buf, &data)?;
            Ok(data.len() as u64)
        }
        9 | 10 => Ok(crate::console::kmsg(usize::MAX).len() as u64),
        0 | 1 | 5 | 6 | 7 | 8 => Ok(0),
        _ => Err(EINVAL),
    }
}
