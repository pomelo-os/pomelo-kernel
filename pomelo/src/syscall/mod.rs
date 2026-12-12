// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Linux x86_64 system call layer.
//!
//! Numbers, argument registers and return conventions are the Linux ABI, so
//! unmodified Linux binaries run.  Rules for every handler:
//!
//! * user pointers are only ever used through `copy_in` / `copy_out`;
//! * lengths and counts coming from user space are bounded before any
//!   allocation or loop;
//! * no lock is held across anything that can block;
//! * anything not implemented returns `-ENOSYS` – there is no "best effort".

mod audio;
mod mempolicy;
mod procvm;
mod sysv;
mod prio;
pub mod fast;
mod devhost;
mod netproxy;
mod compat;
pub fn hostname() -> String {
    compat::hostname()
}
pub fn reset_state() {
    compat::reset();
}
mod drm;
pub mod netlink;
mod packet;
mod event;
mod inet;
mod net;
mod nt;
mod darwin;
pub mod seccomp;
pub mod wow;
/// System V semaphores: apply the SEM_UNDO adjustments of an ended process.
pub fn sysv_process_exit(pid: u32) {
    sysv::process_exit(pid)
}
pub mod wow_exc;

use crate::arch::cpu;
use crate::arch::pic;
use crate::arch::trap::{self, TrapFrame};
use crate::errno::*;
use crate::fs::backend::Attr;
use crate::fs::inotify;
use crate::fs::ramfs::{self, Kind};
use crate::fs::{self, File, O_CLOEXEC, O_NONBLOCK, tty};
use crate::mm::paging::{PAGE_SIZE, page_up};
use crate::mm::phys;
use crate::mm::vm::{Backing, Prot, USER_MAX};
use crate::rng;
use crate::task::signal::{self, SigAction};
use crate::task::{self, CloneArgs, ExitStatus, Process, exec, futex};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

enum Flow {
    Return(u64),
    /// The register frame was replaced wholesale (execve, sigreturn).
    Resume,
    /// Terminate the whole process.
    Exit(ExitStatus),
    /// Terminate only the calling thread.
    ExitThread(ExitStatus),
}

type SysResult = Result<u64, Errno>;

/// Largest transfer served by a single read/write/getrandom call.
const MAX_IO: usize = 1 << 20;
/// Largest total of one write/pwrite/pread call that is completed in 64 KiB steps (Linux: 0x7ffff000).  e2fsprogs zeroes
/// journals with pwrite calls of several MiB and treats a short write as an I/O error.
const MAX_RW: usize = 0x7fff_f000;
/// Kernel bounce-buffer size for file I/O.
const IO_CHUNK: usize = 64 * 1024;

/// /dev/fuse moves one whole message (up to 1 MiB of data plus headers) per read or write.
fn chunk_of(f: &File) -> usize {
    if f.as_object::<fs::fuse::FuseDev>().is_some() { 2 << 20 } else { IO_CHUNK }
}
const PATH_MAX: usize = 4096;
const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;

/// `strace=1` on the kernel command line logs failing system calls, `strace=2` all of them
/// (debugging aid for running unmodified desktop software).
pub static STRACE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Path argument of the system calls that take one (for the trace only).
fn trace_path(p: &Process, tf: &TrapFrame) -> Option<alloc::string::String> {
    let addr = match tf.rax {
        2 | 4 | 6 | 21 | 59 | 89 | 80 | 83 | 84 | 87 | 90 => tf.rdi,
        257 | 262 | 267 | 269 | 332 | 437 | 439 | 258 | 263 => tf.rsi,
        _ => return None,
    };
    uread_cstr(p, addr, 200).ok().map(|b| alloc::string::String::from_utf8_lossy(&b).into_owned())
}

#[unsafe(no_mangle)]
extern "C" fn syscall_handler(tf: &mut TrapFrame) {
    // System calls with a lock-free implementation (fast.rs) never take the big kernel lock.
    if fast::syscall(tf) {
        return;
    }
    let kt0 = if crate::diag::kt_on() { crate::arch::cpu::rdtsc() } else { 0 };
    let d0 = if crate::diag::on() { crate::arch::cpu::rdtsc() } else { 0 };
    #[cfg(feature = "bklprof")]
    crate::bklprof::pend(tf.rax as usize);
    crate::sync::bkl::lock();
    let d1 = if d0 != 0 { crate::arch::cpu::rdtsc() } else { 0 };
    let nr = tf.rax;
    let p = task::current();
    let me = task::current_thread();
    me.note_wake_base();
    me.last_sys.store(nr as u32, core::sync::atomic::Ordering::Relaxed);
    crate::sync::debug::enter(nr, 0, me.tid);
    crate::sync::bkl::note(nr | (me.tid as u64) << 16);
    let ktid = me.tid as u32;
    drop(me);
    let pers = p.personality.load(core::sync::atomic::Ordering::Relaxed);
    let nt = pers == task::PERS_NT;
    // The restart table is Linux numbering; an NT or Darwin process never restarts.
    let restartable = if pers != task::PERS_LINUX { None } else { restartable(nr, tf) };
    let trace = STRACE.load(core::sync::atomic::Ordering::Relaxed);
    let path = if trace != 0 && pers == task::PERS_LINUX { trace_path(&p, tf) } else { None };
    let args = [tf.rdi, tf.rsi, tf.rdx, tf.r10];
    let result = if nt {
        nt::dispatch(&p, tf)
    } else if pers == task::PERS_DARWIN {
        darwin::dispatch(&p, tf)
    } else if p.has_seccomp.load(core::sync::atomic::Ordering::Relaxed) {
        match seccomp::check(&p, tf) {
            Some(r) => r,
            None => dispatch(&p, tf),
        }
    } else {
        dispatch(&p, tf)
    };
    if trace != 0 {
        let failed = result.as_ref().err().map(|e| e.0);
        if trace >= 2 || failed.is_some() {
            println!(
                "strace: [{}] {}({:#x}, {:#x}, {:#x}, {:#x}){} = {}",
                p.pid,
                nr,
                args[0],
                args[1],
                args[2],
                args[3],
                path.map(|s| alloc::format!(" path={:?}", s)).unwrap_or_default(),
                match &result {
                    Ok(Flow::Return(v)) => alloc::format!("{}", *v as i64),
                    Ok(_) => alloc::string::String::from("flow"),
                    Err(e) => alloc::format!("-{}", e.0),
                }
            );
        }
    }
    drop(p);
    if kt0 != 0 {
        let r = match &result { Ok(Flow::Return(v)) => *v, Ok(_) => 0, Err(e) => -(e.0 as i64) as u64 };
        crate::diag::kt(crate::diag::KT_SYS, nr as u32, ktid, kt0, args[1], r);
    }
    if d0 != 0 {
        crate::diag::syscall(nr, crate::arch::cpu::rdtsc().wrapping_sub(d0), d1.wrapping_sub(d0));
    }
    let restart = if result.as_ref().err() == Some(&EINTR) { restartable } else { None };
    match result {
        Ok(Flow::Return(v)) => tf.rax = v,
        Ok(Flow::Resume) => {}
        Err(e) => tf.rax = -(e.0 as i64) as u64,
        // Nothing owned is alive on this stack any more; this does not return.
        Ok(Flow::Exit(status)) => task::exit_current(status),
        Ok(Flow::ExitThread(status)) => task::exit_thread(status),
    }
    trap::return_to_user(tf, restart);
}

/// Whether, and how, this system call may be re-issued after a signal
/// interrupted it (see [`signal::Restart`]).
fn restartable(nr: u64, tf: &TrapFrame) -> Option<signal::Restart> {
    let after_handler = match nr {
        // read, write, readv, writev, open, openat, ioctl, wait4, flock,
        // connect, accept, accept4, sendto, recvfrom, sendmsg, recvmsg
        0 | 1 | 19 | 20 | 2 | 257 | 16 | 61 | 73 | 42 | 43 | 288 | 44 | 45 | 46 | 47 => true,
        // futex wait without a timeout
        202 if tf.r10 == 0 => true,
        // Sleeps, waits with a timeout, and waits for a signal: re-issued only
        // if no handler ran (i.e. after a stop/continue or an ignored signal).
        // nanosleep resumes with the remaining time; the others start their
        // timeout afresh.
        35 | 230 | 7 | 271 | 23 | 270 | 232 | 281 | 34 | 130 | 202 => false,
        _ => return None,
    };
    Some(signal::Restart { nr, after_handler })
}

// ---------------------------------------------------------------------------
// User memory helpers
// ---------------------------------------------------------------------------

pub(crate) fn uread(p: &Process, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
    p.mm.lock().as_mut().ok_or(EFAULT)?.copy_in(addr, buf)
}

pub(crate) fn uwrite(p: &Process, addr: u64, buf: &[u8]) -> Result<(), Errno> {
    p.mm.lock().as_mut().ok_or(EFAULT)?.copy_out(addr, buf)
}

fn uread_u64(p: &Process, addr: u64) -> Result<u64, Errno> {
    let mut b = [0u8; 8];
    uread(p, addr, &mut b)?;
    Ok(u64::from_le_bytes(b))
}

/// Read a NUL-terminated string of at most `max` bytes.
fn uread_cstr(p: &Process, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 128];
    loop {
        let at = addr.checked_add(out.len() as u64).ok_or(EFAULT)?;
        // Never read past the end of the page the string might end in.
        let n = ((PAGE_SIZE - at % PAGE_SIZE) as usize).min(chunk.len());
        uread(p, at, &mut chunk[..n])?;
        if let Some(end) = chunk[..n].iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..end]);
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..n]);
        if out.len() > max {
            return Err(ENAMETOOLONG);
        }
    }
}

fn uread_path(p: &Process, addr: u64) -> Result<String, Errno> {
    String::from_utf8(uread_cstr(p, addr, PATH_MAX)?).map_err(|_| EINVAL)
}

/// Read a NULL-terminated array of string pointers (argv / envp).
fn uread_strings(p: &Process, mut addr: u64, budget: &mut usize) -> Result<Vec<Vec<u8>>, Errno> {
    let mut out = Vec::new();
    if addr == 0 {
        return Ok(out);
    }
    loop {
        let ptr = uread_u64(p, addr)?;
        if ptr == 0 {
            return Ok(out);
        }
        if out.len() >= exec::MAX_ARG_COUNT {
            return Err(E2BIG);
        }
        let s = uread_cstr(p, ptr, *budget).map_err(|e| if e == ENAMETOOLONG { E2BIG } else { e })?;
        *budget = budget.checked_sub(s.len() + 1).ok_or(E2BIG)?;
        out.push(s);
        addr = addr.checked_add(8).ok_or(EFAULT)?;
    }
}

fn kernel_buffer(len: usize) -> Result<Vec<u8>, Errno> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    buf.resize(len, 0);
    Ok(buf)
}

fn file(p: &Process, fd: u64) -> Result<Arc<File>, Errno> {
    p.files.lock().get(fd)
}

/// Directory that a `*at` path is relative to.
fn at_base(p: &Process, dirfd: u64) -> Result<String, Errno> {
    if dirfd as i32 == AT_FDCWD {
        return Ok(p.cwd.lock().clone());
    }
    let f = file(p, dirfd)?;
    if !f.is_dir() {
        return Err(ENOTDIR);
    }
    Ok(f.path.clone())
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// `personality(persona)`: only the default Linux personality exists; `0xffffffff` queries it.
fn sys_personality(persona: u64) -> SysResult {
    match persona as u32 {
        0xffff_ffff | 0 => Ok(0),
        _ => Err(EINVAL),
    }
}

fn dispatch(p: &Arc<Process>, tf: &mut TrapFrame) -> Result<Flow, Errno> {
    let (a0, a1, a2, a3, a4) = (tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8);
    let cwd_fd = AT_FDCWD as u64;
    if matches!(tf.rax, 41 | 44..=49 | 51 | 54 | 55) {
        if let Some(r) = netlink::intercept(p, tf) {
            return r.map(Flow::Return);
        }
    }
    // Page-cache reclaim point (no file lock is held here): files bigger than memory.
    if matches!(tf.rax, 0 | 1 | 17 | 18 | 19 | 20 | 40 | 295 | 296 | 326) {
        ramfs::reclaim_if_low();
    }
    let ret = match tf.rax {
        // --- files -------------------------------------------------------
        0 => sys_read(p, a0, a1, a2),
        1 => sys_write(p, a0, a1, a2),
        17 => sys_pread(p, a0, a1, a2, a3),
        18 => sys_pwrite(p, a0, a1, a2, a3),
        40 => sys_sendfile(p, a0, a1, a2, a3),
        326 => sys_copy_file_range(p, a0, a1, a2, a3, a4, tf.r9),
        19 => sys_iov(p, a0, a1, a2, false),
        20 => sys_iov(p, a0, a1, a2, true),
        2 => sys_openat(p, cwd_fd, a0, a1, a2),
        257 => sys_openat(p, a0, a1, a2, a3),
        85 => sys_openat(p, cwd_fd, a0, (fs::O_CREAT | fs::O_WRONLY | fs::O_TRUNC) as u64, a1),
        3 => p.files.lock().close(a0).map(|_| 0),
        4 => sys_stat(p, cwd_fd, a0, a1, 0),
        6 => sys_stat(p, cwd_fd, a0, a1, AT_SYMLINK_NOFOLLOW),
        262 => sys_stat(p, a0, a1, a2, a3),
        332 => sys_statx(p, a0, a1, a2, a4),
        5 => file(p, a0).and_then(|f| uwrite(p, a1, &f.stat())).map(|_| 0),
        8 => file(p, a0).and_then(|f| f.seek(a1 as i64, a2)),
        16 => sys_ioctl(p, a0, a1, a2),
        7 => event::sys_poll(p, a0, a1, a2 as i32),
        271 => event::sys_ppoll(p, a0, a1, a2, a3),
        23 => {
            let deadline = event::timeval_deadline(p, a4)?;
            event::sys_select(p, a0, [a1, a2, a3], deadline, 0)
        }
        270 => {
            let deadline = event::timespec_deadline(p, a4)?;
            // The sixth argument points at { sigset pointer, size }.
            let sigmask = if tf.r9 != 0 { uread_u64(p, tf.r9)? } else { 0 };
            event::sys_select(p, a0, [a1, a2, a3], deadline, sigmask)
        }
        213 => event::sys_epoll_create(p, 0),
        291 => event::sys_epoll_create(p, a0),
        233 => event::sys_epoll_ctl(p, a0, a1, a2, a3),
        232 => event::sys_epoll_wait(p, a0, a1, a2, a3 as i32, 0),
        281 => event::sys_epoll_wait(p, a0, a1, a2, a3 as i32, a4),
        284 => event::sys_eventfd(p, a0, 0),
        290 => event::sys_eventfd(p, a0, a1),
        283 => event::sys_timerfd_create(p, a0, a1),
        286 => event::sys_timerfd_settime(p, a0, a1, a2, a3),
        287 => event::sys_timerfd_gettime(p, a0, a1),
        282 => event::sys_signalfd(p, a0, a1, a2, 0),
        289 => event::sys_signalfd(p, a0, a1, a2, a3),
        253 => event::sys_inotify_init(p, 0),
        294 => event::sys_inotify_init(p, a0),
        254 => event::sys_inotify_add_watch(p, a0, a1, a2),
        255 => event::sys_inotify_rm_watch(p, a0, a1),

        // --- sockets -----------------------------------------------------
        41 => net::sys_socket(p, a0, a1, a2),
        53 => net::sys_socketpair(p, a0, a1, a2, a3),
        49 => net::sys_bind(p, a0, a1, a2),
        50 => net::sys_listen(p, a0, a1),
        42 => net::sys_connect(p, a0, a1, a2),
        43 => net::sys_accept(p, a0, a1, a2, 0),
        288 => net::sys_accept(p, a0, a1, a2, a3),
        48 => net::sys_shutdown(p, a0, a1),
        51 => net::sys_getsockname(p, a0, a1, a2, false),
        52 => net::sys_getsockname(p, a0, a1, a2, true),
        54 => net::sys_setsockopt(p, a0, a1, a2, a3, a4),
        55 => net::sys_getsockopt(p, a0, a1, a2, a3, a4),
        44 => net::sys_sendto(p, a0, a1, a2, a3, a4, tf.r9),
        45 => net::sys_recvfrom(p, a0, a1, a2, a3, a4, tf.r9),
        46 => net::sys_sendmsg(p, a0, a1, a2),
        47 => net::sys_recvmsg(p, a0, a1, a2),
        299 => net::sys_recvmmsg(p, a0, a1, a2, a3, a4),
        307 => net::sys_sendmmsg(p, a0, a1, a2, a3),

        21 => sys_access(p, cwd_fd, a0, a1, 0),
        269 => sys_access(p, a0, a1, a2, 0),
        439 => sys_access(p, a0, a1, a2, a3),
        22 => sys_pipe(p, a0, 0),
        293 => sys_pipe(p, a0, a1),
        32 => sys_dup(p, a0, None, 0),
        33 => {
            if a0 == a1 {
                file(p, a0).map(|_| a1)
            } else {
                sys_dup(p, a0, Some(a1), 0)
            }
        }
        292 => {
            if a0 == a1 || a2 & !(O_CLOEXEC as u64) != 0 {
                Err(EINVAL)
            } else {
                sys_dup(p, a0, Some(a1), a2)
            }
        }
        72 => sys_fcntl(p, a0, a1, a2),
        74 | 75 => file(p, a0).and_then(|f| f.fsync()).map(|_| 0),
        // sync_file_range: dpkg / apt call it on every unpacked file; an fsync of the file is at least as strong
        277 => file(p, a0).and_then(|f| f.fsync()).map(|_| 0),
        // close_range(first, last, flags): glibc 2.34+ closefrom() and posix_spawn / apt's fork helpers use it (CLOSE_RANGE_UNSHARE is a no-op here)
        436 => {
            if a2 & !(2 | 4) != 0 || a0 > a1 {
                Err(EINVAL)
            } else {
                let closed = p.files.lock().close_range(a0, a1, a2 & 4 != 0);
                drop(closed);
                Ok(0)
            }
        }
        // Pomelo extension (NT-style DuplicateHandle between processes): fd_copy(src_pid, src_fd, dst_pid, flags) puts a copy of
        // `src_fd` of process `src_pid` into the descriptor table of `dst_pid` (0 = the caller) at the lowest free descriptor >= 3 and
        // returns that number.  flags & 1: close-on-exec, flags & 2: close the source descriptor afterwards.  Allowed when the caller is root or owns both processes (like ptrace).
        1101 => sys_fd_copy(p, a0, a1, a2, a3),
        162 => fs::mount::sync_all().map(|_| 0),
        306 => {
            // syncfs: every dirty file of that file system (and its metadata)
            let f = file(p, a0)?;
            match f.dev() {
                Some(dev) if dev != ramfs::ROOT_DEV => ramfs::writeback_all(Some(dev)).and_then(|_| f.fsync()).map(|_| 0),
                _ => Ok(0),
            }
        }
        // getitimer / alarm / setitimer: only ITIMER_REAL (SIGALRM) is implemented.
        36 => sys_getitimer(p, a0, a1),
        37 => {
            let (old, _) = itimer_swap(p, a0 * 1_000_000_000, 0);
            Ok(old.div_ceil(1_000_000_000))
        }
        38 => sys_setitimer(p, a0, a1, a2),
        165 => sys_mount(p, a0, a1, a2, a3, a4),
        166 => sys_umount(p, a0, a1),
        169 => sys_reboot(p, a0, a1, a2),
        // init_module / delete_module / finit_module: there are no loadable modules (drivers are built in), so root
        // gets ENOSYS (what a CONFIG_MODULES=n Linux says) and everybody else EPERM (no CAP_SYS_MODULE).
        175 | 176 | 313 => {
            if p.cred.lock().euid != 0 {
                Err(EPERM)
            } else {
                Err(ENOSYS)
            }
        }
        170 => compat::sys_sethostname(p, a0, a1),
        332 => compat::sys_statx(p, a0, a1, a2, a3, a4),
        188..=199 => compat::sys_xattr(tf.rax),
        155 => {
            let (new, old) = (uread_path(p, a0)?, uread_path(p, a1)?);
            let cwd = p.cwd.lock().clone();
            fs::mount::pivot_root(&new, &old, &cwd).map(|_| 0)
        }
        161 => sys_chroot(p, a0),
        77 => file(p, a0).and_then(|f| f.truncate(a1)).map(|_| 0),
        285 => sys_fallocate(p, a0, a1, a2, a3),
        // truncate(path, length): like open(O_WRONLY) + ftruncate, so write permission is checked.
        76 => {
            let path = uread_path(p, a0)?;
            let base = at_base(p, cwd_fd)?;
            File::open(&base, &path, crate::fs::O_WRONLY, 0).and_then(|f| f.truncate(a1)).map(|_| 0)
        }
        79 => sys_getcwd(p, a0, a1),
        80 => sys_chdir(p, a0),
        81 => sys_fchdir(p, a0),
        82 => sys_rename(p, cwd_fd, a0, cwd_fd, a1),
        264 => sys_rename(p, a0, a1, a2, a3),
        316 => {
            if a4 != 0 {
                Err(EINVAL)
            } else {
                sys_rename(p, a0, a1, a2, a3)
            }
        }
        83 => sys_mkdir(p, cwd_fd, a0, a1),
        258 => sys_mkdir(p, a0, a1, a2),
        84 => sys_unlink(p, cwd_fd, a0, AT_REMOVEDIR),
        87 => sys_unlink(p, cwd_fd, a0, 0),
        263 => sys_unlink(p, a0, a1, a2),
        86 => sys_link(p, cwd_fd, a0, cwd_fd, a1, 0),
        265 => sys_link(p, a0, a1, a2, a3, a4),
        88 => sys_symlink(p, a0, cwd_fd, a1),
        266 => sys_symlink(p, a0, a1, a2),
        303 => Err(EOPNOTSUPP), // name_to_handle_at: callers fall back to /proc/self/fdinfo
        89 => sys_readlink(p, cwd_fd, a0, a1, a2),
        267 => sys_readlink(p, a0, a1, a2, a3),
        90 => sys_chmod(p, cwd_fd, a0, a1),
        268 => sys_chmod(p, a0, a1, a2),
        91 => {
            // fchmod
            let f = file(p, a0)?;
            if let fs::Node::Inode(inode) = &f.node {
                if !ramfs::is_owner(inode) {
                    return Err(EPERM);
                }
                ramfs::set_attr(inode, Attr { perm: Some(chmod_perm(inode, a1 as u32)), ..Attr::default() })?;
                f.inotify(inotify::IN_ATTRIB);
            }
            Ok(0)
        }
        92 => sys_chown(p, cwd_fd, a0, a1, a2, 0),
        94 => sys_chown(p, cwd_fd, a0, a1, a2, AT_SYMLINK_NOFOLLOW),
        260 => sys_chown(p, a0, a1, a2, a3, a4),
        93 => {
            let f = file(p, a0)?;
            match &f.node {
                fs::Node::Inode(inode) => chown_inode(inode, a1 as u32, a2 as u32).map(|_| 0),
                _ => Ok(0),
            }
        }
        280 => sys_utimensat(p, a0, a1, a2, a3),
        235 => sys_utimes(p, a0, a1),
        95 => Ok(p.umask.swap(a0 as u32 & 0o777, Ordering::Relaxed) as u64),
        217 => sys_getdents64(p, a0, a1, a2),

        // --- memory ------------------------------------------------------
        9 => sys_mmap(p, a0, a1, a2, a3, a4, tf.r9),
        10 => Prot::from_linux_wx(a2)
            .and_then(|prot| p.mm.lock().as_mut().ok_or(EFAULT)?.protect(a0, a1, prot))
            .map(|_| 0),
        11 => p.mm.lock().as_mut().ok_or(EFAULT)?.unmap(a0, a1).map(|_| 0),
        12 => {
            let mut guard = p.mm.lock();
            let mm = guard.as_mut().ok_or(EFAULT)?;
            let cur = mm.set_brk(0); // below the start of the heap: just reports the break
            if a0 > cur && cur != 0 && !vm_limit_ok(p, mm, a0 - cur, true) {
                Ok(cur) // RLIMIT_AS / RLIMIT_DATA: brk fails by returning the old break
            } else {
                Ok(mm.set_brk(a0))
            }
        }
        28 => sys_madvise(p, a0, a1, a2),
        27 => procvm::sys_mincore(p, a0, a1, a2),
        310 => procvm::sys_process_vm(p, a0, a1, a2, a3, a4, tf.r9, true),
        311 => procvm::sys_process_vm(p, a0, a1, a2, a3, a4, tf.r9, false),
        221 => sys_fadvise(p, a0, a1, a2, a3),
        187 => sys_readahead(p, a0, a1, a2),
        26 => ramfs::writeback_all(None).map(|_| 0), // msync: stores through a mapping are in the page cache already
        149 => sys_mlock(p, a0, a1, false),
        325 => match a2 {
            0 => sys_mlock(p, a0, a1, false),
            1 => sys_mlock(p, a0, a1, true), // MLOCK_ONFAULT
            _ => Err(EINVAL),
        },
        150 => sys_munlock(p, a0, a1),
        151 => sys_mlockall(p, a0),
        152 => sys_munlockall(p),
        25 => {
            const MREMAP_MAYMOVE: u64 = 1;
            if a3 & !MREMAP_MAYMOVE != 0 {
                Err(EINVAL) // MREMAP_FIXED / DONTUNMAP are not supported
            } else {
                let mut guard = p.mm.lock();
                let mm = guard.as_mut().ok_or(EFAULT)?;
                if a2 > a1 && !vm_limit_ok(p, mm, a2 - a1, false) {
                    return Err(ENOMEM);
                }
                mm.remap(a0, a1, a2, a3 & MREMAP_MAYMOVE != 0)
            }
        }
        // flock: advisory locks are not tracked yet; every request is granted.
        // (Enough for programs that lock a file only to detect a second instance.)
        73 => file(p, a0).map(|_| 0),
        118 | 120 => {
            // getresuid / getresgid
            let cred = p.cred.lock().clone();
            let ids = if tf.rax == 118 { [cred.ruid, cred.euid, cred.suid] } else { [cred.rgid, cred.egid, cred.sgid] };
            for (ptr, id) in [a0, a1, a2].into_iter().zip(ids) {
                uwrite(p, ptr, &id.to_le_bytes())?;
            }
            Ok(0)
        }
        319 => sys_memfd_create(p, a0, a1),
        // System V IPC (sysv.rs, docs/SYSV-IPC.md)
        29 => sysv::sys_shmget(p, a0, a1, a2),
        30 => sysv::sys_shmat(p, a0, a1, a2),
        31 => sysv::sys_shmctl(p, a0, a1, a2),
        67 => sysv::sys_shmdt(p, a0),
        64 => sysv::sys_semget(p, a0, a1, a2),
        65 => sysv::sys_semtimedop(p, a0, a1, a2, 0),
        66 => sysv::sys_semctl(p, a0, a1, a2, a3),
        220 => sysv::sys_semtimedop(p, a0, a1, a2, a3),
        68 => sysv::sys_msgget(p, a0, a1),
        69 => sysv::sys_msgsnd(p, a0, a1, a2, a3),
        70 => sysv::sys_msgrcv(p, a0, a1, a2, a3, a4),
        71 => sysv::sys_msgctl(p, a0, a1, a2),

        // --- processes ---------------------------------------------------
        39 => Ok(p.pid as u64),
        186 => Ok(task::current_thread().tid as u64),
        110 => Ok(p.ppid.load(Ordering::Relaxed) as u64),
        57 | 58 => task::fork(tf, &CloneArgs::default()).map(|pid| pid as u64),
        56 => sys_clone(tf, a0, a1, a2, a3, a4),
        435 => Err(ENOSYS), // clone3: glibc falls back to clone
        59 => return sys_execve(p, tf, a0, a1, a2),
        61 => sys_wait4(p, a0, a1, a2, a3),
        62 => sys_kill(a0 as i32 as i64, a1),
        200 => sys_tkill(None, a0, a1),
        234 => sys_tkill(Some(a0), a1, a2),
        60 => return Ok(Flow::ExitThread(ExitStatus::Exited((a0 & 0xff) as i32))),
        231 => return Ok(Flow::Exit(ExitStatus::Exited((a0 & 0xff) as i32))),
        24 => {
            task::schedule();
            Ok(0)
        }
        109 => sys_setpgid(p, a0, a1),
        111 => Ok(p.pgid.load(Ordering::Relaxed) as u64),
        121 => {
            if a0 == 0 {
                Ok(p.pgid.load(Ordering::Relaxed) as u64)
            } else {
                task::pgid_of(a0 as u32).map(|g| g as u64).ok_or(ESRCH)
            }
        }
        112 => {
            p.sid.store(p.pid, Ordering::Relaxed);
            p.pgid.store(p.pid, Ordering::Relaxed);
            Ok(p.pid as u64)
        }
        124 => Ok(p.sid.load(Ordering::Relaxed) as u64),
        125 => sys_capget(p, a0, a1),
        126 => sys_capset(p, a0, a1),
        102 => Ok(p.cred.lock().ruid as u64),
        104 => Ok(p.cred.lock().rgid as u64),
        107 => Ok(p.cred.lock().euid as u64),
        108 => Ok(p.cred.lock().egid as u64),
        105 => sys_setuid(p, a0 as u32, false),
        106 => sys_setuid(p, a0 as u32, true),
        113 => sys_setresid(p, [a0 as u32, a1 as u32, u32::MAX], false, true),
        114 => sys_setresid(p, [a0 as u32, a1 as u32, u32::MAX], true, true),
        117 => sys_setresid(p, [a0 as u32, a1 as u32, a2 as u32], false, false),
        119 => sys_setresid(p, [a0 as u32, a1 as u32, a2 as u32], true, false),
        // setfsuid / setfsgid: file system ids always follow the effective ids here.
        122 => Ok(p.cred.lock().euid as u64),
        123 => Ok(p.cred.lock().egid as u64),
        115 => sys_getgroups(p, a0, a1),
        116 => sys_setgroups(p, a0, a1),
        218 => {
            let t = task::current_thread();
            t.clear_child_tid.store(a0, Ordering::Relaxed);
            Ok(t.tid as u64)
        }
        203 => {
            // sched_setaffinity(pid, len, mask): applies to one thread (0 = the caller)
            if a1 == 0 {
                return Err(EINVAL);
            }
            let n = (a1 as usize).min(crate::arch::cpumask::WORDS * 8);
            let mut raw = alloc::vec![0u8; n];
            uread(p, a2, &mut raw)?;
            let mask = crate::arch::cpumask::CpuMask::from_bytes(&raw).and(&crate::arch::cpumask::CpuMask::first(crate::arch::smp::online()));
            if mask.is_empty() {
                return Err(EINVAL);
            }
            let t = if a0 == 0 { task::current_thread() } else { task::find_thread(a0 as u32).ok_or(ESRCH)? };
            {
                // only root or the owner may move a thread
                let me = p.cred.lock().clone();
                if me.euid != 0 && me.euid != t.proc.cred.lock().ruid && me.euid != t.proc.cred.lock().euid {
                    return Err(EPERM);
                }
            }
            task::set_affinity(&t, &mask);
            Ok(0)
        }
        204 => {
            // sched_getaffinity: returns the size of the kernel mask (a multiple of 8 bytes covering every CPU)
            let need = crate::arch::smp::online().div_ceil(64) * 8;
            if (a1 as usize) < need {
                Err(EINVAL)
            } else {
                let t = if a0 == 0 { task::current_thread() } else { task::find_thread(a0 as u32).ok_or(ESRCH)? };
                let mask = t.affinity.load().and(&crate::arch::cpumask::CpuMask::first(crate::arch::smp::online()));
                uwrite(p, a2, &mask.to_bytes(need)).map(|_| need as u64)
            }
        }
        237 => mempolicy::sys_mbind(p, a0, a1, a2, a3, a4, tf.r9),
        238 => mempolicy::sys_set_mempolicy(p, a0, a1, a2),
        239 => mempolicy::sys_get_mempolicy(p, a0, a1, a2, a3, a4),
        279 => mempolicy::sys_move_pages(p, a0, a1, a2, a3, a4, tf.r9),
        273 => Ok(0),                                     // set_robust_list
        158 => sys_arch_prctl(p, a0, a1),
        // 32-bit compatibility mode (docs/WOW64.md)
        205 => wow::sys_set_thread_area(p, a0),
        1100 => return wow::sys_enter32(tf, a0, a1, a2),
        97 => sys_prlimit64(p, 0, a0, 0, a1),
        160 => sys_prlimit64(p, 0, a0, a1, 0), // setrlimit
        302 => sys_prlimit64(p, a0, a1, a2, a3),
        202 => sys_futex(p, a0, a1, a2, a3, a4, tf.r9),
        157 => match seccomp::prctl(p, a0, a1, a2) {
            Some(r) => r,
            None => sys_prctl(p, a0, a1),
        },
        317 => seccomp::sys_seccomp(p, a0, a1, a2),

        // --- signals -----------------------------------------------------
        13 => sys_rt_sigaction(p, a0, a1, a2, a3),
        14 => sys_rt_sigprocmask(p, a0, a1, a2, a3),
        15 => {
            return match signal::sigreturn(tf) {
                Ok(()) => Ok(Flow::Resume),
                Err(_) => {
                    crate::println!("pomelo: sigreturn failed: rip={:#x} rsp={:#x}", tf.rip, tf.rsp);
                    Ok(Flow::Exit(ExitStatus::Signaled(signal::SIGSEGV)))
                }
            };
        }
        34 => {
            task::pause();
            Err(EINTR)
        }
        130 => {
            if a1 != 8 {
                Err(EINVAL)
            } else {
                let mask = uread_u64(p, a0)?;
                task::current_thread().mask.lock().suspend_with(mask);
                task::pause();
                Err(EINTR)
            }
        }
        131 => {
            // sigaltstack: alternate stacks are not supported; report "disabled".
            if a1 != 0 {
                let mut ss = [0u8; 24];
                ss[8..12].copy_from_slice(&2u32.to_le_bytes()); // SS_DISABLE
                uwrite(p, a1, &ss)?;
            }
            Ok(0)
        }

        // --- time, system info -------------------------------------------
        35 => sys_nanosleep(p, a0, a1, None),
        // clock_nanosleep: an absolute time on a wall clock is relative to boot + epoch.
        230 => sys_nanosleep(p, a2, a3, (a1 & 1 != 0).then(|| if a0 == 0 { pic::boot_epoch() } else { 0 })),
        228 => {
            if a0 > 11 {
                Err(EINVAL) // unknown clock id
            } else {
                // CLOCK_REALTIME (0), _COARSE (5), _ALARM (8) and TAI (11) are wall-clock time.
                let epoch = if matches!(a0, 0 | 5 | 8 | 11) { pic::boot_epoch() } else { 0 };
                let ns = pic::now_ns();
                let mut ts = [0u8; 16];
                ts[..8].copy_from_slice(&(ns / 1_000_000_000 + epoch).to_le_bytes());
                ts[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
                uwrite(p, a1, &ts).map(|_| 0)
            }
        }
        229 => {
            // clock_getres: the clock advances in nanoseconds (interpolated between ticks)
            if a0 > 11 {
                Err(EINVAL)
            } else if a1 != 0 {
                let mut res = [0u8; 16];
                res[8..].copy_from_slice(&1u64.to_le_bytes());
                uwrite(p, a1, &res).map(|_| 0)
            } else {
                Ok(0)
            }
        }
        96 => {
            if a0 != 0 {
                let ns = pic::now_ns();
                let mut tv = [0u8; 16];
                tv[..8].copy_from_slice(&(ns / 1_000_000_000 + pic::boot_epoch()).to_le_bytes());
                tv[8..].copy_from_slice(&(ns % 1_000_000_000 / 1000).to_le_bytes());
                uwrite(p, a0, &tv)?;
            }
            Ok(0)
        }
        201 => {
            let secs = pic::ticks() / pic::HZ + pic::boot_epoch();
            if a0 != 0 {
                uwrite(p, a0, &secs.to_le_bytes())?;
            }
            Ok(secs)
        }
        63 => sys_uname(p, a0),
        137 => {
            let path = uread_path(p, a0)?;
            let cwd = p.cwd.lock().clone();
            fs::stat_path(&cwd, &path, true)?;
            let inode = if fs::proc_path(&cwd, &path).is_some() { None } else { Some(ramfs::lookup(&cwd, &path, true)?.inode) };
            let sys = fs::proc_path(&cwd, &path).is_some_and(|a| a == "/sys" || a.starts_with("/sys/"));
            uwrite(p, a1, &statfs_for(inode.as_deref(), sys)).map(|_| 0)
        }
        138 => file(p, a0)
            .and_then(|f| {
                let sys = f.inode().is_none() && (f.path == "/sys" || f.path.starts_with("/sys/"));
                uwrite(p, a1, &statfs_for(f.inode().map(|i| &**i), sys))
            })
            .map(|_| 0),
        98 => sys_getrusage(p, a0 as u32 as i32 as i64, a1),
        100 => prio::sys_times(p, a0),
        140 => prio::sys_getpriority(p, a0, a1),
        141 => prio::sys_setpriority(p, a0, a1, a2),
        // Scheduling policy calls: SCHED_OTHER / BATCH / IDLE with nice; real-time classes are refused (docs/scheduler.md).
        142 => prio::sys_sched_setparam(p, a0 as u32 as i32 as i64, a1),
        143 => prio::sys_sched_getparam(p, a0 as u32 as i32 as i64, a1),
        144 => prio::sys_sched_setscheduler(p, a0 as u32 as i32 as i64, a1, a2),
        145 => prio::sys_sched_getscheduler(a0 as u32 as i32 as i64),
        146 => prio::sys_sched_get_priority(a0, true),
        147 => prio::sys_sched_get_priority(a0, false),
        148 => prio::sys_sched_rr_get_interval(p, a0 as u32 as i32 as i64, a1),
        309 => prio::sys_getcpu(p, a0, a1),
        314 => prio::sys_sched_setattr(p, a0 as u32 as i32 as i64, a1, a2),
        315 => prio::sys_sched_getattr(p, a0 as u32 as i32 as i64, a1, a2, a3),
        99 => sys_sysinfo(p, a0),
        103 => sys_syslog(p, a0, a1, a2),
        318 => sys_getrandom(p, a0, a1),
        // Restartable sequences are optional; glibc probes for them and carries on.
        334 => Err(ENOSYS),
        // Reserved for Wine / the Windows-compatibility path.  `personality`
        // only knows PER_LINUX; `modify_ldt` (32-bit LDT segments) is not
        // implemented and says so explicitly rather than falling through.
        135 => sys_personality(a0),
        154 => Err(ENOSYS),

        nr => {
            if LOG_UNIMPLEMENTED {
                println!("pomelo: pid {}: unimplemented syscall {} -> ENOSYS", p.pid, nr);
            }
            Err(ENOSYS)
        }
    };
    ret.map(Flow::Return)
}

/// Log system calls the kernel does not implement (useful when porting software).
const LOG_UNIMPLEMENTED: bool = true;

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------

fn sys_read(p: &Process, fd: u64, buf: u64, len: u64) -> SysResult {
    let f = file(p, fd)?;
    let want = (len as usize).min(MAX_IO.max(chunk_of(&f)));
    // Like Linux, a read from a regular file is completed (here in 64 KiB steps) unless the file ends or an error stops it: bash's `source` and
    // many other programs treat a short read of a file as an error (bash-completion's 127 KB file failed with "Success").  Everything else
    // (pipes, terminals, sockets, devices) returns what one step gives.
    let regular = want > IO_CHUNK && f.mappable().is_ok();
    let mut done = 0usize;
    loop {
        let step = (want - done).min(chunk_of(&f));
        let got = if let Some(n) = p.mm.read().as_ref().and_then(|mm| f.read_user_direct(mm, buf + done as u64, step, None)) {
            Ok(n)
        } else {
            kernel_buffer(step).and_then(|mut kbuf| {
                let n = f.read(&mut kbuf)?;
                uwrite(p, buf + done as u64, &kbuf[..n])?;
                Ok(n)
            })
        };
        match got {
            Ok(n) => {
                done += n;
                if !regular || n < step || done >= want {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done as u64)
}

/// `pread`: like Linux, a regular file or block device read is completed (in 64 KiB steps) unless end of file or an error stops it;
/// e2fsprogs and other tools treat a short pread/pwrite on a block device as an I/O error.
fn sys_pread(p: &Process, fd: u64, buf: u64, len: u64, pos: u64) -> SysResult {
    let f = file(p, fd)?;
    let len = (len as usize).min(MAX_RW);
    if len <= IO_CHUNK
        && let Some(n) = p.mm.read().as_ref().and_then(|mm| f.read_user_direct(mm, buf, len, Some(pos)))
    {
        return Ok(n as u64);
    }
    let mut kbuf = kernel_buffer(len.min(IO_CHUNK))?;
    let mut done = 0usize;
    while done < len {
        let want = (len - done).min(kbuf.len());
        match f.read_at(&mut kbuf[..want], pos + done as u64) {
            Ok(0) => break,
            Ok(n) => {
                uwrite(p, buf + done as u64, &kbuf[..n])?;
                done += n;
                if n < want {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done as u64)
}

/// `copy_file_range(in, &off_in, out, &off_out, len, flags)`: copy between two
/// regular files inside the kernel, with no round trip through user space.
/// This is what `cp` and a cross-file-system `mv` use when it is available.
fn sys_copy_file_range(p: &Process, fd_in: u64, off_in: u64, fd_out: u64, off_out: u64, len: u64, flags: u64) -> SysResult {
    if flags != 0 {
        return Err(EINVAL);
    }
    let input = file(p, fd_in)?;
    let output = file(p, fd_out)?;
    let (src, dst) = (input.mappable().map_err(|_| EINVAL)?, output.mappable().map_err(|_| EINVAL)?);
    if !output.writable() || output.flags() & fs::O_APPEND != 0 {
        return Err(EBADF);
    }
    // Explicit offsets leave the descriptors' own positions alone.
    let mut read_at = if off_in != 0 { Some(uread_u64(p, off_in)?) } else { None };
    let mut write_at = if off_out != 0 { Some(uread_u64(p, off_out)?) } else { None };
    if let Some(n) = output.try_clone_range(&input, read_at, write_at, len) {
        if let Some(at) = read_at {
            uwrite(p, off_in, &(at + n).to_le_bytes())?;
        }
        if let Some(at) = write_at {
            uwrite(p, off_out, &(at + n).to_le_bytes())?;
        }
        return Ok(n);
    }
    let len = (len as usize).min(MAX_IO);
    // Copying a range onto itself would read what it is overwriting.
    if Arc::ptr_eq(src, dst) {
        let (a, b) = (read_at.unwrap_or(0), write_at.unwrap_or(0));
        if read_at.is_some() && write_at.is_some() && a < b + len as u64 && b < a + len as u64 {
            return Err(EINVAL);
        }
    }
    let mut chunk = kernel_buffer(len.min(IO_CHUNK))?;
    let mut done = 0usize;
    while done < len {
        let want = (len - done).min(chunk.len());
        let step = match read_at {
            Some(at) => input.read_at(&mut chunk[..want], at),
            None => input.read(&mut chunk[..want]),
        }
        .and_then(|n| {
            if n == 0 {
                return Ok(0);
            }
            match write_at {
                Some(at) => output.write_at(&chunk[..n], at),
                None => output.write(&chunk[..n]),
            }
        });
        match step {
            Ok(0) => break,
            Ok(n) => {
                done += n;
                if let Some(at) = &mut read_at {
                    *at += n as u64;
                }
                if let Some(at) = &mut write_at {
                    *at += n as u64;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    if let Some(at) = read_at {
        uwrite(p, off_in, &at.to_le_bytes())?;
    }
    if let Some(at) = write_at {
        uwrite(p, off_out, &at.to_le_bytes())?;
    }
    Ok(done as u64)
}

/// `sendfile(out, in, offset, count)`: copy between two descriptors in the kernel.
fn sys_sendfile(p: &Process, out_fd: u64, in_fd: u64, offset: u64, count: u64) -> SysResult {
    let output = file(p, out_fd)?;
    let input = file(p, in_fd)?;
    // As on Linux the source must be a regular file.  (Looping over a
    // terminal or pipe here would swallow its end-of-file indication together
    // with the data read before it.)
    input.mappable().map_err(|_| EINVAL)?;
    let mut pos = if offset != 0 { Some(uread_u64(p, offset)?) } else { None };
    let count = (count as usize).min(MAX_IO);
    let mut kbuf = kernel_buffer(count.min(IO_CHUNK))?;
    let mut done = 0usize;
    while done < count {
        let want = (count - done).min(kbuf.len());
        let step = match pos {
            Some(at) => input.read_at(&mut kbuf[..want], at),
            None => input.read(&mut kbuf[..want]),
        }
        .and_then(|n| if n == 0 { Ok(0) } else { output.write(&kbuf[..n]) });
        match step {
            Ok(0) => break,
            Ok(n) => {
                done += n;
                if let Some(at) = &mut pos {
                    *at += n as u64;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    if let Some(at) = pos {
        uwrite(p, offset, &at.to_le_bytes())?;
    }
    Ok(done as u64)
}

fn sys_pwrite(p: &Process, fd: u64, buf: u64, len: u64, pos: u64) -> SysResult {
    let f = file(p, fd)?;
    let len = (len as usize).min(MAX_RW);
    let mut kbuf = kernel_buffer(len.min(IO_CHUNK))?;
    let mut done = 0usize;
    while done < len {
        let n = (len - done).min(kbuf.len());
        let step = uread(p, buf.checked_add(done as u64).ok_or(EFAULT)?, &mut kbuf[..n]).and_then(|_| f.write_at(&kbuf[..n], pos + done as u64));
        match step {
            Ok(written) => {
                done += written;
                if written < n {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done as u64)
}

fn write_file(p: &Process, f: &File, buf: u64, len: u64) -> SysResult {
    let len = (len as usize).min(MAX_RW);
    if len <= IO_CHUNK
        && let Some(n) = p.mm.read().as_ref().and_then(|mm| f.write_user_direct(mm, buf, len))
    {
        return Ok(n as u64);
    }
    let mut kbuf = kernel_buffer(len.min(chunk_of(f)))?;
    let mut done = 0usize;
    while done < len {
        let n = (len - done).min(kbuf.len());
        let step = uread(p, buf.checked_add(done as u64).ok_or(EFAULT)?, &mut kbuf[..n])
            .and_then(|_| f.write(&kbuf[..n]));
        match step {
            Ok(written) => {
                done += written;
                if written < n {
                    break;
                }
            }
            // Report a partial transfer if anything was written; otherwise the error.
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done as u64)
}

fn sys_write(p: &Process, fd: u64, buf: u64, len: u64) -> SysResult {
    let f = file(p, fd)?;
    write_file(p, &f, buf, len)
}

/// `readv` / `writev`.
fn sys_iov(p: &Process, fd: u64, iov: u64, count: u64, write: bool) -> SysResult {
    if count > 1024 {
        return Err(EINVAL);
    }
    let f = file(p, fd)?;
    // Packet sockets (Bluetooth HCI / L2CAP): one packet per call, gathered / scattered across the vector
    // (BlueZ writes the HCI packet type, header and parameters as three iovecs).
    let fuse = f.as_object::<fs::fuse::FuseDev>().is_some(); // /dev/fuse: one message per call as well
    if fuse || f.as_object::<crate::drivers::usb::bt::HciSocket>().is_some() || f.as_object::<crate::drivers::usb::bt_l2cap::L2capSocket>().is_some() {
        let mut vecs = Vec::new();
        let mut total_len = 0usize;
        for i in 0..count {
            let mut raw = [0u8; 16];
            uread(p, iov.checked_add(i * 16).ok_or(EFAULT)?, &mut raw)?;
            let (base, len) = (u64::from_le_bytes(raw[..8].try_into().unwrap()), u64::from_le_bytes(raw[8..].try_into().unwrap()) as usize);
            total_len = total_len.checked_add(len).ok_or(EINVAL)?;
            vecs.push((base, len));
        }
        if fuse && total_len > (2 << 20) {
            return Err(EINVAL);
        }
        let mut data = kernel_buffer(total_len.min(if fuse { 2 << 20 } else { IO_CHUNK }))?;
        if write {
            let mut at = 0;
            for (base, len) in vecs {
                let n = len.min(data.len() - at);
                uread(p, base, &mut data[at..at + n])?;
                at += n;
            }
            return f.write(&data).map(|n| n as u64);
        }
        let n = f.read(&mut data)?;
        let mut at = 0;
        for (base, len) in vecs {
            let k = len.min(n - at);
            if k == 0 {
                break;
            }
            uwrite(p, base, &data[at..at + k])?;
            at += k;
        }
        return Ok(n as u64);
    }
    let mut total = 0u64;
    for i in 0..count {
        let mut raw = [0u8; 16];
        uread(p, iov.checked_add(i * 16).ok_or(EFAULT)?, &mut raw)?;
        let base = u64::from_le_bytes(raw[..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..].try_into().unwrap());
        if len == 0 {
            continue;
        }
        let step = if write {
            write_file(p, &f, base, len)
        } else {
            let want = (len as usize).min(IO_CHUNK);
            kernel_buffer(want).and_then(|mut kbuf| {
                let n = f.read(&mut kbuf)?;
                uwrite(p, base, &kbuf[..n])?;
                Ok(n as u64)
            })
        };
        match step {
            Ok(n) => {
                total += n;
                if n < len {
                    break;
                }
            }
            Err(e) if total == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(total)
}

fn sys_openat(p: &Process, dirfd: u64, path: u64, flags: u64, mode: u64) -> SysResult {
    let path = uread_path(p, path)?;
    let base = at_base(p, dirfd)?;
    let flags = flags as u32;
    let mode = mode as u32 & 0o7777 & !p.umask.load(Ordering::Relaxed);
    let f = File::open(&base, &path, flags, mode)?;
    if flags & fs::O_ACCMODE == 0 {
        fs::prefetch::on_open(&f);
    }
    p.files.lock().install(f, flags & O_CLOEXEC != 0, 0)
}

fn sys_stat(p: &Process, dirfd: u64, path: u64, statbuf: u64, flags: u64) -> SysResult {
    let path = uread_path(p, path)?;
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        let st = file(p, dirfd)?.stat();
        return uwrite(p, statbuf, &st).map(|_| 0);
    }
    let base = at_base(p, dirfd)?;
    let st = fs::stat_path(&base, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    uwrite(p, statbuf, &st).map(|_| 0)
}

/// `statx(2)`: the same information as `stat`, in the extended layout (libudev and
/// systemd-derived code call it directly).  Only the basic fields are reported.
fn sys_statx(p: &Process, dirfd: u64, path: u64, flags: u64, buf: u64) -> SysResult {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | 0x800 | 0x6000) != 0 {
        return Err(EINVAL);
    }
    let path = uread_path(p, path)?;
    let st = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        file(p, dirfd)?.stat()
    } else {
        let base = at_base(p, dirfd)?;
        fs::stat_path(&base, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?
    };
    uwrite(p, buf, &statx_bytes(&st)).map(|_| 0)
}

/// The `struct statx` (256 bytes) for a `struct stat` (144 bytes); shared with the lock-free path in fast.rs.
pub(super) fn statx_bytes(st: &[u8; 144]) -> [u8; 256] {
    let u64_at = |o: usize| u64::from_le_bytes(st[o..o + 8].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(st[o..o + 4].try_into().unwrap());
    let mut x = [0u8; 256];
    let put32 = |x: &mut [u8; 256], o: usize, v: u32| x[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put64 = |x: &mut [u8; 256], o: usize, v: u64| x[o..o + 8].copy_from_slice(&v.to_le_bytes());
    put32(&mut x, 0, 0x7ff); // STATX_BASIC_STATS
    put32(&mut x, 4, u64_at(56) as u32);
    put32(&mut x, 16, u64_at(16) as u32);
    put32(&mut x, 20, u32_at(28));
    put32(&mut x, 24, u32_at(32));
    x[28..30].copy_from_slice(&(u32_at(24) as u16).to_le_bytes());
    put64(&mut x, 32, u64_at(8));
    put64(&mut x, 40, u64_at(48));
    put64(&mut x, 48, u64_at(64));
    // atime, ctime, mtime (stat has atim@72, mtim@88, ctim@104); btime stays zero.
    for (dst, src) in [(64, 72), (96, 104), (112, 88)] {
        put64(&mut x, dst, u64_at(src));
        put32(&mut x, dst + 8, u64_at(src + 8) as u32);
    }
    let (rdev, dev) = (u64_at(40), u64_at(0));
    let major = |d: u64| ((d >> 8) & 0xfff) as u32;
    let minor = |d: u64| ((d & 0xff) | ((d >> 12) & 0xfff00)) as u32;
    put32(&mut x, 128, major(rdev));
    put32(&mut x, 132, minor(rdev));
    put32(&mut x, 136, major(dev));
    put32(&mut x, 140, minor(dev));
    x
}

/// `fallocate(2)`: allocation is lazy here, so mode 0 only has to make the file at least
/// `offset + len` long (that is also what `posix_fallocate` callers such as Wayland
/// clients' shared-memory pools rely on); KEEP_SIZE does nothing.
fn sys_fallocate(p: &Process, fd: u64, mode: u64, offset: u64, len: u64) -> SysResult {
    let f = file(p, fd)?;
    if mode & !1 != 0 {
        return Err(EOPNOTSUPP);
    }
    if (offset as i64) < 0 || (len as i64) <= 0 {
        return Err(EINVAL);
    }
    let end = offset.checked_add(len).ok_or(EFBIG)?;
    let fs::Node::Inode(inode) = &f.node else { return Err(ENODEV) };
    if mode & 1 == 0 && end > inode.size() {
        f.truncate(end)?;
    }
    Ok(0)
}

fn sys_access(p: &Process, dirfd: u64, path: u64, mode: u64, flags: u64) -> SysResult {
    // faccessat2 flags: AT_EACCESS checks with the effective ids (sudo's sudoedit asks "may the invoking user write this directory?" after
    // switching only its effective ids), AT_SYMLINK_NOFOLLOW looks at the link itself.
    const AT_EACCESS: u64 = 0x200;
    const AT_SYMLINK_NOFOLLOW_: u64 = 0x100;
    let path = uread_path(p, path)?;
    let base = at_base(p, dirfd)?;
    if mode & !7 != 0 || flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW_ | 0x1000) != 0 {
        return Err(EINVAL);
    }
    if fs::proc_path(&base, &path).is_some() {
        // /proc is world-readable and never writable.
        fs::stat_path(&base, &path, true)?;
        return if mode & 2 != 0 { Err(EACCES) } else { Ok(0) };
    }
    let found = ramfs::lookup(&base, &path, flags & AT_SYMLINK_NOFOLLOW_ == 0)?;
    // R_OK / W_OK / X_OK have the same values as the MAY_* bits; checked with the real ids (the effective ones with AT_EACCESS).
    if flags & AT_EACCESS != 0 {
        ramfs::permission(&found.inode, mode as u32).map(|_| 0)
    } else {
        ramfs::permission_real(&found.inode, mode as u32).map(|_| 0)
    }
}

/// `setuid` / `setgid`.  Root sets all three ids (a permanent change); anyone
/// else may only switch the effective id between its real and saved ids.
fn sys_setuid(p: &Process, id: u32, group: bool) -> SysResult {
    let mut cred = p.cred.lock();
    let privileged = cred.euid == 0;
    let (real, saved) = if group { (cred.rgid, cred.sgid) } else { (cred.ruid, cred.suid) };
    let new = if privileged {
        [id, id, id]
    } else if id == real || id == saved {
        [real, id, saved]
    } else {
        return Err(EPERM);
    };
    if group {
        [cred.rgid, cred.egid, cred.sgid] = new;
    } else {
        [cred.ruid, cred.euid, cred.suid] = new;
    }
    Ok(0)
}

/// `setresuid` / `setresgid`, and `setreuid` / `setregid` (`legacy`, where the
/// saved id is derived as POSIX specifies).  `u32::MAX` (-1) leaves an id unchanged.
fn sys_setresid(p: &Process, new: [u32; 3], group: bool, legacy: bool) -> SysResult {
    let mut cred = p.cred.lock();
    let privileged = cred.euid == 0;
    let old = if group { [cred.rgid, cred.egid, cred.sgid] } else { [cred.ruid, cred.euid, cred.suid] };
    // An unprivileged process may only pick from the ids it already has.
    if !privileged && new.iter().any(|id| *id != u32::MAX && !old.contains(id)) {
        return Err(EPERM);
    }
    let pick = |want: u32, current: u32| if want == u32::MAX { current } else { want };
    let (real, effective) = (pick(new[0], old[0]), pick(new[1], old[1]));
    let saved = if legacy {
        // setreuid: the saved id follows the effective id when the real id is set
        // or the effective id becomes something other than the old real id.
        if new[0] != u32::MAX || (new[1] != u32::MAX && effective != old[0]) { effective } else { old[2] }
    } else {
        pick(new[2], old[2])
    };
    if group {
        (cred.rgid, cred.egid, cred.sgid) = (real, effective, saved);
    } else {
        (cred.ruid, cred.euid, cred.suid) = (real, effective, saved);
    }
    Ok(0)
}

/// capget / capset (libcap's `cap_get_proc` / `cap_set_proc`; PulseAudio and other daemons call `cap_set_proc` to drop privileges and abort when it fails).
/// There is no capability model in this kernel: privilege is `euid == 0`.  So `capget` reports every capability for root and none for the others,
/// and `capset` accepts what the caller could have anyway: any set for root, only the empty set for the others (dropping nothing that was held).
/// Header: u32 version, i32 pid; data: 2 x { effective, permitted, inheritable } (version 3).  Other pids than 0 / the caller's: ESRCH.
const CAP_V3: u32 = 0x2008_0522;
fn cap_header(p: &Process, hdr: u64) -> Result<(), Errno> {
    let mut h = [0u8; 8];
    uread(p, hdr, &mut h)?;
    let ver = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    let pid = i32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    if ver != CAP_V3 {
        uwrite(p, hdr, &CAP_V3.to_le_bytes())?;
        return Err(EINVAL);
    }
    if pid != 0 && pid as u32 != p.pid {
        return Err(ESRCH);
    }
    Ok(())
}
fn sys_capget(p: &Process, hdr: u64, data: u64) -> SysResult {
    cap_header(p, hdr)?;
    if data == 0 {
        return Ok(0);
    }
    let root = p.cred.lock().euid == 0;
    let (w0, w1) = if root { (0xffff_ffffu32, 0x0000_01ffu32) } else { (0, 0) }; // CAP_LAST_CAP = 40
    let mut raw = [0u8; 24];
    for (i, w) in [w0, w1].iter().enumerate() {
        raw[i * 12..i * 12 + 4].copy_from_slice(&w.to_le_bytes());
        raw[i * 12 + 4..i * 12 + 8].copy_from_slice(&w.to_le_bytes());
    }
    uwrite(p, data, &raw)?;
    Ok(0)
}
fn sys_capset(p: &Process, hdr: u64, data: u64) -> SysResult {
    cap_header(p, hdr)?;
    let mut raw = [0u8; 24];
    uread(p, data, &mut raw)?;
    if p.cred.lock().euid != 0 && raw.iter().any(|&b| b != 0) {
        // the caller holds no capability: it may only ask for none (the pid field was checked above, inheritable bits count too)
        return Err(EPERM);
    }
    Ok(0)
}

fn sys_getgroups(p: &Process, size: u64, list: u64) -> SysResult {
    let groups = p.cred.lock().groups.clone();
    if size == 0 {
        return Ok(groups.len() as u64);
    }
    if (size as usize) < groups.len() {
        return Err(EINVAL);
    }
    let mut raw = Vec::with_capacity(groups.len() * 4);
    for g in &groups {
        raw.extend_from_slice(&g.to_le_bytes());
    }
    uwrite(p, list, &raw)?;
    Ok(groups.len() as u64)
}

fn sys_setgroups(p: &Process, size: u64, list: u64) -> SysResult {
    const NGROUPS_MAX: u64 = 1024;
    if p.cred.lock().euid != 0 {
        return Err(EPERM);
    }
    if size > NGROUPS_MAX {
        return Err(EINVAL);
    }
    let mut raw = kernel_buffer(size as usize * 4)?;
    uread(p, list, &mut raw)?;
    let groups = raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    p.cred.lock().groups = groups;
    Ok(0)
}

/// The mode `chmod` really stores: like Linux, a caller that is not root and not in the file's group cannot set the set-gid bit.
fn chmod_perm(inode: &ramfs::Inode, mode: u32) -> u32 {
    let mut perm = mode & 0o7777;
    if perm & 0o2000 == 0 {
        return perm; // nothing to take away (and no credential copy on the common path)
    }
    if let Some(cred) = task::fs_cred()
        && cred.euid != 0
        && !cred.in_group(inode.gid.load(Ordering::Relaxed))
    {
        perm &= !0o2000;
    }
    perm
}

/// Change owner and/or group (`u32::MAX` = leave unchanged).  Only root may
/// give a file away; the owner may change the group to one it belongs to.
fn chown_inode(inode: &ramfs::Inode, uid: u32, gid: u32) -> Result<(), Errno> {
    if let Some(cred) = task::fs_cred()
        && cred.euid != 0
    {
        let owner = cred.euid == inode.uid.load(Ordering::Relaxed);
        let uid_ok = uid == u32::MAX || (owner && uid == cred.euid);
        let gid_ok = gid == u32::MAX || (owner && cred.in_group(gid));
        if !uid_ok || !gid_ok {
            return Err(EPERM);
        }
    }
    // Giving a regular file to someone else takes its set-uid / set-gid bits away (Linux does this for every caller), so a file can never
    // become set-uid for an owner it was not made for.
    let changed = (uid != u32::MAX && uid != inode.uid.load(Ordering::Relaxed)) || (gid != u32::MAX && gid != inode.gid.load(Ordering::Relaxed));
    let perm = inode.perm.load(Ordering::Relaxed);
    let strip = changed && matches!(inode.kind, ramfs::Kind::File(_)) && perm & 0o6000 != 0;
    ramfs::set_attr(
        inode,
        Attr {
            uid: (uid != u32::MAX).then_some(uid),
            gid: (gid != u32::MAX).then_some(gid),
            perm: strip.then_some(perm & !0o6000),
            ..Attr::default()
        },
    )
}

fn sys_chown(p: &Process, dirfd: u64, path: u64, uid: u64, gid: u64, flags: u64) -> SysResult {
    let path = uread_path(p, path)?;
    let base = at_base(p, dirfd)?;
    fs::check_writable(&base, &path)?;
    let found = ramfs::lookup(&base, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    chown_inode(&found.inode, uid as u32, gid as u32).map(|_| 0)
}

/// Set the modification time of `inode`; `None` means "now".
fn set_mtime(inode: &ramfs::Inode, seconds: Option<u64>) -> Result<(), Errno> {
    // Setting an explicit time needs ownership; "now" only write permission.
    if !ramfs::is_owner(inode) {
        if seconds.is_some() {
            return Err(EPERM);
        }
        ramfs::permission(inode, ramfs::MAY_WRITE)?;
    }
    ramfs::set_attr(inode, Attr { mtime: Some(seconds.unwrap_or_else(ramfs::now)), ..Attr::default() })?;
    inotify::emit(inode, inotify::IN_ATTRIB, None, 0);
    Ok(())
}

fn sys_utimensat(p: &Process, dirfd: u64, path: u64, times: u64, flags: u64) -> SysResult {
    const UTIME_NOW: u64 = (1 << 30) - 1;
    const UTIME_OMIT: u64 = (1 << 30) - 2;
    // times[0] is the access time, times[1] the modification time.
    let parse = |raw: &[u8]| -> Result<Option<Option<u64>>, Errno> {
        let secs = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        match u64::from_le_bytes(raw[8..16].try_into().unwrap()) {
            UTIME_NOW => Ok(Some(None)),
            UTIME_OMIT => Ok(None),
            nanos if nanos < 1_000_000_000 => Ok(Some(Some(secs))),
            _ => Err(EINVAL),
        }
    };
    let (atime, mtime) = if times == 0 {
        (Some(None), Some(None))
    } else {
        let mut raw = [0u8; 32];
        uread(p, times, &mut raw)?;
        (parse(&raw[0..16])?, parse(&raw[16..32])?)
    };
    // A NULL path means "the file open as dirfd" (this is how futimens works).
    let f;
    let found;
    let inode = if path == 0 {
        f = file(p, dirfd)?;
        match &f.node {
            fs::Node::Inode(inode) => inode,
            _ => return Ok(0),
        }
    } else {
        let path = uread_path(p, path)?;
        let base = at_base(p, dirfd)?;
        fs::check_writable(&base, &path)?;
        found = ramfs::lookup(&base, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?;
        &found.inode
    };
    let result = match mtime {
        Some(when) => set_mtime(inode, when).map(|_| 0),
        None => Ok(0),
    };
    // The access time is only kept in memory (nothing on disk is rewritten for it).
    if result.is_ok()
        && let Some(when) = atime
    {
        // Same rules as for the modification time: explicit values need ownership, "now" write access.
        ramfs::check_writable_fs(inode)?;
        if !ramfs::is_owner(inode) {
            if when.is_some() {
                return Err(EPERM);
            }
            ramfs::permission(inode, ramfs::MAY_WRITE)?;
        }
        inode.atime.store(when.unwrap_or_else(ramfs::now), Ordering::Relaxed);
        inode.atime_ns.store(0, Ordering::Relaxed);
        inode.touch_ctime();
    }
    result
}

/// `utimes(path, struct timeval[2])`.
fn sys_utimes(p: &Process, path: u64, times: u64) -> SysResult {
    let path = uread_path(p, path)?;
    let base = p.cwd.lock().clone();
    fs::check_writable(&base, &path)?;
    let found = ramfs::lookup(&base, &path, true)?;
    let when = if times == 0 {
        None
    } else {
        let mut raw = [0u8; 32];
        uread(p, times, &mut raw)?;
        Some(u64::from_le_bytes(raw[16..24].try_into().unwrap()))
    };
    set_mtime(&found.inode, when).map(|_| 0)
}

/// Block device ioctls (Linux numbers): BLKROGET, BLKRRPART, BLKGETSIZE, BLKFLSBUF, BLKSSZGET, BLKBSZGET, BLKGETSIZE64, BLKPG, BLKPBSZGET, BLKIOMIN, BLKIOOPT.
fn blk_ioctl(p: &Process, index: usize, request: u64, arg: u64) -> Option<SysResult> {
    let disk = crate::drivers::block::devices().get(index).cloned();
    let Some(disk) = disk else { return Some(Err(ENXIO)) };
    let bytes = disk.capacity_sectors() * crate::drivers::block::SECTOR_SIZE as u64;
    Some(match request {
        0x125e => uwrite(p, arg, &(disk.read_only() as u32).to_le_bytes()).map(|_| 0),
        0x1260 => uwrite(p, arg, &(bytes / 512).to_le_bytes()).map(|_| 0),
        0x1261 => Ok(0),
        0x1268 | 0x127b | 0x1270 => uwrite(p, arg, &512u32.to_le_bytes()).map(|_| 0),
        0x1278 | 0x1279 => uwrite(p, arg, &0u32.to_le_bytes()).map(|_| 0),
        0x8008_1272 => uwrite(p, arg, &bytes.to_le_bytes()).map(|_| 0),
        0x125f => {
            if task::fs_cred().is_some_and(|c| c.euid != 0) {
                return Some(Err(EPERM));
            }
            crate::drivers::part::rescan(index).map(|_| 0)
        }
        0x1269 => {
            if task::fs_cred().is_some_and(|c| c.euid != 0) {
                return Some(Err(EPERM));
            }
            // struct blkpg_ioctl_arg { int op; int flags; int datalen; void *data; }  (24 bytes)
            // struct blkpg_partition { long long start; long long length; int pno; char devname[64]; char volname[64]; }
            let mut a = [0u8; 24];
            if let Err(e) = uread(p, arg, &mut a) {
                return Some(Err(e));
            }
            let op = i32::from_le_bytes(a[0..4].try_into().unwrap());
            let data = u64::from_le_bytes(a[16..24].try_into().unwrap());
            let mut d = [0u8; 24];
            if let Err(e) = uread(p, data, &mut d) {
                return Some(Err(e));
            }
            let start = u64::from_le_bytes(d[0..8].try_into().unwrap());
            let length = u64::from_le_bytes(d[8..16].try_into().unwrap());
            let pno = i32::from_le_bytes(d[16..20].try_into().unwrap());
            if pno <= 0 {
                return Some(Err(EINVAL));
            }
            crate::drivers::part::blkpg(index, op, pno as u32, start, length).map(|_| 0)
        }
        _ => return None,
    })
}

fn sys_ioctl(p: &Process, fd: u64, request: u64, arg: u64) -> SysResult {
    const TCGETS: u64 = 0x5401;
    const TCSETS: u64 = 0x5402;
    const TCSETSF: u64 = 0x5404;
    const TIOCSCTTY: u64 = 0x540e;
    const TIOCGPGRP: u64 = 0x540f;
    const TIOCSPGRP: u64 = 0x5410;
    const TIOCGWINSZ: u64 = 0x5413;
    const FIONREAD: u64 = 0x541b;
    const FIONBIO: u64 = 0x5421;
    const FICLONE: u64 = 0x4004_9409;
    // Network interface requests (ifconfig, route): valid on any socket.
    if (0x8900..=0x8950).contains(&request) {
        let f = file(p, fd)?;
        if let Some(r) = netlink::packet_ioctl(p, &f, request, arg) {
            return r;
        }
        if f.as_object::<crate::net::inet::InetSocket>().is_none() && f.as_object::<crate::fs::socket::Socket>().is_none() {
            return Err(ENOTTY);
        }
        return inet::ifioctl(p, request, arg);
    }
    const PFS_CTL: u64 = 0xc020_5000;
    let f = file(p, fd)?;
    if request == PFS_CTL {
        // struct { u32 cmd; u32 in_len; u64 in_ptr; u64 out_ptr; u32 out_cap; u32 out_len; }
        let mut raw = [0u8; 32];
        uread(p, arg, &mut raw)?;
        let cmd = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let in_len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let (in_ptr, out_ptr) = (u64::from_le_bytes(raw[8..16].try_into().unwrap()), u64::from_le_bytes(raw[16..24].try_into().unwrap()));
        let out_cap = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
        if in_len > 65536 || out_cap > 1 << 20 {
            return Err(EINVAL);
        }
        let mut input = alloc::vec![0u8; in_len];
        uread(p, in_ptr, &mut input)?;
        if task::fs_cred().is_some_and(|c| c.euid != 0) {
            return Err(EPERM);
        }
        let out = f.control(cmd, &input)?;
        let n = out.len().min(out_cap);
        if n > 0 {
            uwrite(p, out_ptr, &out[..n])?;
        }
        raw[28..32].copy_from_slice(&(out.len() as u32).to_le_bytes());
        uwrite(p, arg, &raw)?;
        return Ok(0);
    }
    // chattr(1): FS_IOC_GETFLAGS / FS_IOC_SETFLAGS (a long; the Linux bits FS_IMMUTABLE_FL 0x10 and FS_APPEND_FL 0x20).
    if request == 0x8008_6601 {
        let fl = f.attr_flags()?;
        uwrite(p, arg, &(fl as u64).to_le_bytes())?;
        return Ok(0);
    }
    if request == 0x4008_6602 {
        let mut raw = [0u8; 8];
        uread(p, arg, &mut raw)?;
        if task::fs_cred().is_some_and(|c| c.euid != 0) {
            return Err(EPERM); // CAP_LINUX_IMMUTABLE
        }
        let fl = u64::from_le_bytes(raw);
        if fl & !0x30 != 0 {
            return Err(EOPNOTSUPP);
        }
        f.set_attr_flags(fl as u32)?;
        return Ok(0);
    }
    if request == FICLONE {
        let src = file(p, arg)?;
        return f.reflink_from(&src).map(|_| 0);
    }
    if request == FIONBIO {
        let mut raw = [0u8; 4];
        uread(p, arg, &mut raw)?;
        let flags = f.flags();
        f.set_flags(if u32::from_le_bytes(raw) != 0 { flags | O_NONBLOCK } else { flags & !O_NONBLOCK });
        return Ok(0);
    }
    if let Some(index) = f.block_index() {
        if let Some(r) = blk_ioctl(p, index, request, arg) {
            return r;
        }
    }
    if let Some(a) = f.as_object::<crate::drivers::audio::AudioFile>() {
        return audio::ioctl(p, &f, a, request, arg);
    }
    if let Some(r) = f.object_ioctl(p, request, arg) {
        return r;
    }
    if let Some(r) = drm::ioctl(p, &f, request, arg) {
        return r;
    }
    if let Some(d) = f.as_object::<crate::drivers::devhost::DevFile>() {
        return devhost::ioctl(p, d, request, arg);
    }
    if let Some(d) = f.as_object::<crate::drivers::netproxy::ProxyFile>() {
        return netproxy::ioctl(p, d, request, arg);
    }

    if f.is_framebuffer() {
        return fb_ioctl(p, request, arg);
    }
    if request == FIONREAD {
        let n = if f.is_tty() { 0 } else { f.readable_bytes()? };
        return uwrite(p, arg, &(n as u32).to_le_bytes()).map(|_| 0);
    }
    if !f.is_tty() {
        return Err(ENOTTY);
    }
    match request {
        TCGETS => uwrite(p, arg, &tty::get_termios()).map(|_| 0),
        TCSETS..=TCSETSF => {
            let mut raw = [0u8; tty::TERMIOS_SIZE];
            uread(p, arg, &mut raw)?;
            tty::set_termios(&raw);
            Ok(0)
        }
        TIOCGPGRP => {
            let pgrp = tty::foreground(p.sid.load(Ordering::Relaxed))?;
            uwrite(p, arg, &pgrp.to_le_bytes()).map(|_| 0)
        }
        TIOCSPGRP => {
            let mut raw = [0u8; 4];
            uread(p, arg, &mut raw)?;
            tty::set_foreground(p.sid.load(Ordering::Relaxed), u32::from_le_bytes(raw)).map(|_| 0)
        }
        // KDGETMODE / KDSETMODE: text (0) or graphics (1) mode of the console display.
        0x4b3b => uwrite(p, arg, &(crate::fbcon::graphics() as u32).to_le_bytes()).map(|_| 0),
        0x4b3a => {
            if arg > 1 {
                return Err(EINVAL);
            }
            crate::fbcon::set_graphics(arg == 1, p.pid);
            Ok(0)
        }
        TIOCSCTTY => {
            // Only a session leader may take the terminal (everything is uid 0 for now).
            if p.sid.load(Ordering::Relaxed) != p.pid {
                return Err(EPERM);
            }
            tty::set_session(p.pid, p.pgid.load(Ordering::Relaxed));
            Ok(0)
        }
        TIOCGWINSZ => {
            let mut ws = [0u8; 8];
            let (rows, cols) = tty::window_size();
            ws[0..2].copy_from_slice(&rows.to_le_bytes());
            ws[2..4].copy_from_slice(&cols.to_le_bytes());
            uwrite(p, arg, &ws).map(|_| 0)
        }
        _ => Err(ENOTTY),
    }
}

/// Linux fbdev ioctls on `/dev/fb0`.
fn fb_ioctl(p: &Process, request: u64, arg: u64) -> SysResult {
    const FBIOGET_VSCREENINFO: u64 = 0x4600;
    const FBIOPUT_VSCREENINFO: u64 = 0x4601;
    const FBIOGET_FSCREENINFO: u64 = 0x4602;
    const FBIOPAN_DISPLAY: u64 = 0x4606;
    const FBIOBLANK: u64 = 0x4611;
    let fb = crate::drivers::display::framebuffer().ok_or(ENODEV)?;
    let put32 = |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    match request {
        FBIOGET_VSCREENINFO => {
            // struct fb_var_screeninfo: 32 bpp, channel positions from the device's pixel format.
            let mut v = [0u8; 160];
            for (off, val) in [(0, fb.width), (4, fb.height), (8, fb.width), (12, fb.height), (24, 32)] {
                put32(&mut v, off, val);
            }
            // red / green / blue / transp bitfields: { offset, length, msb_right }
            let f = fb.format;
            for (off, shift, len) in [
                (32, f.red.0 as u32, f.red.1 as u32),
                (44, f.green.0 as u32, f.green.1 as u32),
                (56, f.blue.0 as u32, f.blue.1 as u32),
                (68, 24, 0),
            ] {
                put32(&mut v, off, shift);
                put32(&mut v, off + 4, len);
            }
            uwrite(p, arg, &v).map(|_| 0)
        }
        FBIOPUT_VSCREENINFO => {
            // Only the current mode exists.
            let mut v = [0u8; 160];
            uread(p, arg, &mut v)?;
            let get = |off: usize| u32::from_le_bytes(v[off..off + 4].try_into().unwrap());
            if get(0) == fb.width && get(4) == fb.height && get(24) == 32 { Ok(0) } else { Err(EINVAL) }
        }
        FBIOGET_FSCREENINFO => {
            // struct fb_fix_screeninfo
            let mut f = [0u8; 80];
            f[..9].copy_from_slice(b"pomelo-fb");
            f[16..24].copy_from_slice(&fb.phys.to_le_bytes()); // smem_start
            put32(&mut f, 24, fb.size() as u32); // smem_len
            put32(&mut f, 36, 2); // visual: FB_VISUAL_TRUECOLOR
            put32(&mut f, 48, fb.stride); // line_length
            uwrite(p, arg, &f).map(|_| 0)
        }
        FBIOPAN_DISPLAY | FBIOBLANK => Ok(0),
        _ => Err(ENOTTY),
    }
}

fn sys_pipe(p: &Process, fds: u64, flags: u64) -> SysResult {
    let flags = flags as u32;
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    let (r, w) = File::pipe(flags)?;
    let cloexec = flags & O_CLOEXEC != 0;
    let (rfd, wfd) = {
        let mut files = p.files.lock();
        let rfd = files.install(r, cloexec, 0)?;
        match files.install(w, cloexec, 0) {
            Ok(wfd) => (rfd, wfd),
            Err(e) => {
                let dropped = files.close(rfd);
                drop(files);
                drop(dropped);
                return Err(e);
            }
        }
    };
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&(rfd as u32).to_le_bytes());
    out[4..].copy_from_slice(&(wfd as u32).to_le_bytes());
    if let Err(e) = uwrite(p, fds, &out) {
        let a = p.files.lock().close(rfd);
        let b = p.files.lock().close(wfd);
        drop((a, b));
        return Err(e);
    }
    Ok(0)
}

fn sys_dup(p: &Process, old: u64, new: Option<u64>, flags: u64) -> SysResult {
    let f = file(p, old)?;
    match new {
        None => p.files.lock().install(f, false, 0),
        Some(new) => {
            let replaced = p.files.lock().set(new, f, flags as u32 & O_CLOEXEC != 0)?;
            drop(replaced); // closing the old file happens outside the table lock
            Ok(new)
        }
    }
}

fn sys_fcntl(p: &Process, fd: u64, cmd: u64, arg: u64) -> SysResult {
    const F_DUPFD: u64 = 0;
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    const F_GETLK: u64 = 5;
    const F_SETLK: u64 = 6;
    const F_SETLKW: u64 = 7;
    const F_OFD_GETLK: u64 = 36;
    const F_OFD_SETLK: u64 = 37;
    const F_OFD_SETLKW: u64 = 38;
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let f = file(p, fd)?;
            p.files.lock().install(f, cmd == F_DUPFD_CLOEXEC, arg)
        }
        F_GETFD => Ok(p.files.lock().entry(fd)?.cloexec as u64),
        F_SETFD => {
            p.files.lock().entry_mut(fd)?.cloexec = arg & 1 != 0;
            Ok(0)
        }
        F_GETFL => Ok(file(p, fd)?.flags() as u64),
        F_SETFL => {
            file(p, fd)?.set_flags(arg as u32);
            Ok(0)
        }
        // memfd seals are not implemented: report "no seals" (callers then keep
        // their own safeguards) and refuse to add any rather than pretend.
        1034 => file(p, fd).map(|_| 0),
        // F_ADD_SEALS / F_GET_SEALS: recorded, and enforced for resizing (see File::truncate);
        // F_SEAL_WRITE is accepted but writes through existing mappings are not stopped.
        1033 | 1034 => {
            let f = file(p, fd)?;
            let fs::Node::Inode(inode) = &f.node else { return Err(EINVAL) };
            if !matches!(inode.kind, ramfs::Kind::File(_)) {
                return Err(EINVAL);
            }
            let cur = inode.seals.load(Ordering::Relaxed);
            if cmd == 1034 {
                return Ok(cur as u64);
            }
            if arg & !0x1f != 0 {
                return Err(EINVAL);
            }
            if cur & 1 != 0 {
                return Err(EPERM);
            }
            inode.seals.fetch_or(arg as u32, Ordering::Relaxed);
            Ok(0)
        }
        // POSIX record locks and open-file-description locks (SQLite, used by WebKit/libsoup for cookies and HSTS, takes them).
        // Advisory only and not tracked: every request is granted and F_GETLK reports "unlocked".  Honest limit: two processes
        // that rely on these locks to exclude each other are not excluded.
        F_GETLK | F_OFD_GETLK => {
            file(p, fd)?;
            let mut fl = [0u8; 32];
            uread(p, arg, &mut fl)?;
            fl[0..2].copy_from_slice(&2u16.to_le_bytes()); // l_type = F_UNLCK
            uwrite(p, arg, &fl).map(|_| 0)
        }
        F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW => {
            file(p, fd)?;
            let mut fl = [0u8; 32];
            uread(p, arg, &mut fl)?;
            if u16::from_le_bytes([fl[0], fl[1]]) > 2 {
                return Err(EINVAL);
            }
            Ok(0)
        }
        // POSIX record locks (F_GETLK 5, F_SETLK 6, F_SETLKW 7) and open-file-description locks
        // (F_OFD_GETLK 36, F_OFD_SETLK 37, F_OFD_SETLKW 38).  Like flock above, the locks are not
        // tracked: every request is granted and F_GETLK reports "no conflicting lock".  Enough for
        // sqlite (libchewing's user dictionary), which otherwise fails with EINVAL.
        5 | 6 | 7 | 36 | 37 | 38 => {
            file(p, fd)?;
            let mut fl = [0u8; 32]; // struct flock: l_type i16, l_whence i16, l_start i64, l_len i64, l_pid i32
            uread(p, arg, &mut fl)?;
            let l_type = i16::from_le_bytes([fl[0], fl[1]]);
            let whence = i16::from_le_bytes([fl[2], fl[3]]);
            if !(0..=2).contains(&l_type) || !(0..=2).contains(&whence) {
                return Err(EINVAL); // F_RDLCK 0, F_WRLCK 1, F_UNLCK 2; SEEK_SET/CUR/END
            }
            if cmd == 5 || cmd == 36 {
                uwrite(p, arg, &2i16.to_le_bytes())?; // l_type = F_UNLCK: nothing in the way
            }
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

/// `chroot(path)`: root only (CAP_SYS_CHROOT).  Paths of the caller are resolved from the new root from now on (`..` and absolute
/// symlinks cannot leave it) and /proc and /sys disappear; the working directory outside the new root is treated as the root.
/// Like on Linux, a process that stays root can still escape (mount, mknod, a second chroot): drop to an unprivileged uid next.
fn sys_chroot(p: &Process, path: u64) -> SysResult {
    if p.cred.lock().euid != 0 {
        return Err(EPERM);
    }
    let path = uread_path(p, path)?;
    let base = p.cwd.lock().clone();
    let dir = fs::directory_path(&base, &path)?;
    if fs::procfs::covers(&dir) {
        return Err(EINVAL);
    }
    // the path was resolved through the caller's current root, so the result is a global canonical path inside it
    *p.root.lock() = dir.clone();
    task::CHROOTED.store(true, Ordering::Relaxed);
    Ok(0)
}

/// The working directory as the process sees it (below its root).
/// Both locks are held (cwd, then root: the only place that takes two) so the pair is a snapshot that existed: chdir and
/// chroot each write one field, so a reader that took them one after the other could combine a cwd and a root that
/// were never current together.  Also used by the lock-free `getcwd` (fast.rs).
pub(crate) fn visible_cwd(p: &Process) -> String {
    let cwd_g = p.cwd.lock();
    let root_g = p.root.lock();
    let (cwd, root) = (cwd_g.as_str(), root_g.as_str());
    if root == "/" {
        return String::from(cwd);
    }
    match cwd.strip_prefix(root) {
        Some("") => String::from("/"),
        Some(r) if r.starts_with('/') => String::from(r),
        _ => String::from("/"), // outside the root: walks start at the root then (see ramfs::walk)
    }
}

fn sys_getcwd(p: &Process, buf: u64, size: u64) -> SysResult {
    let cwd = visible_cwd(p);
    if cwd.len() as u64 + 1 > size {
        return Err(ERANGE);
    }
    uwrite(p, buf, cwd.as_bytes())?;
    uwrite(p, buf + cwd.len() as u64, &[0])?;
    Ok(cwd.len() as u64 + 1)
}

fn sys_chdir(p: &Process, path: u64) -> SysResult {
    let path = uread_path(p, path)?;
    let base = p.cwd.lock().clone();
    let dir = fs::directory_path(&base, &path)?;
    if !fs::procfs::covers(&dir) {
        ramfs::permission(&ramfs::lookup(&base, &path, true)?.inode, ramfs::MAY_EXEC)?;
    }
    *p.cwd.lock() = dir;
    Ok(0)
}

fn sys_fchdir(p: &Process, fd: u64) -> SysResult {
    let f = file(p, fd)?;
    if !f.is_dir() {
        return Err(ENOTDIR);
    }
    *p.cwd.lock() = f.path.clone();
    Ok(0)
}

fn sys_mkdir(p: &Process, dirfd: u64, path: u64, mode: u64) -> SysResult {
    let path = uread_path(p, path)?;
    let base = at_base(p, dirfd)?;
    // Linux: mkdir of "." / ".." (or "x/.") is EEXIST, not EINVAL.  GNU tar and dpkg-deb extract the "./" entry of control.tar this way.
    if matches!(path.trim_end_matches('/').rsplit('/').next(), Some(".") | Some("..")) {
        ramfs::lookup(&base, &path, true)?;
        return Err(EEXIST);
    }
    if let Some(r) = fs::cgroup_dir_op(&base, &path, false) {
        return r.map(|_| 0);
    }
    fs::check_writable(&base, &path)?;
    let (dir, name) = ramfs::lookup_parent(&base, &path)?;
    let mode = mode as u32 & 0o7777 & !p.umask.load(Ordering::Relaxed);
    ramfs::create(&dir.inode, &name, ramfs::new_dir(), mode).map(|_| 0)
}

fn sys_unlink(p: &Process, dirfd: u64, path: u64, flags: u64) -> SysResult {
    let path = uread_path(p, path)?;
    let base = at_base(p, dirfd)?;
    if flags & AT_REMOVEDIR != 0
        && let Some(r) = fs::cgroup_dir_op(&base, &path, true)
    {
        return r.map(|_| 0);
    }
    fs::check_writable(&base, &path)?;
    let (dir, name) = ramfs::lookup_parent(&base, &path)?;
    ramfs::remove(&dir.inode, &name, flags & AT_REMOVEDIR != 0).map(|_| 0)
}

fn sys_rename(p: &Process, old_dirfd: u64, old: u64, new_dirfd: u64, new: u64) -> SysResult {
    let old = uread_path(p, old)?;
    let new = uread_path(p, new)?;
    fs::check_writable(&at_base(p, old_dirfd)?, &old)?;
    fs::check_writable(&at_base(p, new_dirfd)?, &new)?;
    let (old_dir, old_name) = ramfs::lookup_parent(&at_base(p, old_dirfd)?, &old)?;
    let (new_dir, new_name) = ramfs::lookup_parent(&at_base(p, new_dirfd)?, &new)?;
    // A directory must not be moved underneath itself (it would become unreachable).
    let mut old_full = old_dir.path.clone();
    if !old_full.ends_with('/') {
        old_full.push('/');
    }
    old_full.push_str(&old_name);
    old_full.push('/');
    let mut new_full = new_dir.path.clone();
    new_full.push('/');
    if new_full.starts_with(&old_full) {
        return Err(EINVAL);
    }
    ramfs::rename(&old_dir.inode, &old_name, &new_dir.inode, &new_name).map(|_| 0)
}

/// `link` / `linkat`: another name for an existing file.
fn sys_link(p: &Process, old_dirfd: u64, old: u64, new_dirfd: u64, new: u64, flags: u64) -> SysResult {
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    let old = uread_path(p, old)?;
    let new = uread_path(p, new)?;
    let new_base = at_base(p, new_dirfd)?;
    fs::check_writable(&new_base, &new)?;
    let source = if old.is_empty() && flags & AT_EMPTY_PATH != 0 {
        file(p, old_dirfd)?.inode().cloned().ok_or(EBADF)?
    } else {
        let old_base = at_base(p, old_dirfd)?;
        ramfs::lookup(&old_base, &old, flags & AT_SYMLINK_FOLLOW != 0)?.inode
    };
    let (dir, name) = ramfs::lookup_parent(&new_base, &new)?;
    ramfs::link(&dir.inode, &name, source).map(|_| 0)
}

fn sys_symlink(p: &Process, target: u64, dirfd: u64, link: u64) -> SysResult {
    let target = uread_path(p, target)?;
    let link = uread_path(p, link)?;
    if target.is_empty() {
        return Err(ENOENT);
    }
    let base = at_base(p, dirfd)?;
    fs::check_writable(&base, &link)?;
    let (dir, name) = ramfs::lookup_parent(&base, &link)?;
    ramfs::create(&dir.inode, &name, Kind::Symlink(target), 0o777).map(|_| 0)
}

fn sys_readlink(p: &Process, dirfd: u64, path: u64, buf: u64, size: u64) -> SysResult {
    let path = uread_path(p, path)?;
    if path.is_empty() {
        // readlinkat(fd, "") on an O_PATH|O_NOFOLLOW descriptor of a symlink.
        let f = file(p, dirfd)?;
        if let Some(l) = f.as_object::<fs::sysfs::LinkFd>() {
            let n = l.target.len().min(size as usize);
            uwrite(p, buf, &l.target.as_bytes()[..n])?;
            return Ok(n as u64);
        }
        if let fs::Node::Inode(i) = &f.node {
            if let ramfs::Kind::Symlink(t) = &i.kind {
                let n = t.len().min(size as usize);
                uwrite(p, buf, &t.as_bytes()[..n])?;
                return Ok(n as u64);
            }
        }
        return Err(ENOENT);
    }
    let base = at_base(p, dirfd)?;
    let target = fs::readlink_path(&base, &path)?;
    let n = target.len().min(size as usize);
    uwrite(p, buf, &target.as_bytes()[..n])?;
    Ok(n as u64)
}

fn sys_chmod(p: &Process, dirfd: u64, path: u64, mode: u64) -> SysResult {
    let path = uread_path(p, path)?;
    let base = at_base(p, dirfd)?;
    let found = ramfs::lookup(&base, &path, true)?;
    if !ramfs::is_owner(&found.inode) {
        return Err(EPERM);
    }
    ramfs::set_attr(&found.inode, Attr { perm: Some(chmod_perm(&found.inode, mode as u32)), ..Attr::default() })?;
    if inotify::active() {
        inotify::emit(&found.inode, inotify::IN_ATTRIB, None, 0);
        // Also reported to a watch on the containing directory, with the name.
        if let Ok((dir, name)) = ramfs::lookup_global("/", &found.path.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d }), true).map(|r| (r, found.path.rsplit_once('/').map_or(String::new(), |(_, n)| String::from(n)))) {
            inotify::emit(&dir.inode, inotify::IN_ATTRIB, Some(&name), 0);
        }
    }
    Ok(0)
}

fn sys_getdents64(p: &Process, fd: u64, buf: u64, size: u64) -> SysResult {
    let f = file(p, fd)?;
    let records = f.getdents((size as usize).min(IO_CHUNK))?;
    uwrite(p, buf, &records)?;
    Ok(records.len() as u64)
}

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

fn sys_mmap(p: &Process, addr: u64, len: u64, prot: u64, flags: u64, fd: u64, offset: u64) -> SysResult {
    const MAP_TYPE: u64 = 0x0f;
    const MAP_SHARED: u64 = 0x01;
    const MAP_PRIVATE: u64 = 0x02;
    const MAP_SHARED_VALIDATE: u64 = 0x03;
    const MAP_FIXED: u64 = 0x10;
    const MAP_ANONYMOUS: u64 = 0x20;
    const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
    const MAP_32BIT: u64 = 0x40;
    const MAP_HUGETLB: u64 = 0x4_0000;
    const MAP_LOCKED: u64 = 0x2000;
    const MAP_POPULATE: u64 = 0x8000;

    if len == 0 {
        return Err(EINVAL);
    }
    // No huge pages are reserved (/proc/meminfo: HugePages_Total 0), so, like Linux in that state: ENOMEM.
    if flags & MAP_HUGETLB != 0 {
        return Err(ENOMEM);
    }
    if len > USER_MAX {
        return Err(ENOMEM);
    }
    let len = page_up(len).ok_or(ENOMEM)?;
    let prot = Prot::from_linux_wx(prot)?; // W+X: EACCES in map() unless the process opted in (prctl PR_POMELO_ALLOW_WX)
    let shared = match flags & MAP_TYPE {
        MAP_PRIVATE => false,
        MAP_SHARED | MAP_SHARED_VALIDATE => true,
        _ => return Err(EINVAL),
    };
    let backing = if flags & MAP_ANONYMOUS != 0 {
        if shared {
            // Shared anonymous memory is an unnamed in-memory file.
            let memfd = File::memfd()?;
            memfd.truncate(len)?;
            Backing::File { inode: memfd.mappable()?.clone(), offset: 0, shared: true, name: "/dev/zero (deleted)".into(), wmap: None }
        } else {
            Backing::Anon
        }
    } else {
        let f = file(p, fd)?;
        if f.is_dev_zero() && !shared {
            Backing::Anon
        } else if let Some(a) = f.as_object::<crate::drivers::audio::AudioFile>() {
            audio::mmap(a, offset, prot.exec())?
        } else if let Some(d) = f.as_object::<crate::drivers::devhost::DevFile>() {
            devhost::mmap(d, offset, len, prot)?
        } else if let Some(d) = f.as_object::<crate::drivers::netproxy::ProxyFile>() {
            netproxy::mmap(d, offset, prot)?
        } else if let Some(b) = crate::virt::mmap(&f, offset, len, prot, shared) {
            b?
        } else if let Some(b) = crate::drivers::drm::mmap(&f, offset, len, prot.exec()) {
            b?
        } else if let Some(v) = f.as_object::<crate::drivers::usb::uvc::VideoFile>() {
            // V4L2 capture buffers (physically contiguous kernel memory that stays allocated).
            if !shared || prot.exec() {
                return Err(EINVAL);
            }
            let (base, region) = crate::drivers::usb::uvc::mmap_region(v, offset, len)?;
            Backing::Device { base, len: region, name: "/dev/video0".into(), keep: None, hold: None, segs: None, cache: None }
        } else if f.is_framebuffer() {
            let fb = crate::drivers::display::framebuffer().ok_or(ENODEV)?;
            if offset % PAGE_SIZE != 0 || offset >= fb.size() || prot.exec() {
                return Err(EINVAL);
            }
            // The mapping may extend to the end of the last page of the frame buffer, not beyond.
            Backing::Device { base: fb.phys + offset, len: page_up(fb.size()).ok_or(EINVAL)? - offset, name: "/dev/fb0".into(), keep: None, hold: None, segs: None, cache: None }
        } else {
            if offset % PAGE_SIZE != 0 {
                return Err(EINVAL);
            }
            if f.flags() & fs::O_ACCMODE == fs::O_WRONLY {
                return Err(EACCES); // mappings always need read access
            }
            if shared && prot.write() && !f.writable() {
                return Err(EACCES);
            }
            let inode = f.mappable()?.clone();
            let mut wmap = None;
            if shared && prot.write() {
                // Stores through the mapping bypass the kernel: while the mapping exists the
                // whole cached file counts as potentially dirty (the guard ends that when the
                // last mapping is gone, after marking every cached page dirty one final time).
                ramfs::check_writable_fs(&inode)?;
                if inode.iflags.load(core::sync::atomic::Ordering::Relaxed) != 0 {
                    return Err(EPERM); // immutable / append-only files cannot be written through a mapping
                }
                wmap = ramfs::WritableMap::new(&inode);
                ramfs::note_dirty(&inode);
            }
            Backing::File { inode, offset, shared, name: f.describe().as_str().into(), wmap }
        }
    };
    let mut guard = p.mm.lock();
    let mm = guard.as_mut().ok_or(EFAULT)?;
    let start = if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 {
        if addr % PAGE_SIZE != 0 {
            return Err(EINVAL);
        }
        let end = addr.checked_add(len).ok_or(ENOMEM)?;
        if flags & MAP_FIXED_NOREPLACE != 0 && !mm.range_is_free(addr, end) {
            return Err(EEXIST);
        }
        addr
    } else {
        if flags & MAP_32BIT != 0 {
            // Below 4 GiB, for 32-bit (compatibility mode) processes; the first 64 KiB stay unmapped.
            mm.find_free_below(len, 0x1_0000_0000).filter(|&a| a >= 0x1_0000).ok_or(ENOMEM)?
        } else {
            mm.find_free(len).ok_or(ENOMEM)?
        }
    };
    let lock = flags & MAP_LOCKED != 0;
    if !vm_limit_ok(p, mm, len, !shared && prot.write()) {
        return Err(ENOMEM); // RLIMIT_AS / RLIMIT_DATA
    }
    if (lock || mm.lock_future()) && !memlock_capable(p) && mm.locked_bytes() + len > p.memlock[0].load(Ordering::Relaxed) {
        return Err(EAGAIN);
    }
    let start = mm.map(start, len, prot, backing)?;
    if lock {
        mm.set_lock(start, start + len, true);
    }
    drop(guard);
    if flags & (MAP_POPULATE | MAP_LOCKED) != 0 {
        // Like Linux: errors while populating are not reported by mmap; private writable mappings are written to (copied).
        let _ = populate_range(p, start, start + len, prot.write() && !shared, true);
    }
    Ok(start)
}

/// CAP_IPC_LOCK stand-in: root may lock without limit.
fn memlock_capable(p: &Process) -> bool {
    p.cred.lock().euid == 0
}

/// Make `[start, end)` present: read the file pages into the page cache first without holding the address-space lock
/// (the lock is a spin lock and a disk read can take milliseconds), then map them.
fn populate_range(p: &Process, start: u64, end: u64, write: bool, anon: bool) -> Result<(), Errno> {
    let ranges = p.mm.read().as_ref().ok_or(EFAULT)?.file_ranges(start, end);
    for (inode, first, count) in ranges {
        for pg in first..first + count {
            if inode.file_page_mmap(pg).is_err() {
                break; // out of memory or a read error: the mapping pass below reports or skips it
            }
        }
    }
    p.mm.lock().as_mut().ok_or(EFAULT)?.populate(start, end, write, anon)
}

/// madvise(2).  Only DONTNEED (drop the pages), WILLNEED (read file pages in and map them) and POPULATE_READ / POPULATE_WRITE
/// do anything; the other hints are accepted and ignored, unknown ones are EINVAL.
/// `posix_fadvise` (fadvise64): advisory, except that WILLNEED queues the range for the background prefetch (fs/prefetch.rs).
fn sys_fadvise(p: &Process, fd: u64, offset: u64, len: u64, advice: u64) -> SysResult {
    const POSIX_FADV_WILLNEED: u64 = 3;
    let f = file(p, fd)?;
    if matches!(f.node, fs::Node::PipeRead(_) | fs::Node::PipeWrite(_)) {
        return Err(ESPIPE);
    }
    if advice > 5 {
        return Err(EINVAL);
    }
    if (offset as i64) < 0 || (len as i64) < 0 {
        return Err(EINVAL);
    }
    if advice == POSIX_FADV_WILLNEED
        && let fs::Node::Inode(i) = &f.node
    {
        fs::prefetch::queue_range(i, offset, len);
    }
    Ok(0)
}

/// `readahead(fd, offset, count)`: like WILLNEED (the pages are read in the background; Linux returns once they are queued).
fn sys_readahead(p: &Process, fd: u64, offset: u64, count: u64) -> SysResult {
    let f = file(p, fd)?;
    match &f.node {
        fs::Node::Inode(i) if matches!(i.kind, ramfs::Kind::File(_)) => {
            if (offset as i64) < 0 {
                return Err(EINVAL);
            }
            if count != 0 {
                fs::prefetch::queue_range(i, offset, count);
            }
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

fn sys_madvise(p: &Process, addr: u64, len: u64, advice: u64) -> SysResult {
    const MADV_WILLNEED: u64 = 3;
    const MADV_DONTNEED: u64 = 4;
    const MADV_POPULATE_READ: u64 = 22;
    const MADV_POPULATE_WRITE: u64 = 23;
    const MADV_FREE: u64 = 8;
    const MADV_HUGEPAGE: u64 = 14;
    const MADV_NOHUGEPAGE: u64 = 15;
    if addr % PAGE_SIZE != 0 {
        return Err(EINVAL);
    }
    if !matches!(advice, 0..=25 | 100 | 101) {
        return Err(EINVAL);
    }
    let len = page_up(len).ok_or(ENOMEM)?;
    if len == 0 {
        return Ok(0);
    }
    let end = addr.checked_add(len).filter(|&e| e <= USER_MAX).ok_or(ENOMEM)?;
    match advice {
        MADV_DONTNEED => p.mm.lock().as_mut().ok_or(EFAULT)?.discard(addr, len).map(|_| 0),
        MADV_WILLNEED | MADV_POPULATE_READ | MADV_POPULATE_WRITE => {
            if !p.mm.read().as_ref().ok_or(EFAULT)?.range_is_mapped(addr, end) {
                return Err(ENOMEM);
            }
            if advice == MADV_WILLNEED {
                let _ = populate_range(p, addr, end, false, false); // advisory: failures are not reported
                Ok(0)
            } else {
                populate_range(p, addr, end, advice == MADV_POPULATE_WRITE, true).map(|_| 0)
            }
        }
        MADV_HUGEPAGE | MADV_NOHUGEPAGE => p.mm.lock().as_mut().ok_or(EFAULT)?.set_thp(addr, len, if advice == MADV_HUGEPAGE { 1 } else { 2 }).map(|_| 0),
        MADV_FREE => {
            // Lazy free of private anonymous memory.  "The pages may be reclaimed at any time, contents then read as zero"
            // is satisfied by dropping them now (the same as DONTNEED); locked memory and non-anonymous mappings are EINVAL.
            let mut guard = p.mm.lock();
            let mm = guard.as_mut().ok_or(EFAULT)?;
            if !mm.range_is_mapped(addr, end) {
                return Err(ENOMEM);
            }
            if !mm.range_is_anon(addr, end) {
                return Err(EINVAL);
            }
            mm.discard(addr, len).map(|_| 0)
        }
        // NORMAL / RANDOM / SEQUENTIAL / COLD / PAGEOUT / MERGEABLE ...: the range must be mapped; the hints themselves are
        // accepted and ignored (there is no swap, and file pages of a mapping are trimmed by the page-cache reclaim anyway).
        _ => Ok(0),
    }
}

/// The page range of mlock(2) / munlock(2): the start is rounded down, the length up.
fn lock_range(addr: u64, len: u64) -> Result<(u64, u64), Errno> {
    let start = addr & !(PAGE_SIZE - 1);
    let len = page_up(len.checked_add(addr - start).ok_or(ENOMEM)?).ok_or(ENOMEM)?;
    let end = start.checked_add(len).filter(|&e| e <= USER_MAX).ok_or(ENOMEM)?;
    Ok((start, end))
}

/// mlock(2) / mlock2(2).  Nothing is reclaimed from the page cache and there is no swap, so locking only has to be recorded
/// (VmLck, RLIMIT_MEMLOCK) and the pages made present; MLOCK_ONFAULT skips the second.  Unlike Linux, a range with a hole
/// is refused before anything is locked.
fn sys_mlock(p: &Process, addr: u64, len: u64, onfault: bool) -> SysResult {
    if len == 0 {
        return Ok(0);
    }
    let cap = memlock_capable(p);
    let limit = p.memlock[0].load(Ordering::Relaxed);
    if !cap && limit == 0 {
        return Err(EPERM);
    }
    let (start, end) = lock_range(addr, len)?;
    {
        let mut guard = p.mm.lock();
        let mm = guard.as_mut().ok_or(EFAULT)?;
        if !mm.range_is_mapped(start, end) {
            return Err(ENOMEM);
        }
        if !cap {
            // Part of the range may be locked already.
            let new = (end - start) - mm.locked_bytes_in(start, end);
            if mm.locked_bytes() + new > limit {
                return Err(ENOMEM);
            }
        }
        mm.set_lock(start, end, true);
    }
    if !onfault {
        populate_range(p, start, end, false, true)?;
    }
    Ok(0)
}

fn sys_munlock(p: &Process, addr: u64, len: u64) -> SysResult {
    if len == 0 {
        return Ok(0);
    }
    let (start, end) = lock_range(addr, len)?;
    let mut guard = p.mm.lock();
    let mm = guard.as_mut().ok_or(EFAULT)?;
    if !mm.range_is_mapped(start, end) {
        return Err(ENOMEM);
    }
    mm.set_lock(start, end, false);
    Ok(0)
}

fn sys_mlockall(p: &Process, flags: u64) -> SysResult {
    const MCL_CURRENT: u64 = 1;
    const MCL_FUTURE: u64 = 2;
    const MCL_ONFAULT: u64 = 4;
    if flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0 || flags & (MCL_CURRENT | MCL_FUTURE) == 0 {
        return Err(EINVAL);
    }
    let cap = memlock_capable(p);
    let limit = p.memlock[0].load(Ordering::Relaxed);
    if !cap && limit == 0 {
        return Err(EPERM);
    }
    {
        let mut guard = p.mm.lock();
        let mm = guard.as_mut().ok_or(EFAULT)?;
        if flags & MCL_CURRENT != 0 && !cap && mm.total_bytes() > limit {
            return Err(ENOMEM);
        }
        mm.set_lock_future(flags & MCL_FUTURE != 0);
        if flags & MCL_CURRENT != 0 {
            mm.set_lock_all(true);
        }
    }
    if flags & MCL_CURRENT != 0 && flags & MCL_ONFAULT == 0 {
        let _ = populate_range(p, crate::mm::vm::USER_MIN, USER_MAX, false, true);
    }
    Ok(0)
}

fn sys_munlockall(p: &Process) -> SysResult {
    let mut guard = p.mm.lock();
    let mm = guard.as_mut().ok_or(EFAULT)?;
    mm.set_lock_future(false);
    mm.set_lock_all(false);
    Ok(0)
}

fn sys_memfd_create(p: &Process, name: u64, flags: u64) -> SysResult {
    const MFD_CLOEXEC: u64 = 1;
    const MFD_ALLOW_SEALING: u64 = 2;
    if flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING) != 0 {
        return Err(EINVAL);
    }
    uread_cstr(p, name, 255)?; // validated; the name is only a debugging label
    let f = File::memfd()?;
    p.files.lock().install(f, flags & MFD_CLOEXEC != 0, 0)
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

fn sys_clone(tf: &TrapFrame, flags: u64, stack: u64, parent_tid: u64, child_tid: u64, tls: u64) -> SysResult {
    const CSIGNAL: u64 = 0xff;
    const CLONE_VM: u64 = 0x100;
    const CLONE_FS: u64 = 0x200;
    const CLONE_FILES: u64 = 0x400;
    const CLONE_SIGHAND: u64 = 0x800;
    const CLONE_VFORK: u64 = 0x4000;
    const CLONE_THREAD: u64 = 0x1_0000;
    const CLONE_SYSVSEM: u64 = 0x4_0000;
    const CLONE_SETTLS: u64 = 0x8_0000;
    const CLONE_PARENT_SETTID: u64 = 0x10_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
    const CLONE_DETACHED: u64 = 0x40_0000;
    const CLONE_CHILD_SETTID: u64 = 0x100_0000;
    const TID_FLAGS: u64 = CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    /// What pthread_create asks for: a thread sharing everything.
    const THREAD: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

    if flags & CLONE_SETTLS != 0 && tls >= USER_MAX {
        return Err(EPERM); // must never reach WRMSR
    }
    let args = CloneArgs {
        stack,
        tls: (flags & CLONE_SETTLS != 0).then_some(tls),
        parent_tid: if flags & CLONE_PARENT_SETTID != 0 { parent_tid } else { 0 },
        child_set_tid: if flags & CLONE_CHILD_SETTID != 0 { child_tid } else { 0 },
        child_clear_tid: if flags & CLONE_CHILD_CLEARTID != 0 { child_tid } else { 0 },
    };
    let rest = flags & !(CSIGNAL | TID_FLAGS | CLONE_SYSVSEM | CLONE_DETACHED);
    if rest == THREAD {
        if stack == 0 {
            return Err(EINVAL);
        }
        return task::spawn_thread(tf, &args).map(|tid| tid as u64);
    }
    // fork()-style, and vfork()-style (CLONE_VM | CLONE_VFORK): a new process.
    // A vfork child gets a private copy-on-write address space instead of
    // borrowing the parent's, so it must not keep the parent's stack pointer
    // semantics beyond what fork gives.
    if rest == 0 || rest == CLONE_VM | CLONE_VFORK {
        return task::fork(tf, &args).map(|pid| pid as u64);
    }
    Err(ENOSYS) // partial sharing, namespaces, ...
}

fn sys_execve(p: &Process, tf: &mut TrapFrame, path: u64, argv: u64, envp: u64) -> Result<Flow, Errno> {
    let path = uread_path(p, path)?;
    let mut budget = exec::MAX_ARG_BYTES;
    let mut argv = uread_strings(p, argv, &mut budget)?;
    let envp = uread_strings(p, envp, &mut budget)?;
    if argv.is_empty() {
        argv.push(path.as_bytes().to_vec());
    }
    exec::execve(&path, &argv, &envp, tf)?;
    Ok(Flow::Resume)
}

/// `getrusage(2)`: RUSAGE_SELF (0), RUSAGE_CHILDREN (-1), RUSAGE_THREAD (1; the whole process's numbers, the kernel
/// keeps CPU time and fault counts per process).
fn sys_getrusage(p: &Process, who: i64, buf: u64) -> SysResult {
    let usage = match who {
        0 | 1 => p.rusage(),
        -1 => *p.children.lock(),
        _ => return Err(EINVAL),
    };
    uwrite(p, buf, &usage.to_bytes())?;
    Ok(0)
}

fn sys_wait4(p: &Process, pid: u64, status: u64, options: u64, rusage: u64) -> SysResult {
    const WNOHANG: u64 = 1;
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;
    // __WALL (wait for clone and non-clone children alike: every child here is both) and __WNOTHREAD (only this thread's children:
    // children belong to the process here) change nothing; sudo's pty monitor waits with __WALL|WUNTRACED|WNOHANG.
    const WALL: u64 = 0x4000_0000;
    const WNOTHREAD: u64 = 0x2000_0000;
    if options & !(WNOHANG | WUNTRACED | WCONTINUED | WALL | WNOTHREAD) != 0 {
        return Err(EINVAL);
    }
    let found =
        task::wait_usage(pid as i32 as i64, options & WNOHANG != 0, options & WUNTRACED != 0, options & WCONTINUED != 0)?;
    match found {
        None => Ok(0),
        Some((child, event, usage)) => {
            if status != 0 {
                uwrite(p, status, &event.wait_status().to_le_bytes())?;
            }
            if rusage != 0 {
                uwrite(p, rusage, &usage.to_bytes())?;
            }
            Ok(child as u64)
        }
    }
}

/// `tkill` / `tgkill`: signal one specific thread.
fn sys_tkill(tgid: Option<u64>, tid: u64, sig: u64) -> SysResult {
    if sig > signal::NSIG as u64 {
        return Err(EINVAL);
    }
    let thread = task::find_thread(tid as u32).ok_or(ESRCH)?;
    if tgid.is_some_and(|g| g != thread.proc.pid as u64) {
        return Err(ESRCH);
    }
    {
        // the same permission rule as kill(2): root, or one of our ids matches the target's real / saved uid
        let me = task::current();
        let cred = me.cred.lock().clone();
        let theirs = thread.proc.cred.lock();
        if cred.euid != 0 && ![cred.ruid, cred.euid].iter().any(|u| *u == theirs.ruid || *u == theirs.suid) {
            return Err(EPERM);
        }
    }
    if sig != 0 {
        signal::send_thread(&thread, sig as i32);
    }
    Ok(0)
}

fn sys_kill(target: i64, sig: u64) -> SysResult {
    if sig > signal::NSIG as u64 {
        return Err(EINVAL);
    }
    task::kill(target, sig as i32).map(|_| 0)
}

fn sys_fd_copy(p: &Process, src_pid: u64, src_fd: u64, dst_pid: u64, flags: u64) -> SysResult {
    if flags & !3 != 0 || src_pid > u32::MAX as u64 || dst_pid > u32::MAX as u64 {
        return Err(EINVAL);
    }
    let me = p.cred.lock().euid;
    let resolve = |pid: u64| -> Result<Option<Arc<Process>>, Errno> {
        if pid == 0 || pid == p.pid as u64 {
            return Ok(None);
        }
        let q = task::find_process(pid as u32).ok_or(ESRCH)?;
        let (r, e) = {
            let c = q.cred.lock();
            (c.ruid, c.euid)
        };
        if me != 0 && (r != me || e != me) {
            return Err(EPERM);
        }
        Ok(Some(q))
    };
    let src = resolve(src_pid)?;
    let dst = resolve(dst_pid)?;
    let f = match &src {
        Some(q) => q.files.lock().get(src_fd)?,
        None => file(p, src_fd)?,
    };
    let fd = match &dst {
        Some(q) => q.files.lock().install(f, flags & 1 != 0, 3)?,
        None => p.files.lock().install(f, flags & 1 != 0, 3)?,
    };
    if flags & 2 != 0 {
        // DUPLICATE_CLOSE_SOURCE
        let closed = match &src {
            Some(q) => q.files.lock().close(src_fd),
            None => p.files.lock().close(src_fd),
        };
        drop(closed);
    }
    Ok(fd)
}

fn sys_setpgid(p: &Process, pid: u64, pgid: u64) -> SysResult {
    let pid = if pid == 0 { p.pid } else { pid as u32 };
    let pgid = if pgid == 0 { pid } else { pgid as u32 };
    task::set_pgid(pid, pgid).map(|_| 0)
}

fn sys_arch_prctl(p: &Process, code: u64, addr: u64) -> SysResult {
    const ARCH_SET_GS: u64 = 0x1001;
    const ARCH_SET_FS: u64 = 0x1002;
    const ARCH_GET_FS: u64 = 0x1003;
    const ARCH_GET_GS: u64 = 0x1004;
    match code {
        ARCH_SET_FS | ARCH_SET_GS => {
            // A non-canonical or kernel address must never reach WRMSR.
            if addr >= USER_MAX {
                return Err(EPERM);
            }
            let t = task::current_thread();
            if code == ARCH_SET_FS {
                t.fs_base.store(addr, Ordering::Relaxed);
                unsafe { cpu::wrmsr(cpu::MSR_FS_BASE, addr) };
            } else {
                t.gs_base.store(addr, Ordering::Relaxed);
                unsafe { cpu::wrmsr(cpu::MSR_KERNEL_GS_BASE, addr) };
            }
            Ok(0)
        }
        ARCH_GET_FS => {
            let base = task::current_thread().fs_base.load(Ordering::Relaxed);
            uwrite(p, addr, &base.to_le_bytes()).map(|_| 0)
        }
        ARCH_GET_GS => {
            let base = task::current_thread().gs_base.load(Ordering::Relaxed);
            uwrite(p, addr, &base.to_le_bytes()).map(|_| 0)
        }
        _ => Err(EINVAL),
    }
}

/// (soft, hard) limit `r` (< RLIM_COUNT) of `t`: atomics only (also used by the lock-free path in fast.rs).
pub(super) fn rlimit_get(t: &Process, r: usize) -> (u64, u64) {
    const RLIMIT_NICE: usize = 13;
    match r {
        task::RLIMIT_MEMLOCK => (t.memlock[0].load(Ordering::Relaxed), t.memlock[1].load(Ordering::Relaxed)),
        RLIMIT_NICE => (0, 0), // nice can be raised but never lowered without euid 0 (docs/scheduler.md)
        _ => (t.rlim[r][0].load(Ordering::Relaxed), t.rlim[r][1].load(Ordering::Relaxed)),
    }
}

fn sys_prlimit64(p: &Process, pid: u64, resource: u64, new: u64, old: u64) -> SysResult {
    use task::{RLIMIT_CPU, RLIMIT_MEMLOCK, RLIM_COUNT, RLIM_INF};
    const RLIMIT_NICE: usize = 13;
    let other;
    let t: &Process = if pid == 0 || pid == p.pid as u64 {
        p
    } else {
        other = task::find_process(pid as u32).ok_or(ESRCH)?;
        let (me, them) = (p.cred.lock().clone(), other.cred.lock().clone());
        // Like Linux without CAP_SYS_RESOURCE: only a process whose ids all match the target's real ids may touch its limits.
        if me.euid != 0 && (me.euid != them.ruid || me.ruid != them.ruid || me.suid != them.ruid || me.egid != them.rgid || me.rgid != them.rgid) {
            return Err(EPERM);
        }
        &other
    };
    if resource as usize >= RLIM_COUNT {
        return Err(EINVAL);
    }
    let r = resource as usize;
    let get = |r: usize| rlimit_get(t, r);
    if old != 0 {
        let (cur, max) = get(r);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&cur.to_le_bytes());
        out[8..].copy_from_slice(&max.to_le_bytes());
        uwrite(p, old, &out)?;
    }
    if new != 0 {
        let mut raw = [0u8; 16];
        uread(p, new, &mut raw)?;
        let cur = u64::from_le_bytes(raw[..8].try_into().unwrap_or([0; 8]));
        let max = u64::from_le_bytes(raw[8..].try_into().unwrap_or([0; 8]));
        if cur > max {
            return Err(EINVAL);
        }
        let (_, old_max) = get(r);
        if max > old_max && p.cred.lock().euid != 0 {
            return Err(EPERM); // raising a hard limit needs root (CAP_SYS_RESOURCE)
        }
        match r {
            RLIMIT_MEMLOCK => {
                t.memlock[0].store(cur, Ordering::Relaxed);
                t.memlock[1].store(max, Ordering::Relaxed);
            }
            RLIMIT_NICE => {}
            _ => {
                t.rlim[r][0].store(cur, Ordering::Relaxed);
                t.rlim[r][1].store(max, Ordering::Relaxed);
                if r == task::RLIMIT_NOFILE {
                    t.files.lock().set_limit(cur);
                }
                if r == RLIMIT_CPU && cur != RLIM_INF {
                    task::CPU_LIMITED.store(true, Ordering::Relaxed);
                }
            }
        }
    }
    Ok(0)
}

/// RLIMIT_AS / RLIMIT_DATA: would `extra` more bytes of address space (`data`: private writable memory) go over the limits?
fn vm_limit_ok(p: &Process, mm: &crate::mm::vm::AddressSpace, extra: u64, data: bool) -> bool {
    let a = p.rlim_soft(task::RLIMIT_AS);
    if a != task::RLIM_INF && mm.total_bytes().saturating_add(extra) > a {
        return false;
    }
    let d = p.rlim_soft(task::RLIMIT_DATA);
    !(data && d != task::RLIM_INF && mm.data_stack_bytes().0.saturating_add(extra) > d)
}

fn sys_prctl(p: &Process, option: u64, arg: u64) -> SysResult {
    const PR_SET_DUMPABLE: u64 = 4;
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_GET_KEEPCAPS: u64 = 7;
    const PR_SET_KEEPCAPS: u64 = 8;
    const PR_CAPBSET_READ: u64 = 23;
    const PR_CAPBSET_DROP: u64 = 24;
    const PR_CAP_AMBIENT: u64 = 47;
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    /// Pomelo private: arg 1 = allow this process (and its children, across fork and exec) writable+executable anonymous
    /// mappings (JIT compilers), arg 0 = back to strict W^X; returns the previous setting.
    const PR_POMELO_ALLOW_WX: u64 = 0x504f_4d58;
    match option {
        PR_SET_DUMPABLE => {
            if arg > 1 {
                return Err(EINVAL);
            }
            p.dumpable.store(arg as u8, core::sync::atomic::Ordering::Relaxed);
            Ok(0)
        }
        PR_GET_DUMPABLE => Ok(p.dumpable.load(core::sync::atomic::Ordering::Relaxed) as u64),
        // There is no capability model (privilege is euid == 0, see sys_capget), so these only have to succeed the way libcap/iputils ping expect:
        // ping calls prctl(PR_SET_KEEPCAPS) before dropping privileges and exits on an error.  KEEPCAPS is accepted but not remembered (reads back 0).
        PR_SET_KEEPCAPS => if arg > 1 { Err(EINVAL) } else { Ok(0) },
        PR_GET_KEEPCAPS => Ok(0),
        PR_CAPBSET_READ => if arg <= 40 { Ok(1) } else { Err(EINVAL) },
        PR_CAPBSET_DROP => if arg <= 40 { Ok(0) } else { Err(EINVAL) },
        PR_CAP_AMBIENT => Ok(0), // is_set/raise/lower/clear_all: no ambient set exists, every operation succeeds and reads as empty
        PR_POMELO_ALLOW_WX => {
            let mut mm = p.mm.lock();
            let mm = mm.as_mut().ok_or(EFAULT)?;
            Ok(core::mem::replace(&mut mm.allow_wx, arg != 0) as u64)
        }
        PR_SET_NAME => {
            let name = uread_cstr(p, arg, 4096)?;
            *p.comm.lock() = String::from_utf8_lossy(&name[..name.len().min(15)]).into_owned();
            Ok(0)
        }
        PR_GET_NAME => {
            let mut out = [0u8; 16];
            let comm = p.comm.lock().clone();
            out[..comm.len().min(15)].copy_from_slice(&comm.as_bytes()[..comm.len().min(15)]);
            uwrite(p, arg, &out).map(|_| 0)
        }
        _ => Err(EINVAL),
    }
}

fn sys_futex(p: &Arc<Process>, uaddr: u64, op: u64, val: u64, timeout: u64, uaddr2: u64, val3: u64) -> SysResult {
    const FUTEX_WAIT: u64 = 0;
    const FUTEX_WAKE: u64 = 1;
    const FUTEX_REQUEUE: u64 = 3;
    const FUTEX_CMP_REQUEUE: u64 = 4;
    const FUTEX_WAIT_BITSET: u64 = 9;
    const FUTEX_WAKE_BITSET: u64 = 10;
    const FUTEX_PRIVATE_FLAG: u64 = 128;
    const FUTEX_CLOCK_REALTIME: u64 = 256;
    let private = op & FUTEX_PRIVATE_FLAG != 0;
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    if uaddr >= USER_MAX {
        return Err(EFAULT);
    }
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            // FUTEX_WAIT takes a relative timeout, FUTEX_WAIT_BITSET an absolute one.
            let deadline = if timeout == 0 {
                None
            } else {
                let mut raw = [0u8; 16];
                uread(p, timeout, &mut raw)?;
                let secs = u64::from_le_bytes(raw[..8].try_into().unwrap());
                let nanos = u64::from_le_bytes(raw[8..].try_into().unwrap());
                if nanos >= 1_000_000_000 {
                    return Err(EINVAL);
                }
                let total_ns = secs.saturating_mul(1_000_000_000).saturating_add(nanos);
                if cmd == FUTEX_WAIT {
                    Some(pic::deadline_in_ns(total_ns))
                } else if op & FUTEX_CLOCK_REALTIME != 0 {
                    // An absolute wall-clock time: convert to time since boot.
                    Some(pic::deadline_at_ns(total_ns.saturating_sub(pic::boot_epoch().saturating_mul(1_000_000_000))))
                } else {
                    Some(pic::deadline_at_ns(total_ns))
                }
            };
            futex::wait(uaddr, val as u32, deadline, private).map(|_| 0)
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => Ok(futex::wake(p, uaddr, val as u32, private)),
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if uaddr2 >= USER_MAX {
                return Err(EFAULT);
            }
            // For requeue operations the "timeout" argument is the requeue count.
            let expected = (cmd == FUTEX_CMP_REQUEUE).then_some(val3 as u32);
            futex::requeue(uaddr, val as u32, timeout as u32, uaddr2, expected, private)
        }
        _ => Err(ENOSYS), // priority-inheritance and robust futexes are not supported
    }
}

// ---------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------

fn sys_rt_sigaction(p: &Process, sig: u64, act: u64, oldact: u64, sigsetsize: u64) -> SysResult {
    if sigsetsize != 8 {
        return Err(EINVAL);
    }
    let new = if act != 0 {
        let mut raw = [0u8; 32];
        uread(p, act, &mut raw)?;
        let word = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
        Some(SigAction { handler: word(0), flags: word(1), restorer: word(2), mask: word(3) })
    } else {
        None
    };
    let old = signal::set_action(sig as i32, new)?;
    if oldact != 0 {
        let mut raw = [0u8; 32];
        for (i, v) in [old.handler, old.flags, old.restorer, old.mask].iter().enumerate() {
            raw[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        uwrite(p, oldact, &raw)?;
    }
    Ok(0)
}

fn sys_rt_sigprocmask(p: &Process, how: u64, set: u64, oldset: u64, sigsetsize: u64) -> SysResult {
    if sigsetsize != 8 {
        return Err(EINVAL);
    }
    let thread = task::current_thread();
    let old = thread.mask.lock().blocked;
    if set != 0 {
        let mask = uread_u64(p, set)?;
        let new = match how {
            0 => old | mask,  // SIG_BLOCK
            1 => old & !mask, // SIG_UNBLOCK
            2 => mask,        // SIG_SETMASK
            _ => return Err(EINVAL),
        };
        thread.mask.lock().set_blocked(new);
    }
    if oldset != 0 {
        uwrite(p, oldset, &old.to_le_bytes())?;
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Time and system information
// ---------------------------------------------------------------------------

fn timespec(ticks: u64) -> [u8; 16] {
    // Tick-resolution time since boot (no RTC / TSC clocksource yet).
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&(ticks / pic::HZ).to_le_bytes());
    out[8..].copy_from_slice(&((ticks % pic::HZ) * (1_000_000_000 / pic::HZ)).to_le_bytes());
    out
}

/// `absolute = Some(epoch)`: the request is an absolute time on a clock whose zero is `epoch` seconds before boot.
fn sys_nanosleep(p: &Process, req: u64, rem: u64, absolute: Option<u64>) -> SysResult {
    let mut raw = [0u8; 16];
    uread(p, req, &mut raw)?;
    let secs = u64::from_le_bytes(raw[..8].try_into().unwrap());
    let nanos = u64::from_le_bytes(raw[8..].try_into().unwrap());
    if secs > i64::MAX as u64 || nanos >= 1_000_000_000 {
        return Err(EINVAL);
    }
    let secs = secs.saturating_sub(absolute.unwrap_or(0));
    let total_ns = secs.saturating_mul(1_000_000_000).saturating_add(nanos);
    let absolute = absolute.is_some();
    let thread = task::current_thread();
    let resumed = thread.sleep_resume.swap(0, Ordering::Relaxed);
    let deadline = if resumed != 0 {
        resumed // a re-issued sleep: keep the original deadline
    } else if absolute {
        pic::deadline_at_ns(total_ns)
    } else {
        // Exact with the one-shot timer; else in ticks, +1 because the current tick is already partly over
        // (never sleep short).
        pic::deadline_in_ns(total_ns)
    };
    match task::sleep_until(deadline) {
        Ok(()) => Ok(0),
        Err(e) => {
            thread.sleep_resume.store(deadline.max(1), Ordering::Relaxed);
            if rem != 0 && !absolute {
                let left = pic::deadline_left_ns(deadline);
                let mut ts = [0u8; 16];
                ts[..8].copy_from_slice(&(left / 1_000_000_000).to_le_bytes());
                ts[8..].copy_from_slice(&(left % 1_000_000_000).to_le_bytes());
                let _ = uwrite(p, rem, &ts);
            }
            Err(e)
        }
    }
}

/// The `struct utsname` that `uname` returns (shared with the lock-free path in fast.rs).
pub(super) fn uname_bytes() -> [u8; 65 * 6] {
    // struct utsname: six 65-byte NUL-terminated fields.
    let host = compat::hostname();
    let mut uts = [0u8; 65 * 6];
    let fields: [&[u8]; 6] = [
        b"Linux", // programs key off this to decide they are on a Linux ABI
        host.as_bytes(),
        b"7.3.5-pomelo",
        concat!("Pomelo ", env!("CARGO_PKG_VERSION"), " (Rust)").as_bytes(),
        b"x86_64",
        b"(none)",
    ];
    for (i, f) in fields.iter().enumerate() {
        uts[i * 65..i * 65 + f.len()].copy_from_slice(f);
    }
    uts
}

fn sys_uname(p: &Process, buf: u64) -> SysResult {
    uwrite(p, buf, &uname_bytes()).map(|_| 0)
}

/// `struct statfs` for the file system `inode` lives on.
fn statfs_for(inode: Option<&ramfs::Inode>, sysfs: bool) -> [u8; 120] {
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    let (free, total) = phys::stats();
    let mut stats = fs::backend::FsStats {
        magic: TMPFS_MAGIC,
        block_size: PAGE_SIZE,
        blocks: total as u64,
        blocks_free: free as u64,
        blocks_available: free as u64,
        files: 1 << 20,
        files_free: 1 << 19,
        name_max: 255,
    };
    let mut flags = 0u64;
    if sysfs {
        stats.magic = fs::sysfs::SYSFS_MAGIC; // libudev refuses a /sys that is not sysfs
        stats.blocks = 0;
        stats.blocks_free = 0;
        stats.blocks_available = 0;
        flags = 1 | 2 | 4 | 8; // ST_RDONLY | NOSUID | NODEV | NOEXEC
    }
    if let Some(inode) = inode {
        if let Some(link) = &inode.disk {
            stats = link.fs.stats();
        }
        let mount_flags = fs::mount::flags_of(inode.dev);
        // ST_RDONLY = 1, ST_NOSUID = 2, ST_NODEV = 4, ST_NOEXEC = 8: same bits as MS_*.
        flags = mount_flags & 0xf;
    }
    let mut st = [0u8; 120];
    let fields = [
        stats.magic,
        stats.block_size,
        stats.blocks,
        stats.blocks_free,
        stats.blocks_available,
        stats.files,
        stats.files_free,
    ];
    for (i, v) in fields.iter().enumerate() {
        st[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    st[64..72].copy_from_slice(&stats.name_max.to_le_bytes());
    st[72..80].copy_from_slice(&stats.block_size.to_le_bytes()); // f_frsize
    st[80..88].copy_from_slice(&flags.to_le_bytes());
    st
}

fn sys_mount(p: &Process, source: u64, target: u64, fstype: u64, flags: u64, data: u64) -> SysResult {
    let source = if source != 0 { uread_path(p, source)? } else { String::new() };
    let target = uread_path(p, target)?;
    let fstype = if fstype != 0 { uread_path(p, fstype)? } else { String::new() };
    // The option string is only interpreted for types that have options.
    let data = if data != 0 { String::from_utf8_lossy(&uread_cstr(p, data, 512)?).into_owned() } else { String::new() };
    let cwd = p.cwd.lock().clone();
    fs::mount::mount(&source, &target, &fstype, flags, &data, &cwd).map(|_| 0)
}

fn sys_umount(p: &Process, target: u64, flags: u64) -> SysResult {
    let target = uread_path(p, target)?;
    let cwd = p.cwd.lock().clone();
    fs::mount::umount(&target, flags, &cwd).map(|_| 0)
}

/// syslog(2) / klogctl: read the kernel log ring (what `dmesg` uses; see console::kmsg).
fn sys_syslog(p: &Process, kind: u64, buf: u64, len: u64) -> SysResult {
    match kind {
        // dmesg_restrict: the kernel log is for root (it carries addresses, device and boot details)
        3 | 4 | 2 | 5 if p.cred.lock().euid != 0 => Err(EPERM),
        3 | 4 | 2 => {
            let data = crate::console::kmsg((len as usize).min(1 << 20));
            uwrite(p, buf, &data)?;
            Ok(data.len() as u64)
        }
        9 | 10 => Ok(crate::console::kmsg(usize::MAX).len() as u64),
        0 | 1 | 5 | 6 | 7 | 8 => Ok(0),
        _ => Err(EINVAL),
    }
}

/// The `struct sysinfo` image (shared with the lock-free path): takes `FRAMES` (briefly) and `TABLE` (briefly), nothing else.
pub(crate) fn sysinfo_bytes() -> [u8; 112] {
    let (free, total) = phys::stats();
    let mut si = [0u8; 112];
    si[0..8].copy_from_slice(&(pic::ticks() / pic::HZ).to_le_bytes());
    for i in 0..3 {
        // load averages: 16 fractional bits in sysinfo, 11 in the scheduler
        let l = task::sched::LOAD[i].load(Ordering::Relaxed) << 5;
        si[8 + i * 8..16 + i * 8].copy_from_slice(&l.to_le_bytes());
    }
    si[32..40].copy_from_slice(&(total as u64 * PAGE_SIZE).to_le_bytes());
    si[40..48].copy_from_slice(&(free as u64 * PAGE_SIZE).to_le_bytes());
    si[80..82].copy_from_slice(&(task::count() as u16).to_le_bytes());
    si[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
    si
}

fn sys_sysinfo(p: &Process, buf: u64) -> SysResult {
    uwrite(p, buf, &sysinfo_bytes()).map(|_| 0)
}

fn sys_getrandom(p: &Process, buf: u64, len: u64) -> SysResult {
    let len = (len as usize).min(MAX_IO);
    let mut chunk = [0u8; 256];
    let mut done = 0usize;
    while done < len {
        let n = (len - done).min(chunk.len());
        rng::fill(&mut chunk[..n]);
        let res = uwrite(p, buf.checked_add(done as u64).ok_or(EFAULT)?, &chunk[..n]);
        chunk.fill(0);
        if let Err(e) = res {
            return if done > 0 { Ok(done as u64) } else { Err(e) };
        }
        done += n;
    }
    Ok(done as u64)
}

/// Replace the real-time timer; returns (nanoseconds that were left, old interval).
fn itimer_swap(p: &Process, value_ns: u64, interval_ns: u64) -> (u64, u64) {
    let now = crate::arch::pic::now_ns();
    let at = p.itimer_at.load(Ordering::Relaxed);
    let left = if at == 0 { 0 } else { at.saturating_sub(now).max(1) };
    let old_interval = p.itimer_interval.load(Ordering::Relaxed);
    p.itimer_interval.store(interval_ns, Ordering::Relaxed);
    p.itimer_at.store(if value_ns == 0 { 0 } else { now + value_ns }, Ordering::Relaxed);
    (left, old_interval)
}

fn timeval_ns(raw: &[u8]) -> Result<u64, Errno> {
    let sec = u64::from_le_bytes(raw[..8].try_into().unwrap());
    let usec = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if usec >= 1_000_000 || sec > u64::MAX / 2_000_000_000 {
        return Err(EINVAL);
    }
    Ok(sec * 1_000_000_000 + usec * 1000)
}

fn timeval_bytes(ns: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    out[8..].copy_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
    out
}

fn sys_getitimer(p: &Process, which: u64, curr: u64) -> SysResult {
    if which > 2 {
        return Err(EINVAL);
    }
    let (left, interval) = if which == 0 {
        let at = p.itimer_at.load(Ordering::Relaxed);
        (if at == 0 { 0 } else { at.saturating_sub(crate::arch::pic::now_ns()).max(1) }, p.itimer_interval.load(Ordering::Relaxed))
    } else {
        (0, 0)
    };
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&timeval_bytes(interval));
    out[16..].copy_from_slice(&timeval_bytes(left));
    uwrite(p, curr, &out).map(|_| 0)
}

fn sys_setitimer(p: &Process, which: u64, new: u64, old: u64) -> SysResult {
    if which > 2 {
        return Err(EINVAL);
    }
    let (mut value, mut interval) = (0, 0);
    if new != 0 {
        let mut raw = [0u8; 32];
        uread(p, new, &mut raw)?;
        interval = timeval_ns(&raw[..16])?;
        value = timeval_ns(&raw[16..])?;
    }
    // ITIMER_VIRTUAL and ITIMER_PROF are accepted but never fire.
    let (left, old_interval) = if which == 0 { itimer_swap(p, value, interval) } else { (0, 0) };
    if old != 0 {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&timeval_bytes(old_interval));
        out[16..].copy_from_slice(&timeval_bytes(left));
        uwrite(p, old, &out)?;
    }
    Ok(0)
}

/// `reboot(2)`: records what to do; the kernel acts when init has exited and everything is
/// unmounted (see `kmain`), so the caller (init) still has to `exit(0)` after syncing.
fn sys_reboot(p: &Process, magic1: u64, magic2: u64, cmd: u64) -> SysResult {
    if p.cred.lock().euid != 0 {
        return Err(EPERM);
    }
    if magic1 != 0xfee1_dead || !matches!(magic2, 672274793 | 85072278 | 369367448 | 537993216) {
        return Err(EINVAL);
    }
    use crate::task::RebootAction as A;
    let action = match cmd as u32 {
        0x4321_fedc => A::PowerOff,
        0xcdef_0123 => A::Halt,
        0x0123_4567 => A::Restart,
        0x2152_3456 | 0 | 0x89ab_cdef => return Ok(0), // CAD on/off: nothing to configure
        _ => return Err(EINVAL),
    };
    crate::task::set_reboot_action(action);
    Ok(0)
}
