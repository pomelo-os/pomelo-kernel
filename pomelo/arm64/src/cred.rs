// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Privilege model: capabilities, permission evaluation, access to other processes, per-uid resource accounting.
//!
//! The pure logic (capability set arithmetic, permission bits, sticky / protected rules, the per-uid counter table)
//! lives in the `cred-core` crate (host-tested); this file binds it to the kernel's processes and files.
//!
//! # For driver authors
//!
//! Gate every privileged operation with one call:
//!
//! ```ignore
//! cred::require(Cap::SysAdmin)?;             // Err(EPERM) (and an audit record) unless the caller has the capability
//! cred::require_for(Cap::NetAdmin, "wifi")?; // same, with a short name for /proc/audit (say what is being protected)
//! if cred::capable(Cap::SysRawio) { ... }    // plain test, no audit record
//! ```
//!
//! Which capability: `SysAdmin` for control files that reconfigure the system (wifi / bluetooth control, mounts),
//! `NetAdmin` for network configuration, `SysRawio` for raw device access (i2c, raw block device writes, gps raw
//! I/O), `SysTime` for clocks, `SysBoot` for power / reboot, `Mknod` for creating device nodes, `SysPtrace` for
//! looking into other processes.  A process with uid 0 has all of them unless it dropped them (capset, PR_CAPBSET_DROP,
//! or setuid away from 0), so root-only behaviour is preserved.  `require` is O(1) (one atomic load), allocation
//! free, and safe to call from any syscall context; with no current task (kernel boot code) it allows.
//! Call it once when the file or device is OPENED for writing / controlling, and again in `ioctl` / write handlers that
//! do something more dangerous than the open allows.  Read-only information files should instead rely on the inode
//! mode (0o400 / 0o440 and owner root) which `fs::check_access` enforces for every open.

use crate::errno::*;
use crate::fs::Inode;
use crate::sched;
use crate::task::Process;
use crate::uaccess::{copy_from_user, copy_to_user};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
pub use cred_core::caps::{Cap, Caps, CAP_ALL};
use cred_core::{acct, caps, perm};

pub const ENFILE: Errno = Errno(23);

// ---------------------------------------------------------------------------------------------------------------
// Policy constants (the "switches": change here, rebuild; /proc/sys is not provided)
// ---------------------------------------------------------------------------------------------------------------

/// Default RLIMIT_NPROC (soft = hard) of every process; processes with CAP_SYS_RESOURCE / CAP_SYS_ADMIN are exempt.
pub const DEFAULT_NPROC: u64 = 1024;
/// System-wide task cap for unprivileged users; the last `TASK_RESERVE` slots are for CAP_SYS_RESOURCE holders (root
/// can still log in and kill a fork bomb when the unprivileged users have used up the table).
pub const MAX_TASKS: u32 = 4096;
pub const TASK_RESERVE: u32 = 128;
/// Per-uid object caps for unprivileged users.
pub const MAX_PIPES: u32 = 1024;
pub const MAX_SOCKETS: u32 = 2048;
pub const MAX_INOTIFY: u32 = 128;
pub const MAX_EPOLL: u32 = 512;
pub const MAX_TIMERS: u32 = 512;
pub const MAX_SHM: u32 = 1024;
/// protected_symlinks / protected_hardlinks / protected_fifos / protected_regular (all on, as in a hardened Linux).
pub const PROTECTED: bool = true;

// ---------------------------------------------------------------------------------------------------------------
// Per-process credentials (capability sets and cached limits)
// ---------------------------------------------------------------------------------------------------------------

/// Capability sets of a process (the uids live in `Process` itself) and the resource limits that are checked on hot
/// paths, cached here so the check is one atomic load.
pub struct Cred {
    permitted: AtomicU64,
    effective: AtomicU64,
    inheritable: AtomicU64,
    bounding: AtomicU64,
    pub keepcaps: AtomicBool,
    /// RLIMIT_FSIZE (soft), u64::MAX = unlimited.
    pub fsize: AtomicU64,
    /// RLIMIT_AS (soft), u64::MAX = unlimited.
    pub as_limit: AtomicU64,
    /// RLIMIT_DATA (soft), u64::MAX = unlimited.
    pub data_limit: AtomicU64,
    /// RLIMIT_STACK (soft), u64::MAX = unlimited.
    pub stack_limit: AtomicU64,
}

impl Cred {
    /// The credentials of the first process: uid 0 with every capability.
    pub const fn root() -> Cred {
        Cred {
            permitted: AtomicU64::new(CAP_ALL),
            effective: AtomicU64::new(CAP_ALL),
            inheritable: AtomicU64::new(0),
            bounding: AtomicU64::new(CAP_ALL),
            keepcaps: AtomicBool::new(false),
            fsize: AtomicU64::new(u64::MAX),
            as_limit: AtomicU64::new(u64::MAX),
            data_limit: AtomicU64::new(u64::MAX),
            stack_limit: AtomicU64::new(8 << 20),
        }
    }

    pub fn snapshot(&self) -> Caps {
        Caps { permitted: self.permitted.load(Relaxed), effective: self.effective.load(Relaxed), inheritable: self.inheritable.load(Relaxed), bounding: self.bounding.load(Relaxed) }
    }

    pub fn set(&self, c: Caps) {
        self.permitted.store(c.permitted, Relaxed);
        self.effective.store(c.effective, Relaxed);
        self.inheritable.store(c.inheritable, Relaxed);
        self.bounding.store(c.bounding, Relaxed);
    }

    /// fork: the child starts with a copy.
    pub fn copy_from(&self, o: &Cred) {
        self.set(o.snapshot());
        self.keepcaps.store(o.keepcaps.load(Relaxed), Relaxed);
        self.fsize.store(o.fsize.load(Relaxed), Relaxed);
        self.as_limit.store(o.as_limit.load(Relaxed), Relaxed);
        self.data_limit.store(o.data_limit.load(Relaxed), Relaxed);
        self.stack_limit.store(o.stack_limit.load(Relaxed), Relaxed);
    }

    #[inline]
    pub fn has(&self, c: Cap) -> bool {
        self.effective.load(Relaxed) & c.bit() != 0
    }
}

/// Does the calling process have `c` in its effective set?  (No current task, e.g. boot code: yes.)
#[inline]
pub fn capable(c: Cap) -> bool {
    match sched::try_cur() {
        Some(t) => t.proc.cred.has(c),
        None => true,
    }
}

#[inline]
pub fn capable_in(p: &Process, c: Cap) -> bool {
    p.cred.has(c)
}

/// `Err(EPERM)` (plus an audit record) unless the caller has `c`.  See the module documentation.
#[allow(dead_code)] // the entry point for driver code (merged separately)
pub fn require(c: Cap) -> Result<(), Errno> {
    if capable(c) {
        Ok(())
    } else {
        crate::audit::deny("cap", c as u64);
        Err(EPERM)
    }
}

/// Like [`require`] with a name for the audit record (a `'static` string such as "mount" or "wifi").
pub fn require_for(c: Cap, op: &'static str) -> Result<(), Errno> {
    if capable(c) {
        Ok(())
    } else {
        crate::audit::deny(op, c as u64);
        Err(EPERM)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// capget / capset / prctl
// ---------------------------------------------------------------------------------------------------------------

const CAP_V1: u32 = 0x1998_0330;
const CAP_V2: u32 = 0x2007_1026;
const CAP_V3: u32 = 0x2008_0522;

fn cap_header(hdr: u64) -> Result<(u32, i32, usize), Errno> {
    let mut h = [0u8; 8];
    copy_from_user(hdr, &mut h)?;
    let ver = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    let pid = i32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    let words = match ver {
        CAP_V1 => 1,
        CAP_V2 | CAP_V3 => 2,
        _ => {
            copy_to_user(hdr, &CAP_V3.to_le_bytes())?; // tell the caller the preferred version
            return Err(EINVAL);
        }
    };
    Ok((ver, pid, words))
}

pub fn capget(hdr: u64, data: u64) -> crate::syscall::SysResult {
    let (_ver, pid, words) = match cap_header(hdr) {
        Ok(v) => v,
        Err(e) if data == 0 && e == EINVAL => return Ok(0),
        Err(e) => return Err(e),
    };
    if pid < 0 {
        return Err(EINVAL);
    }
    if data == 0 {
        return Ok(0);
    }
    let c = if pid == 0 || pid as u32 == sched::cur().proc.pid {
        sched::cur().proc.cred.snapshot()
    } else {
        let p = match crate::task::find_task(pid as u32) {
            Some(t) => t.proc.clone(),
            None => crate::task::find_proc(pid as u32).ok_or(ESRCH)?,
        };
        p.cred.snapshot()
    };
    let mut b = [0u8; 24];
    for w in 0..words {
        let sh = 32 * w as u32;
        b[w * 12..w * 12 + 4].copy_from_slice(&((c.effective >> sh) as u32).to_le_bytes());
        b[w * 12 + 4..w * 12 + 8].copy_from_slice(&((c.permitted >> sh) as u32).to_le_bytes());
        b[w * 12 + 8..w * 12 + 12].copy_from_slice(&((c.inheritable >> sh) as u32).to_le_bytes());
    }
    copy_to_user(data, &b[..words * 12])?;
    Ok(0)
}

pub fn capset(hdr: u64, data: u64) -> crate::syscall::SysResult {
    let (_ver, pid, words) = cap_header(hdr)?;
    let me = &sched::cur().proc;
    if pid != 0 && pid as u32 != me.pid {
        return Err(EPERM); // no way to change another process
    }
    let mut b = [0u8; 24];
    copy_from_user(data, &mut b[..words * 12])?;
    let (mut eff, mut perm_, mut inh) = (0u64, 0u64, 0u64);
    for w in 0..words {
        let g = |o: usize| u32::from_le_bytes([b[w * 12 + o], b[w * 12 + o + 1], b[w * 12 + o + 2], b[w * 12 + o + 3]]) as u64;
        eff |= g(0) << (32 * w);
        perm_ |= g(4) << (32 * w);
        inh |= g(8) << (32 * w);
    }
    let old = me.cred.snapshot();
    if caps::capset_ok(&old, eff, perm_, inh).is_err() {
        crate::audit::deny("capset", perm_);
        return Err(EPERM);
    }
    me.cred.set(Caps { permitted: perm_, effective: eff, inheritable: inh, bounding: old.bounding });
    crate::audit::event("capset", true, perm_);
    Ok(0)
}

/// prctl options of the capability model: PR_GET/SET_KEEPCAPS (7, 8), PR_CAPBSET_READ/DROP (23, 24).
pub fn prctl_caps(a: &[u64; 6]) -> crate::syscall::SysResult {
    let me = &sched::cur().proc;
    match a[0] {
        7 => Ok(me.cred.keepcaps.load(Relaxed) as u64),
        8 => {
            if a[1] > 1 {
                return Err(EINVAL);
            }
            me.cred.keepcaps.store(a[1] == 1, Relaxed);
            Ok(0)
        }
        23 => {
            if a[1] >= caps::CAP_COUNT as u64 {
                return Err(EINVAL);
            }
            Ok((me.cred.bounding.load(Relaxed) >> a[1]) & 1)
        }
        _ => {
            // 24: PR_CAPBSET_DROP
            match caps::bset_drop(&me.cred.snapshot(), a[1].min(255) as u32) {
                Ok(c) => {
                    me.cred.bounding.store(c.bounding, Relaxed);
                    crate::audit::event("capbset-drop", true, a[1]);
                    Ok(0)
                }
                Err(()) if a[1] >= caps::CAP_COUNT as u64 => Err(EINVAL),
                Err(()) => {
                    crate::audit::deny("capbset-drop", a[1]);
                    Err(EPERM)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// uid / gid transitions and exec
// ---------------------------------------------------------------------------------------------------------------

/// Called by the setuid family after the ids changed: capability transition, per-uid process accounting, audit.
pub fn ids_changed(p: &Process, old: caps::Ids, new: caps::Ids) {
    if old == new {
        return;
    }
    let keep = p.cred.keepcaps.load(Relaxed);
    let c = caps::after_setuid(&p.cred.snapshot(), old, new, keep);
    p.cred.set(c);
    if old.0 != new.0 {
        // the process count moves with the real uid
        let n = p.threads.lock().len() as u32;
        UIDS.uncharge(old.0, acct::Kind::Proc, n);
        for _ in 0..n {
            UIDS.charge(new.0, acct::Kind::Proc, u32::MAX);
        }
    }
    // a process that drops to all-nonzero ids loses the setuid-on-exec keepcaps flag as well (Linux clears it on exec only; kept)
    crate::audit::event("setuid", true, new.1 as u64);
}

/// What an `execve` does with the credentials.
pub struct ExecPlan {
    pub euid: u32,
    pub egid: u32,
    /// AT_SECURE: the program runs with ids that differ from the real ones.
    pub secure: bool,
    pub gained: bool,
}

/// Decide the ids after executing `inode` (a regular file reached directly, not through `#!`).  `nosuid`: the mount
/// has MS_NOSUID.  Without `no_new_privs` a setuid / setgid file changes the effective ids.
pub fn exec_plan(p: &Process, inode: &Inode, nosuid: bool, via_script: bool) -> ExecPlan {
    let mode = inode.mode.load(Relaxed);
    let (uid, gid) = (p.uid.load(Relaxed), p.gid.load(Relaxed));
    let (mut euid, mut egid) = (p.euid.load(Relaxed), p.egid.load(Relaxed));
    let mut gained = false;
    if !nosuid && !via_script && !p.no_new_privs.load(Relaxed) && mode & perm::S_IFMT == perm::S_IFREG {
        if mode & perm::S_ISUID != 0 {
            euid = inode.uid.load(Relaxed);
            gained = true;
        }
        if mode & (perm::S_ISGID | 0o010) == (perm::S_ISGID | 0o010) {
            egid = inode.gid.load(Relaxed);
            gained = true;
        }
    }
    ExecPlan { euid, egid, secure: euid != uid || egid != gid, gained }
}

/// Apply the plan at the point of no return of execve: saved ids follow the effective ones, capabilities are
/// recomputed (root gets the bounding set, everybody else loses theirs).
pub fn exec_commit(p: &Process, plan: &ExecPlan) {
    p.euid.store(plan.euid, Relaxed);
    p.suid.store(plan.euid, Relaxed);
    p.egid.store(plan.egid, Relaxed);
    p.sgid.store(plan.egid, Relaxed);
    let c = caps::after_exec(&p.cred.snapshot(), p.uid.load(Relaxed), plan.euid, p.no_new_privs.load(Relaxed));
    p.cred.set(c);
    p.cred.keepcaps.store(false, Relaxed);
    if plan.gained {
        crate::audit::event("exec-setuid", true, plan.euid as u64);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Access to other processes
// ---------------------------------------------------------------------------------------------------------------

fn same_owner(me: &Process, t: &Process) -> bool {
    let (u, e) = (me.uid.load(Relaxed), me.euid.load(Relaxed));
    let (tu, ts) = (t.uid.load(Relaxed), t.suid.load(Relaxed));
    e == ts || e == tu || u == ts || u == tu
}

/// kill(2) permission (kill_ok_by_cred): same owner, or CAP_KILL.
pub fn may_signal(t: &Process, sig: u32) -> bool {
    let me = &sched::cur().proc;
    if me.pid == t.pid || capable_in(me, Cap::Kill) || same_owner(me, t) {
        return true;
    }
    // SIGCONT within the session
    sig == 18 && me.sid.load(Relaxed) == t.sid.load(Relaxed)
}

/// Same ids on both sides (real, effective and saved uid and gid of the target all equal the caller's real ones).
fn ids_match(me: &Process, t: &Process) -> bool {
    let (u, g) = (me.uid.load(Relaxed), me.gid.load(Relaxed));
    t.uid.load(Relaxed) == u && t.euid.load(Relaxed) == u && t.suid.load(Relaxed) == u && t.gid.load(Relaxed) == g && t.egid.load(Relaxed) == g && t.sgid.load(Relaxed) == g
}

/// ptrace-style access for /proc/<pid>/{maps,cmdline,fd,...}: same ids, or CAP_SYS_PTRACE.
pub fn may_inspect(t: &Process) -> bool {
    let Some(cur) = sched::try_cur() else { return true };
    let me = &cur.proc;
    me.pid == t.pid || capable_in(me, Cap::SysPtrace) || ids_match(me, t)
}

/// process_vm_readv / writev scope (ptrace_scope 1): CAP_SYS_PTRACE, or same ids and the target is the caller or
/// one of its descendants.
pub fn may_vm_access(t: &Arc<Process>) -> bool {
    let me = &sched::cur().proc;
    if me.pid == t.pid || capable_in(me, Cap::SysPtrace) {
        return true;
    }
    if !ids_match(me, t) {
        return false;
    }
    let mut p = t.ppid.load(Relaxed);
    for _ in 0..64 {
        if p == me.pid {
            return true;
        }
        if p <= 1 {
            break;
        }
        match crate::task::find_proc(p) {
            Some(x) => p = x.ppid.load(Relaxed),
            None => break,
        }
    }
    false
}

/// Control over another process's scheduling and limits (setaffinity, setpriority): same owner, or CAP_SYS_NICE.
pub fn may_control(t: &Process) -> bool {
    let me = &sched::cur().proc;
    me.pid == t.pid || capable_in(me, Cap::SysNice) || same_owner(me, t)
}

/// prlimit on another process: same ids or CAP_SYS_RESOURCE.
pub fn may_prlimit(t: &Process) -> bool {
    let me = &sched::cur().proc;
    me.pid == t.pid || capable_in(me, Cap::SysResource) || ids_match(me, t)
}

/// sched_setparam / sched_setscheduler / setpriority: real-time policies and negative nice values need CAP_SYS_NICE
/// (the scheduler has no priorities at all yet, so nothing else can be abused).
pub fn sched_perm(nr: u64, a: &[u64; 6]) -> crate::syscall::SysResult {
    if matches!(nr, 120 | 121 | 141) {
        return Ok(0); // sched_yield, sched_get_priority_*, getpriority: nothing to check
    }
    let me = &sched::cur().proc;
    let target = |pid: u64| -> Result<Arc<Process>, Errno> {
        if pid == 0 || pid as u32 == me.pid {
            Ok(me.clone())
        } else {
            match crate::task::find_task(pid as u32) {
                Some(t) => Ok(t.proc.clone()),
                None => crate::task::find_proc(pid as u32).ok_or(ESRCH),
            }
        }
    };
    match nr {
        140 => {
            // setpriority(which, who, prio): PRIO_PROCESS only is checked per target
            if a[0] == 0 {
                let t = target(a[1])?;
                if !may_control(&t) {
                    crate::audit::deny("setpriority", t.pid as u64);
                    return Err(EPERM);
                }
            }
            if (a[2] as i32) < 0 && !capable(Cap::SysNice) {
                crate::audit::deny("setpriority", a[2]);
                return Err(EACCES);
            }
            Ok(0)
        }
        _ => {
            // 118 sched_setparam(pid, param), 119 sched_setscheduler(pid, policy, param)
            let t = target(a[0])?;
            if !may_control(&t) {
                crate::audit::deny("sched_set", t.pid as u64);
                return Err(EPERM);
            }
            let policy = if nr == 119 { a[1] as u32 & !0x4000_0000 } else { 0 };
            if matches!(policy, 1 | 2 | 6) && !capable(Cap::SysNice) {
                crate::audit::deny("sched_set", policy as u64);
                return Err(EPERM);
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Files: permission evaluation, sticky and protected rules
// ---------------------------------------------------------------------------------------------------------------

fn access_impl(p: &Process, inode: &Inode, want: u32, uid: u32, gid: u32, eff: u64) -> Result<(), Errno> {
    let mode = inode.mode.load(Relaxed);
    let (iu, ig) = (inode.uid.load(Relaxed), inode.gid.load(Relaxed));
    let class = perm::class_bits(mode, uid, gid, || p.groups.lock().contains(&ig), iu, ig);
    if class & want == want {
        return Ok(());
    }
    let extra = perm::dac_extra(mode, eff & Cap::DacOverride.bit() != 0, eff & Cap::DacReadSearch.bit() != 0);
    if (class | extra) & want == want { Ok(()) } else { Err(EACCES) }
}

/// Permission check of the calling process (effective ids) against `inode`; `want`: 4 read, 2 write, 1 execute.
pub fn inode_access(inode: &Inode, want: u32) -> Result<(), Errno> {
    let Some(t) = sched::try_cur() else { return Ok(()) };
    let p = &t.proc;
    access_impl(p, inode, want, p.euid.load(Relaxed), p.egid.load(Relaxed), p.cred.effective.load(Relaxed))
}

/// access(2) / faccessat: the REAL ids are used (so a setuid program can ask "could my caller do this?"), unless
/// AT_EACCESS; the capability set is the effective one except that root-by-real-uid keeps its overrides.
pub fn access_real(inode: &Inode, want: u32, use_effective: bool) -> Result<(), Errno> {
    let Some(t) = sched::try_cur() else { return Ok(()) };
    let p = &t.proc;
    if use_effective {
        return access_impl(p, inode, want, p.euid.load(Relaxed), p.egid.load(Relaxed), p.cred.effective.load(Relaxed));
    }
    // real ids: capabilities count only if the process is "really" root (real uid 0), like Linux (which recomputes them)
    let eff = if p.uid.load(Relaxed) == 0 { p.cred.permitted.load(Relaxed) & p.cred.effective.load(Relaxed) } else { 0 };
    access_impl(p, inode, want, p.uid.load(Relaxed), p.gid.load(Relaxed), eff)
}

/// Search permission on a directory during path walking.
#[inline]
pub fn search_ok(dir: &Inode) -> bool {
    // x set for owner, group and others (the usual 0755 directory): every class may search, no lookup of groups needed
    if dir.mode.load(Relaxed) & 0o111 == 0o111 {
        return true;
    }
    let Some(t) = sched::try_cur() else { return true };
    let p = &t.proc;
    if p.cred.effective.load(Relaxed) & (Cap::DacOverride.bit() | Cap::DacReadSearch.bit()) != 0 {
        return true;
    }
    access_impl(p, dir, 1, p.euid.load(Relaxed), p.egid.load(Relaxed), 0).is_ok()
}

/// Sticky directory: `child` may only be removed / replaced by its owner, the directory's owner or CAP_FOWNER.
pub fn sticky_remove_ok(dir: &Inode, child: &Inode) -> Result<(), Errno> {
    let dm = dir.mode.load(Relaxed);
    if dm & perm::S_ISVTX == 0 {
        return Ok(());
    }
    let Some(t) = sched::try_cur() else { return Ok(()) };
    let p = &t.proc;
    if perm::sticky_allows_remove(dm, dir.uid.load(Relaxed), child.uid.load(Relaxed), p.euid.load(Relaxed), p.cred.has(Cap::Fowner)) {
        Ok(())
    } else {
        crate::audit::deny("sticky", child.ino);
        Err(EPERM)
    }
}

/// Convenience for unlink / rename: look the entry up in `dir` and apply the sticky rule.
pub fn sticky_remove_name(dir: &Arc<Inode>, name: &str) -> Result<(), Errno> {
    if dir.mode.load(Relaxed) & perm::S_ISVTX == 0 {
        return Ok(());
    }
    if let Ok(Some(c)) = dir.child(name) {
        sticky_remove_ok(dir, &c)?;
    }
    Ok(())
}

/// protected_hardlinks.
pub fn link_ok(src: &Inode) -> Result<(), Errno> {
    if !PROTECTED {
        return Ok(());
    }
    let Some(t) = sched::try_cur() else { return Ok(()) };
    let p = &t.proc;
    let can_rw = access_impl(p, src, 6, p.euid.load(Relaxed), p.egid.load(Relaxed), 0).is_ok();
    if perm::hardlink_allowed(src.mode.load(Relaxed), src.uid.load(Relaxed), p.euid.load(Relaxed), can_rw, p.cred.has(Cap::Fowner)) {
        Ok(())
    } else {
        crate::audit::deny("hardlink", src.ino);
        Err(EPERM)
    }
}

/// protected_symlinks: called when path walking is about to follow `link` found in directory `dir`.
#[inline]
pub fn symlink_follow_ok(dir: &Inode, link: &Inode) -> Result<(), Errno> {
    if !PROTECTED {
        return Ok(());
    }
    let dm = dir.mode.load(Relaxed);
    if !perm::sticky_world_writable(dm) {
        return Ok(());
    }
    let Some(t) = sched::try_cur() else { return Ok(()) };
    if perm::symlink_follow_allowed(dm, dir.uid.load(Relaxed), link.uid.load(Relaxed), t.proc.euid.load(Relaxed)) {
        Ok(())
    } else {
        crate::audit::deny("symlink", link.ino);
        Err(EACCES)
    }
}

/// protected_fifos / protected_regular: `open(O_CREAT)` of an existing `file` in the sticky world-writable `dir`.
pub fn creat_existing_ok(dir: &Inode, file: &Inode) -> Result<(), Errno> {
    if !PROTECTED {
        return Ok(());
    }
    let Some(t) = sched::try_cur() else { return Ok(()) };
    if perm::creat_existing_allowed(dir.mode.load(Relaxed), dir.uid.load(Relaxed), file.mode.load(Relaxed), file.uid.load(Relaxed), t.proc.euid.load(Relaxed)) {
        Ok(())
    } else {
        crate::audit::deny("protected-open", file.ino);
        Err(EACCES)
    }
}

/// protected_fifos / protected_regular for `open(path, O_CREAT)` that found the existing `file`: only when the file
/// belongs to somebody else do we look up the directory.
pub fn protected_creat(base: &str, path: &str, file: &Inode) -> Result<(), Errno> {
    let Some(t) = sched::try_cur() else { return Ok(()) };
    if !PROTECTED || file.uid.load(Relaxed) == t.proc.euid.load(Relaxed) {
        return Ok(());
    }
    match crate::fs::resolve_parent(base, path) {
        Ok((dir, _, _)) => creat_existing_ok(&dir, file),
        Err(_) => Ok(()),
    }
}

/// A write to a file with setuid / setgid bits by a process without CAP_FSETID clears them.
pub fn clear_priv_on_write(inode: &Inode) {
    if capable(Cap::Fsetid) {
        return;
    }
    let m = inode.mode.load(Relaxed);
    inode.mode.store(perm::mode_after_write(m), Relaxed);
}

/// chmod / chown permission and side effects.  `mode`: new permission bits; `uid` / `gid`: new owner.
pub fn change_inode_ok(inode: &Inode, mode: Option<u32>, uid: Option<u32>, gid: Option<u32>) -> Result<Option<u32>, Errno> {
    let p = &sched::cur().proc;
    let euid = p.euid.load(Relaxed);
    let (iu, ig) = (inode.uid.load(Relaxed), inode.gid.load(Relaxed));
    let mut new_mode = None;
    if let Some(m) = mode {
        if euid != iu && !p.cred.has(Cap::Fowner) {
            crate::audit::deny("chmod", inode.ino);
            return Err(EPERM);
        }
        let in_group = p.egid.load(Relaxed) == ig || p.groups.lock().contains(&ig);
        new_mode = Some(perm::chmod_mode(m & 0o7777, in_group, p.cred.has(Cap::Fsetid)));
    }
    if let Some(u) = uid {
        if u != iu && !p.cred.has(Cap::Chown) {
            crate::audit::deny("chown", inode.ino);
            return Err(EPERM);
        }
    }
    if let Some(g) = gid {
        if g != ig && !p.cred.has(Cap::Chown) {
            // the owner may hand the file to one of its own groups
            let own_group = g == p.egid.load(Relaxed) || p.groups.lock().contains(&g);
            if euid != iu || !own_group {
                crate::audit::deny("chown", inode.ino);
                return Err(EPERM);
            }
        }
    }
    Ok(new_mode)
}

// ---------------------------------------------------------------------------------------------------------------
// Resource accounting
// ---------------------------------------------------------------------------------------------------------------

static UIDS: acct::Table = acct::Table::new();

fn uid_of_cur() -> u32 {
    sched::try_cur().map(|t| t.proc.uid.load(Relaxed)).unwrap_or(0)
}

/// Is the caller exempt from per-uid limits (CAP_SYS_RESOURCE or CAP_SYS_ADMIN)?
fn exempt() -> bool {
    capable(Cap::SysResource) || capable(Cap::SysAdmin)
}

/// A new task (fork / clone / thread) is about to be created by the caller: RLIMIT_NPROC per real uid, and the
/// system-wide table with a reserve for privileged users.  EAGAIN when over.
pub fn charge_task() -> Result<(), Errno> {
    let Some(t) = sched::try_cur() else { return Ok(()) };
    let p = &t.proc;
    let uid = p.uid.load(Relaxed);
    if exempt() {
        UIDS.charge(uid, acct::Kind::Proc, u32::MAX);
        return Ok(());
    }
    if crate::task::LIVE_THREADS.load(Relaxed) >= MAX_TASKS - TASK_RESERVE {
        crate::audit::deny("task-table-full", 0);
        return Err(EAGAIN);
    }
    let lim = p.rlimits.lock()[6].0.min(u32::MAX as u64 - 1) as u32;
    if !UIDS.charge(uid, acct::Kind::Proc, lim) {
        crate::audit::deny("rlimit-nproc", lim as u64);
        return Err(EAGAIN);
    }
    Ok(())
}

/// Undo `charge_task` (clone failed) or account for an exiting task of `p`.
pub fn uncharge_task(p: &Process) {
    UIDS.uncharge(p.uid.load(Relaxed), acct::Kind::Proc, 1);
}

/// Kinds of counted file objects.
#[derive(Clone, Copy)]
pub enum Obj {
    Pipe,
    Sock,
    Inotify,
    Epoll,
    Timer,
    Shm,
}

impl Obj {
    fn kind(self) -> acct::Kind {
        match self {
            Obj::Pipe => acct::Kind::Pipe,
            Obj::Sock => acct::Kind::Sock,
            Obj::Inotify => acct::Kind::Inotify,
            Obj::Epoll => acct::Kind::Epoll,
            Obj::Timer => acct::Kind::Timer,
            Obj::Shm => acct::Kind::Shm,
        }
    }
    fn limit(self) -> u32 {
        match self {
            Obj::Pipe => MAX_PIPES,
            Obj::Sock => MAX_SOCKETS,
            Obj::Inotify => MAX_INOTIFY,
            Obj::Epoll => MAX_EPOLL,
            Obj::Timer => MAX_TIMERS,
            Obj::Shm => MAX_SHM,
        }
    }
    fn err(self) -> Errno {
        match self {
            Obj::Pipe | Obj::Sock => ENFILE,
            _ => EMFILE,
        }
    }
}

/// Charge the real uid of the caller for one object and tag `f` so that dropping the file releases it.  On refusal
/// the error is the one Linux gives (ENFILE for pipes and sockets, EMFILE for inotify / epoll / timers / memfd).
pub fn charge_file(f: &crate::fs::File, o: Obj) -> Result<(), Errno> {
    let uid = uid_of_cur();
    let lim = if exempt() { u32::MAX } else { o.limit() };
    if !UIDS.charge(uid, o.kind(), lim) {
        crate::audit::deny(
            match o {
                Obj::Pipe => "limit-pipes",
                Obj::Sock => "limit-sockets",
                Obj::Inotify => "limit-inotify",
                Obj::Epoll => "limit-epoll",
                Obj::Timer => "limit-timers",
                Obj::Shm => "limit-shm",
            },
            lim as u64,
        );
        return Err(o.err());
    }
    // tag: (kind + 1) << 32 | uid
    f.charge.store(((o.kind() as u64 + 1) << 32) | uid as u64, Relaxed);
    Ok(())
}

/// Called from `File::drop`: release a charge made by `charge_file`.
pub fn release_file(tag: u64) {
    let uid = tag as u32;
    let kind = match (tag >> 32) as u8 {
        2 => acct::Kind::Pipe,
        3 => acct::Kind::Sock,
        4 => acct::Kind::Inotify,
        5 => acct::Kind::Epoll,
        6 => acct::Kind::Timer,
        7 => acct::Kind::Shm,
        _ => return,
    };
    UIDS.uncharge(uid, kind, 1);
}

/// The caller's RLIMIT_AS / RLIMIT_FSIZE are cached in `Cred`: refresh after prlimit.
pub fn limits_changed(p: &Process) {
    let r = p.rlimits.lock();
    p.cred.fsize.store(r[1].0, Relaxed);
    p.cred.as_limit.store(r[9].0, Relaxed);
    p.cred.data_limit.store(r[2].0, Relaxed);
    p.cred.stack_limit.store(r[3].0, Relaxed);
}

/// Cached RLIMIT_DATA (soft) of the caller, u64::MAX = unlimited.
#[inline]
pub fn data_limit() -> u64 {
    match sched::try_cur() {
        Some(t) => t.proc.cred.data_limit.load(Relaxed),
        None => u64::MAX,
    }
}

/// Cached RLIMIT_STACK (soft) of the caller (the stack mapping itself is 8 MiB: larger limits change nothing).
#[inline]
pub fn stack_limit() -> u64 {
    match sched::try_cur() {
        Some(t) => t.proc.cred.stack_limit.load(Relaxed),
        None => u64::MAX,
    }
}

/// Cached RLIMIT_AS (soft) of the caller, u64::MAX = unlimited: one atomic load, kept current by `limits_changed`.
#[inline]
pub fn as_limit() -> u64 {
    match sched::try_cur() {
        Some(t) => t.proc.cred.as_limit.load(Relaxed),
        None => u64::MAX,
    }
}

/// RLIMIT_FSIZE for a write of `len` bytes at `off`: `Ok(n)` bytes may be written (possibly fewer than `len`), or
/// EFBIG after SIGXFSZ when not even one byte fits.
#[inline]
pub fn fsize_clip(off: u64, len: usize) -> Result<usize, Errno> {
    let Some(t) = sched::try_cur() else { return Ok(len) };
    let lim = t.proc.cred.fsize.load(Relaxed);
    if lim == u64::MAX {
        return Ok(len);
    }
    if off >= lim && len > 0 {
        fsize_exceeded(&t.proc);
        return Err(EFBIG);
    }
    Ok(len.min(lim.saturating_sub(off) as usize))
}

/// ftruncate / truncate to `len`.
pub fn fsize_check_len(len: u64) -> Result<(), Errno> {
    let Some(t) = sched::try_cur() else { return Ok(()) };
    let lim = t.proc.cred.fsize.load(Relaxed);
    if lim != u64::MAX && len > lim {
        fsize_exceeded(&t.proc);
        return Err(EFBIG);
    }
    Ok(())
}

fn fsize_exceeded(p: &Arc<Process>) {
    crate::audit::deny("rlimit-fsize", p.cred.fsize.load(Relaxed));
    let me = sched::current();
    crate::signal::send_task(&me, 25, crate::signal::SigInfo::user(p.pid, p.uid.load(Relaxed)));
}

/// prlimit permission and semantics: raising a hard limit needs CAP_SYS_RESOURCE.
pub fn check_setrlimit(old: (u64, u64), new: (u64, u64)) -> Result<(), Errno> {
    if new.0 > new.1 {
        return Err(EINVAL);
    }
    if new.1 > old.1 && !capable(Cap::SysResource) {
        crate::audit::deny("setrlimit", new.1);
        return Err(EPERM);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Strict seccomp (SECCOMP_SET_MODE_STRICT): read, write, exit, exit_group, rt_sigreturn only
// ---------------------------------------------------------------------------------------------------------------

/// The classic-BPF program of strict mode, as the filter machinery wants it.
pub fn strict_seccomp_prog() -> alloc::vec::Vec<crate::seccomp::Insn> {
    use crate::seccomp::Insn;
    let ld = Insn { code: 0x20, jt: 0, jf: 0, k: 0 }; // A = nr
    let mut v = alloc::vec![ld];
    for nr in [63u32, 64, 93, 94, 139] {
        // if A == nr goto allow (the last instruction)
        v.push(Insn { code: 0x15, jt: 0, jf: 0, k: nr });
    }
    let n = v.len();
    // patch jumps: instruction i (1..) jumps to ALLOW at index n + 1
    for (i, ins) in v.iter_mut().enumerate().skip(1) {
        ins.jt = (n + 1 - (i + 1)) as u8;
    }
    v.push(Insn { code: 0x06, jt: 0, jf: 0, k: 0x8000_0000 }); // SECCOMP_RET_KILL_PROCESS
    v.push(Insn { code: 0x06, jt: 0, jf: 0, k: 0x7fff_0000 }); // SECCOMP_RET_ALLOW
    v
}
