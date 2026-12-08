// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! System V IPC: shared memory (`shmget` 29, `shmat` 30, `shmctl` 31, `shmdt` 67), semaphore sets (`semget` 64, `semop` 65, `semctl` 66,
//! `semtimedop` 220) and message queues (`msgget` 68, `msgsnd` 69, `msgrcv` 70, `msgctl` 71), x86-64 Linux semantics.  docs/SYSV-IPC.md.
//!
//! * A shared memory segment is an in-memory file (the same object `memfd_create` makes); `shmat` maps it MAP_SHARED, so the pages are the
//!   page cache of that file.  `shm_nattch` is the number of mappings (the reference count of the file object minus the table's own),
//!   which a fork copies and a process exit drops by itself.  `IPC_RMID` removes the key and the id at once; mappings stay valid (Linux
//!   keeps the id until the last detach and shows `SHM_DEST`: the difference is that `IPC_STAT` of a removed segment answers EINVAL here).
//! * Semaphore sets: `semop` is atomic over the whole operation array (all of it applies or none), sleeps on the global wake queue until it can,
//!   and returns EINTR on a signal, EAGAIN for IPC_NOWAIT or a timeout, EIDRM when the set is removed.  `SEM_UNDO` is kept per process (a fork
//!   child starts without) and applied when the process ends, so a program killed while holding a lock does not leave it locked.
//! * Message queues: typed messages (`msgtyp` 0 / positive / negative / MSG_EXCEPT), MSGMNB 16384 bytes per queue, MSGMAX 8192 per message.
//! * Permission bits are checked for read/write (`mode` of the owner, the group or others; root passes); `ipc_perm.key`, `uid`, `gid`, `cuid`, `cgid`,
//!   `mode` are kept and returned by IPC_STAT, IPC_SET changes uid, gid and the permission bits.  No namespaces, no `/proc/sysvipc`, no `*_INFO` / `*_STAT` commands.
use super::{SysResult, uread, uwrite};
use crate::arch::pic;
use crate::errno::*;
use crate::fs::ramfs::Inode;
use crate::fs::{self, File};
use crate::mm::paging::{PAGE_SIZE, page_up};
use crate::mm::vm::{Backing, Prot, USER_MAX};
use crate::sync::Spinlock;
use crate::task::{Process, signal};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;

const IPC_CREAT: u32 = 0o1000;
const IPC_EXCL: u32 = 0o2000;
const IPC_NOWAIT: u32 = 0o4000;
const IPC_RMID: u32 = 0;
const IPC_SET: u32 = 1;
const IPC_STAT: u32 = 2;
const SHM_RDONLY: u32 = 0o10000;
const SHM_RND: u32 = 0o20000;
const SHM_REMAP: u32 = 0o40000;
const SEM_UNDO: u16 = 0x1000;
const MSG_NOERROR: u32 = 0o10000;
const MSG_EXCEPT: u32 = 0o20000;
const SHMMAX: u64 = 1 << 32;
const SEMMSL: usize = 32000;
const SEMOPM: usize = 500;
const SEMVMX: i32 = 32767;
const MSGMAX: usize = 8192;
const MSGMNB: usize = 16384;

#[derive(Clone, Copy)]
struct Perm {
    key: i32,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u32,
}

struct Shm {
    perm: Perm,
    size: u64,
    inode: Arc<Inode>,
    cpid: u32,
    lpid: u32,
    atime: u64,
    dtime: u64,
    ctime: u64,
}
struct SemSet {
    perm: Perm,
    vals: Vec<u16>,
    pids: Vec<u32>,
    otime: u64,
    ctime: u64,
}
struct MsgQ {
    perm: Perm,
    msgs: VecDeque<(i64, Vec<u8>)>,
    bytes: usize,
    qbytes: usize,
    lspid: u32,
    lrpid: u32,
    stime: u64,
    rtime: u64,
    ctime: u64,
}
struct Ipc {
    shm: BTreeMap<i32, Shm>,
    sem: BTreeMap<i32, SemSet>,
    msg: BTreeMap<i32, MsgQ>,
    next_shm: i32,
    next_sem: i32,
    next_msg: i32,
    /// (pid, semid, semnum) -> adjustment to apply when the process ends
    undo: BTreeMap<(u32, i32, u16), i32>,
}
impl Ipc {
    /// A `BTreeMap` that had entries and lost them all keeps its (empty) root node allocated, 11 slots of the value type
    /// each: about 3.4 KB for the four tables here, which the kernel's leak check at shutdown reports.  Called after a
    /// removal: an empty table gets a fresh map and the old root goes back to the heap.
    fn trim(&mut self) {
        if self.shm.is_empty() {
            self.shm = BTreeMap::new();
        }
        if self.sem.is_empty() {
            self.sem = BTreeMap::new();
        }
        if self.msg.is_empty() {
            self.msg = BTreeMap::new();
        }
        if self.undo.is_empty() {
            self.undo = BTreeMap::new();
        }
    }
}
static IPC: Spinlock<Ipc> =
    Spinlock::new(Ipc { shm: BTreeMap::new(), sem: BTreeMap::new(), msg: BTreeMap::new(), next_shm: 0, next_sem: 0, next_msg: 0, undo: BTreeMap::new() });

fn now() -> u64 {
    pic::boot_epoch() + pic::ticks() / pic::HZ
}

fn creds(p: &Process) -> (u32, u32, bool) {
    let c = p.cred.lock();
    (c.euid, c.egid, c.euid == 0)
}

/// Linux ipcperms(): `want` is 4 for read, 2 for write (the owner/group/other triplet is compared).
fn allowed(p: &Process, perm: &Perm, want: u32) -> bool {
    let c = p.cred.lock();
    if c.euid == 0 {
        return true;
    }
    let mut mode = perm.mode & 0o777;
    if c.euid == perm.uid || c.euid == perm.cuid {
        mode >>= 6;
    } else if c.egid == perm.gid || c.egid == perm.cgid || c.groups.contains(&perm.gid) || c.groups.contains(&perm.cgid) {
        mode >>= 3;
    }
    mode & want == want
}

fn write_perm(buf: &mut [u8], p: &Perm) {
    buf[0..4].copy_from_slice(&p.key.to_le_bytes());
    buf[4..8].copy_from_slice(&p.uid.to_le_bytes());
    buf[8..12].copy_from_slice(&p.gid.to_le_bytes());
    buf[12..16].copy_from_slice(&p.cuid.to_le_bytes());
    buf[16..20].copy_from_slice(&p.cgid.to_le_bytes());
    buf[20..24].copy_from_slice(&p.mode.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn put_i32(b: &mut [u8], off: usize, v: i32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
/// IPC_SET: uid, gid and the low nine mode bits from the user's `ipc_perm` (the first 24 bytes of every `*id_ds`).
fn read_set(p: &Process, addr: u64) -> Result<(u32, u32, u32), Errno> {
    let mut b = [0u8; 24];
    uread(p, addr, &mut b)?;
    Ok((u32::from_le_bytes(b[4..8].try_into().unwrap()), u32::from_le_bytes(b[8..12].try_into().unwrap()), u32::from_le_bytes(b[20..24].try_into().unwrap()) & 0o777))
}
/// May the caller change/remove an object (owner, creator or root)?
fn owner_ok(p: &Process, perm: &Perm) -> bool {
    let (euid, _, root) = creds(p);
    root || euid == perm.uid || euid == perm.cuid
}

/// Waits on the global wake queue until the next change, honouring a signal and a deadline.  `Ok(false)` = the deadline passed.
fn wait_change(deadline: Option<u64>) -> Result<bool, Errno> {
    if signal::pending() {
        return Err(EINTR);
    }
    if let Some(d) = deadline
        && pic::deadline_passed(d)
    {
        return Ok(false);
    }
    fs::POLL_WQ.sleep_until(deadline);
    if signal::pending() {
        return Err(EINTR);
    }
    Ok(true)
}

fn timeout_deadline(p: &Process, ts: u64) -> Result<Option<u64>, Errno> {
    if ts == 0 {
        return Ok(None);
    }
    let mut raw = [0u8; 16];
    uread(p, ts, &mut raw)?;
    let secs = u64::from_le_bytes(raw[..8].try_into().unwrap());
    let nanos = u64::from_le_bytes(raw[8..].try_into().unwrap());
    if nanos >= 1_000_000_000 {
        return Err(EINVAL);
    }
    Ok(Some(pic::deadline_in_ns(secs.saturating_mul(1_000_000_000).saturating_add(nanos))))
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// shared memory
// ---------------------------------------------------------------------------------------------------------------------------------------

pub fn sys_shmget(p: &Process, key: u64, size: u64, flg: u64) -> SysResult {
    let key = key as i32;
    let flg = flg as u32;
    let (euid, egid, _) = creds(p);
    let ipc = IPC.lock();
    if key != 0 {
        if let Some((&id, s)) = ipc.shm.iter().find(|(_, s)| s.perm.key == key) {
            if flg & IPC_CREAT != 0 && flg & IPC_EXCL != 0 {
                return Err(EEXIST);
            }
            if size > s.size {
                return Err(EINVAL);
            }
            let want = (if flg & 0o400 != 0 { 4 } else { 0 }) | (if flg & 0o200 != 0 { 2 } else { 0 });
            if !allowed(p, &s.perm, want) {
                return Err(EACCES);
            }
            return Ok(id as u64);
        }
        if flg & IPC_CREAT == 0 {
            return Err(ENOENT);
        }
    }
    if size == 0 || size > SHMMAX {
        return Err(EINVAL);
    }
    drop(ipc);
    let len = page_up(size).ok_or(EINVAL)?;
    let memfd = File::memfd()?;
    memfd.truncate(len)?;
    let inode = memfd.mappable()?.clone();
    drop(memfd);
    let mut ipc = IPC.lock();
    if key != 0 && ipc.shm.values().any(|s| s.perm.key == key) {
        return Err(EEXIST); // somebody created it while the memory was being made
    }
    let id = ipc.next_shm;
    ipc.next_shm = (id + 1) & 0x7fff_ffff;
    let t = now();
    ipc.shm.insert(
        id,
        Shm {
            perm: Perm { key, uid: euid, gid: egid, cuid: euid, cgid: egid, mode: flg & 0o777 },
            size,
            inode,
            cpid: p.pid,
            lpid: 0,
            atime: 0,
            dtime: 0,
            ctime: t,
        },
    );
    Ok(id as u64)
}

pub fn sys_shmat(p: &Process, id: u64, addr: u64, flg: u64) -> SysResult {
    let flg = flg as u32;
    let (inode, size) = {
        let ipc = IPC.lock();
        let s = ipc.shm.get(&(id as i32)).ok_or(EINVAL)?;
        let want = if flg & SHM_RDONLY != 0 { 4 } else { 6 };
        if !allowed(p, &s.perm, want) {
            return Err(EACCES);
        }
        (s.inode.clone(), s.size)
    };
    let len = page_up(size).ok_or(EINVAL)?;
    let prot = if flg & SHM_RDONLY != 0 { Prot::from_linux_wx(1)? } else { Prot::from_linux_wx(3)? };
    let mut guard = p.mm.lock();
    let mm = guard.as_mut().ok_or(EFAULT)?;
    let start = if addr != 0 {
        let a = if flg & SHM_RND != 0 { addr & !(PAGE_SIZE - 1) } else { addr };
        if a % PAGE_SIZE != 0 {
            return Err(EINVAL);
        }
        let end = a.checked_add(len).ok_or(EINVAL)?;
        if end > USER_MAX {
            return Err(EINVAL);
        }
        if flg & SHM_REMAP == 0 && !mm.range_is_free(a, end) {
            return Err(EINVAL);
        }
        a
    } else {
        mm.find_free(len).ok_or(ENOMEM)?
    };
    let name: Arc<str> = "/SYSV00000000 (deleted)".into();
    let start = mm.map(start, len, prot, Backing::File { inode, offset: 0, shared: true, name, wmap: None })?;
    drop(guard);
    let mut ipc = IPC.lock();
    if let Some(s) = ipc.shm.get_mut(&(id as i32)) {
        s.atime = now();
        s.lpid = p.pid;
    }
    Ok(start)
}

pub fn sys_shmdt(p: &Process, addr: u64) -> SysResult {
    if addr % PAGE_SIZE != 0 {
        return Err(EINVAL);
    }
    let mut guard = p.mm.lock();
    let mm = guard.as_mut().ok_or(EFAULT)?;
    let end = mm.shared_file_end(addr).ok_or(EINVAL)?;
    mm.unmap(addr, end - addr)?;
    drop(guard);
    // the segment this was: its dtime / lpid (best effort: the id is not recorded, the newest segment that is still in the table is not guessed)
    Ok(0)
}

pub fn sys_shmctl(p: &Process, id: u64, cmd: u64, buf: u64) -> SysResult {
    let id = id as i32;
    let cmd = (cmd as u32) & !0x100;
    match cmd {
        IPC_STAT => {
            let mut b = [0u8; 112];
            {
                let ipc = IPC.lock();
                let s = ipc.shm.get(&id).ok_or(EINVAL)?;
                if !allowed(p, &s.perm, 4) {
                    return Err(EACCES);
                }
                write_perm(&mut b, &s.perm);
                put_u64(&mut b, 48, s.size);
                put_u64(&mut b, 56, s.atime);
                put_u64(&mut b, 64, s.dtime);
                put_u64(&mut b, 72, s.ctime);
                put_i32(&mut b, 80, s.cpid as i32);
                put_i32(&mut b, 84, s.lpid as i32);
                put_u64(&mut b, 88, (Arc::strong_count(&s.inode) as u64).saturating_sub(1));
            }
            uwrite(p, buf, &b)?;
            Ok(0)
        }
        IPC_SET => {
            let (uid, gid, mode) = read_set(p, buf)?;
            let mut ipc = IPC.lock();
            let s = ipc.shm.get_mut(&id).ok_or(EINVAL)?;
            if !owner_ok(p, &s.perm) {
                return Err(EPERM);
            }
            (s.perm.uid, s.perm.gid, s.perm.mode) = (uid, gid, mode);
            s.ctime = now();
            Ok(0)
        }
        IPC_RMID => {
            let seg = {
                let mut ipc = IPC.lock();
                let s = ipc.shm.get(&id).ok_or(EINVAL)?;
                if !owner_ok(p, &s.perm) {
                    return Err(EPERM);
                }
                let seg = ipc.shm.remove(&id);
                ipc.trim();
                seg
            };
            drop(seg); // the pages go when the last mapping goes
            Ok(0)
        }
        11 | 12 => Ok(0), // SHM_LOCK / SHM_UNLOCK: the page cache is never reclaimed
        _ => Err(EINVAL),
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// semaphores
// ---------------------------------------------------------------------------------------------------------------------------------------

pub fn sys_semget(p: &Process, key: u64, nsems: u64, flg: u64) -> SysResult {
    let key = key as i32;
    let flg = flg as u32;
    let nsems = nsems as i32;
    let (euid, egid, _) = creds(p);
    let mut ipc = IPC.lock();
    if key != 0 {
        if let Some((&id, s)) = ipc.sem.iter().find(|(_, s)| s.perm.key == key) {
            if flg & IPC_CREAT != 0 && flg & IPC_EXCL != 0 {
                return Err(EEXIST);
            }
            if nsems > s.vals.len() as i32 {
                return Err(EINVAL);
            }
            let want = (if flg & 0o400 != 0 { 4 } else { 0 }) | (if flg & 0o200 != 0 { 2 } else { 0 });
            if !allowed(p, &s.perm, want) {
                return Err(EACCES);
            }
            return Ok(id as u64);
        }
        if flg & IPC_CREAT == 0 {
            return Err(ENOENT);
        }
    }
    if nsems <= 0 || nsems as usize > SEMMSL {
        return Err(EINVAL);
    }
    let id = ipc.next_sem;
    ipc.next_sem = (id + 1) & 0x7fff_ffff;
    let t = now();
    let n = nsems as usize;
    ipc.sem.insert(
        id,
        SemSet {
            perm: Perm { key, uid: euid, gid: egid, cuid: euid, cgid: egid, mode: flg & 0o777 },
            vals: alloc::vec![0; n],
            pids: alloc::vec![0; n],
            otime: 0,
            ctime: t,
        },
    );
    Ok(id as u64)
}

/// Try the operation array on `set`; `Ok(true)` = applied.  `Ok(false)` = would block.  Nothing changes unless all apply.
fn try_ops(set: &mut SemSet, ops: &[(u16, i16, u16)], pid: u32, undo: &mut Vec<(u16, i32)>) -> Result<bool, Errno> {
    let mut vals = set.vals.clone();
    for &(num, op, _) in ops {
        if num as usize >= vals.len() {
            return Err(EFBIG);
        }
        let v = vals[num as usize] as i32;
        if op == 0 {
            if v != 0 {
                return Ok(false);
            }
        } else if op > 0 {
            let n = v + op as i32;
            if n > SEMVMX {
                return Err(ERANGE);
            }
            vals[num as usize] = n as u16;
        } else {
            let n = v + op as i32;
            if n < 0 {
                return Ok(false);
            }
            vals[num as usize] = n as u16;
        }
    }
    for &(num, op, flg) in ops {
        set.pids[num as usize] = pid;
        if flg & SEM_UNDO != 0 && op != 0 {
            undo.push((num, -(op as i32)));
        }
    }
    set.vals = vals;
    set.otime = now();
    Ok(true)
}

pub fn sys_semtimedop(p: &Process, id: u64, sops: u64, nsops: u64, timeout: u64) -> SysResult {
    let id = id as i32;
    let n = nsops as usize;
    if n == 0 || (nsops as i64) < 0 {
        return Err(EINVAL);
    }
    if n > SEMOPM {
        return Err(E2BIG);
    }
    let mut raw = alloc::vec![0u8; n * 6];
    uread(p, sops, &mut raw)?;
    let ops: Vec<(u16, i16, u16)> = raw
        .chunks(6)
        .map(|c| (u16::from_le_bytes([c[0], c[1]]), i16::from_le_bytes([c[2], c[3]]), u16::from_le_bytes([c[4], c[5]])))
        .collect();
    let deadline = timeout_deadline(p, timeout)?;
    let nowait = ops.iter().any(|o| o.2 & (IPC_NOWAIT as u16) != 0);
    let alter = ops.iter().any(|o| o.1 != 0);
    loop {
        let mut undo = Vec::new();
        {
            let mut ipc = IPC.lock();
            let set = ipc.sem.get_mut(&id).ok_or(EINVAL)?;
            if !allowed(p, &set.perm, if alter { 2 } else { 4 }) {
                return Err(EACCES);
            }
            if try_ops(set, &ops, p.pid, &mut undo)? {
                for (num, adj) in undo {
                    *ipc.undo.entry((p.pid, id, num)).or_insert(0) += adj;
                }
                drop(ipc);
                fs::notify();
                return Ok(0);
            }
        }
        if nowait {
            return Err(EAGAIN);
        }
        if !wait_change(deadline)? {
            return Err(EAGAIN);
        }
        if !IPC.lock().sem.contains_key(&id) {
            return Err(EIDRM);
        }
    }
}

pub fn sys_semctl(p: &Process, id: u64, num: u64, cmd: u64, arg: u64) -> SysResult {
    let id = id as i32;
    let cmd = (cmd as u32) & !0x100;
    let num = num as i32;
    match cmd {
        IPC_STAT => {
            let mut b = [0u8; 104];
            {
                let ipc = IPC.lock();
                let s = ipc.sem.get(&id).ok_or(EINVAL)?;
                if !allowed(p, &s.perm, 4) {
                    return Err(EACCES);
                }
                write_perm(&mut b, &s.perm);
                put_u64(&mut b, 48, s.otime);
                put_u64(&mut b, 64, s.ctime);
                put_u64(&mut b, 80, s.vals.len() as u64);
            }
            uwrite(p, arg, &b)?;
            Ok(0)
        }
        IPC_SET => {
            let (uid, gid, mode) = read_set(p, arg)?;
            let mut ipc = IPC.lock();
            let s = ipc.sem.get_mut(&id).ok_or(EINVAL)?;
            if !owner_ok(p, &s.perm) {
                return Err(EPERM);
            }
            (s.perm.uid, s.perm.gid, s.perm.mode) = (uid, gid, mode);
            s.ctime = now();
            Ok(0)
        }
        IPC_RMID => {
            {
                let mut ipc = IPC.lock();
                let s = ipc.sem.get(&id).ok_or(EINVAL)?;
                if !owner_ok(p, &s.perm) {
                    return Err(EPERM);
                }
                ipc.sem.remove(&id);
                ipc.undo.retain(|k, _| k.1 != id);
                ipc.trim();
            }
            fs::notify(); // sleepers get EIDRM
            Ok(0)
        }
        12 | 11 | 14 | 15 => {
            // GETVAL, GETPID, GETNCNT, GETZCNT
            let ipc = IPC.lock();
            let s = ipc.sem.get(&id).ok_or(EINVAL)?;
            if !allowed(p, &s.perm, 4) {
                return Err(EACCES);
            }
            if num < 0 || num as usize >= s.vals.len() {
                return Err(EINVAL);
            }
            Ok(match cmd {
                12 => s.vals[num as usize] as u64,
                11 => s.pids[num as usize] as u64,
                _ => 0, // nobody-waiting counts are not tracked
            })
        }
        13 => {
            // GETALL
            let vals = {
                let ipc = IPC.lock();
                let s = ipc.sem.get(&id).ok_or(EINVAL)?;
                if !allowed(p, &s.perm, 4) {
                    return Err(EACCES);
                }
                s.vals.clone()
            };
            let mut b = Vec::with_capacity(vals.len() * 2);
            for v in vals {
                b.extend_from_slice(&v.to_le_bytes());
            }
            uwrite(p, arg, &b)?;
            Ok(0)
        }
        16 => {
            // SETVAL: arg is the value itself
            let v = arg as i32;
            if !(0..=SEMVMX).contains(&v) {
                return Err(ERANGE);
            }
            {
                let mut ipc = IPC.lock();
                let s = ipc.sem.get_mut(&id).ok_or(EINVAL)?;
                if !allowed(p, &s.perm, 2) {
                    return Err(EACCES);
                }
                if num < 0 || num as usize >= s.vals.len() {
                    return Err(EINVAL);
                }
                s.vals[num as usize] = v as u16;
                s.ctime = now();
                ipc.undo.retain(|k, _| !(k.1 == id && k.2 == num as u16));
                ipc.trim();
            }
            fs::notify();
            Ok(0)
        }
        17 => {
            // SETALL
            let n = IPC.lock().sem.get(&id).ok_or(EINVAL)?.vals.len();
            let mut raw = alloc::vec![0u8; n * 2];
            uread(p, arg, &mut raw)?;
            let vals: Vec<u16> = raw.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            if vals.iter().any(|&v| v as i32 > SEMVMX) {
                return Err(ERANGE);
            }
            {
                let mut ipc = IPC.lock();
                let s = ipc.sem.get_mut(&id).ok_or(EINVAL)?;
                if !allowed(p, &s.perm, 2) {
                    return Err(EACCES);
                }
                if s.vals.len() != n {
                    return Err(EINVAL);
                }
                s.vals = vals;
                s.ctime = now();
                ipc.undo.retain(|k, _| k.1 != id);
                ipc.trim();
            }
            fs::notify();
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

/// The process is gone: apply its SEM_UNDO adjustments (clamped to 0..=SEMVMX, like Linux) and wake the sleepers.
pub fn process_exit(pid: u32) {
    let mut any = false;
    {
        let mut ipc = IPC.lock();
        if ipc.undo.is_empty() {
            return;
        }
        let mine: Vec<((u32, i32, u16), i32)> = ipc.undo.range((pid, i32::MIN, 0)..=(pid, i32::MAX, u16::MAX)).map(|(k, v)| (*k, *v)).collect();
        for (k, adj) in mine {
            ipc.undo.remove(&k);
            if let Some(s) = ipc.sem.get_mut(&k.1)
                && let Some(v) = s.vals.get_mut(k.2 as usize)
            {
                *v = (*v as i32 + adj).clamp(0, SEMVMX) as u16;
                any = true;
            }
        }
        ipc.trim();
    }
    if any {
        fs::notify();
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// message queues
// ---------------------------------------------------------------------------------------------------------------------------------------

pub fn sys_msgget(p: &Process, key: u64, flg: u64) -> SysResult {
    let key = key as i32;
    let flg = flg as u32;
    let (euid, egid, _) = creds(p);
    let mut ipc = IPC.lock();
    if key != 0 {
        if let Some((&id, q)) = ipc.msg.iter().find(|(_, q)| q.perm.key == key) {
            if flg & IPC_CREAT != 0 && flg & IPC_EXCL != 0 {
                return Err(EEXIST);
            }
            let want = (if flg & 0o400 != 0 { 4 } else { 0 }) | (if flg & 0o200 != 0 { 2 } else { 0 });
            if !allowed(p, &q.perm, want) {
                return Err(EACCES);
            }
            return Ok(id as u64);
        }
        if flg & IPC_CREAT == 0 {
            return Err(ENOENT);
        }
    }
    let id = ipc.next_msg;
    ipc.next_msg = (id + 1) & 0x7fff_ffff;
    let t = now();
    ipc.msg.insert(
        id,
        MsgQ {
            perm: Perm { key, uid: euid, gid: egid, cuid: euid, cgid: egid, mode: flg & 0o777 },
            msgs: VecDeque::new(),
            bytes: 0,
            qbytes: MSGMNB,
            lspid: 0,
            lrpid: 0,
            stime: 0,
            rtime: 0,
            ctime: t,
        },
    );
    Ok(id as u64)
}

pub fn sys_msgsnd(p: &Process, id: u64, msgp: u64, size: u64, flg: u64) -> SysResult {
    let id = id as i32;
    let flg = flg as u32;
    if (size as i64) < 0 || size as usize > MSGMAX {
        return Err(EINVAL);
    }
    let mut ty = [0u8; 8];
    uread(p, msgp, &mut ty)?;
    let mtype = i64::from_le_bytes(ty);
    if mtype < 1 {
        return Err(EINVAL);
    }
    let mut data = alloc::vec![0u8; size as usize];
    if size > 0 {
        uread(p, msgp + 8, &mut data)?;
    }
    loop {
        {
            let mut ipc = IPC.lock();
            let q = ipc.msg.get_mut(&id).ok_or(EINVAL)?;
            if !allowed(p, &q.perm, 2) {
                return Err(EACCES);
            }
            if q.bytes + data.len() <= q.qbytes {
                q.bytes += data.len();
                q.msgs.push_back((mtype, data));
                q.lspid = p.pid;
                q.stime = now();
                drop(ipc);
                fs::notify();
                return Ok(0);
            }
        }
        if flg & IPC_NOWAIT != 0 {
            return Err(EAGAIN);
        }
        wait_change(None)?;
        if !IPC.lock().msg.contains_key(&id) {
            return Err(EIDRM);
        }
    }
}

pub fn sys_msgrcv(p: &Process, id: u64, msgp: u64, size: u64, typ: u64, flg: u64) -> SysResult {
    let id = id as i32;
    let flg = flg as u32;
    let want = typ as i64;
    if (size as i64) < 0 {
        return Err(EINVAL);
    }
    loop {
        let found = {
            let mut ipc = IPC.lock();
            let q = ipc.msg.get_mut(&id).ok_or(EINVAL)?;
            if !allowed(p, &q.perm, 4) {
                return Err(EACCES);
            }
            let idx = if want == 0 {
                (!q.msgs.is_empty()).then_some(0)
            } else if want > 0 && flg & MSG_EXCEPT != 0 {
                q.msgs.iter().position(|m| m.0 != want)
            } else if want > 0 {
                q.msgs.iter().position(|m| m.0 == want)
            } else {
                // the first message of the lowest type that is <= |want|
                let lim = want.checked_abs().unwrap_or(i64::MAX);
                let mut best: Option<(usize, i64)> = None;
                for (i, m) in q.msgs.iter().enumerate() {
                    if m.0 <= lim && best.is_none_or(|b| m.0 < b.1) {
                        best = Some((i, m.0));
                    }
                }
                best.map(|b| b.0)
            };
            match idx {
                Some(i) => {
                    if q.msgs[i].1.len() as u64 > size && flg & MSG_NOERROR == 0 {
                        return Err(E2BIG);
                    }
                    let (t, mut d) = q.msgs.remove(i).unwrap();
                    q.bytes -= d.len();
                    q.lrpid = p.pid;
                    q.rtime = now();
                    d.truncate(size as usize);
                    Some((t, d))
                }
                None => None,
            }
        };
        if let Some((t, d)) = found {
            let mut out = Vec::with_capacity(8 + d.len());
            out.extend_from_slice(&t.to_le_bytes());
            out.extend_from_slice(&d);
            uwrite(p, msgp, &out)?;
            fs::notify(); // a sender may proceed
            return Ok(d.len() as u64);
        }
        if flg & IPC_NOWAIT != 0 {
            return Err(ENOMSG);
        }
        wait_change(None)?;
        if !IPC.lock().msg.contains_key(&id) {
            return Err(EIDRM);
        }
    }
}

pub fn sys_msgctl(p: &Process, id: u64, cmd: u64, buf: u64) -> SysResult {
    let id = id as i32;
    let cmd = (cmd as u32) & !0x100;
    match cmd {
        IPC_STAT => {
            let mut b = [0u8; 120];
            {
                let ipc = IPC.lock();
                let q = ipc.msg.get(&id).ok_or(EINVAL)?;
                if !allowed(p, &q.perm, 4) {
                    return Err(EACCES);
                }
                write_perm(&mut b, &q.perm);
                put_u64(&mut b, 48, q.stime);
                put_u64(&mut b, 56, q.rtime);
                put_u64(&mut b, 64, q.ctime);
                put_u64(&mut b, 72, q.bytes as u64);
                put_u64(&mut b, 80, q.msgs.len() as u64);
                put_u64(&mut b, 88, q.qbytes as u64);
                put_i32(&mut b, 96, q.lspid as i32);
                put_i32(&mut b, 100, q.lrpid as i32);
            }
            uwrite(p, buf, &b)?;
            Ok(0)
        }
        IPC_SET => {
            let (uid, gid, mode) = read_set(p, buf)?;
            let mut qb = [0u8; 8];
            uread(p, buf + 88, &mut qb)?;
            let qbytes = u64::from_le_bytes(qb) as usize;
            let mut ipc = IPC.lock();
            let q = ipc.msg.get_mut(&id).ok_or(EINVAL)?;
            if !owner_ok(p, &q.perm) {
                return Err(EPERM);
            }
            if qbytes > MSGMNB && !creds(p).2 {
                return Err(EPERM);
            }
            (q.perm.uid, q.perm.gid, q.perm.mode) = (uid, gid, mode);
            q.qbytes = qbytes;
            q.ctime = now();
            drop(ipc);
            fs::notify();
            Ok(0)
        }
        IPC_RMID => {
            {
                let mut ipc = IPC.lock();
                let q = ipc.msg.get(&id).ok_or(EINVAL)?;
                if !owner_ok(p, &q.perm) {
                    return Err(EPERM);
                }
                ipc.msg.remove(&id);
                ipc.trim();
            }
            fs::notify();
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}
