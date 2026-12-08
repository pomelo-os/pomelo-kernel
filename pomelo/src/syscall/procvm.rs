// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `process_vm_readv` (310), `process_vm_writev` (311) and `mincore` (27).  See docs/PROCESS-VM.md.
//!
//! Data always travels through a kernel bounce buffer, one address space lock at a time (the remote lock is released
//! before the local one is taken), so a process transferring within itself cannot deadlock.  Page protections are the
//! ones of the mappings: no FOLL_FORCE, so a read-only remote page cannot be written.

use super::{SysResult, kernel_buffer, uread, uwrite};
use crate::errno::*;
use crate::mm::paging::{PAGE_SIZE, page_up};
use crate::mm::vm::USER_MAX;
use crate::task::{self, Process};
use alloc::sync::Arc;
use alloc::vec::Vec;

const UIO_MAXIOV: u64 = 1024;
/// Linux MAX_RW_COUNT: a larger total is silently truncated.
const MAX_RW: u64 = 0x7fff_f000;
const CHUNK: usize = 64 * 1024;

fn read_iov(p: &Process, addr: u64, cnt: u64) -> Result<Vec<(u64, u64)>, Errno> {
    let mut v = Vec::new();
    let mut total = 0u64;
    for i in 0..cnt {
        let mut raw = [0u8; 16];
        uread(p, addr.checked_add(i * 16).ok_or(EFAULT)?, &mut raw)?;
        let base = u64::from_le_bytes(raw[..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..].try_into().unwrap());
        if (len as i64) < 0 {
            return Err(EINVAL);
        }
        let len = len.min(MAX_RW - total.min(MAX_RW));
        total += len;
        v.push((base, len));
    }
    Ok(v)
}

/// Linux's ptrace_may_access(PTRACE_MODE_ATTACH_REALCREDS): root (CAP_SYS_PTRACE), or every one of the caller's
/// uids equals every one of the target's.
fn may_access(me: &Arc<Process>, target: &Arc<Process>) -> bool {
    if Arc::ptr_eq(me, target) {
        return true;
    }
    let c = me.cred.lock().clone();
    if c.euid == 0 {
        return true;
    }
    let t = target.cred.lock();
    [c.ruid, c.euid].iter().all(|u| *u == t.ruid && *u == t.euid && *u == t.suid)
}

/// Move `buf.len()` bytes between the remote address and the local one.  `read`: remote -> local.
fn xfer(me: &Process, other: &Process, local: u64, remote: u64, buf: &mut [u8], read: bool) -> Result<(), Errno> {
    if read {
        uread(other, remote, buf)?;
        uwrite(me, local, buf)
    } else {
        uread(me, local, buf)?;
        uwrite(other, remote, buf)
    }
}

pub fn sys_process_vm(
    me: &Arc<Process>,
    pid: u64,
    liov: u64,
    lcnt: u64,
    riov: u64,
    rcnt: u64,
    flags: u64,
    read: bool,
) -> SysResult {
    if flags != 0 || lcnt > UIO_MAXIOV || rcnt > UIO_MAXIOV {
        return Err(EINVAL);
    }
    let lv = read_iov(me, liov, lcnt)?;
    let rv = read_iov(me, riov, rcnt)?;
    if lv.iter().all(|e| e.1 == 0) || rv.iter().all(|e| e.1 == 0) {
        return Ok(0);
    }
    let pid = pid as i32;
    if pid <= 0 {
        return Err(ESRCH);
    }
    let target = match task::find_thread(pid as u32) {
        Some(t) => t.proc.clone(),
        None => task::find_process(pid as u32).ok_or(ESRCH)?,
    };
    if target.is_zombie() || target.mm.read().is_none() {
        return Err(ESRCH);
    }
    if !may_access(me, &target) {
        return Err(EPERM);
    }
    let other: &Process = &target;
    let mut buf = kernel_buffer(CHUNK)?;
    let (mut li, mut lo, mut ri, mut ro) = (0usize, 0u64, 0usize, 0u64);
    let mut done = 0u64;
    loop {
        while li < lv.len() && lo >= lv[li].1 {
            li += 1;
            lo = 0;
        }
        while ri < rv.len() && ro >= rv[ri].1 {
            ri += 1;
            ro = 0;
        }
        if li >= lv.len() || ri >= rv.len() {
            break;
        }
        let la = lv[li].0.wrapping_add(lo);
        let ra = rv[ri].0.wrapping_add(ro);
        let n = (lv[li].1 - lo).min(rv[ri].1 - ro).min(CHUNK as u64) as usize;
        let mut moved = n;
        if xfer(me, other, la, ra, &mut buf[..n], read).is_err() {
            // Find how far this chunk gets, page by page on whichever side ends first.
            moved = 0;
            while moved < n {
                let step = (n - moved)
                    .min((PAGE_SIZE - (la + moved as u64) % PAGE_SIZE) as usize)
                    .min((PAGE_SIZE - (ra + moved as u64) % PAGE_SIZE) as usize);
                if xfer(me, other, la + moved as u64, ra + moved as u64, &mut buf[..step], read).is_err() {
                    break;
                }
                moved += step;
            }
        }
        done += moved as u64;
        lo += moved as u64;
        ro += moved as u64;
        if moved < n {
            break;
        }
    }
    if done == 0 { Err(EFAULT) } else { Ok(done) }
}

/// `mincore(addr, len, vec)`: one byte per page, bit 0 = the page is present in the address space now.
pub fn sys_mincore(p: &Process, addr: u64, len: u64, vec: u64) -> SysResult {
    if addr % PAGE_SIZE != 0 {
        return Err(EINVAL);
    }
    let len = page_up(len).ok_or(ENOMEM)?;
    if len == 0 {
        return Ok(0);
    }
    let end = addr.checked_add(len).filter(|&e| e <= USER_MAX).ok_or(ENOMEM)?;
    let mut res = kernel_buffer(((len / PAGE_SIZE) as usize).min(4096))?;
    let mut va = addr;
    while va < end {
        let n = (((end - va) / PAGE_SIZE) as usize).min(res.len());
        {
            let guard = p.mm.read();
            let mm = guard.as_ref().ok_or(EFAULT)?;
            if !mm.range_is_mapped(va, va + n as u64 * PAGE_SIZE) {
                return Err(ENOMEM);
            }
            for (i, b) in res[..n].iter_mut().enumerate() {
                *b = mm.page_resident(va + i as u64 * PAGE_SIZE) as u8;
            }
        }
        uwrite(p, vec + (va - addr) / PAGE_SIZE, &res[..n])?;
        va += n as u64 * PAGE_SIZE;
    }
    Ok(0)
}
