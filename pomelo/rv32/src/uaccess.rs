// SPDX-License-Identifier: GPL-2.0-only
//! User memory access.  Every user pointer is validated against the calling task's region list (= what its PMP entries allow)
//! with overflow-safe arithmetic before the kernel touches it.  With Smepmp (MML) M-mode cannot touch U regions directly, so the
//! copies then go byte-wise through MPRV (loads/stores checked as U-mode by the hardware, a second line of defence).
use crate::errno::*;
use crate::pmp::{R, W};
use crate::sec::{self, Ev};
use crate::task::Task;
use core::arch::asm;

fn deny(t: &Task, p: usize, len: usize) -> Errno {
    sec::audit(Ev::BadPtr, t.pid, p as u32, len as u32);
    EFAULT
}

pub fn check(t: &Task, p: usize, len: usize, perm: u8) -> Result<(), Errno> {
    if len == 0 || t.mem.check(p, len, perm) { Ok(()) } else { Err(deny(t, p, len)) }
}

/// SAFETY of the two asm helpers: `p` was validated against the task's regions; MPRV makes the access U-privileged, so even a
/// validation bug cannot read/write kernel memory (it faults instead).  MPP is U while we serve a syscall from U.
#[inline(never)]
unsafe fn ld8_mprv(p: usize) -> u8 {
    let v: usize;
    // SAFETY: see above.
    unsafe { asm!("csrs mstatus, {m}", "lbu {v}, 0({p})", "csrc mstatus, {m}", m = in(reg) crate::csr::MSTATUS_MPRV, v = out(reg) v, p = in(reg) p, options(nostack)) };
    v as u8
}
#[inline(never)]
unsafe fn st8_mprv(p: usize, b: u8) {
    // SAFETY: see above.
    unsafe { asm!("csrs mstatus, {m}", "sb {v}, 0({p})", "csrc mstatus, {m}", m = in(reg) crate::csr::MSTATUS_MPRV, v = in(reg) b as usize, p = in(reg) p, options(nostack)) };
}

pub fn copy_from_user(t: &Task, dst: &mut [u8], src: usize) -> Result<(), Errno> {
    check(t, src, dst.len(), R)?;
    if crate::pmp::smepmp() {
        for (i, d) in dst.iter_mut().enumerate() {
            // SAFETY: range validated; src + i cannot overflow (checked in `check`).
            *d = unsafe { ld8_mprv(src + i) };
        }
    } else {
        // SAFETY: range validated against the task's readable regions; dst is a kernel slice, disjoint from user regions.
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len()) };
    }
    Ok(())
}

pub fn copy_to_user(t: &Task, dst: usize, src: &[u8]) -> Result<(), Errno> {
    check(t, dst, src.len(), W)?;
    if crate::pmp::smepmp() {
        for (i, b) in src.iter().enumerate() {
            // SAFETY: range validated.
            unsafe { st8_mprv(dst + i, *b) };
        }
    } else {
        // SAFETY: range validated against the task's writable regions.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len()) };
    }
    Ok(())
}

/// Read one word of the task's own stack region (kernel-internal: the canary).  Goes through the same validated path as every copy.
pub fn read_u32(t: &Task, src: usize) -> Option<u32> {
    let mut b = [0u8; 4];
    copy_from_user(t, &mut b, src).ok()?;
    Some(u32::from_le_bytes(b))
}

pub fn put_u32(t: &Task, dst: usize, v: u32) -> Result<(), Errno> {
    if dst & 3 != 0 {
        return Err(EFAULT);
    }
    copy_to_user(t, dst, &v.to_le_bytes())
}

/// A path: at most 31 bytes, no NUL.
pub fn path(t: &Task, p: usize, len: usize) -> Result<([u8; 32], usize), Errno> {
    if len == 0 {
        return Err(ENOENT);
    }
    if len > 31 {
        return Err(ENAMETOOLONG);
    }
    let mut b = [0u8; 32];
    copy_from_user(t, &mut b[..len], p)?;
    if b[..len].contains(&0) {
        return Err(EINVAL);
    }
    Ok((b, len))
}
