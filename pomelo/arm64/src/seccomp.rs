// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! seccomp-bpf: `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &sock_fprog)` / `seccomp(SECCOMP_SET_MODE_FILTER)` with a real
//! classic-BPF interpreter.  The filter runs on every system call entry of the process (all threads: filters are
//! kept per process, which is exact for the one user, aisvc, that installs them before it creates threads) over a
//! `struct seccomp_data { nr: u32, arch: u32, ip: u64, args: [u64; 6] }`.  Actions: ALLOW, ERRNO(e), KILL_PROCESS,
//! KILL_THREAD (both end the process with SIGSYS), LOG (allowed, logged once), TRAP (SIGSYS), TRACE/USER_NOTIF
//! (ENOSYS).  Several filters stack: the numerically smallest action wins, as on Linux.  `PR_POMELO_SECCOMP_EXEC`
//! (0x504f4d53) stores the program and arms it at the next successful `execve`.

use crate::errno::*;
use crate::uaccess::copy_from_user;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub const MAX_INSNS: usize = 4096;

#[derive(Clone, Copy)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Read a `struct sock_fprog { u16 len; ptr filter }` from user memory.
pub fn read_prog(uprog: u64) -> Result<Arc<Vec<Insn>>, Errno> {
    let mut hdr = [0u8; 16];
    copy_from_user(uprog, &mut hdr)?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
    let ptr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    if len == 0 || len > MAX_INSNS {
        return Err(EINVAL);
    }
    let mut raw = alloc::vec![0u8; len * 8];
    copy_from_user(ptr, &mut raw)?;
    let prog: Vec<Insn> = raw
        .chunks_exact(8)
        .map(|c| Insn { code: u16::from_le_bytes([c[0], c[1]]), jt: c[2], jf: c[3], k: u32::from_le_bytes([c[4], c[5], c[6], c[7]]) })
        .collect();
    validate(&prog)?;
    Ok(Arc::new(prog))
}

/// Forward jumps only, in range, the last instruction returns, memory slots < 16, no division by constant zero.
fn validate(p: &[Insn]) -> Result<(), Errno> {
    let n = p.len();
    for (i, x) in p.iter().enumerate() {
        match x.code & 7 {
            0 | 1 => {
                // LD / LDX: (BPF_MEM) k < 16; ABS must be 4-aligned and inside seccomp_data
                let mode = x.code & 0xe0;
                if mode == 0x60 && x.k >= 16 {
                    return Err(EINVAL);
                }
                if mode == 0x20 && (x.k >= 64 || x.k % 4 != 0) {
                    return Err(EINVAL);
                }
            }
            2 | 3 => {
                if x.k >= 16 {
                    return Err(EINVAL);
                }
            }
            4 => {
                if x.code & 0xf0 == 0x30 && x.code & 8 == 0 && x.k == 0 {
                    return Err(EINVAL);
                }
            }
            5 => {
                if x.code & 0xf0 == 0 {
                    if i + 1 + x.k as usize >= n {
                        return Err(EINVAL);
                    }
                } else if i + 1 + (x.jt as usize) >= n || i + 1 + (x.jf as usize) >= n {
                    return Err(EINVAL);
                }
            }
            6 => {}
            7 => {}
            _ => return Err(EINVAL),
        }
    }
    if p[n - 1].code & 7 != 6 {
        return Err(EINVAL);
    }
    Ok(())
}

pub const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const RET_KILL_THREAD: u32 = 0;
pub const RET_TRAP: u32 = 0x0003_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
pub const RET_TRACE: u32 = 0x7ff0_0000;
pub const RET_LOG: u32 = 0x7ffc_0000;
pub const RET_ALLOW: u32 = 0x7fff_0000;

/// Run one program: the 32-bit action word it returns (fault in the program = kill).
pub fn run(p: &[Insn], data: &[u8; 64]) -> u32 {
    let (mut a, mut x) = (0u32, 0u32);
    let mut mem = [0u32; 16];
    let mut pc = 0usize;
    let ld = |k: u32| u32::from_le_bytes(data[k as usize..k as usize + 4].try_into().unwrap());
    while pc < p.len() {
        let i = p[pc];
        pc += 1;
        match i.code & 7 {
            0 => {
                a = match i.code & 0xe0 {
                    0x00 => i.k,                 // IMM
                    0x20 => ld(i.k),             // ABS (W)
                    0x60 => mem[i.k as usize & 15], // MEM
                    0x80 => 64,                  // LEN
                    _ => return RET_KILL_PROCESS,
                }
            }
            1 => {
                x = match i.code & 0xe0 {
                    0x00 => i.k,
                    0x60 => mem[i.k as usize & 15],
                    0x80 => 64,
                    _ => return RET_KILL_PROCESS,
                }
            }
            2 => mem[i.k as usize & 15] = a,
            3 => mem[i.k as usize & 15] = x,
            4 => {
                let s = if i.code & 8 != 0 { x } else { i.k };
                a = match i.code & 0xf0 {
                    0x00 => a.wrapping_add(s),
                    0x10 => a.wrapping_sub(s),
                    0x20 => a.wrapping_mul(s),
                    0x30 => {
                        if s == 0 {
                            return RET_KILL_PROCESS;
                        }
                        a / s
                    }
                    0x40 => a | s,
                    0x50 => a & s,
                    0x60 => a.wrapping_shl(s),
                    0x70 => a.wrapping_shr(s),
                    0x80 => a.wrapping_neg(),
                    0x90 => {
                        if s == 0 {
                            return RET_KILL_PROCESS;
                        }
                        a % s
                    }
                    0xa0 => a ^ s,
                    _ => return RET_KILL_PROCESS,
                }
            }
            5 => {
                let s = if i.code & 8 != 0 { x } else { i.k };
                let take = match i.code & 0xf0 {
                    0x00 => {
                        pc += i.k as usize;
                        continue;
                    }
                    0x10 => a == s,
                    0x20 => a > s,
                    0x30 => a >= s,
                    0x40 => a & s != 0,
                    _ => return RET_KILL_PROCESS,
                };
                pc += if take { i.jt } else { i.jf } as usize;
            }
            6 => return if i.code & 0x18 == 0x10 { a } else { i.k },
            7 => {
                if i.code & 0xf8 == 0x00 {
                    x = a // TAX
                } else {
                    a = x // TXA
                }
            }
            _ => return RET_KILL_PROCESS,
        }
    }
    RET_KILL_PROCESS
}

/// What to do with system call `nr` called with `args` from `pc`: Ok = run it, Err(e) = fail with e, kill = SIGSYS.
pub enum Verdict {
    Allow,
    Errno(i32),
    Kill,
}

pub fn check(filters: &[Arc<Vec<Insn>>], nr: u64, args: &[u64; 6], pc: u64) -> Verdict {
    let mut d = [0u8; 64];
    d[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
    d[4..8].copy_from_slice(&AUDIT_ARCH_AARCH64.to_le_bytes());
    d[8..16].copy_from_slice(&pc.to_le_bytes());
    for (k, v) in args.iter().enumerate() {
        d[16 + k * 8..24 + k * 8].copy_from_slice(&v.to_le_bytes());
    }
    // The smallest action wins (KILL < TRAP < ERRNO < TRACE < LOG < ALLOW), compared without the top bit like Linux.
    let mut best = RET_ALLOW;
    let rank = |v: u32| v & 0x7fff_0000;
    for f in filters.iter().rev() {
        let v = run(f, &d);
        if rank(v) < rank(best) {
            best = v;
        }
    }
    match best & 0xffff_0000 {
        RET_ALLOW | RET_LOG => Verdict::Allow,
        RET_ERRNO => Verdict::Errno((best & 0xffff) as i32),
        RET_TRACE => Verdict::Errno(38),
        _ => Verdict::Kill,
    }
}
