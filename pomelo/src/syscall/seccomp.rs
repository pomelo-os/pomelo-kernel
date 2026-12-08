// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `PR_SET_NO_NEW_PRIVS` and seccomp filter mode (`prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog)` and `seccomp(2)`).
//!
//! OpenSSH's sandbox (sshd-auth, "preauth" child), Chromium-style sandboxes and systemd units use it.  A process (all of its
//! threads) owns a list of classic-BPF programs; every system call runs through all of them (the newest first, as in Linux) and the
//! most restrictive verdict wins: KILL_PROCESS / KILL_THREAD (the process dies by SIGSYS), TRAP (SIGSYS to the caller), ERRNO,
//! TRACE (no tracer here: ENOSYS), LOG and ALLOW.  Filters are kept across fork, clone and execve and cannot be removed.  Setting one
//! needs `no_new_privs` or root (CAP_SYS_ADMIN: the caller is root here).
//!
//! Not done: SECCOMP_FILTER_FLAG_TSYNC / LOG / SPEC_ALLOW (accepted and ignored), user notification (SECCOMP_RET_USER_NOTIF: ENOSYS),
//! SECCOMP_GET_ACTION_AVAIL / GET_NOTIF_SIZES, the filter's `ip` field (always 0).
use super::*;

pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
/// Pomelo private prctl: arm a seccomp filter that becomes active at the next successful execve.
pub const PR_POMELO_SECCOMP_EXEC: u64 = 0x504f_4d53;
pub const PR_GET_SECCOMP: u64 = 21;
pub const PR_SET_SECCOMP: u64 = 22;

const SECCOMP_MODE_STRICT: u64 = 1;
const SECCOMP_MODE_FILTER: u64 = 2;
const SECCOMP_SET_MODE_STRICT: u64 = 0;
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const SECCOMP_GET_ACTION_AVAIL: u64 = 2;

const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_KILL_THREAD: u32 = 0x0000_0000;
const RET_TRAP: u32 = 0x0003_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_USER_NOTIF: u32 = 0x7fc0_0000;
const RET_TRACE: u32 = 0x7ff0_0000;
const RET_LOG: u32 = 0x7ffc_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
const ACTION_MASK: u32 = 0xffff_0000;

const MAX_INSNS: usize = 4096;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;

/// One classic BPF instruction: `code`, `jt`, `jf`, `k`.
#[derive(Clone, Copy)]
pub struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// The programs of a process (newest last), and a cache (like Linux's seccomp action cache): bit `nr` is set when every program
/// returns ALLOW for system call `nr` after reading nothing but the architecture and the number, so those calls skip the interpreter.
#[derive(Default, Clone)]
pub struct Filters {
    progs: Vec<Arc<Vec<Insn>>>,
    allow: [u64; CACHE_WORDS],
}

const CACHE_WORDS: usize = 8; // system calls 0..512

impl Filters {
    pub fn is_empty(&self) -> bool {
        self.progs.is_empty()
    }
    /// Add a program (at most 64) and fold its always-allowed calls into the cache.
    fn push(&mut self, prog: Arc<Vec<Insn>>) -> bool {
        if self.progs.len() >= 64 {
            return false;
        }
        let bits = cache_of(&prog);
        if self.progs.is_empty() {
            self.allow = bits;
        } else {
            for (a, b) in self.allow.iter_mut().zip(bits) {
                *a &= b;
            }
        }
        self.progs.push(prog);
        true
    }
}

/// The calls a program allows without looking at their arguments (it may read the arch and the number, not the instruction pointer
/// or the arguments).
fn cache_of(p: &[Insn]) -> [u64; CACHE_WORDS] {
    let mut bits = [0u64; CACHE_WORDS];
    for nr in 0..(CACHE_WORDS * 64) as u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
        let mut touched = false;
        if run(p, &data, &mut touched) == RET_ALLOW && !touched {
            bits[(nr / 64) as usize] |= 1 << (nr % 64);
        }
    }
    bits
}

// BPF opcodes
const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;

/// Check a program the way `bpf_check_classic` + seccomp do: bounded length, every instruction known, jumps stay inside, the
/// last instruction returns, scratch memory indices in range, loads only of whole aligned words of `seccomp_data`.
fn validate(p: &[Insn]) -> Result<(), Errno> {
    if p.is_empty() || p.len() > MAX_INSNS {
        return Err(EINVAL);
    }
    for (i, ins) in p.iter().enumerate() {
        let class = ins.code & 7;
        match class {
            LD => {
                let mode = ins.code & 0xe0;
                let size = ins.code & 0x18;
                match mode {
                    0x00 /* IMM */ | 0x80 /* LEN */ => {}
                    0x60 /* MEM */ => {
                        if ins.k >= 16 {
                            return Err(EINVAL);
                        }
                    }
                    0x20 /* ABS */ => {
                        if size != 0x00 /* W */ || ins.k % 4 != 0 || ins.k >= 64 {
                            return Err(EINVAL);
                        }
                    }
                    _ => return Err(EINVAL),
                }
            }
            LDX => {
                let mode = ins.code & 0xe0;
                match mode {
                    0x00 | 0x80 => {}
                    0x60 => {
                        if ins.k >= 16 {
                            return Err(EINVAL);
                        }
                    }
                    _ => return Err(EINVAL),
                }
            }
            ST | STX => {
                if ins.k >= 16 {
                    return Err(EINVAL);
                }
            }
            ALU => {
                let op = ins.code & 0xf0;
                match op {
                    0x00 | 0x10 | 0x20 | 0x40 | 0x50 | 0x60 | 0x70 | 0x80 | 0xa0 => {}
                    0x30 | 0x90 => {
                        // DIV / MOD by a constant zero
                        if ins.code & 0x08 == 0 && ins.k == 0 {
                            return Err(EINVAL);
                        }
                    }
                    _ => return Err(EINVAL),
                }
            }
            JMP => {
                let op = ins.code & 0xf0;
                if op == 0x00 {
                    if (ins.k as usize) >= p.len() - i - 1 {
                        return Err(EINVAL);
                    }
                } else if matches!(op, 0x10 | 0x20 | 0x30 | 0x40) {
                    if i + 1 + ins.jt as usize >= p.len() || i + 1 + ins.jf as usize >= p.len() {
                        return Err(EINVAL);
                    }
                } else {
                    return Err(EINVAL);
                }
            }
            RET => {}
            MISC => {
                if !matches!(ins.code & 0xf8, 0x00 | 0x80) {
                    return Err(EINVAL);
                }
            }
            _ => return Err(EINVAL),
        }
    }
    if p.last().map(|i| i.code & 7) != Some(RET) {
        return Err(EINVAL);
    }
    Ok(())
}

/// Run one program over the call's `seccomp_data`.
fn run(p: &[Insn], data: &[u8; 64], touched: &mut bool) -> u32 {
    let mut a = 0u32;
    let mut x = 0u32;
    let mut mem = [0u32; 16];
    let mut pc = 0usize;
    let word = |k: u32| u32::from_le_bytes(data[k as usize..k as usize + 4].try_into().unwrap());
    while pc < p.len() {
        let i = p[pc];
        pc += 1;
        let src = if i.code & 0x08 != 0 { x } else { i.k };
        match i.code & 7 {
            LD => match i.code & 0xe0 {
                0x00 => a = i.k,
                0x80 => a = 64,
                0x60 => a = mem[i.k as usize],
                _ => {
                    if i.k >= 8 {
                        *touched = true; // the instruction pointer or an argument
                    }
                    a = word(i.k)
                }
            },
            LDX => match i.code & 0xe0 {
                0x00 => x = i.k,
                0x80 => x = 64,
                _ => x = mem[i.k as usize],
            },
            ST => mem[i.k as usize] = a,
            STX => mem[i.k as usize] = x,
            ALU => {
                a = match i.code & 0xf0 {
                    0x00 => a.wrapping_add(src),
                    0x10 => a.wrapping_sub(src),
                    0x20 => a.wrapping_mul(src),
                    0x30 => {
                        if src == 0 {
                            return RET_KILL_PROCESS;
                        }
                        a / src
                    }
                    0x40 => a | src,
                    0x50 => a & src,
                    0x60 => a.wrapping_shl(src),
                    0x70 => a.wrapping_shr(src),
                    0x80 => a.wrapping_neg(),
                    0x90 => {
                        if src == 0 {
                            return RET_KILL_PROCESS;
                        }
                        a % src
                    }
                    _ => a ^ src,
                }
            }
            JMP => {
                let op = i.code & 0xf0;
                if op == 0x00 {
                    pc += i.k as usize;
                } else {
                    let t = match op {
                        0x10 => a == src,
                        0x20 => a > src,
                        0x30 => a >= src,
                        _ => a & src != 0,
                    };
                    pc += if t { i.jt } else { i.jf } as usize;
                }
            }
            RET => {
                return match i.code & 0x18 {
                    0x10 => a, // BPF_A
                    _ => i.k,
                };
            }
            _ => {
                if i.code & 0xf8 == 0 {
                    x = a; // TAX
                } else {
                    a = x; // TXA
                }
            }
        }
    }
    RET_KILL_PROCESS
}

/// Priority of a verdict (lower = more restrictive), as in Linux's `seccomp_run_filters`.
fn rank(v: u32) -> u32 {
    match v & ACTION_MASK {
        RET_KILL_PROCESS => 0,
        RET_KILL_THREAD => 1,
        RET_TRAP => 2,
        RET_ERRNO => 3,
        RET_USER_NOTIF => 4,
        RET_TRACE => 5,
        RET_LOG => 6,
        RET_ALLOW => 7,
        _ => 0, // an unknown action kills (the safe reading)
    }
}

/// The verdict of all programs for the call about to run.
fn verdict(f: &Filters, nr: u64, args: [u64; 6]) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
    data[4..8].copy_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
    for (i, a) in args.iter().enumerate() {
        data[16 + 8 * i..24 + 8 * i].copy_from_slice(&a.to_le_bytes());
    }
    let mut best = RET_ALLOW;
    for prog in f.progs.iter().rev() {
        let v = run(prog, &data, &mut false);
        if rank(v) < rank(best) {
            best = v;
        }
    }
    best
}

/// Called for every system call of a process that has filters.  `Some(result)`: the call does not run.
pub fn check(p: &Arc<Process>, tf: &mut TrapFrame) -> Option<Result<Flow, Errno>> {
    let args = [tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9];
    let g = p.seccomp.lock(); // no copy of the program list: this runs on every system call
    if tf.rax < (CACHE_WORDS * 64) as u64 && g.allow[(tf.rax / 64) as usize] >> (tf.rax % 64) & 1 != 0 {
        return None; // allowed without looking at the arguments, decided when the filter was installed
    }
    let v = verdict(&g, tf.rax, args);
    drop(g);
    match v & ACTION_MASK {
        RET_ALLOW => None,
        RET_LOG => {
            println!("seccomp: pid {} syscall {} logged", p.pid, tf.rax);
            None
        }
        RET_ERRNO => {
            let e = (v & 0xffff).min(4095) as u16;
            Some(Err(Errno(e as _)))
        }
        RET_TRAP => Some(Ok(Flow::Exit(ExitStatus::Signaled(31)))), // SIGSYS (no handler delivery with a trap frame here)
        RET_TRACE | RET_USER_NOTIF => Some(Err(ENOSYS)),
        _ => {
            println!("seccomp: pid {} killed by syscall {} (SIGSYS)", p.pid, tf.rax);
            Some(Ok(Flow::Exit(ExitStatus::Signaled(31))))
        }
    }
}

/// Read, validate and check the permission for a `sock_fprog` at `prog_ptr`.
fn load_prog(p: &Process, prog_ptr: u64) -> Result<Arc<Vec<Insn>>, Errno> {
    // struct sock_fprog { u16 len; (pad) struct sock_filter *filter; }
    let mut hdr = [0u8; 16];
    uread(p, prog_ptr, &mut hdr)?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
    let ptr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    if len == 0 || len > MAX_INSNS {
        return Err(EINVAL);
    }
    let mut raw = alloc::vec![0u8; len * 8];
    uread(p, ptr, &mut raw)?;
    let prog: Vec<Insn> = raw
        .chunks_exact(8)
        .map(|c| Insn { code: u16::from_le_bytes([c[0], c[1]]), jt: c[2], jf: c[3], k: u32::from_le_bytes([c[4], c[5], c[6], c[7]]) })
        .collect();
    validate(&prog)?;
    if !p.no_new_privs.load(Ordering::Relaxed) && p.cred.lock().euid != 0 {
        return Err(EACCES);
    }
    Ok(Arc::new(prog))
}

fn add_filter(p: &Process, prog_ptr: u64) -> SysResult {
    let prog = load_prog(p, prog_ptr)?;
    let mut g = p.seccomp.lock();
    if !g.push(prog) {
        return Err(E2BIG);
    }
    p.has_seccomp.store(true, Ordering::Relaxed);
    Ok(0)
}

/// `prctl(PR_POMELO_SECCOMP_EXEC, &sock_fprog)`: validate a filter now and install it when the next execve succeeds.  This lets a
/// launcher confine a program it cannot modify without allowing `execve` in the filter (the exec itself is not filtered).
fn arm_exec(p: &Process, prog_ptr: u64) -> SysResult {
    let prog = load_prog(p, prog_ptr)?;
    let mut g = p.seccomp_exec.lock();
    if g.len() >= 16 {
        return Err(E2BIG);
    }
    g.push(prog);
    Ok(0)
}

/// Called by execve once the new image is in place: armed filters become active.
pub fn activate_pending(p: &Process) {
    let mut pending = p.seccomp_exec.lock();
    if pending.is_empty() {
        return;
    }
    let mut g = p.seccomp.lock();
    for prog in pending.drain(..) {
        g.push(prog);
    }
    p.has_seccomp.store(true, Ordering::Relaxed);
}

/// `prctl` options of this file; `None`: not ours.
pub fn prctl(p: &Process, option: u64, a2: u64, a3: u64) -> Option<SysResult> {
    Some(match option {
        PR_SET_NO_NEW_PRIVS => {
            if a2 != 1 {
                return Some(Err(EINVAL));
            }
            p.no_new_privs.store(true, Ordering::Relaxed);
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS => Ok(p.no_new_privs.load(Ordering::Relaxed) as u64),
        PR_POMELO_SECCOMP_EXEC => arm_exec(p, a2),
        PR_GET_SECCOMP => Ok(if p.has_seccomp.load(Ordering::Relaxed) { SECCOMP_MODE_FILTER } else { 0 }),
        PR_SET_SECCOMP => match a2 {
            SECCOMP_MODE_FILTER => add_filter(p, a3),
            SECCOMP_MODE_STRICT => Err(EINVAL), // (strict mode: not provided)
            _ => Err(EINVAL),
        },
        _ => return None,
    })
}

/// `seccomp(operation, flags, args)`.
pub fn sys_seccomp(p: &Process, op: u64, flags: u64, args: u64) -> SysResult {
    match op {
        SECCOMP_SET_MODE_FILTER => {
            if flags & !0x7f != 0 {
                return Err(EINVAL);
            }
            add_filter(p, args)
        }
        SECCOMP_SET_MODE_STRICT => Err(EINVAL),
        SECCOMP_GET_ACTION_AVAIL => {
            let mut b = [0u8; 4];
            uread(p, args, &mut b)?;
            match u32::from_le_bytes(b) & ACTION_MASK {
                RET_KILL_PROCESS | RET_KILL_THREAD | RET_TRAP | RET_ERRNO | RET_TRACE | RET_LOG | RET_ALLOW => Ok(0),
                _ => Err(EOPNOTSUPP),
            }
        }
        _ => Err(EINVAL),
    }
}
