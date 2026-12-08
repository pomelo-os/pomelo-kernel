// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Darwin (macOS) x86_64 system-call personality, phase 1 (docs/MACHO.md).
//!
//! A process whose personality is `PERS_DARWIN` (set by `exec` for a Mach-O image) enters here.  `syscall` carries
//! the class in the top byte of `eax`: 2 = BSD, 1 = Mach traps, 3 = machine-dependent.  A BSD call from the small
//! translated set is rewritten into the equivalent Linux call in the trap frame and run through the normal Linux
//! path, *including the seccomp check*, so a Mach-O process has exactly the permissions and limits a Linux process
//! has.  Anything else fails honestly: BSD ENOSYS through the carry flag, Mach traps with KERN_NOT_SUPPORTED; each
//! unknown number is logged once.  Nothing is faked.
//!
//! Darwin result convention: success = carry clear, result in `rax` (and `rdx` for the second value); failure =
//! carry set and the (Darwin) errno in `rax`.

use super::*;
use crate::darwin_abi as abi;
use core::sync::atomic::AtomicU64;

const CF: u64 = 1;
/// Machine-dependent call 0x103 (Pomelo private): `clock_gettime`.  libSystem's `mach_absolute_time` / `clock_gettime` use it.
const MD_CLOCK_GETTIME: u32 = 0x103;

/// Pomelo's dyld calls (class 3): `dlopen(path|NULL, inits_buf, cap)` returns the handle and fills `inits_buf` with the
/// number of initialiser addresses followed by the addresses; `dlsym(handle, name)`; `dlerror(buf, cap)` returns the length.
fn dl_call(p: &Arc<Process>, tf: &mut TrapFrame, nr: u32) {
    match nr {
        crate::macho::MD_DLOPEN => {
            let path = if tf.rdi == 0 {
                None
            } else {
                match uread_cstr(p, tf.rdi, 1024).ok().and_then(|b| String::from_utf8(b).ok()) {
                    Some(s) => Some(s),
                    None => return fail(tf, abi::D_EINVAL),
                }
            };
            let mut inits: Vec<u64> = Vec::new();
            let r = match p.mm.lock().as_mut() {
                Some(mm) => crate::macho::dl_open(mm, path.as_deref(), &mut inits),
                None => Err(()),
            };
            let cap = tf.rdx as usize; // entries of the user buffer, including the count word
            match r {
                Ok(h) if inits.len() < cap => {
                    // buffer: [count, init addresses...]
                    let mut bytes: Vec<u8> = (inits.len() as u64).to_le_bytes().to_vec();
                    bytes.extend(inits.iter().flat_map(|a| a.to_le_bytes()));
                    if uwrite(p, tf.rsi, &bytes).is_err() {
                        return fail(tf, abi::D_EINVAL);
                    }
                    succeed(tf, h);
                }
                Ok(_) => fail(tf, 12), // ENOMEM: the caller's buffer is too small (kernel cap is 4096)
                Err(()) => fail(tf, 2), // ENOENT; dlerror has the text
            }
        }
        crate::macho::MD_DLSYM => {
            let Ok(name) = uread_cstr(p, tf.rsi, 1024) else { return fail(tf, abi::D_EINVAL) };
            let r = match p.mm.lock().as_mut() {
                Some(mm) => crate::macho::dl_sym(mm, tf.rdi, &name),
                None => Err(()),
            };
            match r {
                Ok(a) => succeed(tf, a),
                Err(()) => fail(tf, 2),
            }
        }
        _ => {
            let msg = match p.mm.lock().as_mut() {
                Some(mm) => crate::macho::dl_error(mm),
                None => Vec::new(),
            };
            let n = msg.len().min((tf.rsi as usize).saturating_sub(1));
            let mut out = msg[..n].to_vec();
            out.push(0);
            if tf.rsi == 0 || uwrite(p, tf.rdi, &out).is_err() {
                return fail(tf, abi::D_EINVAL);
            }
            succeed(tf, n as u64);
        }
    }
}

/// Bitmap of BSD numbers (< 512) already reported; bit 511 stands for "any other".
static SEEN: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn note_once(p: &Process, what: &str, nr: u32) {
    let i = if nr < 511 { nr as usize } else { 511 };
    let (w, b) = (i / 64, 1u64 << (i % 64));
    if SEEN[w].fetch_or(b, Ordering::Relaxed) & b == 0 {
        println!("pomelo: darwin: pid {}: unimplemented {} {} (reported once)", p.pid, what, nr);
    }
}

fn fail(tf: &mut TrapFrame, errno: i32) {
    tf.rax = errno as u64;
    tf.rflags |= CF;
}

fn succeed(tf: &mut TrapFrame, value: u64) {
    tf.rax = value;
    tf.rdx = 0;
    tf.rflags &= !CF;
}

pub(super) fn dispatch(p: &Arc<Process>, tf: &mut TrapFrame) -> Result<Flow, Errno> {
    let eax = tf.rax as u32;
    let nr = abi::number_of(eax);
    match abi::class_of(eax) {
        abi::CLASS_BSD => {}
        abi::CLASS_MACH => {
            note_once(p, "Mach trap", nr);
            tf.rax = abi::KERN_NOT_SUPPORTED; // kern_return_t, no carry
            tf.rflags &= !CF;
            return Ok(Flow::Resume);
        }
        abi::CLASS_MACHDEP => match nr {
            crate::macho::MD_DLOPEN | crate::macho::MD_DLSYM | crate::macho::MD_DLERROR => {
                dl_call(p, tf, nr);
                return Ok(Flow::Resume);
            }
            // Pomelo private: clock_gettime(clock id, struct timespec *), Linux clock numbers.  Runs the Linux call.
            MD_CLOCK_GETTIME => {}
            // Pomelo private Linux passthrough (darwin_abi::passthrough_ok): 0x1000 + Linux number.
            n if (abi::MD_LINUX_BASE..abi::MD_LINUX_BASE + 512).contains(&n)
                && abi::passthrough_ok((n - abi::MD_LINUX_BASE) as u64, tf.rdi, tf.rsi) => {}
            _ => {
                note_once(p, "machdep call", nr);
                fail(tf, abi::D_ENOSYS);
                return Ok(Flow::Resume);
            }
        },
        c => {
            note_once(p, "syscall class", nr);
            let _ = c;
            fail(tf, abi::D_ENOSYS);
            return Ok(Flow::Resume);
        }
    }
    let linux = if abi::class_of(eax) == abi::CLASS_MACHDEP {
        Some(if nr >= abi::MD_LINUX_BASE { (nr - abi::MD_LINUX_BASE) as u64 } else { 228 })
    } else {
        abi::bsd_to_linux(nr)
    };
    let Some(linux) = linux else {
        note_once(p, "BSD syscall", nr);
        fail(tf, abi::D_ENOSYS);
        return Ok(Flow::Resume);
    };
    // Where the stat result lands (fstat64/stat64/lstat64: second / second / second argument) and the original fcntl command.
    let stat_arg = tf.rsi;
    let fcntl_cmd = tf.rsi;
    // Argument fix-ups (flags differ between the ABIs).
    let fixed = match nr {
        abi::BSD_OPEN => abi::flags_open(tf.rsi).map(|f| tf.rsi = f),
        abi::BSD_MMAP => abi::flags_mmap(tf.r10).map(|f| tf.r10 = f),
        abi::BSD_GETENTROPY => {
            tf.rdx = 0; // getrandom flags
            Ok(())
        }
        abi::BSD_KILL => match abi::sig_to_linux(tf.rsi as u32) {
            _ if tf.rsi == 0 => Ok(()), // kill(pid, 0): existence check
            Some(l) if tf.rsi <= 31 => {
                tf.rsi = l as u64;
                Ok(())
            }
            _ => Err(abi::D_EINVAL),
        },
        abi::BSD_FCNTL => abi::fcntl_cmd(tf.rsi).and_then(|c| {
            if tf.rsi == 4 {
                tf.rdx = abi::fl_to_linux(tf.rdx)?;
            }
            tf.rsi = c;
            Ok(())
        }),
        abi::BSD_IOCTL => abi::ioctl_request(tf.rsi).map(|r| tf.rsi = r),
        abi::BSD_MADVISE => {
            if abi::madvise_ok(tf.rdx) { Ok(()) } else { Err(abi::D_EINVAL) }
        }
        _ => Ok(()),
    };
    if let Err(e) = fixed {
        fail(tf, e);
        return Ok(Flow::Resume);
    }
    tf.rax = linux;
    // The same checks as a Linux process: seccomp sees the translated call.
    let result = if p.has_seccomp.load(Ordering::Relaxed) {
        match seccomp::check(p, tf) {
            Some(r) => r,
            None => super::dispatch(p, tf),
        }
    } else {
        super::dispatch(p, tf)
    };
    // Results that need converting: stat structures (written by the Linux code into the caller's buffer), F_GETFL.
    let stat_buf = match nr {
        abi::BSD_STAT64 | abi::BSD_LSTAT64 | abi::BSD_FSTAT64 if abi::class_of(eax) == abi::CLASS_BSD => Some(stat_arg),
        _ => None,
    };
    match result {
        Ok(Flow::Return(v)) if stat_buf.is_some() => {
            let mut raw = [0u8; abi::STAT_SIZE];
            let conv = uread(p, stat_arg, &mut raw)
                .map_err(|_| abi::D_EINVAL)
                .and_then(|_| abi::stat_to_darwin(&raw))
                .and_then(|d| uwrite(p, stat_arg, &d).map_err(|_| abi::D_EINVAL));
            match conv {
                Ok(()) => succeed(tf, v),
                Err(e) => fail(tf, e),
            }
        }
        Ok(Flow::Return(v)) if nr == abi::BSD_FCNTL && fcntl_cmd == 3 && abi::class_of(eax) == abi::CLASS_BSD => {
            succeed(tf, abi::fl_to_darwin(v))
        }
        Ok(Flow::Return(v)) => succeed(tf, v),
        Err(e) => fail(tf, abi::errno_to_darwin(e.0)),
        Ok(other) => return Ok(other), // exit
    }
    Ok(Flow::Resume)
}
