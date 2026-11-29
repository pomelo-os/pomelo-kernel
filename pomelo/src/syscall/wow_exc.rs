// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Exceptions in 32-bit (compatibility mode) programs, stage 2b of docs/WOW64.md.
//!
//! A 32-bit program registers a user-mode dispatcher with wow call 0x101 (`KiUserExceptionDispatcher` of its ntdll).  When
//! its code then faults (#DE, #PF, #GP, #UD, int3, ...), `trap.rs::user_fault` calls `deliver`: the kernel builds an
//! `EXCEPTION_RECORD` and a `CONTEXT` (Windows x86 layouts, 0x50 and 0x2CC bytes) on the faulting stack, below `esp`, and
//! continues the thread at the dispatcher with `[esp] = 0` (no caller), `[esp+4] = &record`, `[esp+8] = &context`.  The
//! dispatcher walks the `fs:[0]` frame chain; the way back is wow call 0x102, `NtContinue(context)`, which loads the
//! (possibly modified) integer and control registers.  If anything about the delivery is wrong (no dispatcher, the stack
//! cannot be written: stack overflow, a fault inside the dispatcher on an exhausted stack) the process dies by the signal
//! as before.  Only integer/control state is saved (no x87/SSE: `ContextFlags` = CONTEXT_CONTROL|INTEGER|SEGMENTS).
use super::{uread, uwrite};
use crate::arch::gdt;
use crate::arch::trap::TrapFrame;
use crate::errno::*;
use crate::task::Process;
use core::sync::atomic::Ordering;

const CONTEXT_SIZE: u64 = 0x2CC;
const RECORD_SIZE: u64 = 0x50;
const CONTEXT_FLAGS: u32 = 0x10007; // i386 | CONTROL | INTEGER | SEGMENTS

/// wow call 0x101: where hardware faults go (a 32-bit address).
pub fn set_handler(p: &Process, addr: u64) -> Result<(), Errno> {
    if addr == 0 || addr >= 1 << 32 {
        return Err(EINVAL);
    }
    p.wow_exc.store(addr, Ordering::Relaxed);
    Ok(())
}

/// wow call 0x103 (stage 3): where signals with a user handler go (a 32-bit address); see `deliver_signal`.
pub fn set_signal_handler(p: &Process, addr: u64) -> Result<(), Errno> {
    if addr >= 1 << 32 {
        return Err(EINVAL);
    }
    p.wow_sig.store(addr, Ordering::Relaxed);
    Ok(())
}

/// A signal with a handler reaches a 32-bit thread (stage 3: the way `SuspendThread`/`TerminateThread` stop a running
/// thread, and `sigaction` handlers of 32-bit code run).  There is no 32-bit signal frame; instead the registered signal
/// dispatcher is called on the interrupted stack as `dispatcher(0, signo, handler, &context)` with a CONTEXT32 like the
/// one of a fault; the old signal mask is kept at `context+0xCC` (the unused extended-register area) and restored by wow
/// call 0x102 when `ContextFlags` has the private bit 0x20000000.  False: no dispatcher or no room (the process dies).
pub fn deliver_signal(tf: &mut TrapFrame, sig: i32, handler: u64, old_mask: u64) -> bool {
    let p = crate::task::current();
    let dispatcher = p.wow_sig.load(Ordering::Relaxed);
    if dispatcher == 0 || tf.cs != gdt::USER_CS32 {
        return false;
    }
    let esp = tf.rsp & 0xffff_ffff;
    // a red zone is not a thing on i386, but leave a little room anyway
    let ctx_at = (esp.wrapping_sub(CONTEXT_SIZE + 64)) & !0xf;
    let sp = ctx_at.wrapping_sub(20);
    if esp < 0x10000 || sp < 0x10000 || sp >= esp {
        return false;
    }
    let mut ctx = [0u8; CONTEXT_SIZE as usize];
    fill_context(tf, &mut ctx, CONTEXT_FLAGS | 0x2000_0000);
    ctx[0xCC..0xD4].copy_from_slice(&old_mask.to_le_bytes());
    let mut frame = [0u8; 16];
    frame[4..8].copy_from_slice(&(sig as u32).to_le_bytes());
    frame[8..12].copy_from_slice(&(handler as u32).to_le_bytes());
    frame[12..16].copy_from_slice(&(ctx_at as u32).to_le_bytes());
    if uwrite(&p, ctx_at, &ctx).is_err() || uwrite(&p, sp, &frame).is_err() {
        return false;
    }
    tf.rip = dispatcher;
    tf.rsp = sp;
    tf.rflags = (tf.rflags & !0x4500) | 0x202;
    true
}

fn fill_context(tf: &TrapFrame, ctx: &mut [u8], flags: u32) {
    let w = |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    w(ctx, 0, flags);
    w(ctx, 0x90, 0x43);
    w(ctx, 0x94, 0x23);
    w(ctx, 0x98, 0x23);
    w(ctx, 0x9C, tf.rdi as u32);
    w(ctx, 0xA0, tf.rsi as u32);
    w(ctx, 0xA4, tf.rbx as u32);
    w(ctx, 0xA8, tf.rdx as u32);
    w(ctx, 0xAC, tf.rcx as u32);
    w(ctx, 0xB0, tf.rax as u32);
    w(ctx, 0xB4, tf.rbp as u32);
    w(ctx, 0xB8, tf.rip as u32);
    w(ctx, 0xBC, 0x1b);
    w(ctx, 0xC0, tf.rflags as u32);
    w(ctx, 0xC4, tf.rsp as u32);
    w(ctx, 0xC8, 0x23);
}

/// The Windows exception code and parameters of a hardware fault.
fn translate(tf: &TrapFrame, cr2: u64) -> Option<(u32, usize, [u32; 2])> {
    Some(match tf.vector {
        0 => (0xC000_0094, 0, [0, 0]),                                   // integer divide by zero
        1 => (0x8000_0004, 0, [0, 0]),                                   // single step
        3 => (0x8000_0003, 0, [0, 0]),                                   // breakpoint
        4 => (0xC000_0095, 0, [0, 0]),                                   // integer overflow (into)
        5 => (0xC000_008C, 0, [0, 0]),                                   // array bounds exceeded
        6 => (0xC000_001D, 0, [0, 0]),                                   // illegal instruction
        13 => (0xC000_0005, 2, [0, 0xffff_ffff]),                        // general protection: access violation, no address
        14 => (0xC000_0005, 2, [(tf.error >> 1) as u32 & 1 | if tf.error & 0x10 != 0 { 8 } else { 0 }, cr2 as u32]),
        16 | 19 => (0xC000_0090, 0, [0, 0]),                             // floating point
        17 => (0x8000_0002, 0, [0, 0]),                                  // datatype misalignment
        _ => return None,
    })
}

/// Turn the fault in `tf` into a call of the program's dispatcher.  False: not possible (the caller kills the process).
pub fn deliver(tf: &mut TrapFrame, cr2: u64) -> bool {
    let p = crate::task::current();
    let handler = p.wow_exc.load(Ordering::Relaxed);
    if handler == 0 || tf.cs != gdt::USER_CS32 {
        return false;
    }
    let Some((code, nparams, params)) = translate(tf, cr2) else { return false };
    let esp = tf.rsp & 0xffff_ffff;
    let ctx_at = (esp.wrapping_sub(CONTEXT_SIZE)) & !0xf;
    let rec_at = (ctx_at.wrapping_sub(RECORD_SIZE)) & !0xf;
    let sp = rec_at.wrapping_sub(20); // esp = 12 (mod 16) as in a normal call
    if esp < 0x10000 || sp < 0x10000 || sp >= esp {
        return false;
    }
    let mut ctx = [0u8; CONTEXT_SIZE as usize];
    let w = |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    w(&mut ctx, 0, CONTEXT_FLAGS);
    w(&mut ctx, 0x90, 0x43); // fs
    w(&mut ctx, 0x94, 0x23); // es
    w(&mut ctx, 0x98, 0x23); // ds
    w(&mut ctx, 0x9C, tf.rdi as u32);
    w(&mut ctx, 0xA0, tf.rsi as u32);
    w(&mut ctx, 0xA4, tf.rbx as u32);
    w(&mut ctx, 0xA8, tf.rdx as u32);
    w(&mut ctx, 0xAC, tf.rcx as u32);
    w(&mut ctx, 0xB0, tf.rax as u32);
    w(&mut ctx, 0xB4, tf.rbp as u32);
    w(&mut ctx, 0xB8, tf.rip as u32);
    w(&mut ctx, 0xBC, 0x1b);
    w(&mut ctx, 0xC0, tf.rflags as u32);
    w(&mut ctx, 0xC4, tf.rsp as u32);
    w(&mut ctx, 0xC8, 0x23);
    let mut rec = [0u8; RECORD_SIZE as usize];
    w(&mut rec, 0, code);
    w(&mut rec, 0xC, tf.rip as u32 - if tf.vector == 3 { 1 } else { 0 }); // int3: the address of the instruction
    w(&mut rec, 0x10, nparams as u32);
    w(&mut rec, 0x14, params[0]);
    w(&mut rec, 0x18, params[1]);
    let mut frame = [0u8; 12];
    w(&mut frame, 0, 0); // return address: none
    w(&mut frame, 4, rec_at as u32);
    w(&mut frame, 8, ctx_at as u32);
    if uwrite(&p, ctx_at, &ctx).is_err() || uwrite(&p, rec_at, &rec).is_err() || uwrite(&p, sp, &frame).is_err() {
        return false;
    }
    tf.rip = handler;
    tf.rsp = sp;
    tf.rflags = (tf.rflags & !0x4500) | 0x202; // clear TF, DF, NT
    true
}

/// wow call 0x102, `NtContinue(context)`: load the control and integer registers from a CONTEXT32.  The registers are
/// sanitised: code/stack/data segments stay the fixed 32-bit ones, EFLAGS only keep the arithmetic flags and DF.
pub fn cont(p: &Process, tf: &mut TrapFrame, ctx_at: u64) -> Result<(), Errno> {
    let mut c = [0u8; 0xD4];
    uread(p, ctx_at, &mut c)?;
    let r = |off: usize| u32::from_le_bytes(c[off..off + 4].try_into().unwrap()) as u64;
    let flags = r(0) as u32;
    if flags & 0x10000 == 0 {
        return Err(EINVAL);
    }
    if flags & 2 != 0 {
        tf.rdi = r(0x9C);
        tf.rsi = r(0xA0);
        tf.rbx = r(0xA4);
        tf.rdx = r(0xA8);
        tf.rcx = r(0xAC);
        tf.rax = r(0xB0);
    }
    if flags & 1 != 0 {
        tf.rbp = r(0xB4);
        tf.rip = r(0xB8);
        tf.rflags = (r(0xC0) & 0xCD5) | 0x202;
        tf.rsp = r(0xC4);
    }
    if flags & 0x2000_0000 != 0 {
        // context of a signal upcall: the signal mask from before the handler
        let m = u64::from_le_bytes(c[0xCC..0xD4].try_into().unwrap());
        crate::task::current_thread().mask.lock().set_blocked(m);
    }
    tf.cs = gdt::USER_CS32 as u64;
    tf.ss = gdt::USER_DS as u64;
    Ok(())
}
