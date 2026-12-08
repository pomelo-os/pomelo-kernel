// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Low-level CPU primitives: port I/O, MSRs, control registers, CPUID,
//! and enabling of hardware security features.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

pub const MSR_EFER: u32 = 0xC000_0080;
pub const MSR_STAR: u32 = 0xC000_0081;
pub const MSR_LSTAR: u32 = 0xC000_0082;
pub const MSR_CSTAR: u32 = 0xC000_0083;
pub const MSR_SFMASK: u32 = 0xC000_0084;
pub const MSR_FS_BASE: u32 = 0xC000_0100;
pub const MSR_GS_BASE: u32 = 0xC000_0101;
pub const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
const CR0_NE: u64 = 1 << 5;
const CR0_WP: u64 = 1 << 16;

const CR4_PGE: u64 = 1 << 7;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
const CR4_UMIP: u64 = 1 << 11;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;

pub static HAS_RDRAND: AtomicBool = AtomicBool::new(false);
pub static HAS_RDSEED: AtomicBool = AtomicBool::new(false);

#[inline]
pub unsafe fn outb(port: u16, val: u8) {
    unsafe { asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags)) }
}

#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    unsafe { asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) }
    v
}

#[inline]
pub unsafe fn outw(port: u16, val: u16) {
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags)) }
}

#[inline]
pub unsafe fn outl(port: u16, val: u32) {
    unsafe { asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags)) }
}

#[inline]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    ((hi as u64) << 32) | lo as u64
}

/// Address of the instruction of `rdmsr_safe` / `wrmsr_safe` that may fault, and where to continue when it does
/// (`trap_handler` looks at them for a #GP in kernel mode).  Written under `MSR_SAFE_LOCK`.
pub static MSR_FAULT_IP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static MSR_FAULT_TO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static MSR_SAFE_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn msr_safe_enter() {
    while MSR_SAFE_LOCK.compare_exchange(false, true, core::sync::atomic::Ordering::Acquire, core::sync::atomic::Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
}

fn msr_safe_leave() {
    MSR_FAULT_IP.store(0, core::sync::atomic::Ordering::Release);
    MSR_SAFE_LOCK.store(false, core::sync::atomic::Ordering::Release);
}

/// `rdmsr` that returns `None` instead of faulting when the MSR does not exist or the firmware locked it (real AMD and
/// Intel machines differ in these; QEMU never faults).  Only for boot-time probing, not for hot paths.
pub unsafe fn rdmsr_safe(msr: u32) -> Option<u64> {
    msr_safe_enter();
    let (lo, hi, bad): (u32, u32, u64);
    unsafe {
        asm!(
            "lea {a}, [rip + 2f]",
            "lea {b}, [rip + 3f]",
            "mov qword ptr [{ip}], {a}",
            "mov qword ptr [{to}], {b}",
            "2: rdmsr",
            "xor {bad:e}, {bad:e}",
            "jmp 4f",
            "3: mov {bad:e}, 1",
            "4:",
            ip = in(reg) MSR_FAULT_IP.as_ptr(),
            to = in(reg) MSR_FAULT_TO.as_ptr(),
            a = out(reg) _,
            b = out(reg) _,
            bad = out(reg) bad,
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nostack)
        )
    }
    msr_safe_leave();
    if bad != 0 { None } else { Some(((hi as u64) << 32) | lo as u64) }
}

/// `wrmsr` that reports a fault (false) instead of taking it.
pub unsafe fn wrmsr_safe(msr: u32, val: u64) -> bool {
    msr_safe_enter();
    let bad: u64;
    unsafe {
        asm!(
            "lea {a}, [rip + 2f]",
            "lea {b}, [rip + 3f]",
            "mov qword ptr [{ip}], {a}",
            "mov qword ptr [{to}], {b}",
            "2: wrmsr",
            "xor {bad:e}, {bad:e}",
            "jmp 4f",
            "3: mov {bad:e}, 1",
            "4:",
            ip = in(reg) MSR_FAULT_IP.as_ptr(),
            to = in(reg) MSR_FAULT_TO.as_ptr(),
            a = out(reg) _,
            b = out(reg) _,
            bad = out(reg) bad,
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nostack)
        )
    }
    msr_safe_leave();
    bad == 0
}

#[inline]
pub unsafe fn wrmsr(msr: u32, val: u64) {
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") val as u32, in("edx") (val >> 32) as u32,
             options(nomem, nostack, preserves_flags))
    }
}

#[inline]
pub fn read_cr0() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[inline]
pub unsafe fn write_cr0(v: u64) {
    unsafe { asm!("mov cr0, {}", in(reg) v, options(nomem, nostack, preserves_flags)) }
}

#[inline]
pub fn read_cr2() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[inline]
pub fn read_cr3() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[inline]
pub unsafe fn write_cr3(v: u64) {
    unsafe { asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags)) }
}

#[inline]
pub fn read_cr4() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[inline]
pub unsafe fn write_cr4(v: u64) {
    unsafe { asm!("mov cr4, {}", in(reg) v, options(nomem, nostack, preserves_flags)) }
}

#[inline]
pub unsafe fn invlpg(va: u64) {
    unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) }
}

#[inline]
pub fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    ((hi as u64) << 32) | lo as u64
}

pub fn halt_forever() -> ! {
    loop {
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) }
    }
}

/// CPUID.  `rbx` is reserved by the compiler, so it is saved by hand.
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let (a, c, d): (u32, u32, u32);
    let b: u64;
    unsafe {
        asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "xchg {tmp}, rbx",
            tmp = out(reg) b,
            inout("eax") leaf => a,
            inout("ecx") sub => c,
            out("edx") d,
            options(nomem, nostack, preserves_flags)
        )
    }
    (a, b as u32, c, d)
}

/// Hardware random number (RDSEED preferred, RDRAND fallback).
pub fn hw_random() -> Option<u64> {
    if HAS_RDSEED.load(Ordering::Relaxed) {
        for _ in 0..32 {
            let v: u64;
            let ok: u8;
            unsafe { asm!("rdseed {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack)) }
            if ok != 0 {
                return Some(v);
            }
        }
    }
    if HAS_RDRAND.load(Ordering::Relaxed) {
        for _ in 0..32 {
            let v: u64;
            let ok: u8;
            unsafe { asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack)) }
            if ok != 0 {
                return Some(v);
            }
        }
    }
    None
}

/// Allow global pages.  Must run before the kernel page tables are loaded.
pub fn enable_global_pages() {
    unsafe { write_cr4(read_cr4() | CR4_PGE) }
}

/// Turn on every hardware mitigation the CPU offers and set up FPU/SSE state
/// for user space.  Returns a human-readable summary for the boot log.
pub fn harden() -> Features {
    let (max_leaf, ..) = cpuid(0, 0);
    let (_, _, c1, _) = cpuid(1, 0);
    let (b7, c7) = if max_leaf >= 7 {
        let (_, b, c, _) = cpuid(7, 0);
        (b, c)
    } else {
        (0, 0)
    };

    let f = Features {
        nx: true, // enabled unconditionally by the boot stub (EFER.NXE)
        wp: true,
        smep: b7 & (1 << 7) != 0,
        smap: b7 & (1 << 20) != 0,
        umip: c7 & (1 << 2) != 0,
        rdrand: c1 & (1 << 30) != 0,
        rdseed: b7 & (1 << 18) != 0,
    };
    HAS_RDRAND.store(f.rdrand, Ordering::Relaxed);
    HAS_RDSEED.store(f.rdseed, Ordering::Relaxed);

    let mut cr4 = read_cr4() | CR4_OSFXSR | CR4_OSXMMEXCPT;
    if f.smep {
        cr4 |= CR4_SMEP; // kernel can never execute user pages
    }
    if f.smap {
        cr4 |= CR4_SMAP; // kernel can never read/write user pages (we never STAC)
    }
    if f.umip {
        cr4 |= CR4_UMIP; // user space cannot SGDT/SIDT to locate kernel structures
    }
    let cr0 = (read_cr0() | CR0_MP | CR0_NE | CR0_WP) & !(CR0_EM | CR0_TS);
    unsafe {
        write_cr0(cr0);
        write_cr4(cr4);
    }
    f
}

#[derive(Clone, Copy)]
pub struct Features {
    pub nx: bool,
    pub wp: bool,
    pub smep: bool,
    pub smap: bool,
    pub umip: bool,
    pub rdrand: bool,
    pub rdseed: bool,
}

/// An FXSAVE image (x87 + SSE state).
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FxArea(pub [u8; 512]);

impl FxArea {
    /// Pristine state: default x87 control word and MXCSR, all registers zero.
    pub const INIT: FxArea = {
        let mut a = [0u8; 512];
        a[0] = 0x7f; // FCW = 0x037f
        a[1] = 0x03;
        a[24] = 0x80; // MXCSR = 0x1f80
        a[25] = 0x1f;
        FxArea(a)
    };
}

static FX_INIT: FxArea = FxArea::INIT;

/// # Safety
/// `area` must be valid for writes.
pub unsafe fn fxsave(area: *mut FxArea) {
    unsafe { asm!("fxsave64 [{}]", in(reg) area, options(nostack, preserves_flags)) }
}

/// # Safety
/// `area` must hold an image that FXRSTOR accepts (no reserved MXCSR bits).
pub unsafe fn fxrstor(area: *const FxArea) {
    unsafe { asm!("fxrstor64 [{}]", in(reg) area, options(nostack, preserves_flags)) }
}

/// Load clean x87/SSE state so nothing leaks from one program to the next.
pub fn reset_fpu() {
    unsafe { fxrstor(&raw const FX_INIT) }
}

/// Stop the virtual machine.  `ok` selects the exit status reported to the
/// host through QEMU's `isa-debug-exit` device; ACPI power-off is the fallback.
/// Reset the machine: the 8042 pulse-reset line, then the PCI reset register, then a triple fault.
pub fn restart() -> ! {
    unsafe {
        outb(0x64, 0xfe);
        outb(0xcf9, 0x06);
    }
    halt_forever()
}

pub fn power_off(ok: bool) -> ! {
    unsafe {
        outl(0xf4, if ok { 0x10 } else { 0x11 }); // QEMU exits with (v << 1) | 1
        outw(0x604, 0x2000); // QEMU ACPI PM1a: S5
    }
    halt_forever()
}
