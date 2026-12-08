// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Extended processor state: XSAVE/XRSTOR with x87, SSE, AVX and (when present) AVX-512 state (docs/CPU.md).
//!
//! The kernel itself never uses vector registers, so a thread's registers stay live in the CPU from user mode
//! through the kernel and are only saved when another thread takes over the CPU (`save`/`restore`, per-thread
//! 64-byte aligned heap areas sized from CPUID leaf 0xD) or when a signal frame is built (`save_to_user`).
//! Without XSAVE the legacy FXSAVE image (512 bytes) is used, as before.
//!
//! Enabled XCR0 components: x87, SSE, AVX (YMM_Hi128), and the three AVX-512 components together (opmask, ZMM_Hi256,
//! Hi16_ZMM) when the CPU has them.  MPX, PKRU, AMX tile state and the supervisor (XSS) components are NOT enabled:
//! their XCR0 bits stay clear, which is what well-behaved user space (glibc, libgcc, compilers' cpu_supports) checks
//! with XGETBV; CPUID itself cannot be intercepted on native hardware.

use super::cpu::{self, cpuid};
use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::arch::asm;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

const CR4_OSXSAVE: u64 = 1 << 18;
pub const XCR0_X87: u64 = 1;
pub const XCR0_SSE: u64 = 2;
pub const XCR0_AVX: u64 = 4;
pub const XCR0_AVX512: u64 = 0xe0;
const XSAVE_HEADER: usize = 512;
const LEGACY_AND_HEADER: usize = 576;

/// 0 = FXSAVE only, 1 = XSAVE, 2 = XSAVEOPT.
static MODE: AtomicU8 = AtomicU8::new(0);
static XCR0: AtomicU64 = AtomicU64::new(XCR0_X87 | XCR0_SSE);
static SIZE: AtomicU32 = AtomicU32::new(512);
/// Valid MXCSR bits as reported by FXSAVE (offset 28 of the image).
static MXCSR_MASK: AtomicU32 = AtomicU32::new(0xffbf);

/// The XCR0 value the kernel runs with (x87|SSE when XSAVE is not in use).
pub fn xcr0() -> u64 {
    XCR0.load(Ordering::Relaxed)
}
/// Is XSAVE in use (CR4.OSXSAVE set, XCR0 programmed)?
pub fn xsave_enabled() -> bool {
    MODE.load(Ordering::Relaxed) != 0
}
/// Can user space use the YMM registers?
pub fn avx_enabled() -> bool {
    xcr0() & XCR0_AVX != 0
}
pub fn avx512_enabled() -> bool {
    xcr0() & XCR0_AVX512 == XCR0_AVX512
}
/// Size in bytes of the per-thread state area (standard XSAVE format for the enabled components, 512 for FXSAVE).
pub fn xsave_size() -> usize {
    SIZE.load(Ordering::Relaxed) as usize
}

unsafe fn xsetbv(value: u64) {
    unsafe { asm!("xsetbv", in("ecx") 0u32, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags)) }
}

pub fn xgetbv() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("xgetbv", in("ecx") 0u32, out("eax") lo, out("edx") hi, options(nostack, preserves_flags, nomem)) };
    (hi as u64) << 32 | lo as u64
}

/// Debug (`xsave=nosave` on the kernel command line): never save a thread's registers.  The negative control of
/// `t_avx`, which must then fail.
static NOSAVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Boot CPU: decide what to enable, enable it, and size the state area.  Call after `cpu::harden`.
/// `arg` is the `xsave=` command-line value: `off` keeps FXSAVE only, `nosave` is the debug negative control.
pub fn init_bsp(arg: Option<&str>) {
    NOSAVE.store(arg == Some("nosave"), Ordering::Relaxed);
    if arg == Some("off") {
        println!("xsave: disabled on the command line, FXSAVE state only");
        return;
    }
    let (max_leaf, ..) = cpuid(0, 0);
    let (_, _, c1, _) = cpuid(1, 0);
    if c1 & (1 << 26) == 0 || max_leaf < 0xd {
        println!("xsave: not available, FXSAVE state only");
        return;
    }
    let (eax, _, _, edx) = cpuid(0xd, 0);
    let supported = (edx as u64) << 32 | eax as u64;
    let mut want = supported & (XCR0_X87 | XCR0_SSE | XCR0_AVX | XCR0_AVX512);
    if want & XCR0_AVX == 0 || want & XCR0_AVX512 != XCR0_AVX512 {
        want &= !XCR0_AVX512; // all three AVX-512 components or none (and they need AVX state)
    }
    if want & (XCR0_X87 | XCR0_SSE) != XCR0_X87 | XCR0_SSE {
        return;
    }
    unsafe {
        cpu::write_cr4(cpu::read_cr4() | CR4_OSXSAVE);
        xsetbv(want);
    }
    let (_, ebx, ..) = cpuid(0xd, 0); // size for the components enabled in XCR0 now
    let (opt, ..) = cpuid(0xd, 1);
    if (ebx as usize) < LEGACY_AND_HEADER || ebx > 16384 {
        // Implausible: back out.
        unsafe {
            xsetbv(XCR0_X87 | XCR0_SSE);
            cpu::write_cr4(cpu::read_cr4() & !CR4_OSXSAVE);
        }
        return;
    }
    XCR0.store(want, Ordering::Relaxed);
    SIZE.store(ebx, Ordering::Relaxed);
    MODE.store(if opt & 1 != 0 { 2 } else { 1 }, Ordering::Release);
    println!(
        "xsave: XCR0 {:#x} (x87 SSE{}{}), area {} bytes, {}",
        want,
        if want & XCR0_AVX != 0 { " AVX" } else { "" },
        if want & XCR0_AVX512 != 0 { " AVX-512" } else { "" },
        ebx,
        if opt & 1 != 0 { "xsaveopt" } else { "xsave" }
    );
}

/// Application processor: the same CR4/XCR0 as the boot CPU.  Call after `cpu::harden`.
pub fn init_ap() {
    if xsave_enabled() {
        unsafe {
            cpu::write_cr4(cpu::read_cr4() | CR4_OSXSAVE);
            xsetbv(xcr0());
        }
    }
}

/// Per-thread register state: an XSAVE (or FXSAVE) image in 64-byte aligned heap memory.
pub struct XArea {
    ptr: *mut u8,
    size: usize,
}

// Safety: the area is plain memory owned by one thread, written only by the CPU running (or switching) that thread.
unsafe impl Send for XArea {}
unsafe impl Sync for XArea {}

impl XArea {
    fn layout(size: usize) -> Layout {
        Layout::from_size_align(size, 64).unwrap()
    }

    /// A zeroed area (not a valid image for XRSTOR with garbage-free semantics only because XSTATE_BV = 0 means
    /// "initial state"; use `new_init` for a thread's first state).
    fn zeroed() -> Option<XArea> {
        let size = xsave_size();
        // Safety: non-zero size, valid layout.
        let ptr = unsafe { alloc_zeroed(Self::layout(size)) };
        (!ptr.is_null()).then_some(XArea { ptr, size })
    }

    /// Initial register state: default x87 control word and MXCSR, every register zero.
    pub fn new_init() -> Option<XArea> {
        let a = Self::zeroed()?;
        a.bytes_mut()[0..2].copy_from_slice(&0x037fu16.to_le_bytes()); // FCW
        a.bytes_mut()[24..28].copy_from_slice(&0x1f80u32.to_le_bytes()); // MXCSR
        if xsave_enabled() {
            a.bytes_mut()[XSAVE_HEADER..XSAVE_HEADER + 8].copy_from_slice(&3u64.to_le_bytes()); // XSTATE_BV: x87 + SSE
        }
        Some(a)
    }

    #[allow(clippy::mut_from_ref)]
    fn bytes_mut(&self) -> &mut [u8] {
        // Safety: ptr/size describe our allocation; callers never overlap accesses.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.size) }
    }

    pub fn bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr, self.size) }
    }

    pub fn len(&self) -> usize {
        self.size
    }

    /// The image of a register state that is not loaded in any CPU (a virtual CPU's, see src/virt).
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.bytes_mut()
    }
}

/// MXCSR bits the CPU implements (anything else makes XRSTOR fault).
pub fn mxcsr_mask() -> u32 {
    MXCSR_MASK.load(Ordering::Relaxed)
}

impl Drop for XArea {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr, Self::layout(self.size)) }
    }
}

/// Save the live registers into `a` (context switch, fork): XSAVEOPT where available.
///
/// # Safety
/// `a` must be exclusively ours; the live registers must belong to the thread the area stands for.
pub unsafe fn save(a: &XArea) {
    if NOSAVE.load(Ordering::Relaxed) {
        return;
    }
    unsafe {
        match MODE.load(Ordering::Relaxed) {
            0 => asm!("fxsave64 [{}]", in(reg) a.ptr, options(nostack, preserves_flags)),
            1 => asm!("xsave64 [{}]", in(reg) a.ptr, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack, preserves_flags)),
            _ => asm!("xsaveopt64 [{}]", in(reg) a.ptr, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack, preserves_flags)),
        }
    }
}

/// Plain XSAVE (never the optimised variant): used where the image must be complete in itself.
unsafe fn save_full(a: &XArea) {
    unsafe {
        if xsave_enabled() {
            asm!("xsave64 [{}]", in(reg) a.ptr, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack, preserves_flags));
        } else {
            asm!("fxsave64 [{}]", in(reg) a.ptr, options(nostack, preserves_flags));
        }
    }
}

/// Load the registers from `a`.
///
/// # Safety
/// `a` must hold an image XRSTOR accepts (valid header, MXCSR without reserved bits): true for everything we saved
/// or sanitised.
pub unsafe fn restore(a: &XArea) {
    unsafe {
        if xsave_enabled() {
            asm!("xrstor64 [{}]", in(reg) a.ptr, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack, preserves_flags));
        } else {
            asm!("fxrstor64 [{}]", in(reg) a.ptr, options(nostack, preserves_flags));
        }
    }
}

#[repr(C, align(64))]
struct InitImage([u8; LEGACY_AND_HEADER]);

/// The pristine image (x87 control word 0x37f, MXCSR 0x1f80, XSTATE_BV = x87|SSE: everything else initial).  Only
/// the legacy area and the header are read by XRSTOR for this XSTATE_BV.
static INIT_IMAGE: InitImage = {
    let mut b = [0u8; LEGACY_AND_HEADER];
    b[0] = 0x7f;
    b[1] = 0x03;
    b[24] = 0x80;
    b[25] = 0x1f;
    b[XSAVE_HEADER] = 3;
    InitImage(b)
};

/// Read the MXCSR mask the CPU reports (boot CPU, after the heap exists).
pub fn init_template() {
    if let Some(a) = XArea::zeroed() {
        unsafe { save_full(&a) };
        let m = u32::from_le_bytes(a.bytes()[28..32].try_into().unwrap());
        MXCSR_MASK.store(if m == 0 { 0xffbf } else { m }, Ordering::Relaxed);
    }
}

/// Load clean state so nothing leaks from one program to the next (exec).
pub fn reset() {
    unsafe {
        if xsave_enabled() {
            asm!("xrstor64 [{}]", in(reg) &INIT_IMAGE, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack, preserves_flags));
        } else {
            asm!("fxrstor64 [{}]", in(reg) &INIT_IMAGE, options(nostack, preserves_flags));
        }
    }
}

// ---- signal frames (the Linux x86_64 layout: fxsave legacy area, XSAVE image, magic words) ----

const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
/// `struct _fpx_sw_bytes` lives in the unused bytes 464.. of the FXSAVE area.
const SW_BYTES: usize = 464;

/// Bytes the user-space FP block of a signal frame occupies (the XSAVE image plus the trailing magic word).
pub fn user_frame_len() -> usize {
    if xsave_enabled() { xsave_size() + 4 } else { 512 }
}

/// Snapshot the live registers in signal-frame format.
pub fn save_to_user() -> Option<alloc::vec::Vec<u8>> {
    let a = XArea::zeroed()?;
    unsafe { save_full(&a) };
    let mut v = a.bytes().to_vec();
    if xsave_enabled() {
        let size = xsave_size() as u32;
        v[SW_BYTES..SW_BYTES + 4].copy_from_slice(&FP_XSTATE_MAGIC1.to_le_bytes());
        v[SW_BYTES + 4..SW_BYTES + 8].copy_from_slice(&(size + 4).to_le_bytes());
        v[SW_BYTES + 8..SW_BYTES + 16].copy_from_slice(&xcr0().to_le_bytes());
        v[SW_BYTES + 16..SW_BYTES + 20].copy_from_slice(&size.to_le_bytes());
        v.extend_from_slice(&FP_XSTATE_MAGIC2.to_le_bytes());
    } else {
        v[SW_BYTES..512].fill(0);
    }
    Some(v)
}

/// Load registers from a signal frame's FP block (as written by `save_to_user`, possibly modified by the handler).
/// Anything XRSTOR would reject is repaired first.  Frames without the extended-state magic are treated as plain
/// FXSAVE images (x87 + SSE only; the upper YMM/ZMM state is reset).
pub fn restore_from_user(buf: &[u8]) {
    let Some(a) = XArea::zeroed() else { return };
    let img = a.bytes_mut();
    let has_ext = xsave_enabled()
        && buf.len() >= LEGACY_AND_HEADER
        && u32::from_le_bytes(buf[SW_BYTES..SW_BYTES + 4].try_into().unwrap()) == FP_XSTATE_MAGIC1
        && u32::from_le_bytes(buf[SW_BYTES + 16..SW_BYTES + 20].try_into().unwrap()) as usize <= xsave_size();
    let n = if has_ext { buf.len().min(img.len()) } else { buf.len().min(512) };
    img[..n].copy_from_slice(&buf[..n]);
    if xsave_enabled() {
        let bv = if has_ext { u64::from_le_bytes(img[XSAVE_HEADER..XSAVE_HEADER + 8].try_into().unwrap()) & xcr0() } else { 3 };
        img[XSAVE_HEADER..LEGACY_AND_HEADER].fill(0); // XCOMP_BV and the reserved header bytes must be zero
        img[XSAVE_HEADER..XSAVE_HEADER + 8].copy_from_slice(&bv.to_le_bytes());
    }
    // Reserved MXCSR bits make XRSTOR fault in the kernel.
    let mask = MXCSR_MASK.load(Ordering::Relaxed);
    let mxcsr = u32::from_le_bytes(img[24..28].try_into().unwrap()) & mask;
    img[24..28].copy_from_slice(&mxcsr.to_le_bytes());
    unsafe { restore(&a) };
}
