// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! GDT, TSS and per-CPU area.
//!
//! Selector layout (fixed by the SYSCALL/SYSRET MSR conventions):
//!
//! | sel  | descriptor        |
//! |------|-------------------|
//! | 0x08 | kernel code (64)  |
//! | 0x10 | kernel data       |
//! | 0x18 | user code (32-bit compatibility mode, D=1 L=0, flat 4 GiB; see docs/WOW64.md) |
//! | 0x20 | user data         |
//! | 0x28 | user code (64)    |
//! | 0x30 | TSS (16 bytes)    |
//! | 0x40 | per-thread TLS entry 0 (32-bit FS base; rewritten on every context switch) |
//! | 0x48 | TLS entry 1 (reserved) |
//! | 0x50 | TLS entry 2 (reserved) |

use super::cpu::{MSR_GS_BASE, MSR_KERNEL_GS_BASE, wrmsr};
use crate::sync::RacyCell;
use core::arch::asm;

pub const KERNEL_CS: u64 = 0x08;
pub const KERNEL_DS: u64 = 0x10;
pub const USER_DS: u64 = 0x20 | 3;
pub const USER_CS: u64 = 0x28 | 3;
/// 32-bit compatibility-mode code segment (GDT slot 3 = the SYSRET32 slot of STAR[63:48]).
pub const USER_CS32: u64 = 0x18 | 3;
/// First per-thread TLS slot in the GDT and the number of slots.
pub const TLS_FIRST: usize = 8;
pub const TLS_COUNT: usize = 3;
/// Selector loaded into %fs for 32-bit processes (TLS entry 0, RPL 3).
pub const USER_FS32: u64 = ((TLS_FIRST as u64) << 3) | 3;
const TSS_SEL: u16 = 0x30;

const IST_STACK_SIZE: usize = 16 * 1024;
/// IST indices (1-based, as used in IDT entries).
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MACHINE_CHECK: u8 = 3;

/// Per-CPU data reached through `%gs` (the kernel GS base; user GS lives in KERNEL_GS_BASE and is swapped by `swapgs`).
/// Offsets 0 and 8 are hard-coded in `trap.rs` assembly.
#[repr(C)]
pub struct PerCpu {
    pub kernel_rsp: u64, // %gs:0
    pub user_rsp: u64,   // %gs:8 (scratch)
    pub self_ptr: u64,   // %gs:16 address of this structure
    pub cpu_id: u64,     // %gs:24 logical CPU number (0 = boot CPU)
    pub apic_id: u64,    // %gs:32
}

/// Everything one CPU owns: its GDT (with its own TLS slots), TSS and per-CPU block.  Page aligned so that
/// application processors can place it in a frame.
#[repr(C, align(16))]
pub struct CpuArea {
    pub gdt: [u64; 16],
    /// 104-byte TSS, stored as u32 words to avoid a packed struct.
    pub tss: [u32; 26],
    pub percpu: PerCpu,
}

pub const AREA_SIZE: usize = core::mem::size_of::<CpuArea>();
const _: () = assert!(AREA_SIZE <= 4096);

static BSP_AREA: RacyCell<CpuArea> = RacyCell::new(CpuArea {
    gdt: [0; 16],
    tss: [0; 26],
    percpu: PerCpu { kernel_rsp: 0, user_rsp: 0, self_ptr: 0, cpu_id: 0, apic_id: 0 },
});

#[repr(C, align(16))]
struct IstStacks([[u8; IST_STACK_SIZE]; 3]);
static IST_STACKS: RacyCell<IstStacks> = RacyCell::new(IstStacks([[0; IST_STACK_SIZE]; 3]));

/// Size of the three IST stacks one CPU needs.
pub const IST_TOTAL: usize = 3 * IST_STACK_SIZE;

#[repr(C, packed)]
struct DescPtr {
    limit: u16,
    base: u64,
}

unsafe extern "C" {
    static kstack_top: u8;
}

pub fn kernel_stack_top() -> u64 {
    &raw const kstack_top as u64
}

fn tss_set_u64(tss: &mut [u32; 26], byte_off: usize, v: u64) {
    tss[byte_off / 4] = v as u32;
    tss[byte_off / 4 + 1] = (v >> 32) as u32;
}

/// Logical number of the CPU executing this code (0 = boot CPU).
#[inline]
pub fn cpu_id() -> usize {
    let v: u64;
    // Safety: every CPU loads its GS base (kernel mode) before it can run any code that calls this.
    // Deliberately not `pure`/`nomem`: a thread can move to another CPU across a context switch, so the value
    // must be re-read every time.
    unsafe { asm!("mov {}, gs:[24]", out(reg) v, options(nostack, preserves_flags)) };
    v as usize
}

/// This CPU's descriptor-table area.
fn this_area() -> *mut CpuArea {
    let p: u64;
    unsafe { asm!("mov {}, gs:[16]", out(reg) p, options(nostack, preserves_flags)) };
    (p - core::mem::offset_of!(CpuArea, percpu) as u64) as *mut CpuArea
}

/// Fill in a CPU's GDT, TSS and per-CPU block.  `ist_base` is the lowest address of its three IST stacks.
///
/// # Safety
/// `area` must be valid, exclusively owned memory.
pub unsafe fn fill_area(area: *mut CpuArea, kstack: u64, ist_base: u64, cpu: usize, apic_id: u32) {
    unsafe {
        let a = &mut *area;
        tss_set_u64(&mut a.tss, 4, kstack); // RSP0: stack used when an interrupt arrives from user mode
        for i in 0..3u64 {
            // IST1.. at byte offset 36, 44, 52
            tss_set_u64(&mut a.tss, 36 + 8 * i as usize, ist_base + (i + 1) * IST_STACK_SIZE as u64);
        }
        a.tss[25] = 104 << 16; // I/O bitmap offset = sizeof(TSS): no I/O ports for user space
        let tss_base = a.tss.as_ptr() as u64;
        a.gdt[1] = 0x00AF_9A00_0000_FFFF; // kernel code
        a.gdt[2] = 0x00CF_9200_0000_FFFF; // kernel data
        a.gdt[3] = 0x00CF_FA00_0000_FFFF; // user code, 32-bit (compatibility mode)
        a.gdt[4] = 0x00CF_F200_0000_FFFF; // user data
        a.gdt[5] = 0x00AF_FA00_0000_FFFF; // user code
        a.gdt[6] = 103 | ((tss_base & 0x00ff_ffff) << 16) | (0x89u64 << 40) | (((tss_base >> 24) & 0xff) << 56);
        a.gdt[7] = tss_base >> 32;
        for i in 0..TLS_COUNT {
            a.gdt[TLS_FIRST + i] = tls_descriptor(0);
        }
        a.percpu = PerCpu {
            kernel_rsp: kstack,
            user_rsp: 0,
            self_ptr: &raw const a.percpu as u64,
            cpu_id: cpu as u64,
            apic_id: apic_id as u64,
        };
    }
}

/// Load the calling CPU's descriptor tables, task register and GS base from `area`.
///
/// # Safety
/// `area` must have been filled by [`fill_area`] and stay alive forever; interrupts disabled.
pub unsafe fn load_area(area: *mut CpuArea) {
    unsafe {
        let ptr = DescPtr { limit: (16 * 8 - 1) as u16, base: (*area).gdt.as_ptr() as u64 };
        asm!("lgdt [{}]", in(reg) &raw const ptr, options(readonly, nostack, preserves_flags));
        // Reload CS with a far return, then the data segments.
        asm!(
            "pushq $0x08",
            "leaq 2f(%rip), {tmp}",
            "pushq {tmp}",
            "lretq",
            "2:",
            tmp = out(reg) _,
            options(att_syntax, preserves_flags)
        );
        asm!(
            "mov ds, {d:x}", "mov es, {d:x}", "mov ss, {d:x}",
            "mov fs, {z:x}", "mov gs, {z:x}",
            d = in(reg) KERNEL_DS as u16, z = in(reg) 0u16,
            options(nostack, preserves_flags)
        );
        asm!("ltr {0:x}", in(reg) TSS_SEL, options(nostack, preserves_flags));
        // In kernel mode GS points at the per-CPU area; the user value lives in
        // KERNEL_GS_BASE and is swapped in on the way out.
        wrmsr(MSR_GS_BASE, &raw const (*area).percpu as u64);
        wrmsr(MSR_KERNEL_GS_BASE, 0);
    }
}

/// # Safety
/// Must be called exactly once, on the boot CPU, with interrupts disabled.
pub unsafe fn init() {
    unsafe {
        fill_area(BSP_AREA.get(), kernel_stack_top(), IST_STACKS.get() as u64, 0, 0);
        load_area(BSP_AREA.get());
    }
}

/// Record the calling CPU's local APIC id (known once the APIC is up).
pub fn set_apic_id(id: u32) {
    unsafe { (*this_area()).percpu.apic_id = id as u64 }
}

/// Select the kernel stack used for the next entry from user mode
/// (interrupts via TSS.RSP0, system calls via the per-CPU area).
pub fn set_kernel_stack(top: u64) {
    unsafe {
        let a = &mut *this_area();
        tss_set_u64(&mut a.tss, 4, top);
        a.percpu.kernel_rsp = top;
    }
}

/// A flat 4 GiB, DPL 3, read/write data descriptor with the given 32-bit base (used for the FS base of 32-bit threads).
pub fn tls_descriptor(base: u32) -> u64 {
    let b = base as u64;
    0xffff | ((b & 0x00ff_ffff) << 16) | (0xF3u64 << 40) | (0xCFu64 << 48) | ((b >> 24) << 56)
}

/// Install the calling CPU's TLS descriptors (done on every context switch; every CPU has its own GDT).
pub fn set_tls(entries: [u64; TLS_COUNT]) {
    unsafe {
        let gdt = &mut (*this_area()).gdt;
        for (i, &e) in entries.iter().enumerate() {
            // An unset entry is a flat segment at base 0 (never a null/absent one: %fs is reloaded unconditionally).
            gdt[TLS_FIRST + i] = if e == 0 { tls_descriptor(0) } else { e };
        }
    }
}

/// Mark the TSS descriptor of `area` available again: a CPU that is started once more after a system sleep
/// still has it busy from its previous life, and `ltr` of a busy descriptor faults.
///
/// # Safety
/// `area` must be the area of a CPU that is not running.
pub unsafe fn clear_tss_busy(area: *mut CpuArea) {
    unsafe {
        let d = (*area).gdt.as_mut_ptr() as *mut u8;
        let p = d.add((TSS_SEL as usize & !7) + 5);
        p.write(p.read() & !0x02);
    }
}
