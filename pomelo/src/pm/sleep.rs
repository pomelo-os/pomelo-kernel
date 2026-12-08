// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The CPU side of S3: save the boot CPU's state, call the routine that writes SLP_EN, and, when the firmware
//! wakes the machine in real mode at the waking vector, get back into long mode (the AP trampoline of
//! src/arch/smp.rs does the mode switch with temporary page tables) and restore everything so that
//! `enter` returns a second time, on the same kernel stack, as if the sleep routine had returned.

use crate::arch::cpu::{self, rdmsr, wrmsr};
use crate::arch::gdt::{KERNEL_CS, KERNEL_DS};
use core::arch::{asm, global_asm};
use core::mem::offset_of;

/// MSRs written back after wake-up (all architectural on x86-64; SYSENTER ones are zero unless used).
pub const MSR_LIST: [u32; 11] = [
    cpu::MSR_STAR,
    cpu::MSR_LSTAR,
    cpu::MSR_CSTAR,
    cpu::MSR_SFMASK,
    cpu::MSR_FS_BASE,
    cpu::MSR_GS_BASE,
    cpu::MSR_KERNEL_GS_BASE,
    0x277, // IA32_PAT
    0x174, // IA32_SYSENTER_CS
    0x175, // IA32_SYSENTER_ESP
    0x176, // IA32_SYSENTER_EIP
];

#[repr(C)]
pub struct Ctx {
    pub rsp: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub gdtr: [u8; 16],
    pub idtr: [u8; 16],
    pub tr: u64,
    pub msrs: [u64; 11],
}

#[unsafe(no_mangle)]
pub static mut PM_CTX: Ctx = Ctx { rsp: 0, rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0, cr0: 0, cr3: 0, cr4: 0, efer: 0, gdtr: [0; 16], idtr: [0; 16], tr: 0, msrs: [0; 11] };

macro_rules! restore_msr {
    ($i:expr, $msr:expr) => {
        concat!("mov ecx, ", $msr, "\nmov eax, [rdi + {MSRS} + ", $i, " * 8]\nmov edx, [rdi + {MSRS} + ", $i, " * 8 + 4]\nwrmsr\n")
    };
}

global_asm!(
    r#"
    .text
    .global pm_save_and_sleep
pm_save_and_sleep:
    mov [rdi + {RSP}], rsp
    mov [rdi + {RBX}], rbx
    mov [rdi + {RBP}], rbp
    mov [rdi + {R12}], r12
    mov [rdi + {R13}], r13
    mov [rdi + {R14}], r14
    mov [rdi + {R15}], r15
    sub rsp, 8
    call rsi
    add rsp, 8
    xor eax, eax
    ret

    .global pm_resume_entry
pm_resume_entry:
    lea rdi, [rip + {CTX}]
    mov rax, [rdi + {CR4}]
    mov cr4, rax
    mov rax, [rdi + {CR0}]
    mov cr0, rax
    mov ecx, 0xC0000080
    mov eax, [rdi + {EFER}]
    mov edx, [rdi + {EFER} + 4]
    wrmsr
    lgdt [rdi + {GDTR}]
    lidt [rdi + {IDTR}]
    mov rax, [rdi + {CR3}]
    mov cr3, rax
    mov rax, rsp
    push {KDS}
    push rax
    pushfq
    push {KCS}
    lea rcx, [rip + 2f]
    push rcx
    iretq
2:
    mov eax, {KDS}
    mov ds, ax
    mov es, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    "#,
    restore_msr!("0", "0xC0000081"),
    restore_msr!("1", "0xC0000082"),
    restore_msr!("2", "0xC0000083"),
    restore_msr!("3", "0xC0000084"),
    restore_msr!("4", "0xC0000100"),
    restore_msr!("5", "0xC0000101"),
    restore_msr!("6", "0xC0000102"),
    restore_msr!("7", "0x277"),
    restore_msr!("8", "0x174"),
    restore_msr!("9", "0x175"),
    restore_msr!("10", "0x176"),
    r#"
    mov rsp, [rdi + {RSP}]
    mov rbx, [rdi + {RBX}]
    mov rbp, [rdi + {RBP}]
    mov r12, [rdi + {R12}]
    mov r13, [rdi + {R13}]
    mov r14, [rdi + {R14}]
    mov r15, [rdi + {R15}]
    mov eax, 1
    ret
    "#,
    CTX = sym PM_CTX,
    RSP = const offset_of!(Ctx, rsp),
    RBX = const offset_of!(Ctx, rbx),
    RBP = const offset_of!(Ctx, rbp),
    R12 = const offset_of!(Ctx, r12),
    R13 = const offset_of!(Ctx, r13),
    R14 = const offset_of!(Ctx, r14),
    R15 = const offset_of!(Ctx, r15),
    CR0 = const offset_of!(Ctx, cr0),
    CR3 = const offset_of!(Ctx, cr3),
    CR4 = const offset_of!(Ctx, cr4),
    EFER = const offset_of!(Ctx, efer),
    GDTR = const offset_of!(Ctx, gdtr),
    IDTR = const offset_of!(Ctx, idtr),
    MSRS = const offset_of!(Ctx, msrs),
    KCS = const KERNEL_CS,
    KDS = const KERNEL_DS,
);

unsafe extern "C" {
    fn pm_save_and_sleep(ctx: *mut Ctx, f: extern "C" fn()) -> u64;
    fn pm_resume_entry();
}

/// Address the wake trampoline jumps to.
pub fn resume_entry_address() -> u64 {
    pm_resume_entry as *const () as u64
}

/// Save this CPU's state and run `f` (which asks the chipset to sleep).  Returns `false` if `f` returned (the
/// machine did not sleep), `true` when the CPU woke at the waking vector and state was restored.
///
/// # Safety
/// Interrupts must be off, the trampoline and waking vector set up, and `f` must not return after a real sleep.
pub unsafe fn enter(f: extern "C" fn()) -> bool {
    unsafe {
        let c = &mut *(&raw mut PM_CTX);
        c.cr0 = cpu::read_cr0();
        c.cr3 = cpu::read_cr3();
        c.cr4 = cpu::read_cr4();
        c.efer = rdmsr(cpu::MSR_EFER);
        asm!("sgdt [{}]", in(reg) c.gdtr.as_mut_ptr(), options(nostack));
        asm!("sidt [{}]", in(reg) c.idtr.as_mut_ptr(), options(nostack));
        let tr: u16;
        asm!("str {0:x}", out(reg) tr, options(nomem, nostack));
        c.tr = tr as u64;
        for (i, m) in MSR_LIST.iter().enumerate() {
            c.msrs[i] = rdmsr(*m);
        }
        let woke = pm_save_and_sleep(c, f) != 0;
        if woke {
            // The task register still names a busy TSS descriptor in the restored GDT: mark it available, reload.
            let base = u64::from_le_bytes(c.gdtr[2..10].try_into().unwrap());
            let desc = (base + (c.tr & !7)) as *mut u8;
            desc.add(5).write(desc.add(5).read() & !0x02);
            asm!("ltr {0:x}", in(reg) c.tr as u16, options(nomem, nostack));
        }
        woke
    }
}

#[allow(dead_code)]
pub fn restore_unused() {
    // (kept so `wrmsr` stays imported for the host-side documentation of the MSR list)
    let _ = wrmsr as unsafe fn(u32, u64);
}
