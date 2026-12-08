// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot entry.
//!
//! We boot through the PVH protocol (supported by QEMU `-kernel`, Firecracker,
//! Cloud Hypervisor and Xen): the loader jumps to `_start32` in 32-bit
//! protected mode with paging off and `%ebx` pointing at `hvm_start_info`.
//!
//! The stub builds a minimal set of page tables, enters long mode and jumps to
//! the higher-half kernel.  The boot tables map the first 1 GiB three times:
//!
//! * identity            (needed only until we jump high),
//! * at `PHYS_OFFSET`    (the direct map, later rebuilt to cover all RAM),
//! * at `KERNEL_VMA`     (the kernel image).
//!
//! `mm::paging::init` replaces them with the real, W^X tables.

core::arch::global_asm!(
    r#"
/* ---- PVH ELF note: tells the loader where the 32-bit entry point is ---- */
    .section .note.pvh, "a", @note
    .balign 4
    .long 4                 /* namesz  */
    .long 8                 /* descsz  */
    .long 18                /* type: XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .quad _start32

/* ---- ELF note for the UEFI loader: virtual address of the 64-bit entry ---- */
    .section .note.pomelo, "a", @note
    .balign 4
    .long 7                 /* namesz: "Pomelo\0" */
    .long 8                 /* descsz  */
    .long 1                 /* type: UEFI 64-bit entry point */
    .asciz "Pomelo"
    .balign 4
    .quad _start_uefi

/* ---- 32-bit stub, linked at its physical address ---- */
    .section .boot.text, "ax"
    .code32
    .global _start32
_start32:
    cli
    cld
    mov %ebx, %esi                  /* keep hvm_start_info pointer */

    /* PD: 512 x 2 MiB pages covering [0, 1 GiB) */
    xor %ecx, %ecx
1:  mov %ecx, %eax
    shl $21, %eax
    or $0x83, %eax                  /* P | W | PS */
    mov %eax, boot_pd(,%ecx,8)
    movl $0, boot_pd+4(,%ecx,8)
    inc %ecx
    cmp $512, %ecx
    jne 1b

    mov $boot_pd, %eax
    or $0x3, %eax
    mov %eax, boot_pdpt_lo          /* identity + direct map: first GiB   */
    mov %eax, boot_pdpt_hi + 510*8  /* kernel image: top 2 GiB            */

    mov $boot_pdpt_lo, %eax
    or $0x3, %eax
    mov %eax, boot_pml4             /* PML4[0]   identity                 */
    mov %eax, boot_pml4 + 256*8     /* PML4[256] PHYS_OFFSET              */
    mov $boot_pdpt_hi, %eax
    or $0x3, %eax
    mov %eax, boot_pml4 + 511*8     /* PML4[511] KERNEL_VMA               */

    mov %cr4, %eax
    or $0x20, %eax                  /* PAE */
    mov %eax, %cr4

    mov $boot_pml4, %eax
    mov %eax, %cr3

    mov $0xC0000080, %ecx           /* EFER */
    rdmsr
    or $0x900, %eax                 /* LME | NXE */
    wrmsr

    mov %cr0, %eax
    or $0x80010001, %eax            /* PG | WP | PE */
    mov %eax, %cr0

    lgdt boot_gdt_ptr
    ljmp $0x08, $start64_low

    .code64
start64_low:
    xor %eax, %eax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov %ax, %fs
    mov %ax, %gs
    movabs $_start64, %rax
    jmp *%rax

    .section .boot.data, "aw"
    .balign 4096
boot_pml4:    .fill 4096, 1, 0
boot_pdpt_lo: .fill 4096, 1, 0
boot_pdpt_hi: .fill 4096, 1, 0
boot_pd:      .fill 4096, 1, 0
    .balign 16
boot_gdt:
    .quad 0
    .quad 0x00AF9A000000FFFF        /* 64-bit kernel code */
    .quad 0x00CF92000000FFFF        /* kernel data        */
boot_gdt_ptr:
    .word boot_gdt_ptr - boot_gdt - 1
    .long boot_gdt

/* ---- 64-bit higher-half entry ---- */
    .section .text
    .code64
    .global _start64
_start64:
    mov $kstack_top, %rsp
    /* Zero .bss (the stack lives in it but has not been used yet). */
    mov $__bss_start, %rdi
    mov $__bss_end, %rcx
    sub %rdi, %rcx
    xor %eax, %eax
    rep stosb
    mov %esi, %edi                  /* arg0: physical address of start info */
    xor %ebp, %ebp
    call kmain
2:  hlt
    jmp 2b

/* UEFI entry: the loader (uefi/) has left boot services and switched to its own
 * page tables (identity + direct map + this image at KERNEL_VMA), with
 * interrupts off and a flat 64-bit GDT.  %rdi = physical address of the hand-off block. */
    .global _start_uefi
_start_uefi:
    cli
    cld
    mov $kstack_top, %rsp
    mov %rdi, %r12                  /* survives the bss clear below */
    mov $__bss_start, %rdi
    mov $__bss_end, %rcx
    sub %rdi, %rcx
    xor %eax, %eax
    rep stosb
    /* Firmware may have left NXE off; the kernel's page tables use NX.  Also make
     * sure CR0 has WP and no EM/TS (SSE state is handled in cpu::harden). */
    mov $0xC0000080, %ecx
    rdmsr
    or $0x900, %eax                 /* LME | NXE */
    wrmsr
    mov %cr0, %rax
    and $~0xc, %rax
    or $0x10002, %rax               /* WP | MP */
    mov %rax, %cr0
    mov %r12, %rdi
    xor %ebp, %ebp
    call kmain_uefi
3:  hlt
    jmp 3b

    .section .kstack, "aw", @nobits
    .balign 4096
    .global kstack_bottom
kstack_bottom:
    .skip 65536
    .global kstack_top
kstack_top:
    .text
"#,
    options(att_syntax)
);
