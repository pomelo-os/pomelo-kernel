// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//
// Pomelo aarch64 entry: Linux arm64 "Image" header, EL2 -> EL1 drop, BSS, stack, early page tables, MMU on,
// jump to the high half; secondary CPU entry (PSCI CPU_ON); exception vectors; small helpers.
//
// Everything up to `primary_high` / `secondary_high` runs with the MMU off at the physical load address, while
// the image is linked at KERNEL_VMA: only PC-relative addressing (adr/adrp) may be used there.
//
// Register use during early boot (callee-saved, nothing else relies on them):
//   x19 secondary boot context   x20 exception level we were entered at   x21 device tree (physical)
//   x22 physical address of _start

// ---------------------------------------------------------------------------------------------------------------
// Image header (Linux Documentation/arch/arm64/booting.rst): 64 bytes, then code.
// ---------------------------------------------------------------------------------------------------------------
    .section .text.head, "ax"
    .global _start
_start:
    b       primary_entry               // code0
    .long   0                           // code1
    .quad   0                           // text_offset: any 2 MiB boundary
    .quad   __image_size                // image_size, BSS included
    .quad   0xa                         // flags: little endian, 4 KiB pages, may be placed anywhere
    .quad   0
    .quad   0
    .quad   0
    .ascii  "ARM\x64"                   // magic
    .long   0

primary_entry:
    msr     daifset, #0xf
    mov     x21, x0                     // the device tree blob: keep it
    bl      el_setup                    // returns at EL1; x20 = entry EL

    // Clear .bss (page aligned on both ends).
    adrp    x0, __bss_start
    add     x0, x0, :lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, :lo12:__bss_end
1:  cmp     x0, x1
    b.hs    2f
    stp     xzr, xzr, [x0], #16
    b       1b
2:
    adrp    x0, __boot_stack_top
    add     x0, x0, :lo12:__boot_stack_top
    mov     sp, x0

    adrp    x22, _start
    add     x22, x22, :lo12:_start
    tst     x22, #0x1fffff              // the Image protocol promises a 2 MiB boundary
    b.ne    hang

    // ---- TTBR0: identity map of the GiB holding the image (and the next one), read-only + executable.
    //      Used only while the MMU is switched on (here, in secondary_entry) and by switch_ttbr1.
    adrp    x0, early_l0_id
    add     x0, x0, :lo12:early_l0_id
    adrp    x1, early_l1_id
    add     x1, x1, :lo12:early_l1_id
    lsr     x2, x22, #39
    and     x2, x2, #0x1ff
    orr     x3, x1, #3                  // table descriptor
    str     x3, [x0, x2, lsl #3]
    lsr     x2, x22, #30
    and     x2, x2, #0x1ff
    lsr     x3, x22, #30
    lsl     x3, x3, #30
    movz    x4, #0x781                  // block, AttrIndx 0, AP read-only, inner shareable, AF
    movk    x4, #0x0040, lsl #48        // UXN
    orr     x5, x3, x4
    str     x5, [x1, x2, lsl #3]
    cmp     x2, #511
    b.eq    3f
    add     x2, x2, #1
    mov     x6, #0x40000000
    add     x3, x3, x6
    orr     x5, x3, x4
    str     x5, [x1, x2, lsl #3]
3:
    // ---- TTBR1 (early): the image at KERNEL_VMA in 2 MiB blocks (RWX: replaced by the W^X tables that
    //      mm::paging builds), and the device tree read-only at KERNEL_VMA + 1 GiB.
    adrp    x0, early_l0_hi
    add     x0, x0, :lo12:early_l0_hi
    adrp    x1, early_l1_hi
    add     x1, x1, :lo12:early_l1_hi
    orr     x3, x1, #3
    str     x3, [x0, #(511 * 8)]
    adrp    x2, early_l2_kern
    add     x2, x2, :lo12:early_l2_kern
    orr     x3, x2, #3
    str     x3, [x1, #(510 * 8)]
    adrp    x6, early_l2_fdt
    add     x6, x6, :lo12:early_l2_fdt
    orr     x3, x6, #3
    str     x3, [x1, #(511 * 8)]

    adrp    x5, __kernel_end
    add     x5, x5, :lo12:__kernel_end
    sub     x5, x5, x22
    mov     x7, #0x1fffff
    add     x5, x5, x7
    lsr     x5, x5, #21                 // number of 2 MiB blocks
    cmp     x5, #512
    b.hi    hang
    movz    x4, #0x701                  // block, AttrIndx 0, read-write, inner shareable, AF
    movk    x4, #0x0040, lsl #48        // UXN
    mov     x3, x22
4:  orr     x7, x3, x4
    str     x7, [x2], #8
    add     x3, x3, #0x200000
    subs    x5, x5, #1
    b.ne    4b

    movz    x4, #0x781                  // read-only
    movk    x4, #0x0060, lsl #48        // UXN | PXN
    and     x3, x21, #~0x1fffff
    orr     x7, x3, x4
    str     x7, [x6]
    add     x3, x3, #0x200000
    orr     x7, x3, x4
    str     x7, [x6, #8]

    bl      mmu_regs
    adrp    x0, early_l0_id
    add     x0, x0, :lo12:early_l0_id
    msr     ttbr0_el1, x0
    adrp    x0, early_l0_hi
    add     x0, x0, :lo12:early_l0_hi
    msr     ttbr1_el1, x0
    isb
    tlbi    vmalle1
    dsb     nsh
    isb
    mrs     x0, sctlr_el1
    movz    x1, #0x1005                 // M | C | I
    orr     x0, x0, x1
    msr     sctlr_el1, x0
    isb
    ldr     x9, =primary_high
    br      x9

primary_high:
    ldr     x0, =__boot_stack_top
    mov     sp, x0
    ldr     x0, =vectors
    msr     vbar_el1, x0
    isb
    mov     x0, x21                     // device tree (physical)
    mov     x1, x22                     // image base (physical)
    mov     x2, x20                     // entry exception level
    mov     x29, #0
    mov     x30, #0
    bl      kmain
hang:
    wfe
    b       hang

// Enter with any EL >= 1; return to the caller at EL1h with interrupts masked.  x20 = the EL we came from.
// Clobbers x0, x1.
el_setup:
    mrs     x0, CurrentEL
    lsr     x20, x0, #2
    cmp     x20, #2
    b.eq    2f
    cmp     x20, #1
    b.ne    hang                        // EL3 (no firmware) is not supported
    movz    x1, #0x0800                 // SCTLR_EL1 reset value: RES1 bits, MMU and caches off
    movk    x1, #0x30d0, lsl #16
    msr     sctlr_el1, x1
    msr     cpacr_el1, xzr              // FP/SIMD trapped: the kernel is soft-float and does not save them
    isb
    ret
2:  mov     x1, #(1 << 31)              // HCR_EL2.RW: EL1 is AArch64
    orr     x1, x1, #(3 << 40)          // API | APK: do not trap pointer authentication
    msr     hcr_el2, x1
    mov     x1, #3                      // CNTHCTL_EL2: EL1 may use the physical counter and timer
    msr     cnthctl_el2, x1
    msr     cntvoff_el2, xzr
    mov     x1, #0x33ff                 // CPTR_EL2: no FP/trace traps (SVE stays trapped)
    msr     cptr_el2, x1
    msr     hstr_el2, xzr
    msr     mdcr_el2, xzr
    mrs     x1, midr_el1
    msr     vpidr_el2, x1
    mrs     x1, mpidr_el1
    msr     vmpidr_el2, x1
    msr     vttbr_el2, xzr
    mrs     x1, id_aa64pfr0_el1
    ubfx    x1, x1, #24, #4             // GIC system registers present?
    cbz     x1, 3f
    mrs     x1, S3_4_C12_C9_5           // ICC_SRE_EL2
    orr     x1, x1, #0x1                // SRE
    orr     x1, x1, #0x8                // Enable (EL1 may use ICC_SRE_EL1)
    msr     S3_4_C12_C9_5, x1
    isb
3:  movz    x1, #0x0800
    movk    x1, #0x30d0, lsl #16
    msr     sctlr_el1, x1
    msr     cpacr_el1, xzr
    mov     x1, #0x3c5                  // EL1h, DAIF masked
    msr     spsr_el2, x1
    msr     elr_el2, x30
    eret

// MAIR_EL1 and TCR_EL1: 4 KiB granule, 48-bit VA in both halves, physical size from the CPU.  Clobbers x0, x1.
mmu_regs:
    movz    x0, #0x04ff                 // attr0 = normal write-back, attr1 = device nGnRE
    movk    x0, #0x0044, lsl #16        // attr2 = normal non-cacheable
    msr     mair_el1, x0
    movz    x0, #0x3510                 // T0SZ=16, IRGN0/ORGN0 = WBWA, SH0 = inner, TG0 = 4K
    movk    x0, #0xb510, lsl #16        // T1SZ=16, IRGN1/ORGN1 = WBWA, SH1 = inner, TG1 = 4K
    mrs     x1, id_aa64mmfr0_el1
    and     x1, x1, #0xf                // PARange
    cmp     x1, #5
    b.ls    1f
    mov     x1, #5                      // at most 48 bits
1:  orr     x0, x0, x1, lsl #32         // IPS
    msr     tcr_el1, x0
    isb
    ret

// ---------------------------------------------------------------------------------------------------------------
// Secondary CPUs: PSCI CPU_ON enters here, MMU off, x0 = context (virtual address of a SecondaryBoot).
// ---------------------------------------------------------------------------------------------------------------
    .global secondary_entry
secondary_entry:
    msr     daifset, #0xf
    mov     x19, x0
    bl      el_setup
    bl      mmu_regs
    adrp    x0, early_l0_id
    add     x0, x0, :lo12:early_l0_id
    msr     ttbr0_el1, x0
    adrp    x0, KERNEL_TTBR1
    ldr     x0, [x0, :lo12:KERNEL_TTBR1]
    msr     ttbr1_el1, x0
    isb
    tlbi    vmalle1
    dsb     nsh
    isb
    mrs     x0, sctlr_el1
    movz    x1, #0x1005                 // M | C | I
    movk    x1, #0x0008, lsl #16        // WXN
    orr     x0, x0, x1
    msr     sctlr_el1, x0
    isb
    ldr     x9, =secondary_high
    br      x9
secondary_high:
    ldr     x0, [x19]                   // SecondaryBoot.stack_top
    mov     sp, x0
    ldr     x0, =vectors
    msr     vbar_el1, x0
    isb
    mov     x0, x19
    mov     x29, #0
    mov     x30, #0
    bl      secondary_main
    b       hang

// switch_ttbr1(x0 = new TTBR1 value): called through its identity-mapped (physical) address so that the
// kernel's own translation can be replaced without running on it.  Also turns on SCTLR_EL1.WXN.  Uses no stack.
    .global switch_ttbr1
switch_ttbr1:
    msr     ttbr1_el1, x0
    isb
    tlbi    vmalle1
    dsb     nsh
    isb
    mrs     x1, sctlr_el1
    orr     x1, x1, #(1 << 19)          // WXN: a writable mapping is never executable
    msr     sctlr_el1, x1
    isb
    ret                                 // x30 is a high-half address

    .ltorg

// ---------------------------------------------------------------------------------------------------------------
// Exception vectors.  Frame (288 bytes): x0..x30, elr, spsr, esr, far, pad  (struct TrapFrame in trap.rs).
// ---------------------------------------------------------------------------------------------------------------
    .macro  ventry kind
    .balign 0x80
    sub     sp, sp, #288
    stp     x0, x1, [sp]
    mov     x1, #\kind
    b       trap_common
    .endm

    .section .text
    .balign 0x800
    .global vectors
vectors:
    ventry  0       // current EL, SP_EL0: sync
    ventry  1       //                     irq
    ventry  2       //                     fiq
    ventry  3       //                     serror
    ventry  4       // current EL, SP_ELx: sync
    ventry  5       //                     irq
    ventry  6       //                     fiq
    ventry  7       //                     serror
    ventry  8       // lower EL, AArch64: sync   (no user mode in phase 1: all four are fatal)
    ventry  9
    ventry  10
    ventry  11
    ventry  12      // lower EL, AArch32
    ventry  13
    ventry  14
    ventry  15

    .balign 0x80
trap_common:
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    str     x30, [sp, #240]
    mrs     x2, elr_el1
    mrs     x3, spsr_el1
    stp     x2, x3, [sp, #248]
    mrs     x2, esr_el1
    mrs     x3, far_el1
    stp     x2, x3, [sp, #264]
    mov     x0, sp
    mov     x29, #0
    bl      arm64_trap
    ldp     x2, x3, [sp, #248]
    msr     elr_el1, x2
    msr     spsr_el1, x3
    ldp     x0, x1, [sp]
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    ldr     x30, [sp, #240]
    add     sp, sp, #288
    eret

// ---------------------------------------------------------------------------------------------------------------
// Fault probes for the self-test: each returns 0 if the access went through, 1 if it faulted (the trap handler
// redirects the exception return to probe_fault / probe_exec_fault; see trap::expect_fault).
// ---------------------------------------------------------------------------------------------------------------
    .global probe_read
probe_read:                             // x0 = address
    ldrb    w1, [x0]
    mov     x0, #0
    ret
    .global probe_write
probe_write:                            // x0 = address, w1 = byte
    strb    w1, [x0]
    mov     x0, #0
    ret
    .global probe_brk
probe_brk:
    brk     #0x504d                     // "PM"
    mov     x0, #0
    ret
    .global probe_fault
probe_fault:
    mov     x0, #1
    ret
    .global probe_exec
probe_exec:                             // x0 = address to call
    stp     x29, x30, [sp, #-16]!
    blr     x0
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret
    .global probe_exec_fault
probe_exec_fault:
    mov     x0, #1
    ldp     x29, x30, [sp], #16
    ret

// PSCI conduits (SMCCC: x0 = function, x1..x3 = arguments; result in x0; x4..x17 may be clobbered).
    .global psci_hvc
psci_hvc:
    hvc     #0
    ret
    .global psci_smc
psci_smc:
    smc     #0
    ret

// ---------------------------------------------------------------------------------------------------------------
    .section .bss.early, "aw", %nobits
    .balign 4096
    .global early_l0_id
early_l0_id:    .space 4096
early_l1_id:    .space 4096
early_l0_hi:    .space 4096
early_l1_hi:    .space 4096
early_l2_kern:  .space 4096
early_l2_fdt:   .space 4096
    .global __boot_stack
__boot_stack:   .space 65536
    .global __boot_stack_top
__boot_stack_top:
