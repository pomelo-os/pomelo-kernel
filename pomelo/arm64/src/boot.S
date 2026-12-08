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
    .set    EARLY_L3_TABLES, 8
    .set    KERNEL_VMA, 0xffffffff80000000   // link address of the image; keep equal to KERNEL_VMA in linker.ld
    .section .text.head, "ax"
    .global _start
_start:
    .inst   0x91005a4d                  // code0: "MZ" (add x13, x18, #0x16): the PE/COFF signature, harmless as code
    b       primary_entry               // code1
    .quad   0                           // text_offset: any 2 MiB boundary
    .quad   __image_size                // image_size, BSS included
    .quad   0xa                         // flags: little endian, 4 KiB pages, may be placed anywhere
    .quad   0
    .quad   0
    .quad   0
    .ascii  "ARM\x64"                   // magic
    .long   pe_header - _start          // offset of the PE header (what makes this Image an EFI application)

// PE/COFF header: lets UEFI firmware (GRUB's `linux` command goes through LoadImage/StartImage) load the Image as an EFI
// application whose entry point, efi_entry below, copies the kernel to a 2 MiB boundary and enters it the Image way.
// Section and file alignment are both 4 KiB, so the raw file is the memory image: headers in page 0, .text from 0x1000.
pe_header:
    .ascii  "PE\0\0"
    .short  0xaa64                       // machine: arm64
    .short  3                            // sections
    .long   0, 0, 0                      // time stamp, symbol table, symbols
    .short  pe_sections - pe_opt         // optional header size
    .short  0x206                        // executable, no line numbers, no debug
pe_opt:
    .short  0x20b                        // PE32+
    .byte   0, 0
    .long   __pe_text_size               // SizeOfCode
    .long   __pe_data_size               // SizeOfInitializedData
    .long   0                            // SizeOfUninitializedData
    .long   efi_entry - _start           // AddressOfEntryPoint
    .long   0x1000                       // BaseOfCode
    .quad   0                            // ImageBase
    .long   0x1000, 0x1000               // SectionAlignment, FileAlignment
    .short  0, 0, 0, 0, 0, 0             // OS, image, subsystem versions
    .long   0                            // Win32Version
    .long   __image_size                 // SizeOfImage
    .long   0x1000                       // SizeOfHeaders
    .long   0                            // CheckSum
    .short  10                           // subsystem: EFI application
    .short  0                            // DllCharacteristics
    .quad   0, 0, 0, 0                   // stack and heap sizes
    .long   0                            // LoaderFlags
    .long   6                            // data directories
    .space  6 * 8
pe_sections:
    .ascii  ".text\0\0\0"
    .long   __pe_text_size, 0x1000, __pe_text_size, 0x1000, 0, 0
    .short  0, 0
    .long   0x60000020                   // code, execute, read
    .ascii  ".rodata\0"
    .long   __pe_rodata_size, __pe_rodata, __pe_rodata_size, __pe_rodata, 0, 0
    .short  0, 0
    .long   0x40000040                   // initialized data, read
    .ascii  ".data\0\0\0"
    .long   __pe_data_vsize, __pe_data, __pe_data_size, __pe_data, 0, 0
    .short  0, 0
    .long   0xc0000040                   // initialized data, read, write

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
    // (A load address that is not on a 2 MiB boundary, as the Raspberry Pi firmware's 0x80000, is handled below
    //  by mapping the image with 4 KiB pages instead of 2 MiB blocks.)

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
    tst     x22, #0x1fffff
    b.ne    pi_unaligned_map            // e.g. 0x80000 (Raspberry Pi firmware): 4 KiB pages
    movz    x4, #0x701                  // block, AttrIndx 0, read-write, inner shareable, AF
    movk    x4, #0x0040, lsl #48        // UXN
    mov     x3, x22
4:  orr     x7, x3, x4
    str     x7, [x2], #8
    add     x3, x3, #0x200000
    subs    x5, x5, #1
    b.ne    4b
pi_mapped:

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
    orr     x0, x0, #(1 << 15)          // UCT
    orr     x0, x0, #(1 << 26)          // UCI
    msr     sctlr_el1, x0
    isb
    // The image is position independent (PIE): no literal pool.  The link-time virtual address of primary_high is its
    // offset from _start added to KERNEL_VMA (the same constant as in linker.ld).
    adr     x9, primary_high
    sub     x9, x9, x22
    mov     x1, #KERNEL_VMA
    add     x9, x9, x1
    br      x9

// Still at the link-time address (the early map of the image), but with the MMU on.  kaslr_pick (src/kaslr.rs) chooses
// the virtual base of the image; when it is not KERNEL_VMA, the .rela.dyn entries are applied, a second set of early
// tables maps the image at the new base, and execution continues there.  x23 = new base (0: not slid), x24 = what
// kaslr_pick reports (entropy sources and bits, passed on to kmain), x25 = slide, x26 = x22 - KERNEL_VMA (VA -> PA).
primary_high:
    adrp    x0, __boot_stack_top
    add     x0, x0, :lo12:__boot_stack_top
    mov     sp, x0
    adrp    x0, vectors
    add     x0, x0, :lo12:vectors
    msr     vbar_el1, x0
    isb
    mov     x0, x21                     // device tree (physical)
    mov     x1, x22                     // image base (physical)
    mov     x29, #0
    mov     x30, #0
    bl      kaslr_pick                  // x0 = new virtual base or 0, x1 = report
    mov     x23, x0
    mov     x24, x1
    cbz     x23, primary_kmain
    mov     x1, #KERNEL_VMA
    sub     x25, x23, x1
    mov     x26, x22
    sub     x26, x26, x1
    // R_AARCH64_RELATIVE (1027): *r_offset = r_addend + slide.  The targets are written through the early RWX map.
    adrp    x2, __rela_start
    add     x2, x2, :lo12:__rela_start
    adrp    x3, __rela_end
    add     x3, x3, :lo12:__rela_end
1:  cmp     x2, x3
    b.hs    2f
    ldp     x4, x5, [x2]
    ldr     x6, [x2, #16]
    add     x2, x2, #24
    cmp     w5, #1027
    b.ne    1b
    add     x6, x6, x25
    str     x6, [x4]
    b       1b
2:  // Tables for the new base: L0[i0] -> L1, L1[i1] -> L2 (the image), L1[i1 + 1] -> early_l2_fdt (device tree window).
    adrp    x0, early_l0_new
    add     x0, x0, :lo12:early_l0_new
    adrp    x1, early_l1_new
    add     x1, x1, :lo12:early_l1_new
    adrp    x2, early_l2_new
    add     x2, x2, :lo12:early_l2_new
    adrp    x3, early_l2_fdt
    add     x3, x3, :lo12:early_l2_fdt
    adrp    x4, early_l2_kern
    add     x4, x4, :lo12:early_l2_kern
    ubfx    x5, x23, #39, #9
    ubfx    x6, x23, #30, #9
    ubfx    x7, x23, #21, #9
    add     x8, x1, x26
    orr     x8, x8, #3
    str     x8, [x0, x5, lsl #3]
    add     x8, x2, x26
    orr     x8, x8, #3
    str     x8, [x1, x6, lsl #3]
    add     x8, x3, x26
    orr     x8, x8, #3
    add     x6, x6, #1
    str     x8, [x1, x6, lsl #3]
    mov     x6, #512
    sub     x6, x6, x7                  // entries that fit below the end of the 1 GiB slot
    add     x2, x2, x7, lsl #3
3:  ldr     x8, [x4], #8
    str     x8, [x2], #8
    subs    x6, x6, #1
    b.ne    3b
    add     x0, x0, x26                 // physical address of the new L0
    adr     x30, primary_slid
    add     x30, x30, x25               // return address: the continuation at its new base
    adr     x9, kaslr_switch
    add     x9, x9, x26                 // the switch routine through the identity map
    dsb     ishst
    br      x9
primary_slid:
    adrp    x0, __boot_stack_top
    add     x0, x0, :lo12:__boot_stack_top
    mov     sp, x0
    adrp    x0, vectors
    add     x0, x0, :lo12:vectors
    msr     vbar_el1, x0
    isb
primary_kmain:
    mov     x0, x21                     // device tree (physical)
    mov     x1, x22                     // image base (physical)
    mov     x2, x20                     // entry exception level
    mov     x3, x24                     // KASLR report
    mov     x29, #0
    mov     x30, #0
    bl      kmain
hang:
    wfe
    b       hang

// Image not on a 2 MiB boundary: map [x22, __kernel_end) at KERNEL_VMA with 4 KiB pages (one L3 table per 2 MiB of
// image, early_l3_kern, EARLY_L3_TABLES of them), the L2 entries in x2 pointing at them.  In: x2 = early_l2_kern,
// x22 = physical base, x5 = image size in 2 MiB units (rounded up; unused here).  Keeps x6 (early_l2_fdt).  Then
// continues at pi_mapped.  Clobbers x3, x4, x5, x7..x10.
pi_unaligned_map:
    adrp    x5, __kernel_end
    add     x5, x5, :lo12:__kernel_end
    sub     x5, x5, x22
    add     x5, x5, #0xfff
    lsr     x5, x5, #12                 // pages
    mov     x7, #(EARLY_L3_TABLES * 512)
    cmp     x5, x7
    b.hi    hang
    adrp    x8, early_l3_kern
    add     x8, x8, :lo12:early_l3_kern
    movz    x4, #0x703                  // page, AttrIndx 0, read-write, inner shareable, AF
    movk    x4, #0x0040, lsl #48        // UXN
    mov     x3, x22
    mov     x9, x8
    mov     x10, x5
1:  orr     x7, x3, x4
    str     x7, [x9], #8
    add     x3, x3, #0x1000
    subs    x10, x10, #1
    b.ne    1b
    add     x10, x5, #511
    lsr     x10, x10, #9                // L3 tables in use
2:  orr     x7, x8, #3                  // table descriptor
    str     x7, [x2], #8
    add     x8, x8, #0x1000
    subs    x10, x10, #1
    b.ne    2b
    b       pi_mapped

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
    mov     x1, #(3 << 20)              // CPACR_EL1.FPEN: EL0 and EL1 may use FP/SIMD (the kernel itself is
    msr     cpacr_el1, x1               // soft-float; user state is saved by the context switch)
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
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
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
// Spin-table entry (Raspberry Pi 3 / 4 firmware): MMU off, x0 = 0 (or the device tree: not used).  The context is
// SPIN_BOOT[MPIDR Aff0 & 7] (smp.rs), 16 bytes each, found through a literal (its virtual address).
    .global secondary_spin
secondary_spin:
    mrs     x1, mpidr_el1
    and     x1, x1, #7
    adrp    x0, SPIN_BOOT               // MMU off: the physical address; the context is used as a virtual address later
    add     x0, x0, :lo12:SPIN_BOOT
    add     x0, x0, x1, lsl #4
    adrp    x2, KIMAGE_VOFFSET
    ldr     x2, [x2, :lo12:KIMAGE_VOFFSET]
    add     x0, x0, x2
    b       secondary_entry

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
    orr     x0, x0, #(1 << 15)          // UCT
    orr     x0, x0, #(1 << 26)          // UCI
    msr     sctlr_el1, x0
    isb
    adr     x9, secondary_high          // physical; the image's virtual address is that plus KIMAGE_VOFFSET
    adrp    x0, KIMAGE_VOFFSET
    ldr     x0, [x0, :lo12:KIMAGE_VOFFSET]
    add     x9, x9, x0
    br      x9
secondary_high:
    ldr     x0, [x19]                   // SecondaryBoot.stack_top
    mov     sp, x0
    adrp    x0, vectors
    add     x0, x0, :lo12:vectors
    msr     vbar_el1, x0
    isb
    mov     x0, x19
    mov     x29, #0
    mov     x30, #0
    bl      secondary_main
    b       hang

// kaslr_switch(x0 = physical address of the new L0, x30 = where to continue): run through the identity map (its physical
// address), replaces TTBR1 with the tables that map the image at its random base.  No stack.
kaslr_switch:
    msr     ttbr1_el1, x0
    isb
    tlbi    vmalle1
    dsb     nsh
    isb
    ret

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
    orr     x1, x1, #(1 << 15)          // UCT: EL0 may read CTR_EL0
    orr     x1, x1, #(1 << 26)          // UCI: EL0 may run DC CVAU / DC CIVAC / IC IVAU (JIT compilers, libffi trampolines)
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
    // Entries from a lower exception level go through el0_entry (kernel PAC key, Spectre v2 / BHB workarounds).
    .macro  ventry_el0 kind
    .balign 0x80
    sub     sp, sp, #288
    stp     x0, x1, [sp]
    mov     x1, #\kind
    b       el0_entry
    .endm
    // BTI landing pad ("bti c", encoded as a hint: a NOP on CPUs without FEAT_BTI).
    .macro  btic
    hint    #34
    .endm

// Exceptions taken at EL1 (kinds 4..7): the kernel stack may be exhausted (mm/kstack.rs).  A stack is the upper 32 KiB of a
// 64 KiB aligned slot, the lower half is unmapped.  A frame must fit: (sp - 288) in the lower half of its slot (bit 15 clear)
// means overflow.  sp and x0 are swapped by arithmetic (add sp, sp, x0 / sub x0, sp, x0) so that the test needs no free register
// and no memory.  The overflow path abandons the context: it runs kstack_overflow(sp, esr, far, elr, x29) on the CPU's
// emergency stack (x29 is kept for the backtrace).
    .macro  ventry_el1 kind
    .balign 0x80
    add     sp, sp, x0                  // sp = sp0 + x0
    sub     x0, sp, x0                  // x0 = sp0
    sub     x0, x0, #288                // x0 = room for a frame
    tbnz    x0, #15, 1f                 // bit 15 set: the frame fits in the mapped upper half
    mov     x1, #\kind                 // overflow (x0 is not needed again: kstack_overflow_entry rebuilds sp0 from it)
    b       kstack_overflow_entry
1:  sub     x0, sp, x0                  // x0 = x0_0 + 288
    sub     x0, x0, #288
    sub     sp, sp, x0                  // sp = sp0, x0 restored
    sub     sp, sp, #288
    stp     x0, x1, [sp]
    mov     x1, #\kind
    b       trap_common
    .endm

    // The hand-written entry code lives on pages of its own, mapped guarded (PTE.GP, see mm/paging.rs and kprot.rs): with
    // SCTLR_EL1.BT1 set, an indirect branch (br/blr) into this range that does not land on a `bti` instruction faults.
    .section .text.gp, "ax"
    .balign 4096
    .global __gp_start
__gp_start:
    .balign 0x800
    .macro  vtable el0
    ventry  0       // current EL, SP_EL0: sync
    ventry  1       //                     irq
    ventry  2       //                     fiq
    ventry  3       //                     serror
    ventry_el1 4    // current EL, SP_ELx: sync (stack overflow check first, both tables)
    ventry_el1 5    //                     irq
    ventry_el1 6    //                     fiq
    ventry_el1 7    //                     serror
    \el0    8       // lower EL, AArch64: sync   (SVC, aborts)
    \el0    9       //                    irq
    \el0    10
    \el0    11
    \el0    12      // lower EL, AArch32
    \el0    13
    \el0    14
    \el0    15
    .endm
    .global vectors
vectors:
    vtable  ventry
    // The same table with the lower-EL entries going through el0_entry (Spectre v2 / BHB work).  spec::init_cpu points VBAR_EL1 here
    // on CPUs that need it, so every other CPU runs the plain table and pays nothing on system call entry.
    .balign 0x800
    .global vectors_spec
vectors_spec:
    vtable  ventry_el0

    // From EL0 through vectors_spec (x0, x1 saved, x1 = kind).  KENTRY (kprot.rs): [2] flags, [3] SMCCC function id.
    //   flags bit 1: SMCCC call (workaround 1 or 3), bit 2: conduit is SMC (else HVC), bit 4: CLEARBHB, bits 15:8: branch history
    //   clearing loop count (0 = none).  (Bit 0 is kernel PAC, used by cpu_switch only.)
    .balign 0x80
el0_entry:
    stp     x2, x3, [sp, #16]
    adrp    x2, KENTRY
    add     x2, x2, :lo12:KENTRY
    ldr     x3, [x2, #16]
    str     x1, [sp, #264]              // the kind waits in the (not yet used) ESR slot
    ubfx    x0, x3, #8, #8
    cbz     x0, 3f
2:  b       . + 4                       // Spectre-BHB: a run of taken branches overwrites the branch history
    subs    x0, x0, #1
    b.ne    2b
    dsb     nsh
    isb
3:  tbz     x3, #4, 4f
    hint    #22                         // CLEARBHB
4:  tbz     x3, #1, 7f
    ldr     x0, [x2, #24]
    tbnz    x3, #2, 5f
    hvc     #0                          // SMCCC_ARCH_WORKAROUND_1 / 3 (x0-x3 are saved in the frame)
    b       7f
5:  smc     #0
7:  ldr     x1, [sp, #264]
    b       trap_common_2

    .balign 0x80
// x0 = sp0 - 288 and sp = sp0 + x0_0 (see ventry_el1); the faulting context is abandoned.
kstack_overflow_entry:
    mov     x2, x0
    add     x2, x2, #288                // sp0
    mrs     x0, tpidr_el1               // cpu number
    adrp    x1, OVERFLOW_STACKS
    add     x1, x1, :lo12:OVERFLOW_STACKS
    add     x1, x1, x0, lsl #14
    add     x1, x1, #0x4000
    mov     sp, x1                      // emergency stack of this CPU
    mov     x0, x2
    mrs     x1, esr_el1
    mrs     x2, far_el1
    mrs     x3, elr_el1
    mov     x4, x29
    bl      kstack_overflow

    .balign 0x80
trap_common:
    stp     x2, x3, [sp, #16]
trap_common_2:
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
    mrs     x2, sp_el0
    str     x2, [sp, #280]
    mov     x0, sp
    mov     x29, #0
    bl      arm64_trap
    .global trap_exit
trap_exit:
    ldr     x2, [sp, #280]
    msr     sp_el0, x2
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
// Context switch: cpu_switch(prev: *mut Context, next: *const Context).  Context = x19..x29, x30, sp (13 words).
// ---------------------------------------------------------------------------------------------------------------
    // The saved return address is signed (PACIA, key = kernel APIAKey, modifier = the saved sp) and checked when the
    // context is resumed: a corrupted or replaced saved LR is caught here, with a message, not by a wild `ret`.
    // The kernel key is installed only for the length of these few instructions (IRQs are masked), then the user's APIAKey of
    // this CPU (USER_IA, set by hardening::pac_switch for the address space about to run) goes back: no exception entry or exit
    // pays for it, and user code never runs with the kernel key.
    // The PAC instructions are encoded as hints (pacia1716 = hint #8, autia1716 = #12, xpaclri = #7): NOPs where the CPU has no
    // pointer authentication, then the signature is just the pointer and the check passes; KENTRY flags bit 0 guards the key writes.
    .global cpu_switch
cpu_switch:
    btic
    stp     x19, x20, [x0]
    stp     x21, x22, [x0, #16]
    stp     x23, x24, [x0, #32]
    stp     x25, x26, [x0, #48]
    stp     x27, x28, [x0, #64]
    mov     x9, sp
    adrp    x12, KENTRY
    add     x12, x12, :lo12:KENTRY
    ldr     x13, [x12, #16]
    tbz     x13, #0, 1f
    ldp     x10, x11, [x12]
    msr     S3_0_C2_C1_0, x10           // APIAKeyLo_EL1 / APIAKeyHi_EL1: the kernel key
    msr     S3_0_C2_C1_1, x11
    isb
1:  mov     x17, x30
    mov     x16, x9
    hint    #8                          // pacia1716
    stp     x29, x17, [x0, #80]
    str     x9, [x0, #96]
    ldp     x19, x20, [x1]
    ldp     x21, x22, [x1, #16]
    ldp     x23, x24, [x1, #32]
    ldp     x25, x26, [x1, #48]
    ldp     x27, x28, [x1, #64]
    ldp     x29, x17, [x1, #80]
    ldr     x9, [x1, #96]
    mov     x16, x9
    hint    #12                         // autia1716 (with FEAT_FPAC a failure traps here, EC 0x1c)
    mov     x30, x17
    hint    #7                          // xpaclri: x30 = the plain address
    cmp     x17, x30
    b.ne    ctx_auth_fail               // an authentication failure leaves error bits in the pointer: not equal to the stripped one
    tbz     x13, #0, 2f
    mrs     x10, tpidr_el1
    adrp    x11, USER_IA
    add     x11, x11, :lo12:USER_IA
    add     x11, x11, x10, lsl #4
    ldp     x10, x14, [x11]
    msr     S3_0_C2_C1_0, x10           // the user's key again (an ISB is not needed: the next user-visible use is after an eret)
    msr     S3_0_C2_C1_1, x14
2:  mov     sp, x9
    ret
ctx_auth_fail:
    mov     x0, x9
    mov     x1, x17
    bl      kprot_ctx_auth_failed

// Return to user mode through the trap frame at x0 (the top of the current kernel stack).
    .global enter_user
enter_user:
    btic
    mov     sp, x0
    b       trap_exit

// First run of a new user task: its context has x30 = ret_from_fork and sp = its trap frame.
    .global ret_from_fork
ret_from_fork:
    bl      schedule_tail
    b       trap_exit

// First run of a kernel thread: x19 = entry (extern "C" fn() -> !).
    .global kthread_entry
kthread_entry:
    bl      schedule_tail
    blr     x19
    b       hang

// Self-test targets of kprot::boot_test: a landing pad, and a plain instruction sequence without one.
    .global bti_probe_ok
bti_probe_ok:
    btic
    ret
    .global bti_probe_bad
bti_probe_bad:
    ret

    .balign 4096
    .global __gp_end
__gp_end:
    .section .text

// FP/SIMD state: fp_save / fp_load(x0 = FpState: v0..v31 (512 bytes), fpsr, fpcr).
    .arch_extension fp
    .arch_extension simd
    .global fp_save
fp_save:
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    stp     q8, q9, [x0, #128]
    stp     q10, q11, [x0, #160]
    stp     q12, q13, [x0, #192]
    stp     q14, q15, [x0, #224]
    stp     q16, q17, [x0, #256]
    stp     q18, q19, [x0, #288]
    stp     q20, q21, [x0, #320]
    stp     q22, q23, [x0, #352]
    stp     q24, q25, [x0, #384]
    stp     q26, q27, [x0, #416]
    stp     q28, q29, [x0, #448]
    stp     q30, q31, [x0, #480]
    mrs     x1, fpsr
    mrs     x2, fpcr
    add     x3, x0, #512
    stp     w1, w2, [x3]
    ret
    .global fp_load
fp_load:
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    ldp     q8, q9, [x0, #128]
    ldp     q10, q11, [x0, #160]
    ldp     q12, q13, [x0, #192]
    ldp     q14, q15, [x0, #224]
    ldp     q16, q17, [x0, #256]
    ldp     q18, q19, [x0, #288]
    ldp     q20, q21, [x0, #320]
    ldp     q22, q23, [x0, #352]
    ldp     q24, q25, [x0, #384]
    ldp     q26, q27, [x0, #416]
    ldp     q28, q29, [x0, #448]
    ldp     q30, q31, [x0, #480]
    add     x3, x0, #512
    ldp     w1, w2, [x3]
    msr     fpsr, x1
    msr     fpcr, x2
    ret
    .arch_extension nosimd
    .arch_extension nofp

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
// ID register reads that may be undefined on a hypervisor's CPU model: x0 = out pointer; 0 = ok, 1 = faulted.
    .global probe_mrs_pfr1
probe_mrs_pfr1:
    mrs     x1, S3_0_C0_C4_1
    str     x1, [x0]
    mov     x0, #0
    ret
    .global probe_mrs_isar2
probe_mrs_isar2:
    mrs     x1, S3_0_C0_C6_2
    str     x1, [x0]
    mov     x0, #0
    ret
    .global probe_mrs_mmfr1
probe_mrs_mmfr1:
    mrs     x1, S3_0_C0_C7_1
    str     x1, [x0]
    mov     x0, #0
    ret
    .global probe_mrs_mmfr2
probe_mrs_mmfr2:
    mrs     x1, S3_0_C0_C7_2
    str     x1, [x0]
    mov     x0, #0
    ret
    .global probe_mrs_zfr0
probe_mrs_zfr0:
    mrs     x1, S3_0_C0_C4_4
    str     x1, [x0]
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
early_l0_new:   .space 4096             // the same for the image at its random base (kaslr)
early_l1_new:   .space 4096
early_l2_new:   .space 4096
    .global early_l3_kern
early_l3_kern:  .space 4096 * EARLY_L3_TABLES   // 4 KiB-page mapping of an image not on a 2 MiB boundary (up to 16 MiB)
    .balign 65536                       // mm/kstack.rs layout: a 64 KiB slot, the lower half unmapped (guard) by mm::paging::init
    .global __boot_stack
__boot_stack:   .space 65536
    .global __boot_stack_top
__boot_stack_top:


// ---------------------------------------------------------------------------------------------------------------
// EFI application entry (x0 image handle, x1 system table), MMU on, running wherever the firmware loaded this file.
// Finds the device tree in the configuration table (GRUB put the initrd and bootargs-less chosen node in it), copies the
// kernel to a 2 MiB boundary, ExitBootServices, cleans the caches, switches the MMU off and enters at the Image
// entry with x0 = device tree.  Returns EFI_LOAD_ERROR (to GRUB, which prints it) when something is missing.
// ---------------------------------------------------------------------------------------------------------------
    .section .text.efi, "ax"
    .global efi_entry
efi_entry:
    mov     x26, x30
    mov     x19, x0
    mov     x20, x1
    ldr     x25, [x20, #96]             // BootServices
    ldr     x2, [x20, #104]             // NumberOfTableEntries
    ldr     x3, [x20, #112]             // ConfigurationTable
    movz    x4, #0x21d5
    movk    x4, #0xb1b6, lsl #16
    movk    x4, #0xf19c, lsl #32
    movk    x4, #0x41a5, lsl #48        // FDT table GUID b1b621d5-f19c-41a5-830b-d9152c69aae0
    movz    x5, #0x0b83
    movk    x5, #0x15d9, lsl #16
    movk    x5, #0x692c, lsl #32
    movk    x5, #0xe0aa, lsl #48
    mov     x23, xzr
1:  cbz     x2, 3f
    ldp     x6, x7, [x3]
    cmp     x6, x4
    ccmp    x7, x5, #0, eq
    b.ne    2f
    ldr     x23, [x3, #16]
    b       3f
2:  add     x3, x3, #24
    sub     x2, x2, #1
    b       1b
3:  cbz     x23, efi_fail
    adr     x28, _start
    ldr     x27, [x28, #16]             // image_size
    // AllocatePages(AnyPages, LoaderData, size + 2 MiB, &addr)
    mov     x2, #0x200000
    add     x2, x2, x27
    lsr     x2, x2, #12
    mov     x0, xzr
    mov     x1, #2
    sub     sp, sp, #64
    add     x3, sp, #32
    ldr     x9, [x25, #40]
    blr     x9
    cbnz    x0, efi_fail
    ldr     x24, [sp, #32]
    mov     x4, #0x1fffff
    add     x24, x24, x4
    bic     x24, x24, x4
    mov     x0, x24
    mov     x1, x28
    mov     x2, x27
4:  ldp     x3, x4, [x1], #16
    stp     x3, x4, [x0], #16
    subs    x2, x2, #16
    b.hi    4b
    // memory map (size query, pool for it with slack, fetch), ExitBootServices; retry when the key went stale
    str     xzr, [sp]
    mov     x0, sp
    mov     x1, xzr
    add     x2, sp, #8
    add     x3, sp, #16
    add     x4, sp, #24
    ldr     x9, [x25, #56]
    blr     x9
    ldr     x1, [sp]
    add     x1, x1, #0x4000
    str     x1, [sp, #40]
    mov     x0, #2
    add     x2, sp, #32
    ldr     x9, [x25, #64]
    blr     x9
    cbnz    x0, efi_fail
5:  ldr     x1, [sp, #40]
    str     x1, [sp]
    mov     x0, sp
    ldr     x1, [sp, #32]
    add     x2, sp, #8
    add     x3, sp, #16
    add     x4, sp, #24
    ldr     x9, [x25, #56]
    blr     x9
    cbnz    x0, efi_fail
    mov     x0, x19
    ldr     x1, [sp, #8]
    ldr     x9, [x25, #232]
    blr     x9
    cbnz    x0, 5b
    // boot services are gone
    msr     daifset, #0xf
    add     x1, x24, x27                // clean + invalidate the kernel copy, the device tree and this code to the PoC
    mov     x0, x24
6:  dc      civac, x0
    add     x0, x0, #64
    cmp     x0, x1
    b.lo    6b
    ldr     w2, [x23, #4]
    rev     w2, w2
    and     x0, x23, #~63
    add     x1, x23, x2
7:  dc      civac, x0
    add     x0, x0, #64
    cmp     x0, x1
    b.lo    7b
    adr     x0, efi_entry
    and     x0, x0, #~63
    add     x1, x0, #0x800
8:  dc      civac, x0
    add     x0, x0, #64
    cmp     x0, x1
    b.lo    8b
    dsb     sy
    ic      iallu
    dsb     sy
    isb
    mov     x2, #0x1005                 // SCTLR: M, C, I
    mrs     x0, CurrentEL
    and     x0, x0, #0xc
    cmp     x0, #8
    b.eq    9f
    mrs     x1, sctlr_el1
    bic     x1, x1, x2
    msr     sctlr_el1, x1
    b       10f
9:  mrs     x1, sctlr_el2
    bic     x1, x1, x2
    msr     sctlr_el2, x1
10: isb
    mov     x0, x23
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    br      x24
efi_fail:
    movz    x0, #1
    movk    x0, #0x8000, lsl #48        // EFI_LOAD_ERROR
    br      x26
