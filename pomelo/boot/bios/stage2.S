/* Pomelo BIOS boot loader, stage 2: entry, BIOS call thunk, long mode switch.
 *
 * Loaded by the MBR to 0000:8000 and entered in real mode with DL = boot drive.  All logic lives
 * in C (stage2.c, 32-bit protected mode with flat segments); this file holds only what C cannot
 * express: the real -> protected mode entry, `bios_intcall` (drop to real mode, run one BIOS
 * interrupt, come back) and the final switch to 64-bit mode.
 *
 * Memory map while stage 2 runs (all below 1 MiB):
 *   0x00500-0x07bff  stack (grows down from 0x7c00)
 *   0x08000-0x0ffff  this image (<= 62 sectors: it must also fit the 1 MiB gap of an MBR disk)
 *   0x10000-0x1ffff  stage 2 .bss (BIOS buffers)
 *   0x20000-0x2ffff  disk bounce buffer
 * Written for GNU as; no code from any other boot loader.
 */
    .text
    .code16
    .global _start
_start:
    jmp rm_entry

/* Header, patched by the installer (tools/mkbios.py); mirrors struct s2_header in stage2.c. */
    .balign 16
    .global s2hdr
s2hdr:
    .ascii "POMELOB2"
    .long 1                     /* version */
    .long 0                     /* flags: bit 0 = quiet screen */
    .quad 0                     /* kernel image: first sector (LBA of the boot disk) */
    .quad 0                     /* kernel image: sectors */
    .long 0                     /* stage 2 sectors (informational) */
    .long 0                     /* command line length */
    .fill 512, 1, 0             /* command line */

    .balign 16
rm_entry:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movw $0x7c00, %sp
    cld
    movzbl %dl, %edx
    movl %edx, boot_drive_val
    lgdtl gdt_desc
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $0x08, $pm_entry

    .code32
pm_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movl $0x7c00, %esp
    xorl %ebp, %ebp
    cld
    pushl boot_drive_val
    call main32
1:  cli
    hlt
    jmp 1b

/* void bios_intcall(int n): run INT n with the registers in `bregs`, results back in `bregs`.
 * Interrupts are off in protected mode; they are enabled only around the BIOS call. */
    .global bios_intcall
bios_intcall:
    pushl %ebp
    pushl %ebx
    pushl %esi
    pushl %edi
    movb 20(%esp), %al
    movb %al, int_insn + 1
    cli
    ljmp $0x18, $1f             /* 16-bit code segment, 64 KiB limit */
    .code16
1:  movw $0x20, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movl %cr0, %eax
    andl $~1, %eax
    movl %eax, %cr0
    ljmpw $0, $2f
2:  xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %ss
    lidtl rm_idt
    movw bregs + 34, %ax
    movw %ax, %es
    movw bregs + 36, %ax
    movw %ax, %fs
    movw bregs + 38, %ax
    movw %ax, %gs
    movl bregs + 24, %ebp
    movl bregs + 20, %edi
    movl bregs + 16, %esi
    movl bregs + 12, %edx
    movl bregs + 8, %ecx
    movl bregs + 4, %ebx
    movl bregs + 0, %eax
    movw bregs + 32, %ds        /* last: the loads above address bregs through DS = 0 */
    sti
int_insn:
    int $0x00
    cli
    pushw %ds
    pushl %eax
    xorw %ax, %ax
    movw %ax, %ds
    popl bregs + 0
    popw bregs + 32
    movl %ebx, bregs + 4
    movl %ecx, bregs + 8
    movl %edx, bregs + 12
    movl %esi, bregs + 16
    movl %edi, bregs + 20
    movl %ebp, bregs + 24
    pushfl
    popl bregs + 28
    movw %es, bregs + 34
    movw %fs, bregs + 36
    movw %gs, bregs + 38
    cld
    lgdtl gdt_desc              /* SeaBIOS and others leave their own GDT loaded after 32-bit calls */
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $0x08, $3f
    .code32
3:  movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    popl %edi
    popl %esi
    popl %ebx
    popl %ebp
    ret

/* void enter_long(u32 cr3, u32 entry_lo, u32 entry_hi, u32 handoff, u32 gdtr)
 * Never returns: 64-bit mode, the loader's page tables, rdi = hand-off block, jump to the kernel. */
    .global enter_long
enter_long:
    cli
    movl 4(%esp), %eax          /* cr3 */
    movl 8(%esp), %esi
    movl 12(%esp), %ebp
    movl 16(%esp), %edi
    movl 20(%esp), %ebx
    lgdt (%ebx)
    movl %cr4, %ecx
    orl $0x20, %ecx             /* PAE */
    movl %ecx, %cr4
    movl %eax, %cr3
    movl $0xc0000080, %ecx      /* EFER: LME | NXE */
    rdmsr
    orl $0x900, %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80010001, %eax       /* PG | WP | PE */
    movl %eax, %cr0
    ljmp $0x28, $lm
    .code64
lm:
    movl $0x10, %eax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorl %eax, %eax
    movw %ax, %fs
    movw %ax, %gs
    movl %ebp, %ebp             /* upper halves are undefined after the mode switch */
    movl %edi, %edi
    shlq $32, %rbp
    movl %esi, %esi
    orq %rsi, %rbp
    jmp *%rbp

    .data
    .balign 8
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff    /* 0x08 code32 flat */
    .quad 0x00cf92000000ffff    /* 0x10 data32 flat */
    .quad 0x00009a000000ffff    /* 0x18 code16, base 0, limit 64 KiB */
    .quad 0x000092000000ffff    /* 0x20 data16 */
    .quad 0x00af9a000000ffff    /* 0x28 code64 */
gdt_end:
    .global gdt_copy_size
    .set gdt_copy_size, gdt_end - gdt
    .global gdt_start
    .set gdt_start, gdt
gdt_desc:
    .word gdt_end - gdt - 1
    .long gdt
rm_idt:
    .word 0x3ff
    .long 0
boot_drive_val:
    .long 0
    .global bregs
    .balign 4
bregs:
    .fill 40, 1, 0
