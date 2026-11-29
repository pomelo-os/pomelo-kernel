/* Pomelo BIOS boot sector (stage 1): 446 bytes of code, the partition table stays untouched.
 *
 * The BIOS loads this sector to 0000:7C00 with DL = boot drive.  It checks for the INT 13h
 * extensions (LBA reads), loads stage 2 to 0000:8000 and jumps there with DL unchanged.
 * Where stage 2 lives (LBA and sector count) is patched in by the installer (tools/mkbios.py)
 * at the `s2_lba`/`s2_count` fields below: the MBR itself needs no file system.
 *
 * Written for GNU as; no code from any other boot loader.
 */
    .code16
    .text
    .global _start
_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7c00, %sp
    sti
    cld
    movb %dl, drive
    /* INT 13h extensions present?  (AH=41h, BX=55AAh -> BX=AA55h, CX bit 0) */
    movb $0x41, %ah
    movw $0x55aa, %bx
    int $0x13
    jc  no_edd
    cmpw $0xaa55, %bx
    jne no_edd
    testb $1, %cl
    jz  no_edd

    /* Read stage 2 in chunks of at most 32 sectors, 3 tries each. */
    movw s2_count, %ax
    movw %ax, left
    movl s2_lba, %eax
    movl %eax, dap_lba
    movl s2_lba+4, %eax
    movl %eax, dap_lba+4
read_loop:
    movw left, %ax
    testw %ax, %ax
    jz  done
    cmpw $32, %ax
    jbe 1f
    movw $32, %ax
1:  movw %ax, dap_count
    movb $3, %al
    movb %al, tries
again:
    movb drive, %dl
    movw $dap, %si
    movb $0x42, %ah
    int $0x13
    jnc ok
    xorw %ax, %ax              /* reset the controller and retry */
    movb drive, %dl
    int $0x13
    decb tries
    jnz again
    movw $m_disk, %si
    jmp fail
ok:
    movzwl dap_count, %eax
    subw %ax, left
    addl %eax, dap_lba
    adcl $0, dap_lba+4
    shlw $5, %ax               /* sectors -> 16-byte paragraphs (512 / 16 = 32) */
    addw %ax, dap_seg
    jmp read_loop
done:
    cmpl $0x454d4f50, 0x8010   /* "POME(LOB2)": the stage 2 header magic */
    jne bad_s2
    movb drive, %dl
    ljmp $0, $0x8000
bad_s2:
    movw $m_s2, %si
    jmp fail
no_edd:
    movw $m_edd, %si
fail:
    lodsb
    testb %al, %al
    jz  halt
    movb $0x0e, %ah
    movw $7, %bx
    int $0x10
    jmp fail
halt:
    hlt
    jmp halt

m_edd: .asciz "Pomelo: BIOS lacks INT13 extensions"
m_disk: .asciz "Pomelo: disk read error"
m_s2:  .asciz "Pomelo: bad stage 2"

drive: .byte 0
tries: .byte 0
left:  .word 0
/* Disk address packet for INT 13h AH=42h. */
    .balign 4
dap:
    .byte 16, 0
dap_count: .word 0
dap_off:   .word 0x8000
dap_seg:   .word 0
dap_lba:   .quad 0

/* Installer-patched fields, at fixed offsets (see tools/mkbios.py). */
    .org 0x1b0
s2_lba:   .quad 1
s2_count: .word 0
    .org 446
