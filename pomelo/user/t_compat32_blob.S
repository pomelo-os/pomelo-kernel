/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* 32-bit (compatibility mode) test program for t_compat32.c.
 * Regenerate the byte array in t_compat32.c with:
 *   as --32 -o b.o t_compat32_blob.S && objcopy -O binary -j .text b.o b.bin && xxd -i b.bin
 * Position independent. Entry points are 8 bytes apart at offset 0, 8, 16, 24.
 * On entry the 64-bit parent has put at the stack top: [esp+0]=blob base, [esp+4]=id, [esp+8]=iterations.
 * Wow system calls: int 0x80, eax = number; see docs/WOW64.md. */
    .code32
    .text
    .globl _start
_start:
    jmp main
    .balign 8
    jmp divide
    .balign 8
    jmp sysc
    .balign 8
    jmp loop

main:
    mov  0(%esp), %ebp          /* blob base */
    mov  %cs, %ax
    cmp  $0x1b, %ax
    jne  f10
    /* write(1, msg, len) */
    mov  $4, %eax
    mov  $1, %ebx
    lea  msg-_start(%ebp), %ecx
    mov  $msglen, %edx
    int  $0x80
    cmp  $msglen, %eax
    jne  f11
    /* clock_gettime(CLOCK_MONOTONIC, &ts) through the 64-bit gateway: block of seven u64 on the stack */
    sub  $128, %esp
    mov  %esp, %edi
    xor  %eax, %eax
    mov  $32, %ecx
    cld
    rep stosl
    movl $228, 0(%esp)          /* Linux x86_64 clock_gettime */
    movl $1, 8(%esp)
    lea  64(%esp), %eax
    mov  %eax, 16(%esp)
    mov  $0x100, %eax
    mov  %esp, %ebx
    int  $0x80
    or   %edx, %eax
    jnz  f12
    mov  64(%esp), %eax
    or   72(%esp), %eax
    jz   f13                    /* time is zero? */
    cmpl $1000000000, 72(%esp)
    jae  f13
    cmpl $0, 76(%esp)
    jne  f13
    /* mmap(0, 4096, RW, PRIVATE|ANON, -1, 0) must land below 4 GiB (the wow call adds MAP_32BIT) */
    mov  $90, %eax
    xor  %ebx, %ebx
    mov  $4096, %ecx
    mov  $3, %edx
    mov  $0x22, %esi
    mov  $-1, %edi
    push %ebp
    xor  %ebp, %ebp
    int  $0x80
    pop  %ebp
    cmp  $0x10000, %eax
    jb   f14
    cmp  $0xfffff000, %eax
    jae  f14
    movl $0x5a5a5a5a, (%eax)
    cmpl $0x5a5a5a5a, (%eax)
    jne  f14
    mov  %eax, %ebx
    mov  $91, %eax              /* munmap(addr, 4096) */
    mov  $4096, %ecx
    int  $0x80
    test %eax, %eax
    jnz  f15
    /* FS:0 is the TEB: fs:0 = magic, fs:0x18 = its own address (as the Windows x86 TEB) */
    mov  %fs:0x18, %ecx
    mov  %fs:0, %eax
    cmp  $0x12345678, %eax
    jne  f16
    cmp  %eax, (%ecx)
    jne  f16
    /* futex(FUTEX_WAIT_PRIVATE) on a word that does not hold the expected value: -EAGAIN */
    movl $0, 0(%esp)
    mov  $240, %eax
    mov  %esp, %ebx
    mov  $0x80, %ecx
    mov  $1, %edx
    xor  %esi, %esi
    xor  %edi, %edi
    push %ebp
    xor  %ebp, %ebp
    int  $0x80
    pop  %ebp
    cmp  $-11, %eax
    jne  f17
    /* open("/dev/null") and close it */
    mov  $5, %eax
    lea  devnull-_start(%ebp), %ebx
    xor  %ecx, %ecx
    xor  %edx, %edx
    int  $0x80
    cmp  $0, %eax
    jl   f18
    mov  %eax, %ebx
    mov  $6, %eax
    int  $0x80
    test %eax, %eax
    jnz  f18
    /* a bad pointer gives -EFAULT, not a crash */
    mov  $4, %eax
    mov  $1, %ebx
    mov  $0x10, %ecx
    mov  $4, %edx
    int  $0x80
    cmp  $-14, %eax
    jne  f19
    /* exit_group(42) */
    mov  $1, %eax
    mov  $42, %ebx
    int  $0x80
    ud2

divide:
    xor  %eax, %eax
    xor  %edx, %edx
    xor  %ecx, %ecx
    div  %ecx
    ud2

sysc:
    syscall                     /* not available in compatibility mode: the process must die cleanly */
    mov  $1, %eax
    mov  $0, %ebx
    int  $0x80

/* loop: check fs:0 == id for iterations rounds, calling sched_yield now and then */
loop:
    mov  4(%esp), %esi          /* id */
    mov  8(%esp), %edi          /* iterations */
1:  mov  %fs:0, %eax
    cmp  %esi, %eax
    jne  f20
    mov  %ds, %cx
    cmp  $0x23, %cx
    jne  f21
    dec  %edi
    jz   2f
    test $0xfff, %edi
    jnz  1b
    mov  $158, %eax             /* sched_yield */
    int  $0x80
    jmp  1b
2:  mov  $1, %eax
    mov  $42, %ebx
    int  $0x80

f10: mov $10, %ebx
     jmp fail
f11: mov $11, %ebx
     jmp fail
f12: mov $12, %ebx
     jmp fail
f13: mov $13, %ebx
     jmp fail
f14: mov $14, %ebx
     jmp fail
f15: mov $15, %ebx
     jmp fail
f16: mov $16, %ebx
     jmp fail
f17: mov $17, %ebx
     jmp fail
f18: mov $18, %ebx
     jmp fail
f19: mov $19, %ebx
     jmp fail
f20: mov $20, %ebx
     jmp fail
f21: mov $21, %ebx
fail:
    mov  $1, %eax
    int  $0x80
    ud2

msg:     .ascii "hello from 32-bit mode\n"
         .set msglen, . - msg
devnull: .asciz "/dev/null"
