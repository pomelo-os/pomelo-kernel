# Pomelo rv32: reset entry, trap vector, context switch.  All hart-local; see docs/RV32.md.
# Frame layout (word index): 0 mepc, 1..31 x1..x31 (2 = sp as of the trap), 32 mstatus, 33 mcause, 34 mtval.  FRAME = 144 bytes.
        .section .text.entry, "ax"
        .globl _start
_start:
        csrw    mie, zero
        csrr    t0, mhartid
        bnez    t0, secondary           # secondary harts wait for hart 0 (smp.rs); with one hart they just park
        la      sp, __stack_top
        la      t0, trap_entry
        csrw    mtvec, t0
        csrw    mscratch, zero
        # .data: load address (flash image) -> run address (RAM).  In-place maps (qemu-virt, or a bootloader that already loaded the
        # segment at its link address) have LMA == VMA and skip the copy.
        la      t0, __data_lma
        la      t1, __data_start
        la      t2, __data_end
        beq     t0, t1, 4f
3:      bgeu    t1, t2, 4f
        lw      t3, 0(t0)
        sw      t3, 0(t1)
        addi    t0, t0, 4
        addi    t1, t1, 4
        j       3b
4:      la      t0, __bss_start
        la      t1, __bss_end
1:      bgeu    t0, t1, 2f
        sw      zero, 0(t0)
        addi    t0, t0, 4
        j       1b
2:      call    rust_main
park:   wfi
        j       park

# Secondary hart: wait until hart 0 sets smp_go (and sends the IPI), then take the stack hart 0 prepared and enter secondary_main.
# With a single-hart kernel smp_go is never set and the hart sleeps forever (the old behaviour).  smp_go is a .bss word: a hart that
# starts before hart 0 cleared .bss on real hardware could see garbage; QEMU RAM starts zeroed and the P4's second core is held in
# reset until released (UNVERIFIED, docs/P4.md).
secondary:
        li      t0, 8
        csrw    mie, t0                 # MSIE only (mstatus.MIE stays 0: wfi wakes without trapping)
1:      la      t0, SMP_GO
        lw      t1, 0(t0)
        bnez    t1, 2f
        wfi
        j       1b
2:      fence   rw, rw
        csrr    t0, mhartid
        slli    t0, t0, 2
        la      t1, SMP_SP
        add     t1, t1, t0
        lw      sp, 0(t1)
        la      t0, trap_entry
        csrw    mtvec, t0
        csrw    mscratch, zero
        call    secondary_main
        j       park

        .section .text.trap, "ax"
        .balign 4
        .globl trap_entry
trap_entry:
        csrrw   sp, mscratch, sp        # from U: sp = task kernel stack top, mscratch = user sp.  from M: sp = 0
        bnez    sp, 1f
        # From M (a kernel thread or the idle loop was interrupted): mscratch holds the interrupted sp and sp is free to use.  The guard
        # check below needs two temporaries, but t0/t1 belong to the interrupted code and are not saved yet: spill them to a per-hart
        # slot first (a latent bug of the single-hart version: it used t0/t1 here and then saved the clobbered values in the frame).
.if {smp}
        csrr    sp, mhartid
        bnez    sp, 8f
        la      sp, trap_spill0
        j       9f
8:      la      sp, trap_spill1
9:
.else
        la      sp, trap_spill0
.endif
        sw      t0, 0(sp)
        sw      t1, 4(sp)
        csrr    sp, mscratch            # sp = interrupted sp (mscratch still holds it)
        # stack guard: boot stack overflowed into its guard (or below)? then the frame store would fault forever
.if {smp}
        csrr    t1, mhartid
        slli    t1, t1, 2
        la      t0, SMP_GUARD
        add     t0, t0, t1
        lw      t0, 0(t0)               # this hart's guard (SMP_GUARD[hart], filled in at boot)
.else
        la      t0, __stack_guard
.endif
        sub     t0, sp, t0
        li      t1, 32 + 160
        bgeu    t0, t1, 7f
        la      sp, emerg_stack_top
.if {smp}
        csrr    t1, mhartid
        slli    t1, t1, 9               # 512 bytes of emergency stack per hart
        sub     sp, sp, t1
.endif
7:
.if {smp}
        csrr    t1, mhartid
        bnez    t1, 8f
        la      t0, trap_spill0
        j       9f
8:      la      t0, trap_spill1
9:
.else
        la      t0, trap_spill0
.endif
        lw      t1, 4(t0)               # the interrupted code's t0/t1 back
        lw      t0, 0(t0)
1:      addi    sp, sp, -144
        sw      x1, 4(sp)
        sw      x3, 12(sp)
        sw      x4, 16(sp)
        sw      x5, 20(sp)
        sw      x6, 24(sp)
        sw      x7, 28(sp)
        sw      x8, 32(sp)
        sw      x9, 36(sp)
        sw      x10, 40(sp)
        sw      x11, 44(sp)
        sw      x12, 48(sp)
        sw      x13, 52(sp)
        sw      x14, 56(sp)
        sw      x15, 60(sp)
        sw      x16, 64(sp)
        sw      x17, 68(sp)
        sw      x18, 72(sp)
        sw      x19, 76(sp)
        sw      x20, 80(sp)
        sw      x21, 84(sp)
        sw      x22, 88(sp)
        sw      x23, 92(sp)
        sw      x24, 96(sp)
        sw      x25, 100(sp)
        sw      x26, 104(sp)
        sw      x27, 108(sp)
        sw      x28, 112(sp)
        sw      x29, 116(sp)
        sw      x30, 120(sp)
        sw      x31, 124(sp)
        csrrw   t0, mscratch, zero      # t0 = interrupted sp; mscratch = 0 (= "in kernel")
        sw      t0, 8(sp)
        csrr    t0, mepc
        sw      t0, 0(sp)
        csrr    t0, mstatus
        sw      t0, 128(sp)
        csrr    t0, mcause
        sw      t0, 132(sp)
        csrr    t0, mtval
        sw      t0, 136(sp)
        mv      a0, sp
        call    trap_handler
        .globl  trap_exit
trap_exit:                               # sp = frame
.if {fp}
        mv      a0, sp
        call    fp_before_return         # FS in the frame is kept only for the task whose registers are in the FPU (fpu.rs)
.endif
        lw      t0, 128(sp)
        csrw    mstatus, t0
        lw      t1, 0(sp)
        csrw    mepc, t1
        srli    t0, t0, 11
        andi    t0, t0, 3
        bnez    t0, 3f                   # returning to M: mscratch stays 0
        addi    t1, sp, 144              # returning to U: mscratch = kernel stack top for the next trap
        csrw    mscratch, t1
3:      lw      x1, 4(sp)
        lw      x3, 12(sp)
        lw      x4, 16(sp)
        lw      x5, 20(sp)
        lw      x6, 24(sp)
        lw      x7, 28(sp)
        lw      x8, 32(sp)
        lw      x9, 36(sp)
        lw      x10, 40(sp)
        lw      x11, 44(sp)
        lw      x12, 48(sp)
        lw      x13, 52(sp)
        lw      x14, 56(sp)
        lw      x15, 60(sp)
        lw      x16, 64(sp)
        lw      x17, 68(sp)
        lw      x18, 72(sp)
        lw      x19, 76(sp)
        lw      x20, 80(sp)
        lw      x21, 84(sp)
        lw      x22, 88(sp)
        lw      x23, 92(sp)
        lw      x24, 96(sp)
        lw      x25, 100(sp)
        lw      x26, 104(sp)
        lw      x27, 108(sp)
        lw      x28, 112(sp)
        lw      x29, 116(sp)
        lw      x30, 120(sp)
        lw      x31, 124(sp)
        lw      sp, 8(sp)
        mret

        .globl  ret_from_fork
ret_from_fork:                           # first "return" of a new task: sp -> its initial trap frame
        call    finish_switch_first
        j       trap_exit

# void cpu_switch(usize *save_sp, usize next_sp): callee-saved registers on the old stack, sp swap.
        .globl  cpu_switch
cpu_switch:
        addi    sp, sp, -52
        sw      ra, 0(sp)
        sw      s0, 4(sp)
        sw      s1, 8(sp)
        sw      s2, 12(sp)
        sw      s3, 16(sp)
        sw      s4, 20(sp)
        sw      s5, 24(sp)
        sw      s6, 28(sp)
        sw      s7, 32(sp)
        sw      s8, 36(sp)
        sw      s9, 40(sp)
        sw      s10, 44(sp)
        sw      s11, 48(sp)
        sw      sp, 0(a0)
        mv      sp, a1
        lw      ra, 0(sp)
        lw      s0, 4(sp)
        lw      s1, 8(sp)
        lw      s2, 12(sp)
        lw      s3, 16(sp)
        lw      s4, 20(sp)
        lw      s5, 24(sp)
        lw      s6, 28(sp)
        lw      s7, 32(sp)
        lw      s8, 36(sp)
        lw      s9, 40(sp)
        lw      s10, 44(sp)
        lw      s11, 48(sp)
        addi    sp, sp, 52
        ret

        .section .bss.emerg, "aw", @nobits
        .balign 16
trap_spill0:
        .space 8
trap_spill1:
        .space 8
emerg_stack:
        .space 512 * {nharts}
        .globl emerg_stack_top
emerg_stack_top:
