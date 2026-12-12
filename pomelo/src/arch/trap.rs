// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! IDT, exception/interrupt/syscall entry stubs and the trap dispatcher.
//!
//! Design notes
//! * The kernel currently runs with interrupts disabled (non-preemptible);
//!   interrupts are only taken from user mode.
//! * Every return to user mode goes through `iretq`.  SYSRET is deliberately
//!   not used yet: its non-canonical-RIP behaviour has been a recurring source
//!   of privilege-escalation bugs, and a checked fast path can be added later.
//! * 32-bit compatibility mode (docs/WOW64.md): `int 0x80` is a DPL-3 gate that is only a system call
//!   when it comes from the 32-bit code segment; `syscall` in compat mode (AMD) is caught by `syscall32_entry`.

use super::cpu::{self, MSR_CSTAR, MSR_EFER, MSR_LSTAR, MSR_SFMASK, MSR_STAR, rdmsr, wrmsr};
use super::gdt::{self, KERNEL_CS, USER_CS, USER_CS32};
use super::apic;
use super::pic;
use crate::mm::vm::Fault;
use crate::sync::RacyCell;
use crate::task::{self, signal};

/// Register snapshot pushed by the entry stubs.  Layout is shared with the
/// assembly below – do not reorder.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl TrapFrame {
    pub fn from_user(&self) -> bool {
        self.cs & 3 == 3
    }
}

core::arch::global_asm!(
    r#"
    .macro PUSH_REGS
    push %rax
    push %rbx
    push %rcx
    push %rdx
    push %rsi
    push %rdi
    push %rbp
    push %r8
    push %r9
    push %r10
    push %r11
    push %r12
    push %r13
    push %r14
    push %r15
    .endm

    .macro POP_REGS
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rbp
    pop %rdi
    pop %rsi
    pop %rdx
    pop %rcx
    pop %rbx
    pop %rax
    .endm

    .macro ISR_NOERR n
    .global isr_\n
isr_\n:
    push $0
    push $\n
    jmp isr_common
    .pushsection .rodata.isr_table, "a"
    .quad isr_\n
    .popsection
    .endm

    .macro ISR_ERR n
    .global isr_\n
isr_\n:
    push $\n
    jmp isr_common
    .pushsection .rodata.isr_table, "a"
    .quad isr_\n
    .popsection
    .endm

    .section .rodata.isr_table, "a"
    .balign 8
    .global isr_table
isr_table:

    .text
    ISR_NOERR 0
    ISR_NOERR 1
    ISR_NOERR 2
    ISR_NOERR 3
    ISR_NOERR 4
    ISR_NOERR 5
    ISR_NOERR 6
    ISR_NOERR 7
    ISR_ERR   8
    ISR_NOERR 9
    ISR_ERR   10
    ISR_ERR   11
    ISR_ERR   12
    ISR_ERR   13
    ISR_ERR   14
    ISR_NOERR 15
    ISR_NOERR 16
    ISR_ERR   17
    ISR_NOERR 18
    ISR_NOERR 19
    ISR_NOERR 20
    ISR_ERR   21
    ISR_NOERR 22
    ISR_NOERR 23
    ISR_NOERR 24
    ISR_NOERR 25
    ISR_NOERR 26
    ISR_NOERR 27
    ISR_NOERR 28
    ISR_ERR   29
    ISR_ERR   30
    ISR_NOERR 31
    ISR_NOERR 32
    ISR_NOERR 33
    ISR_NOERR 34
    ISR_NOERR 35
    ISR_NOERR 36
    ISR_NOERR 37
    ISR_NOERR 38
    ISR_NOERR 39
    ISR_NOERR 40
    ISR_NOERR 41
    ISR_NOERR 42
    ISR_NOERR 43
    ISR_NOERR 44
    ISR_NOERR 45
    ISR_NOERR 46
    ISR_NOERR 47
    ISR_NOERR 48
    ISR_NOERR 49
    ISR_NOERR 50
    ISR_NOERR 51
    ISR_NOERR 52
    ISR_NOERR 53
    ISR_NOERR 54
    ISR_NOERR 55
    ISR_NOERR 56
    ISR_NOERR 57
    ISR_NOERR 58
    ISR_NOERR 59
    ISR_NOERR 60
    ISR_NOERR 61
    ISR_NOERR 62
    ISR_NOERR 63
    ISR_NOERR 64
    ISR_NOERR 65
    ISR_NOERR 66
    ISR_NOERR 67
    ISR_NOERR 68
    ISR_NOERR 69
    ISR_NOERR 70
    ISR_NOERR 71
    ISR_NOERR 72
    ISR_NOERR 73
    ISR_NOERR 74
    ISR_NOERR 75
    ISR_NOERR 76
    ISR_NOERR 77
    ISR_NOERR 78
    ISR_NOERR 79
    ISR_NOERR 80
    ISR_NOERR 81
    ISR_NOERR 82
    ISR_NOERR 83
    ISR_NOERR 84
    ISR_NOERR 85
    ISR_NOERR 86
    ISR_NOERR 87
    ISR_NOERR 88
    ISR_NOERR 89
    ISR_NOERR 90
    ISR_NOERR 91
    ISR_NOERR 92
    ISR_NOERR 93
    ISR_NOERR 94
    ISR_NOERR 95
    ISR_NOERR 96
    ISR_NOERR 97
    ISR_NOERR 98
    ISR_NOERR 99
    ISR_NOERR 100
    ISR_NOERR 101
    ISR_NOERR 102
    ISR_NOERR 103
    ISR_NOERR 104
    ISR_NOERR 105
    ISR_NOERR 106
    ISR_NOERR 107
    ISR_NOERR 108
    ISR_NOERR 109
    ISR_NOERR 110
    ISR_NOERR 111
    ISR_NOERR 112
    ISR_NOERR 113
    ISR_NOERR 114
    ISR_NOERR 115
    ISR_NOERR 116
    ISR_NOERR 117
    ISR_NOERR 118
    ISR_NOERR 119
    ISR_NOERR 120
    ISR_NOERR 121
    ISR_NOERR 122
    ISR_NOERR 123
    ISR_NOERR 124
    ISR_NOERR 125
    ISR_NOERR 126
    ISR_NOERR 127
    ISR_NOERR 128
    ISR_NOERR 129
    ISR_NOERR 130
    ISR_NOERR 131
    ISR_NOERR 132
    ISR_NOERR 133
    ISR_NOERR 134
    ISR_NOERR 135
    ISR_NOERR 136
    ISR_NOERR 137
    ISR_NOERR 138
    ISR_NOERR 139
    ISR_NOERR 140
    ISR_NOERR 141
    ISR_NOERR 142
    ISR_NOERR 143
    ISR_NOERR 144
    ISR_NOERR 145
    ISR_NOERR 146
    ISR_NOERR 147
    ISR_NOERR 148
    ISR_NOERR 149
    ISR_NOERR 150
    ISR_NOERR 151
    ISR_NOERR 152
    ISR_NOERR 153
    ISR_NOERR 154
    ISR_NOERR 155
    ISR_NOERR 156
    ISR_NOERR 157
    ISR_NOERR 158
    ISR_NOERR 159
    ISR_NOERR 160
    ISR_NOERR 161
    ISR_NOERR 162
    ISR_NOERR 163
    ISR_NOERR 164
    ISR_NOERR 165
    ISR_NOERR 166
    ISR_NOERR 167
    ISR_NOERR 168
    ISR_NOERR 169
    ISR_NOERR 170
    ISR_NOERR 171
    ISR_NOERR 172
    ISR_NOERR 173
    ISR_NOERR 174
    ISR_NOERR 175
    ISR_NOERR 176
    ISR_NOERR 177
    ISR_NOERR 178
    ISR_NOERR 179
    ISR_NOERR 180
    ISR_NOERR 181
    ISR_NOERR 182
    ISR_NOERR 183
    ISR_NOERR 184
    ISR_NOERR 185
    ISR_NOERR 186
    ISR_NOERR 187
    ISR_NOERR 188
    ISR_NOERR 189
    ISR_NOERR 190
    ISR_NOERR 191
    ISR_NOERR 192
    ISR_NOERR 193
    ISR_NOERR 194
    ISR_NOERR 195
    ISR_NOERR 196
    ISR_NOERR 197
    ISR_NOERR 198
    ISR_NOERR 199
    ISR_NOERR 200
    ISR_NOERR 201
    ISR_NOERR 202
    ISR_NOERR 203
    ISR_NOERR 204
    ISR_NOERR 205
    ISR_NOERR 206
    ISR_NOERR 207
    ISR_NOERR 208
    ISR_NOERR 209
    ISR_NOERR 210
    ISR_NOERR 211
    ISR_NOERR 212
    ISR_NOERR 213
    ISR_NOERR 214
    ISR_NOERR 215
    ISR_NOERR 216
    ISR_NOERR 217
    ISR_NOERR 218
    ISR_NOERR 219
    ISR_NOERR 220
    ISR_NOERR 221
    ISR_NOERR 222
    ISR_NOERR 223
    ISR_NOERR 224
    ISR_NOERR 225
    ISR_NOERR 226
    ISR_NOERR 227
    ISR_NOERR 228
    ISR_NOERR 229
    ISR_NOERR 230
    ISR_NOERR 231
    ISR_NOERR 232
    ISR_NOERR 233
    ISR_NOERR 234
    ISR_NOERR 235
    ISR_NOERR 236
    ISR_NOERR 237
    ISR_NOERR 238
    ISR_NOERR 239
    ISR_NOERR 240
    ISR_NOERR 241
    ISR_NOERR 242
    ISR_NOERR 243
    ISR_NOERR 244
    ISR_NOERR 245
    ISR_NOERR 246
    ISR_NOERR 247
    ISR_NOERR 248
    ISR_NOERR 249
    ISR_NOERR 250
    ISR_NOERR 251
    ISR_NOERR 252
    ISR_NOERR 253
    ISR_NOERR 254
    ISR_NOERR 255

/* Stack on entry: vector, error, rip, cs, rflags, rsp, ss */
isr_common:
    testb $3, 24(%rsp)          /* came from user mode? */
    jz 1f
    swapgs
1:  PUSH_REGS
    mov %rsp, %rdi
    cld
    call trap_handler
    /* fallthrough */

    .global trap_return
trap_return:
    /* Returning to user mode: release the big kernel lock (a no-op if this CPU does not hold it, as after an
     * IPI that was answered without it).  Kernel-mode interrupts released it in trap_handler. */
    testb $3, 144(%rsp)
    jz 5f
    call bkl_leave_user
5:
    /* Frame: 15 saved registers (120 bytes), vector, error, rip, cs at 144(%rsp).  Returning to the 32-bit code
     * segment: a 64-bit kernel leaves ds/es as the kernel's (the CPU would null them for ring 3), and %fs has to be
     * reloaded so that its base comes from this thread's TLS descriptor.  rax is restored right after. */
    cmpq $0x1b, 144(%rsp)
    jne 4f
    mov $0x23, %eax
    mov %eax, %ds
    mov %eax, %es
    mov $0x43, %eax
    mov %eax, %fs
4:  POP_REGS
    testb $3, 24(%rsp)          /* returning to user mode? */
    jz 2f
    swapgs
2:  add $16, %rsp               /* drop vector + error */
    iretq

/* SYSCALL entry: rcx = user rip, r11 = user rflags, IF/DF/TF/AC masked. */
    .global syscall_entry
syscall_entry:
    swapgs
    mov %rsp, %gs:8             /* stash user rsp      */
    mov %gs:0, %rsp             /* switch to kernel stack */
    push $0x23                  /* ss   */
    push %gs:8                  /* rsp  */
    push %r11                   /* rflags */
    push $0x2b                  /* cs   */
    push %rcx                   /* rip  */
    push $0                     /* error */
    push $256                   /* vector: marks a syscall frame */
    PUSH_REGS
    mov %rsp, %rdi
    cld
    call syscall_handler
    jmp trap_return

/* SYSCALL executed in 32-bit compatibility mode (AMD CPUs enter here through the CSTAR MSR; Intel raises #UD).
 * No system call exists on this path: build a frame and kill the process with SIGILL through the common code. */
    .global syscall32_entry
syscall32_entry:
    swapgs
    mov %rsp, %gs:8
    mov %gs:0, %rsp
    push $0x23
    push %gs:8
    push %r11
    push $0x1b
    push %rcx
    push $0
    push $257                   /* vector: SYSCALL from compat mode */
    PUSH_REGS
    mov %rsp, %rdi
    cld
    call syscall32_handler
    jmp trap_return

/* void context_switch(u64 *save_rsp, u64 next_rsp)
 * Save the callee-saved registers on the current stack, store the stack
 * pointer through save_rsp, and resume whatever was saved at next_rsp. */
    .global context_switch
context_switch:
    push %rbp
    push %rbx
    push %r12
    push %r13
    push %r14
    push %r15
    mov %rsp, (%rdi)
    mov %rsi, %rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbx
    pop %rbp
    ret
"#,
    options(att_syntax)
);

unsafe extern "C" {
    static isr_table: [u64; 256];
    fn syscall_entry();
    fn syscall32_entry();
    fn trap_return();
    /// Switch kernel stacks; see the assembly above.
    pub fn context_switch(save_rsp: *mut u64, next_rsp: u64);
}

/// Address a new process's kernel stack "returns" to on its first run.
pub fn trap_return_addr() -> u64 {
    trap_return as *const () as u64
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    off_lo: u16,
    sel: u16,
    ist: u8,
    attr: u8,
    off_mid: u16,
    off_hi: u32,
    zero: u32,
}

static IDT: RacyCell<[IdtEntry; 256]> =
    RacyCell::new([IdtEntry { off_lo: 0, sel: 0, ist: 0, attr: 0, off_mid: 0, off_hi: 0, zero: 0 }; 256]);

#[repr(C, packed)]
struct DescPtr {
    limit: u16,
    base: u64,
}

/// # Safety
/// Call once on the boot CPU after `gdt::init`.
pub unsafe fn init() {
    unsafe {
        let idt = &mut *IDT.get();
        let table = &*(&raw const isr_table);
        for (v, &handler) in table.iter().enumerate() {
            let ist = match v {
                8 => gdt::IST_DOUBLE_FAULT,
                2 => gdt::IST_NMI,
                18 => gdt::IST_MACHINE_CHECK,
                _ => 0,
            };
            idt[v] = IdtEntry {
                off_lo: handler as u16,
                sel: KERNEL_CS as u16,
                ist,
                // present, interrupt gate (IF cleared on entry); int3 (3) may be raised from user mode (DPL3)
                // int 0x80 (DPL3) is the system call gate of 32-bit processes
                attr: if v == 3 || v == 0x80 { 0xee } else { 0x8e },
                off_mid: (handler >> 16) as u16,
                off_hi: (handler >> 32) as u32,
                zero: 0,
            };
        }
        let ptr = DescPtr { limit: (256 * 16 - 1) as u16, base: IDT.get() as u64 };
        core::arch::asm!("lidt [{}]", in(reg) &raw const ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Load the (shared) IDT on an application processor.
pub fn load_idt() {
    unsafe {
        let ptr = DescPtr { limit: (256 * 16 - 1) as u16, base: IDT.get() as u64 };
        core::arch::asm!("lidt [{}]", in(reg) &raw const ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Program the SYSCALL MSRs (on every CPU).
pub fn init_syscall() {
    const EFER_SCE: u64 = 1;
    // IF | TF | DF | NT | AC are cleared on entry.
    const SFMASK: u64 = 0x200 | 0x100 | 0x400 | 0x4000 | 0x40000;
    unsafe {
        wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_SCE);
        wrmsr(MSR_STAR, (0x18u64 << 48) | (KERNEL_CS << 32));
        wrmsr(MSR_LSTAR, syscall_entry as *const () as u64);
        wrmsr(MSR_SFMASK, SFMASK);
        wrmsr(MSR_CSTAR, syscall32_entry as *const () as u64);
    }
}

/// Build the initial register state for a fresh user process.
pub fn user_frame(entry: u64, stack: u64) -> TrapFrame {
    TrapFrame {
        rip: entry,
        cs: USER_CS,
        rflags: 0x202, // IF set, IOPL 0
        rsp: stack,
        ss: gdt::USER_DS,
        ..Default::default()
    }
}

fn exception_name(v: u64) -> &'static str {
    match v {
        0 => "divide error",
        1 => "debug",
        2 => "NMI",
        3 => "breakpoint",
        4 => "overflow",
        5 => "bound range",
        6 => "invalid opcode",
        7 => "device not available",
        8 => "double fault",
        10 => "invalid TSS",
        11 => "segment not present",
        12 => "stack fault",
        13 => "general protection",
        14 => "page fault",
        16 => "x87 FP",
        17 => "alignment check",
        18 => "machine check",
        19 => "SIMD FP",
        21 => "control protection",
        _ => "unknown exception",
    }
}

/// The current process did something fatal in user mode.
fn user_fault(tf: &mut TrapFrame, sig: i32, why: &str) {
    if LOG_USER_FAULTS {
        println!(
            "pomelo: tid {}: {} (vector {} err {:#x}) rip={:#018x} rsp={:#018x} cr2={:#018x}",
            task::current_thread().tid,
            why,
            tf.vector,
            tf.error,
            tf.rip,
            tf.rsp,
            cpu::read_cr2()
        );
    }
    // Remember what happened for the handler's siginfo / ucontext (see signal::push_frame).
    let cr2 = if tf.vector == 14 { cpu::read_cr2() } else { 0 };
    let (code, addr) = match sig {
        // SEGV_MAPERR = 1 (page not present), SEGV_ACCERR = 2 (protection); a general protection fault has no address.
        signal::SIGSEGV => {
            let code = if tf.vector == 14 {
                // As Linux: a mapping exists at the address but forbids the access (ACCERR), or nothing is mapped there (MAPERR).
                let mapped = {
                    let me = task::current();
                    let mut mm = me.mm.lock();
                    mm.as_mut().is_some_and(|mm| !mm.range_is_free(cr2 & !0xfff, (cr2 & !0xfff).saturating_add(0x1000)))
                };
                if mapped { 2 } else { 1 }
            } else {
                0x80 // SI_KERNEL: a general protection fault has no address
            };
            (code, cr2)
        }
        signal::SIGBUS => (2, cr2), // BUS_ADRERR
        signal::SIGFPE => (if tf.vector == 0 { 1 } else { 7 }, tf.rip), // FPE_INTDIV, FPE_FLTINV
        signal::SIGILL => (1, tf.rip), // ILL_ILLOPC
        signal::SIGTRAP => (if tf.vector == 1 { 2 } else { 1 }, tf.rip), // TRAP_TRACE, TRAP_BRKPT
        _ => (0, 0),
    };
    *task::current_thread().fault.lock() = task::FaultInfo { sig, vector: tf.vector, error: tf.error, cr2, code, addr };
    if tf.cs == USER_CS32 {
        // A 32-bit program that registered an exception dispatcher gets the fault as an EXCEPTION_RECORD + CONTEXT on its
        // own stack (syscall/wow_exc.rs); a 64-bit signal frame is meaningless for 32-bit code, so otherwise the process dies.
        if crate::syscall::wow_exc::deliver(tf, cr2) {
            return;
        }
        signal::kill_compat(sig);
    }
    signal::fault(sig);
}

/// `syscall` from compatibility mode (see `syscall32_entry`): never valid.
#[unsafe(no_mangle)]
extern "C" fn syscall32_handler(tf: &mut TrapFrame) {
    crate::sync::bkl::lock();
    user_fault(tf, signal::SIGILL, "syscall in compatibility mode");
    return_to_user(tf, None);
}

/// Log every fatal user-mode exception to the console.
const LOG_USER_FAULTS: bool = false;

#[unsafe(no_mangle)]
extern "C" fn trap_handler(tf: &mut TrapFrame) {
    // A #GP from `cpu::rdmsr_safe` / `wrmsr_safe` (an MSR this CPU or firmware does not give us): continue after it.
    if tf.vector == 13 && !tf.from_user() {
        let ip = cpu::MSR_FAULT_IP.load(core::sync::atomic::Ordering::Acquire);
        if ip != 0 && tf.rip == ip {
            tf.rip = cpu::MSR_FAULT_TO.load(core::sync::atomic::Ordering::Relaxed);
            return;
        }
    }
    // Inter-processor requests that must be answered without the kernel lock (the lock holder may be waiting
    // for the answer).
    if tf.vector == 2 {
        // NMI (the local APIC pins wired as NMI by the MADT, or a platform error): note it and carry on, like an
        // unknown NMI in other kernels.  Runs on its own IST stack without the big kernel lock.
        if crate::sync::debug::nmi_snapshot(tf.rip, tf.rsp, tf.cs) {
            return;
        }
        static NMIS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        if NMIS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 4 {
            crate::println!("pomelo: NMI on cpu {} (rip {:#x}); ignored", crate::arch::gdt::cpu_id(), tf.rip);
        }
        return;
    }
    if tf.vector == crate::mm::tlb::TLB_VECTOR as u64 {
        crate::mm::tlb::ipi();
        apic::eoi();
        return;
    }
    if tf.vector == crate::mm::tlb::HALT_VECTOR as u64 {
        crate::mm::tlb::halt_ipi();
    }
    // The local timer and the reschedule IPI taken in kernel mode can only hit the idle window (`sti; hlt`), where the
    // CPU holds no lock and has nothing to do but count and acknowledge: no reason to queue for the big kernel lock
    // (with many CPUs, or a host that preempts virtual CPUs, 100 idle ticks per CPU per second would convoy on it).
    if (tf.vector == 240 || tf.vector == 241) && !tf.from_user() && apic::active() {
        apic::dispatch(tf.vector as u8);
        return;
    }
    let user = tf.from_user();
    // Timer tick that hit user code: sampled user time of the process (/proc/PID/stat).
    if user && matches!(tf.vector, 32 | 240) {
        task::account_user_tick();
    }
    // The per-CPU timer tick that finds nothing to do (empty run queue, no signal, no deferred work) needs no big lock.
    if user && tf.vector == 240 && apic::active() && task::tick_quiet(tf) {
        return;
    }
    // A fault on a missing anonymous page is resolved under the shared side of the address-space lock alone.
    if tf.vector == 14 && user && crate::syscall::fast::page_fault(tf) {
        return;
    }
    #[cfg(feature = "bklprof")]
    crate::bklprof::pend(512 + tf.vector as usize);
    crate::sync::bkl::lock();
    crate::sync::bkl::note(0x1000 + tf.vector);
    crate::sync::debug::enter(0xffff, tf.vector, 0);
    if let Some(me) = task::try_current_thread() {
        me.note_wake_base();
    }
    match tf.vector {
        0x80 if user && tf.cs == USER_CS32 => crate::syscall::wow::handle(tf),
        0x80 if user => user_fault(tf, signal::SIGSEGV, "int 0x80 outside compatibility mode"),
        32 => {
            pic::tick();
            if apic::active() {
                apic::dispatch(32);
            } else {
                pic::eoi(0);
            }
            task::on_tick();
            if user {
                task::preempt();
            }
        }
        v @ 33..=255 if apic::active() => {
            apic::dispatch(v as u8);
            // The local timers of the other CPUs and the "look at the run queue" IPI preempt user code; so does the one-shot
            // timer (a sleeper that just woke up may now be the thread with the least virtual runtime).
            if user && (v == 240 || v == 241 || v == crate::task::hr::VECTOR as u64) {
                task::preempt();
            }
        }
        v @ 33..=47 => {
            let irq = (v - pic::IRQ_BASE) as u8;
            if pic::is_real_irq(irq) {
                pic::eoi(irq);
            }
        }
        14 if user && tf.error & 0x8 == 0 => {
            let addr = cpu::read_cr2();
            let write = tf.error & 0x2 != 0;
            let exec = tf.error & 0x10 != 0;
            let t0 = if crate::diag::on() { cpu::rdtsc() } else { 0 };
            let kt0 = if crate::diag::kt_on() { cpu::rdtsc() } else { 0 };
            let (res, spurious) = {
                let me = task::current();
                let mut mm = me.mm.lock();
                // Decided before the fault is handled: was there anything to repair at all?
                let spurious = mm.as_ref().is_some_and(|mm| mm.access_already_allowed(addr, write, exec));
                let r = match mm.as_mut() {
                    Some(mm) => mm.handle_fault(addr, write, exec),
                    None => Fault::Segv,
                };
                if matches!(r, Fault::Handled) {
                    me.minflt.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
                (r, spurious)
            };
            // A fault on a present page the table already permits is a stale TLB entry the first time (handled: `invlpg`).  If the
            // same instruction takes the same fault again and again, nothing will ever change: SIGSEGV instead of a silent loop.
            let res = if matches!(res, Fault::Handled) && pf_spurious_repeat(&task::current_thread().pf_spurious, spurious, tf.rip, addr, tf.error, cpu::rdtsc()) {
                Fault::Segv
            } else {
                res
            };
            if kt0 != 0 {
                crate::diag::kt(crate::diag::KT_PF, if write { 1 } else { 0 }, task::current_thread().tid as u32, kt0, addr, tf.rip);
            }
            if t0 != 0 {
                crate::diag::PF_SLOW.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                crate::diag::PF_SLOW_CYC.fetch_add(cpu::rdtsc().wrapping_sub(t0), core::sync::atomic::Ordering::Relaxed);
            }
            match res {
                Fault::Handled => {}
                Fault::Segv => user_fault(tf, signal::SIGSEGV, "segmentation fault"),
                Fault::Bus => user_fault(tf, signal::SIGBUS, "bus error (beyond end of mapped file)"),
                Fault::OutOfMemory => {
                    // Kill the biggest eligible process (not necessarily this one) and retry; see task/oom.rs.
                    if !task::oom::handle(&task::current()) {
                        user_fault(tf, signal::SIGKILL, "out of memory")
                    }
                }
            }
        }
        v if user && v < 32 && v != 2 && v != 8 && v != 18 => {
            let sig = match v {
                0 | 16 | 19 => signal::SIGFPE,
                1 | 3 => signal::SIGTRAP,
                6 => signal::SIGILL,
                17 => signal::SIGBUS,
                _ => signal::SIGSEGV,
            };
            user_fault(tf, sig, exception_name(v));
        }
        v => {
            // An exception in kernel mode is always a kernel bug: stop immediately.
            panic!(
                "kernel trap: {} (vector {}, error {:#x}) cr2={:#x}\n{:#x?}",
                exception_name(v),
                v,
                tf.error,
                cpu::read_cr2(),
                tf
            );
        }
    }
    if user {
        return_to_user(tf, None);
    } else {
        crate::sync::bkl::unlock();
    }
}

/// Consecutive identical faults on an already-permitted page that are still taken as "stale TLB entry" before the access is
/// declared unrecoverable (the local entry is flushed by the first one, so even a second is already suspicious).
const PF_SPURIOUS_LIMIT: u64 = 3;
/// Cycles (about 20 microseconds): repeats further apart than this do not count as a loop.
const PF_SPURIOUS_WINDOW: u64 = 50_000;

/// The page-fault loop guard.  `state` is [rip, address, error, count]; `spurious` says the page table needed no repair for this
/// fault.  Returns true when the same fault came back `PF_SPURIOUS_LIMIT` times in a row (the fault must then be fatal).  Any
/// fault that did need repair (lazy page, copy on write, ...) or a different fault resets the count, so COW and demand paging
/// can never trip it.
pub fn pf_spurious_repeat(state: &[core::sync::atomic::AtomicU64; 5], spurious: bool, rip: u64, addr: u64, error: u64, now: u64) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    if !spurious {
        state[3].store(0, Relaxed);
        return false;
    }
    // A real loop faults again within a microsecond or two; the same fault long after the previous one is new progress (a page that
    // another CPU mapped just before this CPU looked, in a program that maps and unmaps the same address over and over).
    let same = state[3].load(Relaxed) != 0
        && state[0].load(Relaxed) == rip
        && state[1].load(Relaxed) == addr
        && state[2].load(Relaxed) == error
        && now.wrapping_sub(state[4].load(Relaxed)) <= PF_SPURIOUS_WINDOW;
    state[4].store(now, Relaxed);
    let n = if same { state[3].load(Relaxed) + 1 } else { 1 };
    state[0].store(rip, Relaxed);
    state[1].store(addr, Relaxed);
    state[2].store(error, Relaxed);
    state[3].store(n, Relaxed);
    n >= PF_SPURIOUS_LIMIT
}

/// `pf.selftest=1` on the kernel command line: the loop guard's decisions (no hardware needed).
pub fn pf_selftest() {
    use core::sync::atomic::AtomicU64;
    let st: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
    let mut fail = 0;
    let mut check = |ok: bool, what: &str| {
        crate::println!("pf-selftest: {} {}", if ok { "ok  " } else { "FAIL" }, what);
        if !ok {
            fail += 1;
        }
    };
    check(!pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 100), "first stale-TLB fault is tolerated");
    check(!pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 200), "second identical one is tolerated");
    check(pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 300), "third identical one is fatal (SIGSEGV instead of a loop)");
    check(!pf_spurious_repeat(&st, false, 0x1000, 0x2000, 7, 400), "a fault that needed repair (COW / lazy page) is never fatal");
    check(!pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 500), "and resets the count");
    check(!pf_spurious_repeat(&st, true, 0x1000, 0x3000, 7, 600) && !pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 700), "different faults in between reset the count");
    check(!pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 800) && !pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 10_000_000) && !pf_spurious_repeat(&st, true, 0x1000, 0x2000, 7, 20_000_000), "the same fault far apart in time is progress, not a loop");
    crate::println!("pf-selftest: {}", if fail == 0 { "PASSED" } else { "FAILED" });
}

/// Everything that must happen right before going back to user mode.
pub fn return_to_user(tf: &mut TrapFrame, restart: Option<signal::Restart>) {
    signal::deliver(tf, restart);
    signal::check_user_frame(tf);
}
