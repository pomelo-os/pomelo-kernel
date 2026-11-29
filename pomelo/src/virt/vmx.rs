// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel VMX backend: VMXON, VMCS, VMLAUNCH/VMRESUME with EPT (Intel SDM volume 3, chapters 24-29).
//!
//! **STATUS: written against the SDM, NEVER EXECUTED.**  The machine this was developed on has an AMD CPU and
//! QEMU's emulator has no VMX, so not a single instruction of this file has run.  Only the plain-data parts
//! (`vmx_defs.rs`, EPT entries in `mmu.rs`) are unit-tested.  Expect bugs on the first Intel boot; `kvm=off`
//! switches it off.
//!
//! Design (kept deliberately simple because it cannot be tested here):
//! * A VMCS is current on a CPU only between `load` and `put`: `put` (called before the thread can sleep or move,
//!   and at the end of every ioctl) executes VMCLEAR, so the next entry is a VMLAUNCH and no VMCS is ever current
//!   on two CPUs or left on a CPU the thread has left.
//! * EPT is required.  Real mode and unpaged protected mode need "unrestricted guest"; without it such state is
//!   refused by the CPU at entry and user space gets KVM_EXIT_FAIL_ENTRY.
//! * Every CR0 and CR4 write exits (masks cover all bits but CR0.TS) and is emulated here; CR3 is the guest's own.
//! * Host state: the VMCS host-state area restores CR0/CR3/CR4, the segment selectors and bases, GDTR/IDTR bases,
//!   SYSENTER MSRs, EFER, PAT, RSP and RIP.  `run` additionally restores the GDTR/IDTR limits, the DS/ES/FS/GS
//!   selectors, CR2, DR7, and swaps STAR/LSTAR/CSTAR/SFMASK/KERNEL_GS_BASE by hand (the guest's `syscall` and
//!   `swapgs` use the real MSRs).  The x87/SSE/AVX state is switched by the caller.

use super::abi::{self, Dtable, Regs, Seg, Sregs};
use super::vmx_defs::*;
use super::{Backend, CpuMode, Event, Exit, GP_VECTOR, PerCpuPages};
use crate::arch::cpu::{self, cpuid, rdmsr, wrmsr};
use crate::arch::gdt;
use crate::errno::{ENOMEM, Errno};
use crate::mm::paging::phys_to_virt;
use crate::mm::phys;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

static REVISION: AtomicU32 = AtomicU32::new(0);
static PIN: AtomicU32 = AtomicU32::new(0);
static PROC: AtomicU32 = AtomicU32::new(0);
static PROC2: AtomicU32 = AtomicU32::new(0);
static EXITC: AtomicU32 = AtomicU32::new(0);
static ENTRYC: AtomicU32 = AtomicU32::new(0);
static CR0_FIXED0: AtomicU64 = AtomicU64::new(0);
static CR0_FIXED1: AtomicU64 = AtomicU64::new(0);
static CR4_FIXED0: AtomicU64 = AtomicU64::new(0);
static CR4_FIXED1: AtomicU64 = AtomicU64::new(0);
static EPT_CAP: AtomicU64 = AtomicU64::new(0);
static UNRESTRICTED: AtomicBool = AtomicBool::new(false);
static MSR_BITMAP_PA: AtomicU64 = AtomicU64::new(0);
static VMXON: PerCpuPages = PerCpuPages::new();
/// VPIDs in use (bit n = VPID n; VPID 0 belongs to the host).
static VPIDS: Spinlock<[u64; 16]> = Spinlock::new([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

const CR0_PE: u64 = 1;
const CR0_TS: u64 = 1 << 3;
const CR0_NW: u64 = 1 << 29;
const CR0_CD: u64 = 1 << 30;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const CR4_VMXE: u64 = 1 << 13;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
const MSR_PAT: u32 = 0x277;
const MSR_SYSENTER_CS: u32 = 0x174;
const MSR_SYSENTER_ESP: u32 = 0x175;
const MSR_SYSENTER_EIP: u32 = 0x176;

core::arch::global_asm!(
    r#"
    .text
    .global vmx_enter
/* u64 vmx_enter(u64 *gprs, u64 launched)
 * gprs: the guest's general registers in hardware order (the rsp slot is unused: it lives in the VMCS).
 * Returns 0 after a VM exit, 1 if VMLAUNCH/VMRESUME itself failed.  Interrupts disabled. */
vmx_enter:
    push %rbp
    push %rbx
    push %r12
    push %r13
    push %r14
    push %r15
    push %rdi                       /* 0(%rsp): guest register array */
    mov $0x6c14, %eax               /* HOST_RSP */
    vmwrite %rsp, %rax
    lea 2f(%rip), %rdx
    mov $0x6c16, %eax               /* HOST_RIP */
    vmwrite %rdx, %rax
    cmp $0, %rsi                    /* MOV does not change the flags: the result is used after the loads */
    mov 0(%rdi), %rax
    mov 8(%rdi), %rcx
    mov 16(%rdi), %rdx
    mov 24(%rdi), %rbx
    mov 40(%rdi), %rbp
    mov 48(%rdi), %rsi
    mov 64(%rdi), %r8
    mov 72(%rdi), %r9
    mov 80(%rdi), %r10
    mov 88(%rdi), %r11
    mov 96(%rdi), %r12
    mov 104(%rdi), %r13
    mov 112(%rdi), %r14
    mov 120(%rdi), %r15
    mov 56(%rdi), %rdi
    jne 1f
    vmlaunch
    jmp 3f
1:  vmresume
3:  /* VMfail: still on the host stack with the guest's values in the registers */
    add $8, %rsp
    mov $1, %eax
    jmp 4f
2:  /* VM exit: RSP = HOST_RSP, every general register is the guest's */
    xchg %rax, 0(%rsp)              /* rax = register array, 0(%rsp) = guest rax */
    mov %rcx, 8(%rax)
    mov %rdx, 16(%rax)
    mov %rbx, 24(%rax)
    mov %rbp, 40(%rax)
    mov %rsi, 48(%rax)
    mov %rdi, 56(%rax)
    mov %r8, 64(%rax)
    mov %r9, 72(%rax)
    mov %r10, 80(%rax)
    mov %r11, 88(%rax)
    mov %r12, 96(%rax)
    mov %r13, 104(%rax)
    mov %r14, 112(%rax)
    mov %r15, 120(%rax)
    pop %rcx
    mov %rcx, 0(%rax)
    xor %eax, %eax
4:  pop %r15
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
    fn vmx_enter(gprs: *mut u64, launched: u64) -> u64;
}

fn vmread(field: u32) -> u64 {
    let v: u64;
    // Safety: a VMCS is current (callers go through `load`); a failing VMREAD leaves the destination unchanged.
    unsafe { asm!("xor {v:e}, {v:e}", "vmread {v}, {f}", v = out(reg) v, f = in(reg) field as u64, options(nostack)) };
    v
}

fn vmwrite(field: u32, value: u64) {
    unsafe { asm!("vmwrite {f}, {v}", f = in(reg) field as u64, v = in(reg) value, options(nostack)) };
}

/// VMPTRLD / VMCLEAR / VMXON take the address of a 64-bit physical address.  Returns false on VMfail.
fn vmptrld(pa: u64) -> bool {
    let fail: u8;
    unsafe { asm!("vmptrld [{p}]", "setbe {f}", p = in(reg) &raw const pa, f = out(reg_byte) fail, options(nostack)) };
    fail == 0
}

fn vmclear(pa: u64) -> bool {
    let fail: u8;
    unsafe { asm!("vmclear [{p}]", "setbe {f}", p = in(reg) &raw const pa, f = out(reg_byte) fail, options(nostack)) };
    fail == 0
}

fn invept(single: bool, eptp: u64) {
    let desc: [u64; 2] = [eptp, 0];
    let typ: u64 = if single { 1 } else { 2 };
    unsafe { asm!("invept {t}, xmmword ptr [{d}]", t = in(reg) typ, d = in(reg) &raw const desc, options(nostack)) };
}

fn invvpid_single(vpid: u16) {
    let desc: [u64; 2] = [vpid as u64, 0];
    unsafe { asm!("invvpid {t}, xmmword ptr [{d}]", t = in(reg) 1u64, d = in(reg) &raw const desc, options(nostack)) };
}

pub fn unrestricted() -> bool {
    UNRESTRICTED.load(Ordering::Relaxed)
}

pub fn summary() -> alloc::string::String {
    let p2 = PROC2.load(Ordering::Relaxed);
    alloc::format!(
        "VMCS revision {:#x}, EPT{}{} (never executed: see docs/virtualization.md)",
        REVISION.load(Ordering::Relaxed),
        if p2 & PROC2_VPID != 0 { ", VPID" } else { "" },
        if p2 & PROC2_UNRESTRICTED != 0 { ", unrestricted guest" } else { ", no unrestricted guest (paged protected mode only)" },
    )
}

pub fn init_bsp() -> Result<(), &'static str> {
    let (_, _, ecx, _) = cpuid(1, 0);
    if ecx & (1 << 5) == 0 {
        return Err("CPU has no VMX");
    }
    // Safety: the VMX capability MSRs exist when CPUID reports VMX.
    let (basic, fc) = unsafe { (rdmsr(MSR_VMX_BASIC), rdmsr(MSR_FEATURE_CONTROL)) };
    if fc & FEATURE_CONTROL_LOCKED != 0 && fc & FEATURE_CONTROL_VMXON == 0 {
        return Err("VMX is disabled by the firmware (IA32_FEATURE_CONTROL)");
    }
    let tr = basic & BASIC_TRUE_CTLS != 0;
    let cap = |plain: u32, truec: u32| unsafe { rdmsr(if tr { truec } else { plain }) };
    let pin = adjust_controls(cap(MSR_VMX_PINBASED, MSR_VMX_TRUE_PINBASED), PIN_EXT_INTR_EXIT | PIN_NMI_EXIT, 0).map_err(|_| "VMX: required pin-based controls missing")?;
    let proc_required = PROC_HLT_EXIT | PROC_MWAIT_EXIT | PROC_RDPMC_EXIT | PROC_CR8_LOAD_EXIT | PROC_CR8_STORE_EXIT | PROC_MOV_DR_EXIT | PROC_UNCOND_IO_EXIT | PROC_USE_MSR_BITMAPS | PROC_MONITOR_EXIT | PROC_SECONDARY;
    let proc_cap = cap(MSR_VMX_PROCBASED, MSR_VMX_TRUE_PROCBASED);
    let proc = adjust_controls(proc_cap, proc_required, 0).map_err(|_| "VMX: required processor-based controls missing")?;
    if proc & (PROC_CR3_LOAD_EXIT | PROC_CR3_STORE_EXIT | PROC_INVLPG_EXIT | PROC_USE_IO_BITMAPS) != 0 || (proc_cap >> 32) as u32 & PROC_INTR_WINDOW == 0 {
        return Err("VMX: this CPU cannot leave CR3 to the guest (too old for EPT operation)");
    }
    let proc2 = adjust_controls(unsafe { rdmsr(MSR_VMX_PROCBASED2) }, PROC2_EPT, PROC2_VPID | PROC2_UNRESTRICTED | PROC2_WBINVD_EXIT).map_err(|_| "VMX without EPT is not supported")?;
    let exitc = adjust_controls(cap(MSR_VMX_EXIT, MSR_VMX_TRUE_EXIT), EXIT_HOST_64 | EXIT_SAVE_EFER | EXIT_LOAD_EFER | EXIT_SAVE_PAT | EXIT_LOAD_PAT, EXIT_SAVE_DEBUG)
        .map_err(|_| "VMX: required VM-exit controls missing")?;
    let entry_cap = cap(MSR_VMX_ENTRY, MSR_VMX_TRUE_ENTRY);
    let entryc = adjust_controls(entry_cap, ENTRY_LOAD_EFER | ENTRY_LOAD_PAT, ENTRY_LOAD_DEBUG).map_err(|_| "VMX: required VM-entry controls missing")?;
    if exitc & EXIT_ACK_INTR != 0 || (entry_cap >> 32) as u32 & ENTRY_IA32E == 0 || entryc & ENTRY_IA32E != 0 {
        return Err("VMX: unexpected fixed VM-entry/VM-exit controls");
    }
    let ept = unsafe { rdmsr(MSR_VMX_EPT_VPID_CAP) };
    if ept & (EPT_CAP_WALK4 | EPT_CAP_WB | EPT_CAP_INVEPT) != EPT_CAP_WALK4 | EPT_CAP_WB | EPT_CAP_INVEPT || ept & (EPT_CAP_INVEPT_SINGLE | EPT_CAP_INVEPT_ALL) == 0 {
        return Err("VMX: EPT lacks 4-level write-back tables or INVEPT");
    }
    let mut proc2 = proc2;
    if ept & VPID_CAP_INVVPID == 0 || ept & VPID_CAP_SINGLE == 0 {
        proc2 &= !PROC2_VPID;
    }
    let bitmap = phys::alloc_frame().ok_or("no memory for the MSR bitmap")?;
    // Safety: a freshly allocated frame in the direct map.
    fill_msr_bitmap(unsafe { core::slice::from_raw_parts_mut(phys_to_virt(bitmap) as *mut u8, 4096) });
    MSR_BITMAP_PA.store(bitmap, Ordering::Relaxed);
    REVISION.store(basic as u32 & 0x7fff_ffff, Ordering::Relaxed);
    PIN.store(pin, Ordering::Relaxed);
    PROC.store(proc, Ordering::Relaxed);
    PROC2.store(proc2, Ordering::Relaxed);
    EXITC.store(exitc, Ordering::Relaxed);
    ENTRYC.store(entryc, Ordering::Relaxed);
    EPT_CAP.store(ept, Ordering::Relaxed);
    UNRESTRICTED.store(proc2 & PROC2_UNRESTRICTED != 0, Ordering::Relaxed);
    unsafe {
        CR0_FIXED0.store(rdmsr(MSR_VMX_CR0_FIXED0), Ordering::Relaxed);
        CR0_FIXED1.store(rdmsr(MSR_VMX_CR0_FIXED1), Ordering::Relaxed);
        CR4_FIXED0.store(rdmsr(MSR_VMX_CR4_FIXED0), Ordering::Relaxed);
        CR4_FIXED1.store(rdmsr(MSR_VMX_CR4_FIXED1), Ordering::Relaxed);
    }
    init_cpu()
}

/// Every CPU: IA32_FEATURE_CONTROL, CR4.VMXE, VMXON.
pub fn init_cpu() -> Result<(), &'static str> {
    let (_, _, ecx, _) = cpuid(1, 0);
    if ecx & (1 << 5) == 0 {
        return Err("a CPU has no VMX");
    }
    unsafe {
        let fc = rdmsr(MSR_FEATURE_CONTROL);
        if fc & FEATURE_CONTROL_LOCKED == 0 {
            wrmsr(MSR_FEATURE_CONTROL, fc | FEATURE_CONTROL_LOCKED | FEATURE_CONTROL_VMXON);
        } else if fc & FEATURE_CONTROL_VMXON == 0 {
            return Err("VMX is disabled by the firmware on a CPU");
        }
        if !cr_valid(cpu::read_cr0(), rdmsr(MSR_VMX_CR0_FIXED0), rdmsr(MSR_VMX_CR0_FIXED1)) {
            return Err("host CR0 is not valid for VMX operation");
        }
        let cr4 = cpu::read_cr4() | CR4_VMXE;
        if !cr_valid(cr4, rdmsr(MSR_VMX_CR4_FIXED0), rdmsr(MSR_VMX_CR4_FIXED1)) {
            return Err("host CR4 is not valid for VMX operation");
        }
        let region = phys::alloc_frame().ok_or("no memory")?;
        (phys_to_virt(region) as *mut u32).write_volatile(REVISION.load(Ordering::Relaxed));
        cpu::write_cr4(cr4);
        let fail: u8;
        asm!("vmxon [{p}]", "setbe {f}", p = in(reg) &raw const region, f = out(reg_byte) fail, options(nostack));
        if fail != 0 {
            cpu::write_cr4(cr4 & !CR4_VMXE);
            phys::free_frame(region);
            return Err("VMXON failed");
        }
        VMXON.set(gdt::cpu_id(), region);
    }
    Ok(())
}

fn alloc_vpid() -> u16 {
    if PROC2.load(Ordering::Relaxed) & PROC2_VPID == 0 {
        return 0;
    }
    let mut map = VPIDS.lock();
    for (w, word) in map.iter_mut().enumerate() {
        if *word != u64::MAX {
            let bit = (!*word).trailing_zeros();
            *word |= 1 << bit;
            return (w as u32 * 64 + bit) as u16;
        }
    }
    0 // none free: this vCPU runs without a VPID (every entry and exit flushes)
}

pub struct VmxVcpu {
    vmcs: u64,
    eptp: u64,
    vpid: u16,
    /// The VMCS is current on this CPU (between `load` and `put`).
    loaded: bool,
    launched: bool,
    last_cpu: usize,
    /// CR0 and CR4 as the guest sees them (the read shadows).
    cr0: u64,
    cr4: u64,
    cr2: u64,
    cr8: u64,
    /// MSRs that are not in the VMCS: loaded into the real registers around every entry.
    star: u64,
    lstar: u64,
    cstar: u64,
    sfmask: u64,
    kernel_gs_base: u64,
    /// Event for the next entry / event whose delivery the last exit interrupted: (interruption info, error code).
    inject: Option<(u32, u32)>,
    reinject: Option<(u32, u32)>,
    irq_window: bool,
}

/// CR0 the CPU runs the guest with, for the guest-visible value `g`.
fn hw_cr0(g: u64) -> u64 {
    let mut fixed0 = CR0_FIXED0.load(Ordering::Relaxed);
    if unrestricted() {
        fixed0 &= !(CR0_PE | CR0_PG);
    }
    ((g & !(CR0_CD | CR0_NW)) | fixed0) & CR0_FIXED1.load(Ordering::Relaxed)
}

fn hw_cr4(g: u64) -> u64 {
    g | CR4_FIXED0.load(Ordering::Relaxed) | CR4_VMXE
}

pub fn new_vcpu(slat_root: u64) -> Result<Box<dyn Backend>, Errno> {
    let vmcs = phys::alloc_frame().ok_or(ENOMEM)?;
    // Safety: a fresh frame in the direct map.
    unsafe { (phys_to_virt(vmcs) as *mut u32).write_volatile(REVISION.load(Ordering::Relaxed)) };
    let mut v = VmxVcpu {
        vmcs,
        eptp: super::mmu::eptp(slat_root),
        vpid: alloc_vpid(),
        loaded: false,
        launched: false,
        last_cpu: usize::MAX,
        cr0: 0x10,
        cr4: 0,
        cr2: 0,
        cr8: 0,
        star: 0,
        lstar: 0,
        cstar: 0,
        sfmask: 0,
        kernel_gs_base: 0,
        inject: None,
        reinject: None,
        irq_window: false,
    };
    vmclear(vmcs);
    if !v.load() {
        return Err(crate::errno::EIO); // dropping `v` frees the frame and the VPID
    }
    // Controls.
    let mut proc2 = PROC2.load(Ordering::Relaxed);
    if v.vpid == 0 {
        proc2 &= !PROC2_VPID;
    }
    vmwrite(PIN_CONTROLS, PIN.load(Ordering::Relaxed) as u64);
    vmwrite(PROC_CONTROLS, PROC.load(Ordering::Relaxed) as u64);
    vmwrite(PROC_CONTROLS2, proc2 as u64);
    vmwrite(EXIT_CONTROLS, EXITC.load(Ordering::Relaxed) as u64);
    vmwrite(ENTRY_CONTROLS, ENTRYC.load(Ordering::Relaxed) as u64);
    vmwrite(EXCEPTION_BITMAP, (1 << 1 | 1 << 17 | 1 << 18) as u64); // #DB, #AC, #MC
    vmwrite(PF_ERROR_MASK, 0);
    vmwrite(PF_ERROR_MATCH, 0);
    vmwrite(CR3_TARGET_COUNT, 0);
    vmwrite(EXIT_MSR_STORE_COUNT, 0);
    vmwrite(EXIT_MSR_LOAD_COUNT, 0);
    vmwrite(ENTRY_MSR_LOAD_COUNT, 0);
    vmwrite(ENTRY_INTR_INFO, 0);
    vmwrite(TSC_OFFSET, 0);
    vmwrite(MSR_BITMAP, MSR_BITMAP_PA.load(Ordering::Relaxed));
    vmwrite(EPT_POINTER, v.eptp);
    if v.vpid != 0 {
        vmwrite(VPID, v.vpid as u64);
    }
    vmwrite(CR0_MASK, !CR0_TS);
    vmwrite(CR4_MASK, !0);
    vmwrite(VMCS_LINK_POINTER, !0);
    // Guest: architectural reset state.
    let data = Seg { limit: 0xffff, typ: 3, s: 1, present: 1, ..Seg::default() };
    for f in [SEG_ES, SEG_SS, SEG_DS, SEG_FS, SEG_GS] {
        v.write_seg(&f, &data);
    }
    v.write_seg(&SEG_CS, &Seg { selector: 0xf000, base: 0xffff_0000, limit: 0xffff, typ: 0xb, s: 1, present: 1, ..Seg::default() });
    v.write_seg(&SEG_TR, &Seg { limit: 0xffff, typ: 0xb, present: 1, ..Seg::default() });
    v.write_seg(&SEG_LDTR, &Seg { limit: 0xffff, typ: 2, present: 1, ..Seg::default() });
    vmwrite(GUEST_GDTR_BASE, 0);
    vmwrite(GUEST_GDTR_LIMIT, 0xffff);
    vmwrite(GUEST_IDTR_BASE, 0);
    vmwrite(GUEST_IDTR_LIMIT, 0xffff);
    v.write_cr0(0x10);
    v.write_cr4(0);
    vmwrite(GUEST_CR3, 0);
    vmwrite(GUEST_DR7, 0x400);
    vmwrite(GUEST_RSP, 0);
    vmwrite(GUEST_RIP, 0xfff0);
    vmwrite(GUEST_RFLAGS, 2);
    vmwrite(GUEST_DEBUGCTL, 0);
    vmwrite(GUEST_PENDING_DBG, 0);
    vmwrite(GUEST_INTERRUPTIBILITY, 0);
    vmwrite(GUEST_ACTIVITY, 0);
    vmwrite(GUEST_SYSENTER_CS, 0);
    vmwrite(GUEST_SYSENTER_ESP, 0);
    vmwrite(GUEST_SYSENTER_EIP, 0);
    vmwrite(GUEST_EFER, 0);
    vmwrite(GUEST_PAT, 0x0007_0406_0007_0406);
    v.put();
    Ok(Box::new(v))
}

impl Drop for VmxVcpu {
    fn drop(&mut self) {
        self.put();
        vmclear(self.vmcs);
        if self.vpid != 0 {
            VPIDS.lock()[(self.vpid / 64) as usize] &= !(1 << (self.vpid % 64));
        }
        phys::free_frame(self.vmcs);
    }
}

impl VmxVcpu {
    /// Make the VMCS current on this CPU.
    fn load(&mut self) -> bool {
        if !self.loaded {
            if !vmptrld(self.vmcs) {
                return false;
            }
            self.loaded = true;
        }
        true
    }

    fn write_seg(&self, f: &[u32; 4], s: &Seg) {
        vmwrite(f[0], s.selector as u64);
        vmwrite(f[1], s.limit as u64);
        vmwrite(f[2], s.vmx_ar() as u64);
        vmwrite(f[3], s.base);
    }

    fn read_seg(&self, f: &[u32; 4]) -> Seg {
        let mut s = Seg { selector: vmread(f[0]) as u16, limit: vmread(f[1]) as u32, base: vmread(f[3]), ..Seg::default() };
        s.set_vmx_ar(vmread(f[2]) as u32);
        s
    }

    fn write_cr0(&mut self, g: u64) {
        self.cr0 = g;
        vmwrite(GUEST_CR0, hw_cr0(g));
        vmwrite(CR0_SHADOW, g);
    }

    fn write_cr4(&mut self, g: u64) {
        self.cr4 = g;
        vmwrite(GUEST_CR4, hw_cr4(g));
        vmwrite(CR4_SHADOW, g);
    }

    /// Guest-visible CR0: the shadow, with TS (the only guest-owned bit) from the real register.
    fn guest_cr0(&self) -> u64 {
        (self.cr0 & !CR0_TS) | (vmread(GUEST_CR0) & CR0_TS)
    }

    /// Keep EFER.LMA and the "IA-32e mode guest" entry control consistent with EFER.LME and CR0.PG.
    fn write_efer(&mut self, efer: u64) {
        let lma = efer & EFER_LME != 0 && self.cr0 & CR0_PG != 0;
        let efer = if lma { efer | EFER_LMA } else { efer & !EFER_LMA };
        vmwrite(GUEST_EFER, efer);
        let c = ENTRYC.load(Ordering::Relaxed);
        vmwrite(ENTRY_CONTROLS, (if lma { c | ENTRY_IA32E } else { c & !ENTRY_IA32E }) as u64);
    }

    fn skip(&self, regs: &mut Regs) {
        regs.rip = regs.rip.wrapping_add(vmread(EXIT_INSN_LEN) & 0xf);
        vmwrite(GUEST_INTERRUPTIBILITY, vmread(GUEST_INTERRUPTIBILITY) & !((INTB_STI | INTB_MOV_SS) as u64));
    }

    fn gp(&mut self) {
        self.reinject = None;
        self.inject = Some((INTR_VALID | INTR_TYPE_HW_EXC | INTR_ERR | GP_VECTOR as u32, 0));
    }

    /// A MOV to/from CR0, CR4 or CR8, CLTS or LMSW exited.  True if the guest now uses PAE paging and its
    /// page-directory pointers must be loaded by the core.
    fn cr_access(&mut self, regs: &mut Regs) -> bool {
        let mut paging_changed = false;
        match decode_cr(vmread(EXIT_QUALIFICATION)) {
            CrAccess::Write { cr: 0, gpr } => {
                let v = regs.gpr[(gpr & 15) as usize];
                let efer = vmread(GUEST_EFER);
                let bad = v >> 32 != 0
                    || (v & CR0_PG != 0 && v & CR0_PE == 0)
                    || (v & CR0_NW != 0 && v & CR0_CD == 0)
                    || (v & CR0_PG != 0 && efer & EFER_LME != 0 && self.cr4 & CR4_PAE == 0)
                    || (!unrestricted() && v & (CR0_PE | CR0_PG) != CR0_PE | CR0_PG);
                if bad {
                    self.gp();
                    return false;
                }
                self.write_cr0(v);
                self.write_efer(efer);
                paging_changed = true;
            }
            CrAccess::Write { cr: 4, gpr } => {
                let v = regs.gpr[(gpr & 15) as usize];
                let lma = vmread(GUEST_EFER) & EFER_LMA != 0;
                if v & CR4_VMXE != 0 || !cr_valid(hw_cr4(v), CR4_FIXED0.load(Ordering::Relaxed), CR4_FIXED1.load(Ordering::Relaxed)) || (lma && v & CR4_PAE == 0) {
                    self.gp();
                    return false;
                }
                self.write_cr4(v);
                paging_changed = true;
            }
            CrAccess::Write { cr: 8, gpr } => {
                let v = regs.gpr[(gpr & 15) as usize];
                if v >> 4 != 0 {
                    self.gp();
                    return false;
                }
                self.cr8 = v;
            }
            CrAccess::Read { cr: 8, gpr } => regs.gpr[(gpr & 15) as usize] = self.cr8,
            CrAccess::Read { cr: 0, gpr } => regs.gpr[(gpr & 15) as usize] = self.guest_cr0(),
            CrAccess::Read { cr: 4, gpr } => regs.gpr[(gpr & 15) as usize] = self.cr4,
            CrAccess::Clts => {
                vmwrite(GUEST_CR0, vmread(GUEST_CR0) & !CR0_TS);
            }
            CrAccess::Lmsw(src) => {
                // LMSW loads PE, MP, EM and TS; it can set PE but not clear it.
                let g = self.guest_cr0();
                let v = (g & !0xe) | (src as u64 & 0xf) | (g & CR0_PE);
                self.write_cr0(v);
                vmwrite(GUEST_CR0, (vmread(GUEST_CR0) & !CR0_TS) | (v & CR0_TS));
            }
            _ => {
                self.gp();
                return false;
            }
        }
        self.skip(regs);
        // RSP may have been the source or destination register.
        vmwrite(GUEST_RSP, regs.gpr[abi::RSP]);
        paging_changed && self.pae_paging()
    }

    fn pae_paging(&self) -> bool {
        self.cr0 & CR0_PG != 0 && self.cr4 & CR4_PAE != 0 && vmread(GUEST_EFER) & EFER_LMA == 0
    }
}

#[repr(C, packed)]
struct DescPtr {
    limit: u16,
    base: u64,
}

impl Backend for VmxVcpu {
    fn get_sregs(&mut self, s: &mut Sregs) {
        if !self.load() {
            return;
        }
        s.cs = self.read_seg(&SEG_CS);
        s.ds = self.read_seg(&SEG_DS);
        s.es = self.read_seg(&SEG_ES);
        s.fs = self.read_seg(&SEG_FS);
        s.gs = self.read_seg(&SEG_GS);
        s.ss = self.read_seg(&SEG_SS);
        s.tr = self.read_seg(&SEG_TR);
        s.ldt = self.read_seg(&SEG_LDTR);
        s.gdt = Dtable { base: vmread(GUEST_GDTR_BASE), limit: vmread(GUEST_GDTR_LIMIT) as u16 };
        s.idt = Dtable { base: vmread(GUEST_IDTR_BASE), limit: vmread(GUEST_IDTR_LIMIT) as u16 };
        s.cr0 = self.guest_cr0();
        s.cr2 = self.cr2;
        s.cr3 = vmread(GUEST_CR3);
        s.cr4 = self.cr4;
        s.cr8 = self.cr8;
        s.efer = vmread(GUEST_EFER);
    }

    fn set_sregs(&mut self, s: &Sregs) {
        if !self.load() {
            return;
        }
        self.write_seg(&SEG_CS, &s.cs);
        self.write_seg(&SEG_DS, &s.ds);
        self.write_seg(&SEG_ES, &s.es);
        self.write_seg(&SEG_FS, &s.fs);
        self.write_seg(&SEG_GS, &s.gs);
        self.write_seg(&SEG_SS, &s.ss);
        // The CPU insists on a busy TSS in TR.
        let mut tr = s.tr;
        if tr.typ != 3 && tr.typ != 11 {
            tr.typ = 11;
        }
        self.write_seg(&SEG_TR, &tr);
        self.write_seg(&SEG_LDTR, &s.ldt);
        vmwrite(GUEST_GDTR_BASE, s.gdt.base);
        vmwrite(GUEST_GDTR_LIMIT, s.gdt.limit as u64);
        vmwrite(GUEST_IDTR_BASE, s.idt.base);
        vmwrite(GUEST_IDTR_LIMIT, s.idt.limit as u64);
        self.write_cr0(s.cr0);
        self.write_cr4(s.cr4 & !CR4_VMXE);
        vmwrite(GUEST_CR3, s.cr3);
        self.cr2 = s.cr2;
        self.cr8 = s.cr8 & 0xf;
        self.write_efer(s.efer & (1 | EFER_LME | 1 << 11));
    }

    fn mode(&mut self) -> CpuMode {
        if !self.load() {
            return CpuMode::default();
        }
        let cs = self.read_seg(&SEG_CS);
        CpuMode { cr0: self.guest_cr0(), cr3: vmread(GUEST_CR3), cr4: self.cr4, efer: vmread(GUEST_EFER), cs_base: cs.base, cs_db: cs.db != 0, cs_l: cs.l != 0 }
    }

    fn get_msr(&mut self, msr: u32) -> Option<u64> {
        if !self.load() {
            return None;
        }
        Some(match msr {
            0xc000_0080 => vmread(GUEST_EFER),
            0xc000_0081 => self.star,
            0xc000_0082 => self.lstar,
            0xc000_0083 => self.cstar,
            0xc000_0084 => self.sfmask,
            0xc000_0100 => vmread(GUEST_FS_BASE),
            0xc000_0101 => vmread(GUEST_GS_BASE),
            0xc000_0102 => self.kernel_gs_base,
            MSR_SYSENTER_CS => vmread(GUEST_SYSENTER_CS),
            MSR_SYSENTER_ESP => vmread(GUEST_SYSENTER_ESP),
            MSR_SYSENTER_EIP => vmread(GUEST_SYSENTER_EIP),
            MSR_PAT => vmread(GUEST_PAT),
            _ => return None,
        })
    }

    fn set_msr(&mut self, msr: u32, value: u64) -> bool {
        if !self.load() {
            return false;
        }
        match msr {
            0xc000_0080 => self.write_efer(value & (1 | EFER_LME | 1 << 11)),
            0xc000_0081 => self.star = value,
            0xc000_0082 => self.lstar = value,
            0xc000_0083 => self.cstar = value,
            0xc000_0084 => self.sfmask = value,
            0xc000_0100 => vmwrite(GUEST_FS_BASE, value),
            0xc000_0101 => vmwrite(GUEST_GS_BASE, value),
            0xc000_0102 => self.kernel_gs_base = value,
            MSR_SYSENTER_CS => vmwrite(GUEST_SYSENTER_CS, value & 0xffff_ffff),
            MSR_SYSENTER_ESP => vmwrite(GUEST_SYSENTER_ESP, value),
            MSR_SYSENTER_EIP => vmwrite(GUEST_SYSENTER_EIP, value),
            MSR_PAT => vmwrite(GUEST_PAT, value),
            _ => return false,
        }
        true
    }

    fn run(&mut self, regs: &mut Regs, flush: bool) -> Exit {
        if !self.load() {
            return Exit::FailEntry(u64::MAX);
        }
        let this_cpu = gdt::cpu_id();
        if flush || self.last_cpu != this_cpu {
            // Translations cached for this EPT hierarchy (and VPID) on this CPU may be stale.
            invept(EPT_CAP.load(Ordering::Relaxed) & EPT_CAP_INVEPT_SINGLE != 0, self.eptp);
            if self.vpid != 0 {
                invvpid_single(self.vpid);
            }
            self.last_cpu = this_cpu;
        }
        vmwrite(GUEST_RSP, regs.gpr[abi::RSP]);
        vmwrite(GUEST_RIP, regs.rip);
        vmwrite(GUEST_RFLAGS, regs.rflags | 2);
        let (info, error) = self.inject.take().or(self.reinject.take()).unwrap_or((0, 0));
        vmwrite(ENTRY_INTR_INFO, info as u64);
        vmwrite(ENTRY_EXCEPTION_ERROR, error as u64);
        let proc = PROC.load(Ordering::Relaxed);
        vmwrite(PROC_CONTROLS, (if self.irq_window { proc | PROC_INTR_WINDOW } else { proc }) as u64);

        // Host state the CPU reloads on every exit.
        let (mut gdtr, mut idtr) = (DescPtr { limit: 0, base: 0 }, DescPtr { limit: 0, base: 0 });
        let (tr, ds, es, fs, gs): (u16, u16, u16, u16, u16);
        let host_cr2 = cpu::read_cr2();
        let host_dr7_v: u64;
        // Safety: reading descriptor-table and segment registers has no side effects.
        unsafe {
            asm!("sgdt [{}]", in(reg) &raw mut gdtr, options(nostack, preserves_flags));
            asm!("sidt [{}]", in(reg) &raw mut idtr, options(nostack, preserves_flags));
            asm!("str {0:x}", out(reg) tr, options(nomem, nostack, preserves_flags));
            asm!("mov {0:x}, ds", out(reg) ds, options(nomem, nostack, preserves_flags));
            asm!("mov {0:x}, es", out(reg) es, options(nomem, nostack, preserves_flags));
            asm!("mov {0:x}, fs", out(reg) fs, options(nomem, nostack, preserves_flags));
            asm!("mov {0:x}, gs", out(reg) gs, options(nomem, nostack, preserves_flags));
            asm!("mov {}, dr7", out(reg) host_dr7_v, options(nomem, nostack, preserves_flags));
        }
        let (gdt_base, idt_base) = (gdtr.base, idtr.base);
        // Base of the TSS from its 16-byte descriptor.
        let (d0, d1) = unsafe {
            let d = (gdt_base + (tr & !7) as u64) as *const u64;
            (d.read_unaligned(), d.add(1).read_unaligned())
        };
        let tr_base = (d0 >> 16 & 0xff_ffff) | (d0 >> 56 & 0xff) << 24 | (d1 & 0xffff_ffff) << 32;
        let (fs_base, gs_base) = unsafe { (rdmsr(cpu::MSR_FS_BASE), rdmsr(cpu::MSR_GS_BASE)) };
        vmwrite(HOST_CR0, cpu::read_cr0());
        vmwrite(HOST_CR3, cpu::read_cr3());
        vmwrite(HOST_CR4, cpu::read_cr4());
        vmwrite(HOST_CS_SEL, gdt::KERNEL_CS);
        vmwrite(HOST_SS_SEL, gdt::KERNEL_DS);
        vmwrite(HOST_DS_SEL, 0);
        vmwrite(HOST_ES_SEL, 0);
        vmwrite(HOST_FS_SEL, 0);
        vmwrite(HOST_GS_SEL, 0);
        vmwrite(HOST_TR_SEL, (tr & !7) as u64);
        vmwrite(HOST_FS_BASE, fs_base);
        vmwrite(HOST_GS_BASE, gs_base);
        vmwrite(HOST_TR_BASE, tr_base);
        vmwrite(HOST_GDTR_BASE, gdt_base);
        vmwrite(HOST_IDTR_BASE, idt_base);
        // The MSRs that are not part of the VMCS.
        let (h_star, h_lstar, h_cstar, h_sfmask, h_kgs);
        unsafe {
            vmwrite(HOST_SYSENTER_CS, rdmsr(MSR_SYSENTER_CS));
            vmwrite(HOST_SYSENTER_ESP, rdmsr(MSR_SYSENTER_ESP));
            vmwrite(HOST_SYSENTER_EIP, rdmsr(MSR_SYSENTER_EIP));
            vmwrite(HOST_EFER, rdmsr(cpu::MSR_EFER));
            vmwrite(HOST_PAT, rdmsr(MSR_PAT));
            h_star = rdmsr(cpu::MSR_STAR);
            h_lstar = rdmsr(cpu::MSR_LSTAR);
            h_cstar = rdmsr(cpu::MSR_CSTAR);
            h_sfmask = rdmsr(cpu::MSR_SFMASK);
            h_kgs = rdmsr(cpu::MSR_KERNEL_GS_BASE);
            wrmsr(cpu::MSR_STAR, self.star);
            wrmsr(cpu::MSR_LSTAR, self.lstar);
            wrmsr(cpu::MSR_CSTAR, self.cstar);
            wrmsr(cpu::MSR_SFMASK, self.sfmask);
            wrmsr(cpu::MSR_KERNEL_GS_BASE, self.kernel_gs_base);
            asm!("mov cr2, {}", in(reg) self.cr2, options(nomem, nostack, preserves_flags));
        }

        // Safety: interrupts are off, the VMCS is current and complete, the assembly restores the stack.
        let failed = unsafe { vmx_enter(regs.gpr.as_mut_ptr(), self.launched as u64) };

        unsafe {
            self.cr2 = cpu::read_cr2();
            asm!("mov cr2, {}", in(reg) host_cr2, options(nomem, nostack, preserves_flags));
            self.kernel_gs_base = rdmsr(cpu::MSR_KERNEL_GS_BASE);
            wrmsr(cpu::MSR_STAR, h_star);
            wrmsr(cpu::MSR_LSTAR, h_lstar);
            wrmsr(cpu::MSR_CSTAR, h_cstar);
            wrmsr(cpu::MSR_SFMASK, h_sfmask);
            wrmsr(cpu::MSR_KERNEL_GS_BASE, h_kgs);
            if failed == 0 {
                // The exit set the GDTR/IDTR limits to 0xffff and loaded null data selectors.
                asm!("lgdt [{}]", in(reg) &raw const gdtr, options(readonly, nostack, preserves_flags));
                asm!("lidt [{}]", in(reg) &raw const idtr, options(readonly, nostack, preserves_flags));
                if ds != 0 {
                    asm!("mov ds, {0:x}", in(reg) ds, options(nostack, preserves_flags));
                }
                if es != 0 {
                    asm!("mov es, {0:x}", in(reg) es, options(nostack, preserves_flags));
                }
                if fs != 0 {
                    asm!("mov fs, {0:x}", in(reg) fs, options(nostack, preserves_flags));
                    wrmsr(cpu::MSR_FS_BASE, fs_base);
                }
                if gs != 0 {
                    // Loading the selector replaces the active (kernel) GS base: put it back at once.
                    asm!("mov gs, {0:x}", in(reg) gs, options(nostack, preserves_flags));
                    wrmsr(cpu::MSR_GS_BASE, gs_base);
                }
                if host_dr7_v != 0x400 {
                    asm!("mov dr7, {}", in(reg) host_dr7_v, options(nomem, nostack, preserves_flags));
                }
            }
        }
        if failed != 0 {
            // VMLAUNCH/VMRESUME refused (VMfailValid: the instruction error says why).
            return Exit::FailEntry(1 << 32 | vmread(VM_INSTRUCTION_ERROR));
        }
        self.launched = true;
        regs.gpr[abi::RSP] = vmread(GUEST_RSP);
        regs.rip = vmread(GUEST_RIP);
        regs.rflags = vmread(GUEST_RFLAGS);
        let reason = vmread(EXIT_REASON) as u32;
        let q = vmread(EXIT_QUALIFICATION);
        // Re-deliver an event whose delivery this exit interrupted (not software interrupts: they run again).
        let idt = vmread(IDT_VECTORING_INFO) as u32;
        if idt & INTR_VALID != 0 && reason & REASON_ENTRY_FAILED == 0 {
            let typ = idt & (7 << 8);
            if typ == INTR_TYPE_EXT || typ == INTR_TYPE_NMI || typ == INTR_TYPE_HW_EXC {
                self.reinject = Some((idt & (INTR_VALID | INTR_ERR | 7 << 8 | 0xff), vmread(IDT_VECTORING_ERROR) as u32));
            }
        }
        let next = || Some(regs.rip.wrapping_add(vmread(EXIT_INSN_LEN) & 0xf));
        match classify(reason) {
            ExitClass::HostInterrupt => Exit::Host,
            ExitClass::ExceptionOrNmi => {
                let info = vmread(EXIT_INTR_INFO) as u32;
                let vector = (info & 0xff) as u8;
                if info & (7 << 8) == INTR_TYPE_NMI {
                    // The NMI was consumed by the exit: hand it to the host's handler.
                    unsafe { asm!("int 2", options(nostack)) };
                    Exit::Host
                } else if vector == 18 {
                    Exit::Unsupported(reason as u64)
                } else {
                    Exit::Exception { vector, error: (info & INTR_ERR != 0).then(|| vmread(EXIT_INTR_ERROR) as u32) }
                }
            }
            ExitClass::InterruptWindow => {
                self.irq_window = false;
                Exit::IrqWindow
            }
            ExitClass::Cpuid => Exit::Cpuid { next_rip: next() },
            ExitClass::Hlt => Exit::Hlt { next_rip: next() },
            ExitClass::Io => {
                let io = decode_io(q);
                Exit::Io { port: io.port, size: io.size, is_in: io.is_in, string: io.string || io.rep, next_rip: regs.rip.wrapping_add(vmread(EXIT_INSN_LEN) & 0xf) }
            }
            ExitClass::Rdmsr => Exit::Msr { write: false, next_rip: next() },
            ExitClass::Wrmsr => Exit::Msr { write: true, next_rip: next() },
            ExitClass::CrAccess => {
                if self.cr_access(regs) { Exit::LoadPdptrs } else { Exit::Host }
            }
            ExitClass::DrAccess => Exit::DrAccess { info: Some(decode_dr(q)), next_rip: next() },
            ExitClass::EptViolation => {
                let (write, _exec) = decode_ept(q);
                Exit::Fault { gpa: vmread(GUEST_PHYSICAL_ADDRESS), write, table_walk: q & (1 << 7) != 0 && q & (1 << 8) == 0, insn: None }
            }
            ExitClass::TripleFault => Exit::Shutdown,
            ExitClass::Nop => Exit::Nop { next_rip: next() },
            ExitClass::Undefined => Exit::Undefined,
            ExitClass::EntryFailure => Exit::FailEntry(reason as u64),
            ExitClass::TaskSwitch | ExitClass::Unknown => Exit::Unsupported(reason as u64),
        }
    }

    fn queue_event(&mut self, ev: Event) {
        self.reinject = None;
        self.inject = Some(match ev {
            Event::Interrupt(vector) => (INTR_VALID | INTR_TYPE_EXT | vector as u32, 0),
            Event::Exception(vector, None) => (INTR_VALID | INTR_TYPE_HW_EXC | vector as u32, 0),
            Event::Exception(vector, Some(code)) => (INTR_VALID | INTR_TYPE_HW_EXC | INTR_ERR | vector as u32, code),
        });
    }

    fn clear_events(&mut self) {
        self.inject = None;
        self.reinject = None;
    }

    fn event_pending(&self) -> bool {
        self.inject.is_some() || self.reinject.is_some()
    }

    fn interrupt_allowed(&mut self, regs: &Regs) -> bool {
        self.load() && regs.rflags & 0x200 != 0 && vmread(GUEST_INTERRUPTIBILITY) as u32 & (INTB_STI | INTB_MOV_SS) == 0
    }

    fn request_irq_window(&mut self, on: bool) {
        self.irq_window = on;
    }

    fn clear_interrupt_shadow(&mut self) {
        if self.load() {
            vmwrite(GUEST_INTERRUPTIBILITY, vmread(GUEST_INTERRUPTIBILITY) & !((INTB_STI | INTB_MOV_SS) as u64));
        }
    }

    fn set_pdptrs(&mut self, p: [u64; 4]) {
        if self.load() {
            for (i, v) in p.iter().enumerate() {
                vmwrite(GUEST_PDPTE0 + 2 * i as u32, *v);
            }
        }
    }

    fn put(&mut self) {
        if self.loaded {
            vmclear(self.vmcs);
            self.loaded = false;
            self.launched = false;
        }
    }
}
