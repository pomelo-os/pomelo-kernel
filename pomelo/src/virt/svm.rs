// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AMD SVM backend: VMCB, VMRUN with nested paging, ASIDs, intercepts (AMD64 APM volume 2, chapter 15).
//!
//! Host state around a guest entry (see `svm_enter` below):
//! * VMRUN/#VMEXIT themselves save and restore RSP, RIP, RFLAGS, RAX, CR0, CR3, CR4, EFER, the GDTR/IDTR and the
//!   CS/SS/DS/ES selectors through the per-CPU host save area (`VM_HSAVE_PA`).
//! * FS, GS (with their bases), TR, LDTR, KernelGSbase, STAR, LSTAR, CSTAR, SFMASK and the SYSENTER MSRs are saved
//!   with VMSAVE into a per-CPU host VMCB before the guest's are loaded with VMLOAD, and loaded back after the exit.
//! * CR2, DR6 and DR7 are saved and restored by `run`; DR0-DR3 cannot be changed by a guest (every debug-register
//!   access is intercepted).  The x87/SSE/AVX state is switched by the caller (`vm.rs`).
//! * The global interrupt flag is clear from before VMSAVE until after the host state is back, so neither an
//!   interrupt nor an NMI can observe the half-switched state (in particular the guest's GS base).

use super::abi::{Dtable, Regs, Seg, Sregs};
use super::svm_defs::*;
use super::{Backend, CpuMode, Event, Exit, PerCpuPages};
use crate::arch::acpi::MAX_CPUS;
use crate::arch::cpu::{self, cpuid, rdmsr, wrmsr};
use crate::arch::gdt;
use crate::errno::{ENOMEM, Errno};
use crate::mm::paging::phys_to_virt;
use crate::mm::phys;
use alloc::boxed::Box;
use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const MSR_VM_CR: u32 = 0xc001_0114;
const MSR_VM_HSAVE_PA: u32 = 0xc001_0117;
const EFER_SVME: u64 = 1 << 12;
const VM_CR_SVMDIS: u64 = 1 << 4;

const FEAT_NPT: u32 = 1 << 0;
const FEAT_NRIPS: u32 = 1 << 3;
const FEAT_FLUSHBYASID: u32 = 1 << 6;
const FEAT_DECODEASSISTS: u32 = 1 << 7;

static FEATURES: AtomicU32 = AtomicU32::new(0);
static NASID: AtomicU32 = AtomicU32::new(0);
static REVISION: AtomicU32 = AtomicU32::new(0);
/// I/O permission map (3 pages, all ones) and MSR permission map (2 pages), shared by every guest.
static IOPM_PA: AtomicU64 = AtomicU64::new(0);
static MSRPM_PA: AtomicU64 = AtomicU64::new(0);
/// Per CPU: host save area (VM_HSAVE_PA) and the host VMCB used by VMSAVE/VMLOAD.
static HSAVE: PerCpuPages = PerCpuPages::new();
static HOST_VMCB: PerCpuPages = PerCpuPages::new();
/// Per CPU: ASID generation and the next unused ASID of that generation (only touched by the CPU itself).
static ASID_GEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(1) }; MAX_CPUS];
static ASID_NEXT: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(1) }; MAX_CPUS];

core::arch::global_asm!(
    r#"
    .text
    .global svm_enter
/* void svm_enter(u64 vmcb_pa, u64 *gprs, u64 host_vmcb_pa)
 * gprs: the guest's general registers in hardware order (rax and rsp slots unused: they live in the VMCB).
 * Called with interrupts disabled.  Nothing between VMLOAD of the guest state and VMLOAD of the host state may
 * use %gs. */
svm_enter:
    push %rbp
    push %rbx
    push %r12
    push %r13
    push %r14
    push %r15
    push %rdx                   /* 16(%rsp) after the two pushes below: host VMCB */
    push %rdi                   /*  8(%rsp): guest VMCB */
    push %rsi                   /*  0(%rsp): guest register array */
    clgi
    mov %rdx, %rax
    vmsave %rax                 /* host FS/GS/TR/LDTR, KernelGSbase, STAR.., SYSENTER -> host VMCB */
    mov %rdi, %rax
    vmload %rax                 /* the guest's */
    mov 8(%rsi), %rcx
    mov 16(%rsi), %rdx
    mov 24(%rsi), %rbx
    mov 40(%rsi), %rbp
    mov 56(%rsi), %rdi
    mov 64(%rsi), %r8
    mov 72(%rsi), %r9
    mov 80(%rsi), %r10
    mov 88(%rsi), %r11
    mov 96(%rsi), %r12
    mov 104(%rsi), %r13
    mov 112(%rsi), %r14
    mov 120(%rsi), %r15
    mov 48(%rsi), %rsi
    sti                         /* host IF must be 1 for physical interrupts to force an exit; GIF is still 0 */
    vmrun %rax
    cli
    /* #VMEXIT restored the host RSP and RAX (= guest VMCB); every other general register is the guest's. */
    vmsave %rax
    mov 0(%rsp), %rax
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
    mov 16(%rsp), %rax
    vmload %rax                 /* host FS/GS/TR/... back */
    stgi
    add $24, %rsp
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
    fn svm_enter(vmcb_pa: u64, gprs: *mut u64, host_vmcb_pa: u64);
}

fn has(f: u32) -> bool {
    FEATURES.load(Ordering::Relaxed) & f != 0
}

pub fn summary() -> alloc::string::String {
    alloc::format!(
        "revision {}, {} ASIDs, nested paging{}{}{}",
        REVISION.load(Ordering::Relaxed),
        NASID.load(Ordering::Relaxed),
        if has(FEAT_NRIPS) { ", next-RIP save" } else { "" },
        if has(FEAT_DECODEASSISTS) { ", decode assists" } else { "" },
        if has(FEAT_FLUSHBYASID) { ", flush by ASID" } else { "" },
    )
}

fn page(pa: u64) -> *mut u8 {
    phys_to_virt(pa) as *mut u8
}

/// Boot CPU: check the CPU, build the shared permission maps, enable SVM.
pub fn init_bsp() -> Result<(), &'static str> {
    let (max_ext, ..) = cpuid(0x8000_0000, 0);
    if max_ext < 0x8000_000a {
        return Err("CPU has no SVM");
    }
    let (_, _, ecx, _) = cpuid(0x8000_0001, 0);
    if ecx & (1 << 2) == 0 {
        return Err("CPU has no SVM");
    }
    let (rev, nasid, _, feat) = cpuid(0x8000_000a, 0);
    if feat & FEAT_NPT == 0 {
        return Err("SVM without nested paging is not supported");
    }
    if nasid < 2 {
        return Err("SVM reports no usable ASIDs");
    }
    if unsafe { cpu::rdmsr_safe(MSR_VM_CR) }.is_none_or(|v| v & VM_CR_SVMDIS != 0) {
        return Err("SVM is disabled by the firmware (VM_CR.SVMDIS) or VM_CR is not readable");
    }
    let iopm = phys::alloc_contiguous(IOPM_SIZE / 4096).ok_or("no memory for the I/O permission map")?;
    let msrpm = phys::alloc_contiguous(MSRPM_SIZE / 4096).ok_or("no memory for the MSR permission map")?;
    // Safety: freshly allocated frames in the direct map.
    unsafe {
        core::ptr::write_bytes(page(iopm), 0xff, IOPM_SIZE);
        fill_msrpm(core::slice::from_raw_parts_mut(page(msrpm), MSRPM_SIZE));
    }
    IOPM_PA.store(iopm, Ordering::Relaxed);
    MSRPM_PA.store(msrpm, Ordering::Relaxed);
    REVISION.store(rev & 0xff, Ordering::Relaxed);
    NASID.store(nasid, Ordering::Relaxed);
    FEATURES.store(feat, Ordering::Relaxed);
    init_cpu()
}

/// Every CPU: host save area, host VMCB, EFER.SVME.
pub fn init_cpu() -> Result<(), &'static str> {
    let (_, _, ecx, _) = cpuid(0x8000_0001, 0);
    if ecx & (1 << 2) == 0 || unsafe { cpu::rdmsr_safe(MSR_VM_CR) }.is_none_or(|v| v & VM_CR_SVMDIS != 0) {
        return Err("SVM missing or disabled on a CPU");
    }
    let c = gdt::cpu_id();
    // Called again after a system sleep (`virt::pm_enter`, restarted application processors): the host save
    // area and host VMCB of this CPU are kept, only the MSR state the sleep lost is written again.
    let mut hsave = HSAVE.get(c);
    if hsave == 0 {
        hsave = phys::alloc_frame().ok_or("no memory")?;
        HSAVE.set(c, hsave);
    }
    if HOST_VMCB.get(c) == 0 {
        let hvmcb = phys::alloc_frame().ok_or("no memory")?;
        HOST_VMCB.set(c, hvmcb);
    }
    // Safety: the CPU supports SVM and the firmware did not lock it off.
    unsafe {
        if !cpu::wrmsr_safe(cpu::MSR_EFER, rdmsr(cpu::MSR_EFER) | EFER_SVME) || !cpu::wrmsr_safe(MSR_VM_HSAVE_PA, hsave) {
            return Err("EFER.SVME / VM_HSAVE_PA write faulted");
        }
    }
    Ok(())
}

struct Vmcb(u64);

impl Vmcb {
    fn r64(&self, off: usize) -> u64 {
        unsafe { (page(self.0).add(off) as *const u64).read_volatile() }
    }
    fn w64(&self, off: usize, v: u64) {
        unsafe { (page(self.0).add(off) as *mut u64).write_volatile(v) }
    }
    fn r32(&self, off: usize) -> u32 {
        unsafe { (page(self.0).add(off) as *const u32).read_volatile() }
    }
    fn w32(&self, off: usize, v: u32) {
        unsafe { (page(self.0).add(off) as *mut u32).write_volatile(v) }
    }
    fn r16(&self, off: usize) -> u16 {
        unsafe { (page(self.0).add(off) as *const u16).read_volatile() }
    }
    fn w16(&self, off: usize, v: u16) {
        unsafe { (page(self.0).add(off) as *mut u16).write_volatile(v) }
    }
    fn r8(&self, off: usize) -> u8 {
        unsafe { page(self.0).add(off).read_volatile() }
    }
    fn w8(&self, off: usize, v: u8) {
        unsafe { page(self.0).add(off).write_volatile(v) }
    }
    fn seg(&self, off: usize) -> Seg {
        let mut s = Seg { selector: self.r16(off + SEG_SELECTOR), limit: self.r32(off + SEG_LIMIT), base: self.r64(off + SEG_BASE), ..Seg::default() };
        s.set_svm_attrib(self.r16(off + SEG_ATTRIB));
        s
    }
    fn set_seg(&self, off: usize, s: &Seg) {
        self.w16(off + SEG_SELECTOR, s.selector);
        self.w16(off + SEG_ATTRIB, s.svm_attrib());
        self.w32(off + SEG_LIMIT, s.limit);
        self.w64(off + SEG_BASE, s.base);
    }
}

pub struct SvmVcpu {
    vmcb: Vmcb,
    /// CPU, generation and ASID of the last entry.
    cpu: usize,
    asid_gen: u64,
    asid: u32,
    /// Event to inject at the next entry / event whose delivery was interrupted by the last exit (EVENTINJ format).
    inject: Option<u64>,
    reinject: Option<u64>,
    irq_window: bool,
    cr8: u64,
}

pub fn new_vcpu(slat_root: u64) -> Result<Box<dyn Backend>, Errno> {
    let pa = phys::alloc_frame().ok_or(ENOMEM)?;
    let v = Vmcb(pa);
    // Intercept everything a guest must not do on its own (see svm_defs.rs for the lists).
    v.w32(INTERCEPT_CR, 0);
    v.w32(INTERCEPT_DR, 0xffff_ffff);
    v.w32(INTERCEPT_EXC, EXC_ALWAYS);
    v.w32(INTERCEPT_3, I3_ALWAYS);
    v.w32(INTERCEPT_4, I4_ALWAYS);
    v.w32(INTERCEPT_5, I5_ALWAYS);
    v.w64(IOPM_BASE_PA, IOPM_PA.load(Ordering::Relaxed));
    v.w64(MSRPM_BASE_PA, MSRPM_PA.load(Ordering::Relaxed));
    v.w64(TSC_OFFSET, 0);
    v.w64(V_INTR, V_INTR_MASKING);
    v.w64(NP_ENABLE, 1);
    v.w64(N_CR3, slat_root);
    // Architectural reset state.
    let data = Seg { limit: 0xffff, typ: 3, s: 1, present: 1, ..Seg::default() };
    for off in [SEG_ES, SEG_SS, SEG_DS, SEG_FS, SEG_GS] {
        v.set_seg(off, &data);
    }
    v.set_seg(SEG_CS, &Seg { selector: 0xf000, base: 0xffff_0000, limit: 0xffff, typ: 0xb, s: 1, present: 1, ..Seg::default() });
    v.set_seg(SEG_TR, &Seg { limit: 0xffff, typ: 0xb, present: 1, ..Seg::default() });
    v.set_seg(SEG_LDTR, &Seg { limit: 0xffff, typ: 2, present: 1, ..Seg::default() });
    v.w32(SEG_GDTR + SEG_LIMIT, 0xffff);
    v.w32(SEG_IDTR + SEG_LIMIT, 0xffff);
    v.w64(EFER, EFER_SVME);
    v.w64(CR0, 0x10);
    v.w64(DR6, 0xffff_0ff0);
    v.w64(DR7, 0x400);
    v.w64(RFLAGS, 2);
    v.w64(RIP, 0xfff0);
    v.w64(G_PAT, 0x0007_0406_0007_0406);
    Ok(Box::new(SvmVcpu { vmcb: v, cpu: usize::MAX, asid_gen: 0, asid: 0, inject: None, reinject: None, irq_window: false, cr8: 0 }))
}

impl Drop for SvmVcpu {
    fn drop(&mut self) {
        phys::free_frame(self.vmcb.0);
    }
}

/// EFER bits a guest may set (SCE, LME, LMA, NXE, FFXSR).
const EFER_GUEST: u64 = 1 | 1 << 8 | 1 << 10 | 1 << 11 | 1 << 14;
const CR0_CD: u64 = 1 << 30;
const CR0_NW: u64 = 1 << 29;

impl SvmVcpu {
    /// Pick the ASID for an entry on this CPU; returns true if the whole TLB must be flushed on entry.
    fn assign_asid(&mut self, cpu: usize, fresh: bool) -> bool {
        let generation = ASID_GEN[cpu].load(Ordering::Relaxed);
        if !fresh && self.cpu == cpu && self.asid_gen == generation && self.asid != 0 {
            return false;
        }
        let mut flush_all = false;
        let mut next = ASID_NEXT[cpu].load(Ordering::Relaxed);
        if next >= NASID.load(Ordering::Relaxed) || next == 0 {
            // Out of ASIDs: start a new generation and drop every guest translation on this CPU.
            ASID_GEN[cpu].store(generation + 1, Ordering::Relaxed);
            next = 1;
            flush_all = true;
        }
        ASID_NEXT[cpu].store(next + 1, Ordering::Relaxed);
        self.cpu = cpu;
        self.asid_gen = ASID_GEN[cpu].load(Ordering::Relaxed);
        self.asid = next;
        flush_all
    }
}

impl Backend for SvmVcpu {
    fn get_sregs(&mut self, s: &mut Sregs) {
        let v = &self.vmcb;
        s.cs = v.seg(SEG_CS);
        s.ds = v.seg(SEG_DS);
        s.es = v.seg(SEG_ES);
        s.fs = v.seg(SEG_FS);
        s.gs = v.seg(SEG_GS);
        s.ss = v.seg(SEG_SS);
        s.ss.dpl = v.r8(CPL) & 3;
        s.tr = v.seg(SEG_TR);
        s.ldt = v.seg(SEG_LDTR);
        s.gdt = Dtable { base: v.r64(SEG_GDTR + SEG_BASE), limit: v.r32(SEG_GDTR + SEG_LIMIT) as u16 };
        s.idt = Dtable { base: v.r64(SEG_IDTR + SEG_BASE), limit: v.r32(SEG_IDTR + SEG_LIMIT) as u16 };
        s.cr0 = v.r64(CR0);
        s.cr2 = v.r64(CR2);
        s.cr3 = v.r64(CR3);
        s.cr4 = v.r64(CR4);
        s.cr8 = self.cr8;
        s.efer = v.r64(EFER) & !EFER_SVME;
    }

    fn set_sregs(&mut self, s: &Sregs) {
        let v = &self.vmcb;
        v.set_seg(SEG_CS, &s.cs);
        v.set_seg(SEG_DS, &s.ds);
        v.set_seg(SEG_ES, &s.es);
        v.set_seg(SEG_FS, &s.fs);
        v.set_seg(SEG_GS, &s.gs);
        v.set_seg(SEG_SS, &s.ss);
        v.set_seg(SEG_TR, &s.tr);
        v.set_seg(SEG_LDTR, &s.ldt);
        v.w8(CPL, if s.cr0 & 1 == 0 { 0 } else { s.ss.dpl & 3 });
        v.w64(SEG_GDTR + SEG_BASE, s.gdt.base);
        v.w32(SEG_GDTR + SEG_LIMIT, s.gdt.limit as u32);
        v.w64(SEG_IDTR + SEG_BASE, s.idt.base);
        v.w32(SEG_IDTR + SEG_LIMIT, s.idt.limit as u32);
        // Cache-disable is not passed on to the hardware (it would slow the whole core down); anything else that is
        // invalid makes VMRUN fail cleanly, which user space sees as KVM_EXIT_FAIL_ENTRY.
        v.w64(CR0, s.cr0 & !(CR0_CD | CR0_NW));
        v.w64(CR2, s.cr2);
        v.w64(CR3, s.cr3);
        v.w64(CR4, s.cr4);
        v.w64(EFER, (s.efer & EFER_GUEST) | EFER_SVME);
        self.cr8 = s.cr8 & 0xf;
    }

    fn mode(&mut self) -> CpuMode {
        let v = &self.vmcb;
        let cs = v.seg(SEG_CS);
        CpuMode { cr0: v.r64(CR0), cr3: v.r64(CR3), cr4: v.r64(CR4), efer: v.r64(EFER), cs_base: cs.base, cs_db: cs.db != 0, cs_l: cs.l != 0 }
    }

    fn get_msr(&mut self, msr: u32) -> Option<u64> {
        let v = &self.vmcb;
        Some(match msr {
            0xc000_0080 => v.r64(EFER) & !EFER_SVME,
            0xc000_0081 => v.r64(STAR),
            0xc000_0082 => v.r64(LSTAR),
            0xc000_0083 => v.r64(CSTAR),
            0xc000_0084 => v.r64(SFMASK),
            0xc000_0100 => v.r64(SEG_FS + SEG_BASE),
            0xc000_0101 => v.r64(SEG_GS + SEG_BASE),
            0xc000_0102 => v.r64(KERNEL_GS_BASE),
            0x174 => v.r64(SYSENTER_CS),
            0x175 => v.r64(SYSENTER_ESP),
            0x176 => v.r64(SYSENTER_EIP),
            0x277 => v.r64(G_PAT),
            _ => return None,
        })
    }

    fn set_msr(&mut self, msr: u32, value: u64) -> bool {
        let v = &self.vmcb;
        match msr {
            0xc000_0080 => {
                // LMA is the CPU's to maintain; everything outside the guest-visible set is refused by the caller.
                let lma = v.r64(EFER) & (1 << 10);
                v.w64(EFER, (value & EFER_GUEST & !(1 << 10)) | lma | EFER_SVME)
            }
            0xc000_0081 => v.w64(STAR, value),
            0xc000_0082 => v.w64(LSTAR, value),
            0xc000_0083 => v.w64(CSTAR, value),
            0xc000_0084 => v.w64(SFMASK, value),
            0xc000_0100 => v.w64(SEG_FS + SEG_BASE, value),
            0xc000_0101 => v.w64(SEG_GS + SEG_BASE, value),
            0xc000_0102 => v.w64(KERNEL_GS_BASE, value),
            0x174 => v.w64(SYSENTER_CS, value),
            0x175 => v.w64(SYSENTER_ESP, value),
            0x176 => v.w64(SYSENTER_EIP, value),
            0x277 => v.w64(G_PAT, value),
            _ => return false,
        }
        true
    }

    fn run(&mut self, regs: &mut Regs, flush: bool) -> Exit {
        let cpu = gdt::cpu_id();
        let flush_all = self.assign_asid(cpu, flush);
        let v = &self.vmcb;
        v.w32(GUEST_ASID, self.asid);
        v.w32(TLB_CONTROL, flush_all as u32);
        v.w64(RAX, regs.gpr[super::abi::RAX]);
        v.w64(RSP, regs.gpr[super::abi::RSP]);
        v.w64(RIP, regs.rip);
        v.w64(RFLAGS, regs.rflags | 2);
        let ev = self.inject.take().or(self.reinject.take()).unwrap_or(0);
        v.w64(EVENTINJ, ev);
        let mut vintr = V_INTR_MASKING | (self.cr8 & 0xf);
        let mut i3 = I3_ALWAYS;
        if self.irq_window {
            // A dummy virtual interrupt that is never delivered: the VINTR intercept fires as soon as the guest
            // could take it.
            vintr |= V_IRQ | V_IGN_TPR;
            i3 |= I3_VINTR;
        }
        v.w64(V_INTR, vintr);
        v.w32(INTERCEPT_3, i3);
        v.w64(VMCB_CLEAN, 0);

        let host_cr2 = cpu::read_cr2();
        let (host_dr6, host_dr7): (u64, u64);
        // Safety: interrupts are disabled; the VMCB, the register array and the per-CPU host VMCB are valid; the
        // assembly restores every piece of host state it or the guest changes.
        unsafe {
            asm!("mov {}, dr6", out(reg) host_dr6, options(nomem, nostack, preserves_flags));
            asm!("mov {}, dr7", out(reg) host_dr7, options(nomem, nostack, preserves_flags));
            svm_enter(v.0, regs.gpr.as_mut_ptr(), HOST_VMCB.get(cpu));
            asm!("mov cr2, {}", in(reg) host_cr2, options(nomem, nostack, preserves_flags));
            asm!("mov dr6, {}", in(reg) host_dr6, options(nomem, nostack, preserves_flags));
            if host_dr7 != 0x400 {
                asm!("mov dr7, {}", in(reg) host_dr7, options(nomem, nostack, preserves_flags));
            }
        }

        regs.gpr[super::abi::RAX] = v.r64(RAX);
        regs.gpr[super::abi::RSP] = v.r64(RSP);
        regs.rip = v.r64(RIP);
        regs.rflags = v.r64(RFLAGS);
        self.cr8 = v.r64(V_INTR) & 0xf;
        let code = v.r64(EXITCODE);
        let info1 = v.r64(EXITINFO1);
        let info2 = v.r64(EXITINFO2);
        // An event whose delivery the exit interrupted is delivered again at the next entry.  Software interrupts
        // and INT3/INTO are not: RIP still points at the instruction, which simply runs again.
        let intinfo = v.r64(EXITINTINFO);
        if intinfo & EVT_VALID != 0 {
            let typ = intinfo & (7 << 8);
            let vector = intinfo & 0xff;
            let redo = typ == EVT_TYPE_SOFT || (typ == EVT_TYPE_EXC && (vector == 3 || vector == 4));
            if !redo {
                self.reinject = Some(intinfo & (0xffff_ffff_0000_0000 | EVT_VALID | EVT_ERR | 7 << 8 | 0xff));
            }
        }
        let nrip = || (has(FEAT_NRIPS) && v.r64(NRIP) != 0).then(|| v.r64(NRIP));
        match classify(code) {
            ExitClass::HostInterrupt => Exit::Host,
            ExitClass::VirtualInterruptWindow => {
                self.irq_window = false;
                Exit::IrqWindow
            }
            ExitClass::Cpuid => Exit::Cpuid { next_rip: nrip() },
            ExitClass::Hlt => Exit::Hlt { next_rip: nrip() },
            ExitClass::Io => {
                let io = decode_io(info1);
                Exit::Io { port: io.port, size: io.size, is_in: io.is_in, string: io.string || io.rep, next_rip: info2 }
            }
            ExitClass::Msr => Exit::Msr { write: info1 & 1 != 0, next_rip: nrip() },
            ExitClass::NestedPageFault => {
                let n = if has(FEAT_DECODEASSISTS) { v.r8(INSN_LEN).min(15) } else { 0 };
                let mut bytes = [0u8; 15];
                for (i, b) in bytes.iter_mut().enumerate().take(n as usize) {
                    *b = v.r8(INSN_BYTES + i);
                }
                Exit::Fault { gpa: info2, write: info1 & 2 != 0, table_walk: info1 & (1 << 33) != 0, insn: (n > 0).then_some((n, bytes)) }
            }
            ExitClass::Shutdown => Exit::Shutdown,
            ExitClass::Exception(18) => Exit::Unsupported(code),
            ExitClass::Exception(vector) => Exit::Exception { vector, error: (vector == 17).then_some(info1 as u32) },
            ExitClass::DebugRegister => {
                let n = (code - EXIT_DR0_READ) as u8;
                let info = has(FEAT_DECODEASSISTS).then_some((n & 0xf, (info1 & 0xf) as u8, n >= 16));
                Exit::DrAccess { info, next_rip: nrip() }
            }
            ExitClass::Nop => Exit::Nop { next_rip: nrip() },
            ExitClass::Undefined => Exit::Undefined,
            ExitClass::TaskSwitch | ExitClass::Unknown => Exit::Unsupported(code),
            ExitClass::InvalidState => Exit::FailEntry(code),
        }
    }

    fn queue_event(&mut self, ev: Event) {
        self.reinject = None;
        self.inject = Some(match ev {
            Event::Interrupt(vector) => EVT_VALID | EVT_TYPE_INTR | vector as u64,
            Event::Exception(vector, None) => EVT_VALID | EVT_TYPE_EXC | vector as u64,
            Event::Exception(vector, Some(code)) => EVT_VALID | EVT_TYPE_EXC | EVT_ERR | vector as u64 | (code as u64) << 32,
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
        regs.rflags & 0x200 != 0 && self.vmcb.r64(INT_SHADOW) & 1 == 0
    }

    fn request_irq_window(&mut self, on: bool) {
        self.irq_window = on;
    }

    fn clear_interrupt_shadow(&mut self) {
        self.vmcb.w64(INT_SHADOW, 0);
    }

    fn put(&mut self) {}
}
