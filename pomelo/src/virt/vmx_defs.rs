// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel VMX constants and pure helpers: VMCS field encodings, control bits and their adjustment against the
//! capability MSRs, exit reasons and exit-qualification decoding (Intel SDM volume 3, chapters 24-28, appendix A
//! and B).  Plain data and arithmetic, host-testable.
//!
//! NOTE: this backend has never been executed (no Intel CPU and no VMX emulation was available when it was
//! written); see docs/virtualization.md.

// ---- capability MSRs ----
pub const MSR_FEATURE_CONTROL: u32 = 0x3a;
pub const MSR_VMX_BASIC: u32 = 0x480;
pub const MSR_VMX_PINBASED: u32 = 0x481;
pub const MSR_VMX_PROCBASED: u32 = 0x482;
pub const MSR_VMX_EXIT: u32 = 0x483;
pub const MSR_VMX_ENTRY: u32 = 0x484;
pub const MSR_VMX_MISC: u32 = 0x485;
pub const MSR_VMX_CR0_FIXED0: u32 = 0x486;
pub const MSR_VMX_CR0_FIXED1: u32 = 0x487;
pub const MSR_VMX_CR4_FIXED0: u32 = 0x488;
pub const MSR_VMX_CR4_FIXED1: u32 = 0x489;
pub const MSR_VMX_PROCBASED2: u32 = 0x48b;
pub const MSR_VMX_EPT_VPID_CAP: u32 = 0x48c;
pub const MSR_VMX_TRUE_PINBASED: u32 = 0x48d;
pub const MSR_VMX_TRUE_PROCBASED: u32 = 0x48e;
pub const MSR_VMX_TRUE_EXIT: u32 = 0x48f;
pub const MSR_VMX_TRUE_ENTRY: u32 = 0x490;

pub const FEATURE_CONTROL_LOCKED: u64 = 1 << 0;
pub const FEATURE_CONTROL_VMXON: u64 = 1 << 2;

/// IA32_VMX_BASIC bit 55: the TRUE_* capability MSRs exist.
pub const BASIC_TRUE_CTLS: u64 = 1 << 55;

// EPT/VPID capabilities (IA32_VMX_EPT_VPID_CAP).
pub const EPT_CAP_WALK4: u64 = 1 << 6;
pub const EPT_CAP_WB: u64 = 1 << 14;
pub const EPT_CAP_INVEPT: u64 = 1 << 20;
pub const EPT_CAP_INVEPT_SINGLE: u64 = 1 << 25;
pub const EPT_CAP_INVEPT_ALL: u64 = 1 << 26;
pub const VPID_CAP_INVVPID: u64 = 1 << 32;
pub const VPID_CAP_SINGLE: u64 = 1 << 41;
pub const VPID_CAP_ALL: u64 = 1 << 42;

// ---- VMCS field encodings ----
/// Field widths (bits 14:13 of an encoding) and types (bits 11:10).
pub const W16: u32 = 0;
pub const W64: u32 = 1;
pub const W32: u32 = 2;
pub const WNAT: u32 = 3;
pub const T_CTRL: u32 = 0;
pub const T_RO: u32 = 1;
pub const T_GUEST: u32 = 2;
pub const T_HOST: u32 = 3;

/// Encoding of the `index`-th field of the given width and type (full-width access).
pub const fn enc(width: u32, typ: u32, index: u32) -> u32 {
    width << 13 | typ << 10 | index << 1
}

pub const VPID: u32 = enc(W16, T_CTRL, 0);
pub const GUEST_ES_SEL: u32 = enc(W16, T_GUEST, 0);
pub const GUEST_CS_SEL: u32 = enc(W16, T_GUEST, 1);
pub const GUEST_SS_SEL: u32 = enc(W16, T_GUEST, 2);
pub const GUEST_DS_SEL: u32 = enc(W16, T_GUEST, 3);
pub const GUEST_FS_SEL: u32 = enc(W16, T_GUEST, 4);
pub const GUEST_GS_SEL: u32 = enc(W16, T_GUEST, 5);
pub const GUEST_LDTR_SEL: u32 = enc(W16, T_GUEST, 6);
pub const GUEST_TR_SEL: u32 = enc(W16, T_GUEST, 7);
pub const HOST_ES_SEL: u32 = enc(W16, T_HOST, 0);
pub const HOST_CS_SEL: u32 = enc(W16, T_HOST, 1);
pub const HOST_SS_SEL: u32 = enc(W16, T_HOST, 2);
pub const HOST_DS_SEL: u32 = enc(W16, T_HOST, 3);
pub const HOST_FS_SEL: u32 = enc(W16, T_HOST, 4);
pub const HOST_GS_SEL: u32 = enc(W16, T_HOST, 5);
pub const HOST_TR_SEL: u32 = enc(W16, T_HOST, 6);

pub const IO_BITMAP_A: u32 = enc(W64, T_CTRL, 0);
pub const IO_BITMAP_B: u32 = enc(W64, T_CTRL, 1);
pub const MSR_BITMAP: u32 = enc(W64, T_CTRL, 2);
pub const EXIT_MSR_STORE_ADDR: u32 = enc(W64, T_CTRL, 3);
pub const EXIT_MSR_LOAD_ADDR: u32 = enc(W64, T_CTRL, 4);
pub const ENTRY_MSR_LOAD_ADDR: u32 = enc(W64, T_CTRL, 5);
pub const TSC_OFFSET: u32 = enc(W64, T_CTRL, 8);
pub const EPT_POINTER: u32 = enc(W64, T_CTRL, 13);
pub const GUEST_PHYSICAL_ADDRESS: u32 = enc(W64, T_RO, 0);
pub const VMCS_LINK_POINTER: u32 = enc(W64, T_GUEST, 0);
pub const GUEST_DEBUGCTL: u32 = enc(W64, T_GUEST, 1);
pub const GUEST_PAT: u32 = enc(W64, T_GUEST, 2);
pub const GUEST_EFER: u32 = enc(W64, T_GUEST, 3);
pub const GUEST_PDPTE0: u32 = enc(W64, T_GUEST, 5);
pub const HOST_PAT: u32 = enc(W64, T_HOST, 0);
pub const HOST_EFER: u32 = enc(W64, T_HOST, 1);

pub const PIN_CONTROLS: u32 = enc(W32, T_CTRL, 0);
pub const PROC_CONTROLS: u32 = enc(W32, T_CTRL, 1);
pub const EXCEPTION_BITMAP: u32 = enc(W32, T_CTRL, 2);
pub const PF_ERROR_MASK: u32 = enc(W32, T_CTRL, 3);
pub const PF_ERROR_MATCH: u32 = enc(W32, T_CTRL, 4);
pub const CR3_TARGET_COUNT: u32 = enc(W32, T_CTRL, 5);
pub const EXIT_CONTROLS: u32 = enc(W32, T_CTRL, 6);
pub const EXIT_MSR_STORE_COUNT: u32 = enc(W32, T_CTRL, 7);
pub const EXIT_MSR_LOAD_COUNT: u32 = enc(W32, T_CTRL, 8);
pub const ENTRY_CONTROLS: u32 = enc(W32, T_CTRL, 9);
pub const ENTRY_MSR_LOAD_COUNT: u32 = enc(W32, T_CTRL, 10);
pub const ENTRY_INTR_INFO: u32 = enc(W32, T_CTRL, 11);
pub const ENTRY_EXCEPTION_ERROR: u32 = enc(W32, T_CTRL, 12);
pub const ENTRY_INSN_LEN: u32 = enc(W32, T_CTRL, 13);
pub const TPR_THRESHOLD: u32 = enc(W32, T_CTRL, 14);
pub const PROC_CONTROLS2: u32 = enc(W32, T_CTRL, 15);
pub const VM_INSTRUCTION_ERROR: u32 = enc(W32, T_RO, 0);
pub const EXIT_REASON: u32 = enc(W32, T_RO, 1);
pub const EXIT_INTR_INFO: u32 = enc(W32, T_RO, 2);
pub const EXIT_INTR_ERROR: u32 = enc(W32, T_RO, 3);
pub const IDT_VECTORING_INFO: u32 = enc(W32, T_RO, 4);
pub const IDT_VECTORING_ERROR: u32 = enc(W32, T_RO, 5);
pub const EXIT_INSN_LEN: u32 = enc(W32, T_RO, 6);
pub const EXIT_INSN_INFO: u32 = enc(W32, T_RO, 7);
pub const GUEST_ES_LIMIT: u32 = enc(W32, T_GUEST, 0);
pub const GUEST_CS_LIMIT: u32 = enc(W32, T_GUEST, 1);
pub const GUEST_SS_LIMIT: u32 = enc(W32, T_GUEST, 2);
pub const GUEST_DS_LIMIT: u32 = enc(W32, T_GUEST, 3);
pub const GUEST_FS_LIMIT: u32 = enc(W32, T_GUEST, 4);
pub const GUEST_GS_LIMIT: u32 = enc(W32, T_GUEST, 5);
pub const GUEST_LDTR_LIMIT: u32 = enc(W32, T_GUEST, 6);
pub const GUEST_TR_LIMIT: u32 = enc(W32, T_GUEST, 7);
pub const GUEST_GDTR_LIMIT: u32 = enc(W32, T_GUEST, 8);
pub const GUEST_IDTR_LIMIT: u32 = enc(W32, T_GUEST, 9);
pub const GUEST_ES_AR: u32 = enc(W32, T_GUEST, 10);
pub const GUEST_CS_AR: u32 = enc(W32, T_GUEST, 11);
pub const GUEST_SS_AR: u32 = enc(W32, T_GUEST, 12);
pub const GUEST_DS_AR: u32 = enc(W32, T_GUEST, 13);
pub const GUEST_FS_AR: u32 = enc(W32, T_GUEST, 14);
pub const GUEST_GS_AR: u32 = enc(W32, T_GUEST, 15);
pub const GUEST_LDTR_AR: u32 = enc(W32, T_GUEST, 16);
pub const GUEST_TR_AR: u32 = enc(W32, T_GUEST, 17);
pub const GUEST_INTERRUPTIBILITY: u32 = enc(W32, T_GUEST, 18);
pub const GUEST_ACTIVITY: u32 = enc(W32, T_GUEST, 19);
pub const GUEST_SYSENTER_CS: u32 = enc(W32, T_GUEST, 21);
pub const HOST_SYSENTER_CS: u32 = enc(W32, T_HOST, 0);

pub const CR0_MASK: u32 = enc(WNAT, T_CTRL, 0);
pub const CR4_MASK: u32 = enc(WNAT, T_CTRL, 1);
pub const CR0_SHADOW: u32 = enc(WNAT, T_CTRL, 2);
pub const CR4_SHADOW: u32 = enc(WNAT, T_CTRL, 3);
pub const EXIT_QUALIFICATION: u32 = enc(WNAT, T_RO, 0);
pub const GUEST_LINEAR_ADDRESS: u32 = enc(WNAT, T_RO, 5);
pub const GUEST_CR0: u32 = enc(WNAT, T_GUEST, 0);
pub const GUEST_CR3: u32 = enc(WNAT, T_GUEST, 1);
pub const GUEST_CR4: u32 = enc(WNAT, T_GUEST, 2);
pub const GUEST_ES_BASE: u32 = enc(WNAT, T_GUEST, 3);
pub const GUEST_CS_BASE: u32 = enc(WNAT, T_GUEST, 4);
pub const GUEST_SS_BASE: u32 = enc(WNAT, T_GUEST, 5);
pub const GUEST_DS_BASE: u32 = enc(WNAT, T_GUEST, 6);
pub const GUEST_FS_BASE: u32 = enc(WNAT, T_GUEST, 7);
pub const GUEST_GS_BASE: u32 = enc(WNAT, T_GUEST, 8);
pub const GUEST_LDTR_BASE: u32 = enc(WNAT, T_GUEST, 9);
pub const GUEST_TR_BASE: u32 = enc(WNAT, T_GUEST, 10);
pub const GUEST_GDTR_BASE: u32 = enc(WNAT, T_GUEST, 11);
pub const GUEST_IDTR_BASE: u32 = enc(WNAT, T_GUEST, 12);
pub const GUEST_DR7: u32 = enc(WNAT, T_GUEST, 13);
pub const GUEST_RSP: u32 = enc(WNAT, T_GUEST, 14);
pub const GUEST_RIP: u32 = enc(WNAT, T_GUEST, 15);
pub const GUEST_RFLAGS: u32 = enc(WNAT, T_GUEST, 16);
pub const GUEST_PENDING_DBG: u32 = enc(WNAT, T_GUEST, 17);
pub const GUEST_SYSENTER_ESP: u32 = enc(WNAT, T_GUEST, 18);
pub const GUEST_SYSENTER_EIP: u32 = enc(WNAT, T_GUEST, 19);
pub const HOST_CR0: u32 = enc(WNAT, T_HOST, 0);
pub const HOST_CR3: u32 = enc(WNAT, T_HOST, 1);
pub const HOST_CR4: u32 = enc(WNAT, T_HOST, 2);
pub const HOST_FS_BASE: u32 = enc(WNAT, T_HOST, 3);
pub const HOST_GS_BASE: u32 = enc(WNAT, T_HOST, 4);
pub const HOST_TR_BASE: u32 = enc(WNAT, T_HOST, 5);
pub const HOST_GDTR_BASE: u32 = enc(WNAT, T_HOST, 6);
pub const HOST_IDTR_BASE: u32 = enc(WNAT, T_HOST, 7);
pub const HOST_SYSENTER_ESP: u32 = enc(WNAT, T_HOST, 8);
pub const HOST_SYSENTER_EIP: u32 = enc(WNAT, T_HOST, 9);
pub const HOST_RSP: u32 = enc(WNAT, T_HOST, 10);
pub const HOST_RIP: u32 = enc(WNAT, T_HOST, 11);

/// (selector, limit, access rights, base) fields of the guest segment registers in `Sregs` order plus TR and LDTR.
pub const SEG_ES: [u32; 4] = [GUEST_ES_SEL, GUEST_ES_LIMIT, GUEST_ES_AR, GUEST_ES_BASE];
pub const SEG_CS: [u32; 4] = [GUEST_CS_SEL, GUEST_CS_LIMIT, GUEST_CS_AR, GUEST_CS_BASE];
pub const SEG_SS: [u32; 4] = [GUEST_SS_SEL, GUEST_SS_LIMIT, GUEST_SS_AR, GUEST_SS_BASE];
pub const SEG_DS: [u32; 4] = [GUEST_DS_SEL, GUEST_DS_LIMIT, GUEST_DS_AR, GUEST_DS_BASE];
pub const SEG_FS: [u32; 4] = [GUEST_FS_SEL, GUEST_FS_LIMIT, GUEST_FS_AR, GUEST_FS_BASE];
pub const SEG_GS: [u32; 4] = [GUEST_GS_SEL, GUEST_GS_LIMIT, GUEST_GS_AR, GUEST_GS_BASE];
pub const SEG_LDTR: [u32; 4] = [GUEST_LDTR_SEL, GUEST_LDTR_LIMIT, GUEST_LDTR_AR, GUEST_LDTR_BASE];
pub const SEG_TR: [u32; 4] = [GUEST_TR_SEL, GUEST_TR_LIMIT, GUEST_TR_AR, GUEST_TR_BASE];

// ---- control bits ----
pub const PIN_EXT_INTR_EXIT: u32 = 1 << 0;
pub const PIN_NMI_EXIT: u32 = 1 << 3;
pub const PIN_VIRTUAL_NMI: u32 = 1 << 5;

pub const PROC_INTR_WINDOW: u32 = 1 << 2;
pub const PROC_HLT_EXIT: u32 = 1 << 7;
pub const PROC_INVLPG_EXIT: u32 = 1 << 9;
pub const PROC_MWAIT_EXIT: u32 = 1 << 10;
pub const PROC_RDPMC_EXIT: u32 = 1 << 11;
pub const PROC_CR3_LOAD_EXIT: u32 = 1 << 15;
pub const PROC_CR3_STORE_EXIT: u32 = 1 << 16;
pub const PROC_CR8_LOAD_EXIT: u32 = 1 << 19;
pub const PROC_CR8_STORE_EXIT: u32 = 1 << 20;
pub const PROC_MOV_DR_EXIT: u32 = 1 << 23;
pub const PROC_UNCOND_IO_EXIT: u32 = 1 << 24;
pub const PROC_USE_IO_BITMAPS: u32 = 1 << 25;
pub const PROC_USE_MSR_BITMAPS: u32 = 1 << 28;
pub const PROC_MONITOR_EXIT: u32 = 1 << 29;
pub const PROC_SECONDARY: u32 = 1 << 31;

pub const PROC2_EPT: u32 = 1 << 1;
pub const PROC2_VPID: u32 = 1 << 5;
pub const PROC2_WBINVD_EXIT: u32 = 1 << 6;
pub const PROC2_UNRESTRICTED: u32 = 1 << 7;

pub const EXIT_SAVE_DEBUG: u32 = 1 << 2;
pub const EXIT_HOST_64: u32 = 1 << 9;
pub const EXIT_ACK_INTR: u32 = 1 << 15;
pub const EXIT_SAVE_PAT: u32 = 1 << 18;
pub const EXIT_LOAD_PAT: u32 = 1 << 19;
pub const EXIT_SAVE_EFER: u32 = 1 << 20;
pub const EXIT_LOAD_EFER: u32 = 1 << 21;

pub const ENTRY_LOAD_DEBUG: u32 = 1 << 2;
pub const ENTRY_IA32E: u32 = 1 << 9;
pub const ENTRY_LOAD_PAT: u32 = 1 << 14;
pub const ENTRY_LOAD_EFER: u32 = 1 << 15;

/// Settle a control word against its capability MSR: bits 0..31 of the MSR are the settings that must be 1, bits
/// 32..63 the settings that may be 1.  `required` bits must end up set, `optional` bits are set where allowed.
/// `Err(missing)`: required features the CPU does not offer.
pub fn adjust_controls(cap: u64, required: u32, optional: u32) -> Result<u32, u32> {
    let must1 = cap as u32;
    let may1 = (cap >> 32) as u32;
    let v = (required | optional | must1) & may1;
    let missing = required & !v;
    if missing != 0 { Err(missing) } else { Ok(v) }
}

/// Is a CR0/CR4 value allowed in VMX operation?  Bits set in FIXED0 must be 1, bits clear in FIXED1 must be 0.
pub fn cr_valid(value: u64, fixed0: u64, fixed1: u64) -> bool {
    value & fixed0 == fixed0 && value & !fixed1 == 0
}

// ---- exit reasons (basic reason, bits 0..15) ----
pub const REASON_EXCEPTION_NMI: u32 = 0;
pub const REASON_EXT_INTR: u32 = 1;
pub const REASON_TRIPLE_FAULT: u32 = 2;
pub const REASON_INIT: u32 = 3;
pub const REASON_INTR_WINDOW: u32 = 7;
pub const REASON_TASK_SWITCH: u32 = 9;
pub const REASON_CPUID: u32 = 10;
pub const REASON_GETSEC: u32 = 11;
pub const REASON_HLT: u32 = 12;
pub const REASON_INVD: u32 = 13;
pub const REASON_RDPMC: u32 = 15;
pub const REASON_VMCALL: u32 = 18;
pub const REASON_VMXON: u32 = 27;
pub const REASON_CR_ACCESS: u32 = 28;
pub const REASON_DR_ACCESS: u32 = 29;
pub const REASON_IO: u32 = 30;
pub const REASON_RDMSR: u32 = 31;
pub const REASON_WRMSR: u32 = 32;
pub const REASON_INVALID_GUEST_STATE: u32 = 33;
pub const REASON_MSR_LOAD_FAIL: u32 = 34;
pub const REASON_MWAIT: u32 = 36;
pub const REASON_MONITOR: u32 = 39;
pub const REASON_MCE_DURING_ENTRY: u32 = 41;
pub const REASON_EPT_VIOLATION: u32 = 48;
pub const REASON_EPT_MISCONFIG: u32 = 49;
pub const REASON_INVEPT: u32 = 50;
pub const REASON_RDTSCP: u32 = 51;
pub const REASON_INVVPID: u32 = 53;
pub const REASON_WBINVD: u32 = 54;
pub const REASON_XSETBV: u32 = 55;
pub const REASON_RDRAND: u32 = 57;
pub const REASON_INVPCID: u32 = 58;
pub const REASON_VMFUNC: u32 = 59;
pub const REASON_ENCLS: u32 = 60;
pub const REASON_RDSEED: u32 = 61;
pub const REASON_XSAVES: u32 = 63;
pub const REASON_XRSTORS: u32 = 64;
/// Bit 31 of the exit reason: the VM entry itself failed.
pub const REASON_ENTRY_FAILED: u32 = 1 << 31;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitClass {
    /// Exception or NMI: the interruption information says which.
    ExceptionOrNmi,
    HostInterrupt,
    InterruptWindow,
    Cpuid,
    Hlt,
    Io,
    Rdmsr,
    Wrmsr,
    CrAccess,
    DrAccess,
    EptViolation,
    TripleFault,
    /// INVD / WBINVD: skipped as a no-op.
    Nop,
    /// An instruction the guest may not use: answered with #UD.
    Undefined,
    TaskSwitch,
    /// The VM entry failed (invalid guest state, MSR loading, machine check).
    EntryFailure,
    /// EPT misconfiguration and anything else the hypervisor has no answer for.
    Unknown,
}

pub fn classify(reason: u32) -> ExitClass {
    if reason & REASON_ENTRY_FAILED != 0 {
        return ExitClass::EntryFailure;
    }
    match reason & 0xffff {
        REASON_EXCEPTION_NMI => ExitClass::ExceptionOrNmi,
        REASON_EXT_INTR | REASON_INIT => ExitClass::HostInterrupt,
        REASON_TRIPLE_FAULT => ExitClass::TripleFault,
        REASON_INTR_WINDOW => ExitClass::InterruptWindow,
        REASON_TASK_SWITCH => ExitClass::TaskSwitch,
        REASON_CPUID => ExitClass::Cpuid,
        REASON_HLT => ExitClass::Hlt,
        REASON_INVD | REASON_WBINVD => ExitClass::Nop,
        REASON_CR_ACCESS => ExitClass::CrAccess,
        REASON_DR_ACCESS => ExitClass::DrAccess,
        REASON_IO => ExitClass::Io,
        REASON_RDMSR => ExitClass::Rdmsr,
        REASON_WRMSR => ExitClass::Wrmsr,
        REASON_EPT_VIOLATION => ExitClass::EptViolation,
        REASON_INVALID_GUEST_STATE | REASON_MSR_LOAD_FAIL | REASON_MCE_DURING_ENTRY => ExitClass::EntryFailure,
        REASON_GETSEC | REASON_RDPMC | REASON_VMCALL..=REASON_VMXON | REASON_MWAIT | REASON_MONITOR | REASON_INVEPT
        | REASON_RDTSCP | REASON_INVVPID | REASON_XSETBV | REASON_RDRAND | REASON_INVPCID | REASON_VMFUNC | REASON_ENCLS
        | REASON_RDSEED | REASON_XSAVES | REASON_XRSTORS => ExitClass::Undefined,
        _ => ExitClass::Unknown,
    }
}

/// Decoded exit qualification of an I/O instruction exit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IoInfo {
    pub port: u16,
    pub size: u8,
    pub is_in: bool,
    pub string: bool,
    pub rep: bool,
}

pub fn decode_io(q: u64) -> IoInfo {
    IoInfo { port: (q >> 16) as u16, size: ((q & 7) + 1).min(4) as u8, is_in: q & (1 << 3) != 0, string: q & (1 << 4) != 0, rep: q & (1 << 5) != 0 }
}

/// Decoded exit qualification of a control-register access.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CrAccess {
    /// `mov %gpr, %crN`
    Write { cr: u8, gpr: u8 },
    /// `mov %crN, %gpr`
    Read { cr: u8, gpr: u8 },
    Clts,
    /// LMSW with the source operand's low 16 bits.
    Lmsw(u16),
}

pub fn decode_cr(q: u64) -> CrAccess {
    let cr = (q & 0xf) as u8;
    let gpr = (q >> 8 & 0xf) as u8;
    match q >> 4 & 3 {
        0 => CrAccess::Write { cr, gpr },
        1 => CrAccess::Read { cr, gpr },
        2 => CrAccess::Clts,
        _ => CrAccess::Lmsw((q >> 16) as u16),
    }
}

/// Decoded exit qualification of a MOV DR exit: (debug register, general register, true = write to DRn).
pub fn decode_dr(q: u64) -> (u8, u8, bool) {
    ((q & 7) as u8, (q >> 8 & 0xf) as u8, q & (1 << 4) == 0)
}

/// EPT violation qualification: (was a write, was an instruction fetch).
pub fn decode_ept(q: u64) -> (bool, bool) {
    (q & 2 != 0, q & 4 != 0)
}

/// Interruption information (VM-entry injection, VM-exit and IDT-vectoring information share the low bits).
pub const INTR_VALID: u32 = 1 << 31;
pub const INTR_ERR: u32 = 1 << 11;
pub const INTR_TYPE_EXT: u32 = 0 << 8;
pub const INTR_TYPE_NMI: u32 = 2 << 8;
pub const INTR_TYPE_HW_EXC: u32 = 3 << 8;

// Interruptibility state.
pub const INTB_STI: u32 = 1 << 0;
pub const INTB_MOV_SS: u32 = 1 << 1;

/// The MSR bitmap page: read bitmaps for 0..0x1fff and 0xc0000000..0xc0001fff at 0 and 0x400, write bitmaps at
/// 0x800 and 0xc00.  Returns (byte offset of the read bit, bit); the write bit is 0x800 bytes further.
pub fn msr_bitmap_pos(msr: u32) -> Option<(usize, u8)> {
    let (base, index) = match msr {
        0..=0x1fff => (0usize, msr),
        0xc000_0000..=0xc000_1fff => (0x400, msr - 0xc000_0000),
        _ => return None,
    };
    Some((base + (index / 8) as usize, (index % 8) as u8))
}

/// MSRs the guest accesses directly: their guest values live in VMCS guest-state fields.
pub const MSR_PASSTHROUGH: [u32; 5] = [0xc000_0100, 0xc000_0101, 0x174, 0x175, 0x176];

/// Fill a 4 KiB MSR bitmap: every MSR exits except `MSR_PASSTHROUGH`.
pub fn fill_msr_bitmap(map: &mut [u8]) {
    map.fill(0xff);
    for &m in &MSR_PASSTHROUGH {
        if let Some((byte, bit)) = msr_bitmap_pos(m)
            && byte + 0x800 < map.len()
        {
            map[byte] &= !(1 << bit);
            map[byte + 0x800] &= !(1 << bit);
        }
    }
}
