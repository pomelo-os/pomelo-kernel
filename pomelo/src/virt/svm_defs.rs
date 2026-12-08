// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AMD SVM constants: VMCB layout, intercept bits, exit codes, the MSR permission map layout (AMD64 Architecture
//! Programmer's Manual volume 2, chapter 15 and appendix B/C).  Plain data, host-testable.

// ---- VMCB control area (offsets from the start of the VMCB page) ----
pub const INTERCEPT_CR: usize = 0x000; // bits 0..15 read CRn, 16..31 write CRn
pub const INTERCEPT_DR: usize = 0x004; // bits 0..15 read DRn, 16..31 write DRn
pub const INTERCEPT_EXC: usize = 0x008;
pub const INTERCEPT_3: usize = 0x00c;
pub const INTERCEPT_4: usize = 0x010;
pub const INTERCEPT_5: usize = 0x014;
pub const IOPM_BASE_PA: usize = 0x040;
pub const MSRPM_BASE_PA: usize = 0x048;
pub const TSC_OFFSET: usize = 0x050;
pub const GUEST_ASID: usize = 0x058;
pub const TLB_CONTROL: usize = 0x05c;
pub const V_INTR: usize = 0x060;
pub const INT_SHADOW: usize = 0x068;
pub const EXITCODE: usize = 0x070;
pub const EXITINFO1: usize = 0x078;
pub const EXITINFO2: usize = 0x080;
pub const EXITINTINFO: usize = 0x088;
pub const NP_ENABLE: usize = 0x090;
pub const EVENTINJ: usize = 0x0a8;
pub const N_CR3: usize = 0x0b0;
pub const VMCB_CLEAN: usize = 0x0c0;
pub const NRIP: usize = 0x0c8;
pub const INSN_LEN: usize = 0x0d0;
pub const INSN_BYTES: usize = 0x0d1;

// ---- VMCB state save area ----
pub const SAVE: usize = 0x400;
pub const SEG_ES: usize = SAVE;
pub const SEG_CS: usize = SAVE + 0x10;
pub const SEG_SS: usize = SAVE + 0x20;
pub const SEG_DS: usize = SAVE + 0x30;
pub const SEG_FS: usize = SAVE + 0x40;
pub const SEG_GS: usize = SAVE + 0x50;
pub const SEG_GDTR: usize = SAVE + 0x60;
pub const SEG_LDTR: usize = SAVE + 0x70;
pub const SEG_IDTR: usize = SAVE + 0x80;
pub const SEG_TR: usize = SAVE + 0x90;
pub const CPL: usize = SAVE + 0xcb;
pub const EFER: usize = SAVE + 0xd0;
pub const CR4: usize = SAVE + 0x148;
pub const CR3: usize = SAVE + 0x150;
pub const CR0: usize = SAVE + 0x158;
pub const DR7: usize = SAVE + 0x160;
pub const DR6: usize = SAVE + 0x168;
pub const RFLAGS: usize = SAVE + 0x170;
pub const RIP: usize = SAVE + 0x178;
pub const RSP: usize = SAVE + 0x1d8;
pub const RAX: usize = SAVE + 0x1f8;
pub const STAR: usize = SAVE + 0x200;
pub const LSTAR: usize = SAVE + 0x208;
pub const CSTAR: usize = SAVE + 0x210;
pub const SFMASK: usize = SAVE + 0x218;
pub const KERNEL_GS_BASE: usize = SAVE + 0x220;
pub const SYSENTER_CS: usize = SAVE + 0x228;
pub const SYSENTER_ESP: usize = SAVE + 0x230;
pub const SYSENTER_EIP: usize = SAVE + 0x238;
pub const CR2: usize = SAVE + 0x240;
pub const G_PAT: usize = SAVE + 0x268;

// Segment register layout inside the save area.
pub const SEG_SELECTOR: usize = 0;
pub const SEG_ATTRIB: usize = 2;
pub const SEG_LIMIT: usize = 4;
pub const SEG_BASE: usize = 8;

// ---- intercept word 3 (offset 0x00c) ----
pub const I3_INTR: u32 = 1 << 0;
pub const I3_NMI: u32 = 1 << 1;
pub const I3_SMI: u32 = 1 << 2;
pub const I3_INIT: u32 = 1 << 3;
pub const I3_VINTR: u32 = 1 << 4;
pub const I3_RDPMC: u32 = 1 << 15;
pub const I3_CPUID: u32 = 1 << 18;
pub const I3_RSM: u32 = 1 << 19;
pub const I3_INVD: u32 = 1 << 22;
pub const I3_HLT: u32 = 1 << 24;
pub const I3_INVLPGA: u32 = 1 << 26;
pub const I3_IOIO: u32 = 1 << 27;
pub const I3_MSR: u32 = 1 << 28;
pub const I3_TASK_SWITCH: u32 = 1 << 29;
pub const I3_FERR_FREEZE: u32 = 1 << 30;
pub const I3_SHUTDOWN: u32 = 1 << 31;
/// Everything a guest is never allowed to do unobserved.
pub const I3_ALWAYS: u32 = I3_INTR | I3_NMI | I3_SMI | I3_INIT | I3_RDPMC | I3_CPUID | I3_RSM | I3_INVD | I3_HLT | I3_INVLPGA | I3_IOIO | I3_MSR | I3_TASK_SWITCH | I3_FERR_FREEZE | I3_SHUTDOWN;

// ---- intercept word 4 (offset 0x010) ----
pub const I4_VMRUN: u32 = 1 << 0;
pub const I4_VMMCALL: u32 = 1 << 1;
pub const I4_VMLOAD: u32 = 1 << 2;
pub const I4_VMSAVE: u32 = 1 << 3;
pub const I4_STGI: u32 = 1 << 4;
pub const I4_CLGI: u32 = 1 << 5;
pub const I4_SKINIT: u32 = 1 << 6;
pub const I4_RDTSCP: u32 = 1 << 7;
pub const I4_ICEBP: u32 = 1 << 8;
pub const I4_WBINVD: u32 = 1 << 9;
pub const I4_MONITOR: u32 = 1 << 10;
pub const I4_MWAIT: u32 = 1 << 11;
pub const I4_MWAIT_COND: u32 = 1 << 12;
pub const I4_XSETBV: u32 = 1 << 13;
pub const I4_RDPRU: u32 = 1 << 14;
pub const I4_ALWAYS: u32 = 0x7fff & !I4_ICEBP;
/// Word 5: INVLPGB, illegal INVLPGB, INVPCID, MCOMMIT, TLBSYNC.
pub const I5_ALWAYS: u32 = 0x1f;

/// Exceptions intercepted in every guest: #DB and #AC (a guest can otherwise keep the CPU inside exception
/// delivery microcode and starve the host of interrupts) and #MC (a machine check belongs to the host).
pub const EXC_ALWAYS: u32 = 1 << 1 | 1 << 17 | 1 << 18;

// V_INTR word (offset 0x060).
pub const V_IRQ: u64 = 1 << 8;
pub const V_IGN_TPR: u64 = 1 << 20;
pub const V_INTR_MASKING: u64 = 1 << 24;

// ---- exit codes ----
pub const EXIT_CR0_READ: u64 = 0x00;
pub const EXIT_CR15_WRITE: u64 = 0x1f;
pub const EXIT_DR0_READ: u64 = 0x20;
pub const EXIT_DR15_WRITE: u64 = 0x3f;
pub const EXIT_EXC0: u64 = 0x40;
pub const EXIT_EXC31: u64 = 0x5f;
pub const EXIT_INTR: u64 = 0x60;
pub const EXIT_NMI: u64 = 0x61;
pub const EXIT_SMI: u64 = 0x62;
pub const EXIT_INIT: u64 = 0x63;
pub const EXIT_VINTR: u64 = 0x64;
pub const EXIT_RDPMC: u64 = 0x6f;
pub const EXIT_CPUID: u64 = 0x72;
pub const EXIT_RSM: u64 = 0x73;
pub const EXIT_INVD: u64 = 0x76;
pub const EXIT_HLT: u64 = 0x78;
pub const EXIT_INVLPGA: u64 = 0x7a;
pub const EXIT_IOIO: u64 = 0x7b;
pub const EXIT_MSR: u64 = 0x7c;
pub const EXIT_TASK_SWITCH: u64 = 0x7d;
pub const EXIT_FERR_FREEZE: u64 = 0x7e;
pub const EXIT_SHUTDOWN: u64 = 0x7f;
pub const EXIT_VMRUN: u64 = 0x80;
pub const EXIT_RDPRU: u64 = 0x8e;
pub const EXIT_INVLPGB: u64 = 0xa0;
pub const EXIT_TLBSYNC: u64 = 0xa4;
pub const EXIT_NPF: u64 = 0x400;
pub const EXIT_INVALID: u64 = u64::MAX;

/// What an exit means to the vendor-neutral code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitClass {
    HostInterrupt,
    VirtualInterruptWindow,
    Cpuid,
    Hlt,
    Io,
    Msr,
    NestedPageFault,
    Shutdown,
    /// An intercepted exception (vector).
    Exception(u8),
    /// MOV to/from a debug register.
    DebugRegister,
    /// INVD / WBINVD: skipped as a no-op.
    Nop,
    /// An instruction the guest may not use: answered with #UD.
    Undefined,
    TaskSwitch,
    /// VMRUN rejected the VMCB.
    InvalidState,
    Unknown,
}

pub fn classify(code: u64) -> ExitClass {
    match code {
        EXIT_INTR | EXIT_NMI | EXIT_SMI | EXIT_INIT => ExitClass::HostInterrupt,
        EXIT_VINTR => ExitClass::VirtualInterruptWindow,
        EXIT_CPUID => ExitClass::Cpuid,
        EXIT_HLT => ExitClass::Hlt,
        EXIT_IOIO => ExitClass::Io,
        EXIT_MSR => ExitClass::Msr,
        EXIT_NPF => ExitClass::NestedPageFault,
        EXIT_SHUTDOWN => ExitClass::Shutdown,
        EXIT_EXC0..=EXIT_EXC31 => ExitClass::Exception((code - EXIT_EXC0) as u8),
        EXIT_DR0_READ..=EXIT_DR15_WRITE => ExitClass::DebugRegister,
        EXIT_INVD | 0x89 => ExitClass::Nop,
        EXIT_RDPMC | EXIT_RSM | EXIT_INVLPGA | EXIT_FERR_FREEZE | EXIT_VMRUN..=EXIT_RDPRU | EXIT_INVLPGB..=EXIT_TLBSYNC => {
            ExitClass::Undefined
        }
        EXIT_TASK_SWITCH => ExitClass::TaskSwitch,
        EXIT_INVALID => ExitClass::InvalidState,
        _ => ExitClass::Unknown,
    }
}

/// Decoded EXITINFO1 of an IOIO intercept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IoInfo {
    pub port: u16,
    pub size: u8,
    pub is_in: bool,
    pub string: bool,
    pub rep: bool,
}

pub fn decode_io(info1: u64) -> IoInfo {
    let size = if info1 & (1 << 4) != 0 {
        1
    } else if info1 & (1 << 5) != 0 {
        2
    } else {
        4
    };
    IoInfo { port: (info1 >> 16) as u16, size, is_in: info1 & 1 != 0, string: info1 & (1 << 2) != 0, rep: info1 & (1 << 3) != 0 }
}

/// Size of the MSR permission map (two pages) and the I/O permission map (three pages).
pub const MSRPM_SIZE: usize = 0x2000;
pub const IOPM_SIZE: usize = 0x3000;

/// Position of an MSR's two permission bits (read, then write) in the MSRPM: (byte offset, bit of the read bit).
/// `None`: the MSR is outside the three mapped ranges and always intercepted.
pub fn msrpm_pos(msr: u32) -> Option<(usize, u8)> {
    let (base, index) = match msr {
        0..=0x1fff => (0x000, msr),
        0xc000_0000..=0xc000_1fff => (0x800, msr - 0xc000_0000),
        0xc001_0000..=0xc001_1fff => (0x1000, msr - 0xc001_0000),
        _ => return None,
    };
    Some((base + (index as usize) / 4, ((index % 4) * 2) as u8))
}

/// MSRs a guest reads and writes directly: all of them are part of the VMCB state that VMRUN/VMLOAD/VMSAVE switch,
/// so the guest only ever touches its own copy.
pub const MSR_PASSTHROUGH: [u32; 10] = [
    0xc000_0100, // FS.base
    0xc000_0101, // GS.base
    0xc000_0102, // KernelGSbase
    0xc000_0081, // STAR
    0xc000_0082, // LSTAR
    0xc000_0083, // CSTAR
    0xc000_0084, // SFMASK
    0x174,       // SYSENTER_CS
    0x175,       // SYSENTER_ESP
    0x176,       // SYSENTER_EIP
];

/// Fill an MSR permission map: everything intercepted except `MSR_PASSTHROUGH`.
pub fn fill_msrpm(map: &mut [u8]) {
    map.fill(0xff);
    for &m in &MSR_PASSTHROUGH {
        if let Some((byte, bit)) = msrpm_pos(m)
            && byte < map.len()
        {
            map[byte] &= !(3 << bit);
        }
    }
}

/// Event injection / exit interrupt information word (the two share one format).
pub const EVT_VALID: u64 = 1 << 31;
pub const EVT_ERR: u64 = 1 << 11;
pub const EVT_TYPE_INTR: u64 = 0 << 8;
pub const EVT_TYPE_NMI: u64 = 2 << 8;
pub const EVT_TYPE_EXC: u64 = 3 << 8;
pub const EVT_TYPE_SOFT: u64 = 4 << 8;
