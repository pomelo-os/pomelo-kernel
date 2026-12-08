// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The Linux KVM user-space ABI subset Pomelo implements: ioctl numbers, structure layouts (x86_64), exit reasons.
//!
//! Everything here is plain data and arithmetic (no kernel dependencies) so that `tools/virt-host` can test the
//! layouts on the build machine.  Written from the public ABI description (Documentation/virt/kvm/api.rst and the
//! exported `linux/kvm.h` layouts); no Linux code is copied.

pub const KVM_API_VERSION: u64 = 12;

const fn io(nr: u32) -> u32 {
    0xAE00 | nr
}
const fn ior(nr: u32, size: u32) -> u32 {
    0x8000_0000 | size << 16 | 0xAE00 | nr
}
const fn iow(nr: u32, size: u32) -> u32 {
    0x4000_0000 | size << 16 | 0xAE00 | nr
}
const fn iowr(nr: u32, size: u32) -> u32 {
    0xC000_0000 | size << 16 | 0xAE00 | nr
}

// System ioctls (/dev/kvm).
pub const KVM_GET_API_VERSION: u32 = io(0x00);
pub const KVM_CREATE_VM: u32 = io(0x01);
pub const KVM_GET_MSR_INDEX_LIST: u32 = iowr(0x02, 4);
pub const KVM_CHECK_EXTENSION: u32 = io(0x03);
pub const KVM_GET_VCPU_MMAP_SIZE: u32 = io(0x04);
pub const KVM_GET_SUPPORTED_CPUID: u32 = iowr(0x05, 8);
// VM ioctls.
pub const KVM_CREATE_VCPU: u32 = io(0x41);
pub const KVM_SET_USER_MEMORY_REGION: u32 = iow(0x46, 32);
pub const KVM_SET_TSS_ADDR: u32 = io(0x47);
pub const KVM_SET_IDENTITY_MAP_ADDR: u32 = iow(0x48, 8);
pub const KVM_CREATE_IRQCHIP: u32 = io(0x60);
pub const KVM_GET_TSC_KHZ: u32 = io(0xa3);
// vCPU ioctls.
pub const KVM_RUN: u32 = io(0x80);
pub const KVM_GET_REGS: u32 = ior(0x81, REGS_SIZE as u32);
pub const KVM_SET_REGS: u32 = iow(0x82, REGS_SIZE as u32);
pub const KVM_GET_SREGS: u32 = ior(0x83, SREGS_SIZE as u32);
pub const KVM_SET_SREGS: u32 = iow(0x84, SREGS_SIZE as u32);
pub const KVM_INTERRUPT: u32 = iow(0x86, 4);
pub const KVM_GET_MSRS: u32 = iowr(0x88, 8);
pub const KVM_SET_MSRS: u32 = iow(0x89, 8);
pub const KVM_GET_FPU: u32 = ior(0x8c, FPU_SIZE as u32);
pub const KVM_SET_FPU: u32 = iow(0x8d, FPU_SIZE as u32);
pub const KVM_SET_CPUID2: u32 = iow(0x90, 8);
pub const KVM_GET_CPUID2: u32 = iowr(0x91, 8);
pub const KVM_GET_MP_STATE: u32 = ior(0x98, 4);
pub const KVM_SET_MP_STATE: u32 = iow(0x99, 4);

// Capabilities (KVM_CHECK_EXTENSION).
pub const KVM_CAP_IRQCHIP: u64 = 0;
pub const KVM_CAP_HLT: u64 = 1;
pub const KVM_CAP_USER_MEMORY: u64 = 3;
pub const KVM_CAP_SET_TSS_ADDR: u64 = 4;
pub const KVM_CAP_EXT_CPUID: u64 = 7;
pub const KVM_CAP_NR_VCPUS: u64 = 9;
pub const KVM_CAP_NR_MEMSLOTS: u64 = 10;
pub const KVM_CAP_MP_STATE: u64 = 14;
pub const KVM_CAP_SYNC_MMU: u64 = 16;
pub const KVM_CAP_DESTROY_MEMORY_REGION_WORKS: u64 = 21;
pub const KVM_CAP_JOIN_MEMORY_REGIONS_WORKS: u64 = 30;
pub const KVM_CAP_UNRESTRICTED_GUEST: u64 = 34;
pub const KVM_CAP_SET_IDENTITY_MAP_ADDR: u64 = 37;
pub const KVM_CAP_READONLY_MEM: u64 = 81;
pub const KVM_CAP_MAX_VCPUS: u64 = 66;
pub const KVM_CAP_MAX_VCPU_ID: u64 = 128;
pub const KVM_CAP_IMMEDIATE_EXIT: u64 = 136;

// Exit reasons (kvm_run.exit_reason).
pub const KVM_EXIT_UNKNOWN: u32 = 0;
pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_IRQ_WINDOW_OPEN: u32 = 7;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_FAIL_ENTRY: u32 = 9;
pub const KVM_EXIT_INTR: u32 = 10;
pub const KVM_EXIT_INTERNAL_ERROR: u32 = 17;
pub const KVM_EXIT_IO_IN: u8 = 0;
pub const KVM_EXIT_IO_OUT: u8 = 1;
pub const KVM_INTERNAL_ERROR_EMULATION: u32 = 1;
pub const KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON: u32 = 4;

pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1;
pub const KVM_MEM_READONLY: u32 = 2;

pub const KVM_MP_STATE_RUNNABLE: u32 = 0;
pub const KVM_MP_STATE_HALTED: u32 = 3;

/// The mmap of a vCPU descriptor: page 0 is `struct kvm_run`, page 1 the port-I/O data page.
pub const RUN_PAGES: usize = 2;
pub const PIO_OFFSET: u64 = 4096;

// `struct kvm_run` field offsets.
pub mod run {
    pub const REQUEST_INTERRUPT_WINDOW: usize = 0;
    pub const IMMEDIATE_EXIT: usize = 1;
    pub const EXIT_REASON: usize = 8;
    pub const READY_FOR_INTERRUPT_INJECTION: usize = 12;
    pub const IF_FLAG: usize = 13;
    pub const FLAGS: usize = 14;
    pub const CR8: usize = 16;
    pub const APIC_BASE: usize = 24;
    /// Start of the exit union (256 bytes).
    pub const UNION: usize = 32;
    pub const IO_DIRECTION: usize = 32;
    pub const IO_SIZE: usize = 33;
    pub const IO_PORT: usize = 34;
    pub const IO_COUNT: usize = 36;
    pub const IO_DATA_OFFSET: usize = 40;
    pub const MMIO_PHYS_ADDR: usize = 32;
    pub const MMIO_DATA: usize = 40;
    pub const MMIO_LEN: usize = 48;
    pub const MMIO_IS_WRITE: usize = 52;
    pub const FAIL_REASON: usize = 32;
    pub const FAIL_CPU: usize = 40;
    pub const HW_EXIT_REASON: usize = 32;
    pub const INTERNAL_SUBERROR: usize = 32;
    pub const INTERNAL_NDATA: usize = 36;
    pub const INTERNAL_DATA: usize = 40;
    pub const UNION_END: usize = 288;
}

/// General-purpose registers in hardware encoding order (ModRM numbering): rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15.
pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Regs {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
}

pub const REGS_SIZE: usize = 144;
/// Position of each `struct kvm_regs` member (rax, rbx, rcx, rdx, rsi, rdi, rsp, rbp, r8..r15) in `Regs::gpr`.
const KVM_REG_ORDER: [usize; 16] = [RAX, RBX, RCX, RDX, RSI, RDI, RSP, RBP, 8, 9, 10, 11, 12, 13, 14, 15];

fn get64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}
fn get32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn get16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

impl Regs {
    pub fn to_bytes(&self) -> [u8; REGS_SIZE] {
        let mut b = [0u8; REGS_SIZE];
        for (i, &r) in KVM_REG_ORDER.iter().enumerate() {
            put64(&mut b, i * 8, self.gpr[r]);
        }
        put64(&mut b, 128, self.rip);
        put64(&mut b, 136, self.rflags);
        b
    }
    pub fn from_bytes(b: &[u8; REGS_SIZE]) -> Regs {
        let mut r = Regs::default();
        for (i, &g) in KVM_REG_ORDER.iter().enumerate() {
            r.gpr[g] = get64(b, i * 8);
        }
        r.rip = get64(b, 128);
        r.rflags = get64(b, 136);
        r
    }
}

/// `struct kvm_segment` (24 bytes).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Seg {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub typ: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
}

impl Seg {
    fn put(&self, b: &mut [u8], o: usize) {
        put64(b, o, self.base);
        put32(b, o + 8, self.limit);
        put16(b, o + 12, self.selector);
        b[o + 14] = self.typ;
        b[o + 15] = self.present;
        b[o + 16] = self.dpl;
        b[o + 17] = self.db;
        b[o + 18] = self.s;
        b[o + 19] = self.l;
        b[o + 20] = self.g;
        b[o + 21] = self.avl;
        b[o + 22] = self.unusable;
    }
    fn get(b: &[u8], o: usize) -> Seg {
        Seg {
            base: get64(b, o),
            limit: get32(b, o + 8),
            selector: get16(b, o + 12),
            typ: b[o + 14] & 0xf,
            present: b[o + 15] & 1,
            dpl: b[o + 16] & 3,
            db: b[o + 17] & 1,
            s: b[o + 18] & 1,
            l: b[o + 19] & 1,
            g: b[o + 20] & 1,
            avl: b[o + 21] & 1,
            unusable: b[o + 22] & 1,
        }
    }
    /// The 12-bit attribute word of an AMD VMCB segment: type, S, DPL, P in bits 0..7; AVL, L, D/B, G in bits 8..11.
    pub fn svm_attrib(&self) -> u16 {
        if self.unusable != 0 {
            return 0;
        }
        (self.typ as u16 & 0xf)
            | (self.s as u16 & 1) << 4
            | (self.dpl as u16 & 3) << 5
            | (self.present as u16 & 1) << 7
            | (self.avl as u16 & 1) << 8
            | (self.l as u16 & 1) << 9
            | (self.db as u16 & 1) << 10
            | (self.g as u16 & 1) << 11
    }
    pub fn set_svm_attrib(&mut self, a: u16) {
        self.typ = (a & 0xf) as u8;
        self.s = (a >> 4 & 1) as u8;
        self.dpl = (a >> 5 & 3) as u8;
        self.present = (a >> 7 & 1) as u8;
        self.avl = (a >> 8 & 1) as u8;
        self.l = (a >> 9 & 1) as u8;
        self.db = (a >> 10 & 1) as u8;
        self.g = (a >> 11 & 1) as u8;
        self.unusable = (self.present == 0) as u8;
    }
    /// The access-rights word of an Intel VMCS segment: bits 0..7 as in a descriptor, AVL 12, L 13, D/B 14, G 15,
    /// "unusable" 16.
    pub fn vmx_ar(&self) -> u32 {
        if self.unusable != 0 || self.present == 0 {
            return 1 << 16;
        }
        (self.typ as u32 & 0xf)
            | (self.s as u32 & 1) << 4
            | (self.dpl as u32 & 3) << 5
            | 1 << 7
            | (self.avl as u32 & 1) << 12
            | (self.l as u32 & 1) << 13
            | (self.db as u32 & 1) << 14
            | (self.g as u32 & 1) << 15
    }
    pub fn set_vmx_ar(&mut self, a: u32) {
        self.unusable = (a >> 16 & 1) as u8;
        self.typ = (a & 0xf) as u8;
        self.s = (a >> 4 & 1) as u8;
        self.dpl = (a >> 5 & 3) as u8;
        self.present = ((a >> 7 & 1) as u8) & !self.unusable & 1;
        self.avl = (a >> 12 & 1) as u8;
        self.l = (a >> 13 & 1) as u8;
        self.db = (a >> 14 & 1) as u8;
        self.g = (a >> 15 & 1) as u8;
    }
}

/// `struct kvm_dtable` (16 bytes).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Dtable {
    pub base: u64,
    pub limit: u16,
}

/// `struct kvm_sregs` (312 bytes).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Sregs {
    pub cs: Seg,
    pub ds: Seg,
    pub es: Seg,
    pub fs: Seg,
    pub gs: Seg,
    pub ss: Seg,
    pub tr: Seg,
    pub ldt: Seg,
    pub gdt: Dtable,
    pub idt: Dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

pub const SREGS_SIZE: usize = 312;

impl Sregs {
    pub fn to_bytes(&self) -> [u8; SREGS_SIZE] {
        let mut b = [0u8; SREGS_SIZE];
        for (i, s) in [&self.cs, &self.ds, &self.es, &self.fs, &self.gs, &self.ss, &self.tr, &self.ldt].iter().enumerate() {
            s.put(&mut b, i * 24);
        }
        put64(&mut b, 192, self.gdt.base);
        put16(&mut b, 200, self.gdt.limit);
        put64(&mut b, 208, self.idt.base);
        put16(&mut b, 216, self.idt.limit);
        for (i, v) in [self.cr0, self.cr2, self.cr3, self.cr4, self.cr8, self.efer, self.apic_base].iter().enumerate() {
            put64(&mut b, 224 + i * 8, *v);
        }
        for (i, v) in self.interrupt_bitmap.iter().enumerate() {
            put64(&mut b, 280 + i * 8, *v);
        }
        b
    }
    pub fn from_bytes(b: &[u8; SREGS_SIZE]) -> Sregs {
        let seg = |i: usize| Seg::get(b, i * 24);
        Sregs {
            cs: seg(0),
            ds: seg(1),
            es: seg(2),
            fs: seg(3),
            gs: seg(4),
            ss: seg(5),
            tr: seg(6),
            ldt: seg(7),
            gdt: Dtable { base: get64(b, 192), limit: get16(b, 200) },
            idt: Dtable { base: get64(b, 208), limit: get16(b, 216) },
            cr0: get64(b, 224),
            cr2: get64(b, 232),
            cr3: get64(b, 240),
            cr4: get64(b, 248),
            cr8: get64(b, 256),
            efer: get64(b, 264),
            apic_base: get64(b, 272),
            interrupt_bitmap: [get64(b, 280), get64(b, 288), get64(b, 296), get64(b, 304)],
        }
    }
}

/// `struct kvm_userspace_memory_region` (32 bytes).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct MemRegion {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

impl MemRegion {
    pub fn from_bytes(b: &[u8; 32]) -> MemRegion {
        MemRegion { slot: get32(b, 0), flags: get32(b, 4), guest_phys_addr: get64(b, 8), memory_size: get64(b, 16), userspace_addr: get64(b, 24) }
    }
}

/// `struct kvm_cpuid_entry2` (40 bytes).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct CpuidEntry {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

pub const CPUID_ENTRY_SIZE: usize = 40;
pub const KVM_CPUID_FLAG_SIGNIFCANT_INDEX: u32 = 1;
pub const KVM_MAX_CPUID_ENTRIES: usize = 256;

impl CpuidEntry {
    pub fn to_bytes(&self) -> [u8; CPUID_ENTRY_SIZE] {
        let mut b = [0u8; CPUID_ENTRY_SIZE];
        for (i, v) in [self.function, self.index, self.flags, self.eax, self.ebx, self.ecx, self.edx].iter().enumerate() {
            put32(&mut b, i * 4, *v);
        }
        b
    }
    pub fn from_bytes(b: &[u8]) -> CpuidEntry {
        CpuidEntry { function: get32(b, 0), index: get32(b, 4), flags: get32(b, 8), eax: get32(b, 12), ebx: get32(b, 16), ecx: get32(b, 20), edx: get32(b, 24) }
    }
}

pub const FPU_SIZE: usize = 416;

/// `struct kvm_fpu` from an FXSAVE image (the first 512 bytes of the XSAVE area).
pub fn fpu_from_fxsave(fx: &[u8]) -> [u8; FPU_SIZE] {
    let mut b = [0u8; FPU_SIZE];
    b[0..128].copy_from_slice(&fx[32..160]); // fpr[8][16]
    b[128..130].copy_from_slice(&fx[0..2]); // fcw
    b[130..132].copy_from_slice(&fx[2..4]); // fsw
    b[132] = fx[4]; // abridged tag word
    b[134..136].copy_from_slice(&fx[6..8]); // last opcode
    b[136..144].copy_from_slice(&fx[8..16]); // last ip
    b[144..152].copy_from_slice(&fx[16..24]); // last dp
    b[152..408].copy_from_slice(&fx[160..416]); // xmm[16][16]
    b[408..412].copy_from_slice(&fx[24..28]); // mxcsr
    b
}

/// Write a `struct kvm_fpu` into an FXSAVE image; `mxcsr_mask` strips reserved MXCSR bits (they make XRSTOR fault).
pub fn fpu_to_fxsave(b: &[u8; FPU_SIZE], fx: &mut [u8], mxcsr_mask: u32) {
    fx[32..160].copy_from_slice(&b[0..128]);
    // Bytes 10..15 of each x87 register slot are reserved in the FXSAVE format.
    for i in 0..8 {
        fx[32 + i * 16 + 10..32 + i * 16 + 16].fill(0);
    }
    fx[0..2].copy_from_slice(&b[128..130]);
    fx[2..4].copy_from_slice(&b[130..132]);
    fx[4] = b[132];
    fx[5] = 0;
    fx[6..8].copy_from_slice(&b[134..136]);
    fx[8..16].copy_from_slice(&b[136..144]);
    fx[16..24].copy_from_slice(&b[144..152]);
    fx[160..416].copy_from_slice(&b[152..408]);
    let mxcsr = get32(b, 408) & mxcsr_mask;
    fx[24..28].copy_from_slice(&mxcsr.to_le_bytes());
}
