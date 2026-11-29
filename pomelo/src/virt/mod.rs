// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Hardware virtualisation: Pomelo as a host for guest virtual machines, driven through a Linux-KVM compatible
//! `/dev/kvm` (docs/virtualization.md).
//!
//! * `mod.rs`: detection, per-CPU enabling, boot options (`kvm=off`, `kvm.verbose=1`), `/proc/kvm`, the interface
//!   every backend implements.
//! * `vm.rs`: the vendor-neutral core (VMs, vCPUs, memory slots, the run loop, exit handling, emulation).
//! * `dev.rs`: the `/dev/kvm`, VM and vCPU descriptors and their ioctls.
//! * `svm.rs` / `vmx.rs`: AMD SVM with nested paging / Intel VMX with EPT.
//! * `abi.rs`, `mmu.rs`, `insn.rs`, `cpuid.rs`, `svm_defs.rs`, `vmx_defs.rs`: plain data and algorithms without
//!   kernel dependencies, unit-tested on the build host (`tools/virt-host`).

pub mod abi;
pub mod cpuid;
mod dev;
pub mod insn;
pub mod mmu;
mod svm;
pub mod svm_defs;
mod vm;
mod vmx;
pub mod vmx_defs;

use crate::arch::acpi::MAX_CPUS;
use crate::arch::cpu::cpuid as host_cpuid;
use crate::sync::RacyCell;
use alloc::string::String;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

pub use dev::{mmap, open};
pub use vm::mm_notify;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Vendor {
    None,
    Svm,
    Vmx,
}

static VENDOR: AtomicU8 = AtomicU8::new(0);
static VERBOSE: AtomicBool = AtomicBool::new(false);
/// CPUs on which the extension was enabled.
static ENABLED_CPUS: AtomicUsize = AtomicUsize::new(0);
/// A CPU failed to enable the extension: virtualisation stays off for the whole machine.
static CPU_FAILED: AtomicBool = AtomicBool::new(false);
/// Set once every online CPU is enabled (`finish`).
static USABLE: AtomicBool = AtomicBool::new(false);
/// Why virtualisation is not available (boot CPU, written once during single-threaded boot).
static REASON: RacyCell<&'static str> = RacyCell::new("not initialised");
pub static STAT_VMS: AtomicU64 = AtomicU64::new(0);
pub static STAT_VCPUS: AtomicU64 = AtomicU64::new(0);
pub static STAT_ENTRIES: AtomicU64 = AtomicU64::new(0);
pub static STAT_EXITS_HOST_INTR: AtomicU64 = AtomicU64::new(0);
pub static STAT_EXITS_IO: AtomicU64 = AtomicU64::new(0);
pub static STAT_EXITS_MMIO: AtomicU64 = AtomicU64::new(0);
pub static STAT_EXITS_FAULT: AtomicU64 = AtomicU64::new(0);
pub static STAT_PINNED: AtomicU64 = AtomicU64::new(0);
pub static STAT_ZAPS: AtomicU64 = AtomicU64::new(0);

pub fn vendor() -> Vendor {
    match VENDOR.load(Ordering::Relaxed) {
        1 => Vendor::Svm,
        2 => Vendor::Vmx,
        _ => Vendor::None,
    }
}

pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// Can guests be run (extension present, enabled on every online CPU, not switched off)?
pub fn usable() -> bool {
    USABLE.load(Ordering::Acquire)
}

/// Should `/proc/cpuinfo` show the `svm` / `vmx` flag?  Only when user space can really use it through /dev/kvm.
pub fn flag_usable(name: &str) -> bool {
    match name {
        "svm" => usable() && vendor() == Vendor::Svm,
        "vmx" => usable() && vendor() == Vendor::Vmx,
        _ => true,
    }
}

fn set_reason(r: &'static str) {
    // Safety: only the boot CPU writes, before the other CPUs and any reader exist.
    unsafe { *REASON.get() = r };
}

fn reason() -> &'static str {
    unsafe { *REASON.get() }
}

fn host_vendor_is(id: &[u8; 12]) -> bool {
    let (_, b, c, d) = host_cpuid(0, 0);
    let mut v = [0u8; 12];
    v[0..4].copy_from_slice(&b.to_le_bytes());
    v[4..8].copy_from_slice(&d.to_le_bytes());
    v[8..12].copy_from_slice(&c.to_le_bytes());
    &v == id
}

/// Boot CPU: detect and enable.  `kvm` / `verbose` are the values of `kvm=` and `kvm.verbose=`.
/// Call before the application processors start and before the leak baseline (the per-CPU areas are permanent).
pub fn init(kvm: Option<&str>, verbose: Option<&str>) {
    VERBOSE.store(verbose.is_some_and(|v| v != "0"), Ordering::Relaxed);
    if kvm == Some("off") {
        set_reason("disabled on the kernel command line (kvm=off)");
        println!("kvm: disabled on the kernel command line");
        return;
    }
    let amd = host_vendor_is(b"AuthenticAMD") || host_vendor_is(b"HygonGenuine");
    let intel = host_vendor_is(b"GenuineIntel") || host_vendor_is(b"CentaurHauls") || host_vendor_is(b"  Shanghai  ");
    let result = if amd {
        svm::init_bsp().map(|()| Vendor::Svm)
    } else if intel {
        vmx::init_bsp().map(|()| Vendor::Vmx)
    } else {
        Err("no SVM or VMX on this CPU vendor")
    };
    match result {
        Ok(v) => {
            VENDOR.store(if v == Vendor::Svm { 1 } else { 2 }, Ordering::Release);
            ENABLED_CPUS.store(1, Ordering::Release);
            set_reason("");
        }
        Err(why) => {
            set_reason(why);
            if VERBOSE.load(Ordering::Relaxed) {
                println!("kvm: not available: {why}");
            }
        }
    }
}

/// Application processor: enable what the boot CPU enabled.
pub fn init_ap() {
    let r = match vendor() {
        Vendor::Svm => svm::init_cpu(),
        Vendor::Vmx => vmx::init_cpu(),
        Vendor::None => return,
    };
    match r {
        Ok(()) => {
            // A processor restarted after a system sleep runs this again: it is not a new CPU.
            if !USABLE.load(Ordering::Acquire) {
                ENABLED_CPUS.fetch_add(1, Ordering::AcqRel);
            }
        }
        Err(_) => CPU_FAILED.store(true, Ordering::Release),
    }
}

// ---- system sleep (src/pm) ----

/// True while any virtual machine exists: the machine must not sleep under a running guest.
fn pm_busy() -> bool {
    vm::any_vm()
}

/// Before the machine sleeps.  Nothing to undo: SVM state of a CPU that goes to sleep is rebuilt by `pm_enter`
/// (AMD) and Intel VMX makes S3 refuse (see `pm_blocks_s3`).
fn pm_leave() {}

/// After the sleep (or an aborted one) on the CPU that ran it: write the SVM state a power cycle lost.  The other
/// CPUs get theirs back through `init_ap` when they are restarted.
fn pm_enter() {
    if vendor() == Vendor::Svm && USABLE.load(Ordering::Acquire) {
        let _ = svm::init_cpu();
    }
}

/// S3 turns the CPUs off.  Intel VMX operation (VMXON) would have to be left and entered again on every CPU,
/// and INIT is held off while a CPU is in VMX operation: that path has never been run on real silicon, so S3 is
/// refused while VMX is enabled (`kvm=off` on the command line, or use freeze).
pub fn pm_blocks_s3() -> bool {
    vendor() == Vendor::Vmx && USABLE.load(Ordering::Acquire)
}

/// Boot CPU, after every processor is up: decide whether /dev/kvm exists.
pub fn finish() {
    let v = vendor();
    if v == Vendor::None {
        return;
    }
    let online = crate::arch::smp::online();
    let enabled = ENABLED_CPUS.load(Ordering::Acquire);
    if CPU_FAILED.load(Ordering::Acquire) || enabled != online {
        set_reason("could not be enabled on every CPU");
        println!("kvm: {} enabled on {enabled} of {online} CPUs only: virtualisation stays off", name(v));
        return;
    }
    USABLE.store(true, Ordering::Release);
    crate::pm::set_virt_hooks(pm_busy, pm_leave, pm_enter);
    println!("kvm: {} on {online} CPU(s): {}", name(v), match v {
        Vendor::Svm => svm::summary(),
        _ => vmx::summary(),
    });
}

fn name(v: Vendor) -> &'static str {
    match v {
        Vendor::Svm => "AMD SVM",
        Vendor::Vmx => "Intel VMX",
        Vendor::None => "none",
    }
}

/// `/proc/kvm`.
pub fn proc_text() -> String {
    let mut s = String::new();
    let v = vendor();
    let _ = writeln!(s, "available: {}", if usable() { "yes" } else { "no" });
    let _ = writeln!(s, "backend: {}", match v {
        Vendor::Svm => "svm",
        Vendor::Vmx => "vmx (written against the Intel SDM, never executed)",
        Vendor::None => "none",
    });
    if !usable() {
        let _ = writeln!(s, "reason: {}", reason());
    }
    if v != Vendor::None {
        let _ = writeln!(s, "features: {}", if v == Vendor::Svm { svm::summary() } else { vmx::summary() });
        let _ = writeln!(s, "cpus enabled: {} of {}", ENABLED_CPUS.load(Ordering::Relaxed), crate::arch::smp::online());
    }
    let _ = writeln!(s, "api version: {}", abi::KVM_API_VERSION);
    let _ = writeln!(s, "irqchip: none (user space must emulate PIC/APIC/PIT)");
    let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let _ = writeln!(s, "vms created: {}", r(&STAT_VMS));
    let _ = writeln!(s, "vcpus created: {}", r(&STAT_VCPUS));
    let _ = writeln!(s, "guest entries: {}", r(&STAT_ENTRIES));
    let _ = writeln!(s, "exits host interrupt: {}", r(&STAT_EXITS_HOST_INTR));
    let _ = writeln!(s, "exits io: {}", r(&STAT_EXITS_IO));
    let _ = writeln!(s, "exits mmio: {}", r(&STAT_EXITS_MMIO));
    let _ = writeln!(s, "exits nested fault: {}", r(&STAT_EXITS_FAULT));
    let _ = writeln!(s, "pages pinned now: {}", r(&STAT_PINNED));
    let _ = writeln!(s, "mapping zaps: {}", r(&STAT_ZAPS));
    s
}

// ---------------------------------------------------------------------------------------------------------------
// The interface between the vendor-neutral core and a backend.
// ---------------------------------------------------------------------------------------------------------------

/// What the core needs to know about the guest's execution mode to fetch and decode an instruction.
#[derive(Clone, Copy, Default, Debug)]
pub struct CpuMode {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub cs_base: u64,
    pub cs_db: bool,
    pub cs_l: bool,
}

/// An event to deliver at the next guest entry.
#[derive(Clone, Copy, Debug)]
pub enum Event {
    /// External interrupt with this vector.
    Interrupt(u8),
    /// Hardware exception; `Some(code)` if it pushes an error code.
    Exception(u8, Option<u32>),
}

pub const UD_VECTOR: u8 = 6;
pub const GP_VECTOR: u8 = 13;

/// Why the guest stopped running, in vendor-neutral terms.  `next_rip` is the address of the following
/// instruction when the CPU reported it; otherwise the core decodes the instruction to find its length.
#[derive(Clone, Copy, Debug)]
pub enum Exit {
    /// A host interrupt (or NMI) arrived, or the backend handled the exit itself: nothing for the core to do.
    Host,
    Io { port: u16, size: u8, is_in: bool, string: bool, next_rip: u64 },
    /// Second-level page fault at guest-physical `gpa`.  `table_walk`: taken while the CPU walked the guest's own
    /// page tables.  `insn`: instruction bytes the CPU captured (count, bytes), if any.
    Fault { gpa: u64, write: bool, table_walk: bool, insn: Option<(u8, [u8; 15])> },
    Hlt { next_rip: Option<u64> },
    Cpuid { next_rip: Option<u64> },
    Msr { write: bool, next_rip: Option<u64> },
    /// MOV to/from a debug register; `info` = (debug register, general register, write to DRn) when known.
    DrAccess { info: Option<(u8, u8, bool)>, next_rip: Option<u64> },
    /// INVD/WBINVD: skip.
    Nop { next_rip: Option<u64> },
    /// (Intel) The guest switched to PAE paging: the core reads the four page-directory pointers at CR3 and hands
    /// them to `set_pdptrs`.
    LoadPdptrs,
    /// The guest may take an interrupt now (requested with `request_irq_window`).
    IrqWindow,
    /// Triple fault.
    Shutdown,
    /// An instruction the guest may not use (VMRUN, VMCALL, XSETBV, RDPMC, MONITOR, ...): the core injects #UD.
    Undefined,
    /// An intercepted guest exception that the guest must get back (#DB, #AC).
    Exception { vector: u8, error: Option<u32> },
    /// A machine check while the guest ran, a hardware task switch, or another condition Pomelo does not handle.
    Unsupported(u64),
    /// The CPU refused to enter the guest (invalid state): hardware reason code.
    FailEntry(u64),
}

/// A backend's per-vCPU state.  All methods are called by the thread that owns the vCPU, with interrupts
/// disabled; only `run` is called without the big kernel lock.
pub trait Backend: Send {
    fn get_sregs(&mut self, s: &mut abi::Sregs);
    fn set_sregs(&mut self, s: &abi::Sregs);
    fn mode(&mut self) -> CpuMode;
    /// MSRs whose guest value lives in hardware-switched state.  `None` / `false`: not one of those.
    fn get_msr(&mut self, msr: u32) -> Option<u64>;
    fn set_msr(&mut self, msr: u32, value: u64) -> bool;
    /// Enter the guest and return when it exits.  `flush`: second-level mappings changed since the last entry.
    fn run(&mut self, regs: &mut abi::Regs, flush: bool) -> Exit;
    /// Deliver `ev` at the next entry (replaces an event that was being re-delivered).
    fn queue_event(&mut self, ev: Event);
    /// Forget queued events (user space replaced the register state).
    fn clear_events(&mut self);
    /// Is an event already waiting for the next entry?
    fn event_pending(&self) -> bool;
    /// Could the guest take an external interrupt at the next entry (IF set, no interrupt shadow)?
    fn interrupt_allowed(&mut self, regs: &abi::Regs) -> bool;
    /// Ask for `Exit::IrqWindow` as soon as the guest can take an interrupt.
    fn request_irq_window(&mut self, on: bool);
    /// An instruction was emulated or skipped: the interrupt shadow of a preceding STI / MOV SS is over.
    fn clear_interrupt_shadow(&mut self);
    /// (Intel) Page-directory pointers of a guest in PAE paging mode.
    fn set_pdptrs(&mut self, _p: [u64; 4]) {}
    /// The thread may move to another CPU or sleep now (VMX: VMCLEAR).
    fn put(&mut self);
}

pub fn new_backend(slat_root: u64) -> Result<alloc::boxed::Box<dyn Backend>, crate::errno::Errno> {
    match vendor() {
        Vendor::Svm => svm::new_vcpu(slat_root),
        Vendor::Vmx => vmx::new_vcpu(slat_root),
        Vendor::None => Err(crate::errno::ENODEV),
    }
}

/// Real-mode segments without paging need "unrestricted guest" on Intel; AMD always has it with nested paging.
pub fn unrestricted_guest() -> bool {
    match vendor() {
        Vendor::Svm => true,
        Vendor::Vmx => vmx::unrestricted(),
        Vendor::None => false,
    }
}

/// Leaf (and table) encoding of the second-level tables of the active backend.
pub enum SlatKind {
    Npt(mmu::Npt),
    Ept(mmu::Ept),
}

impl mmu::Slat for SlatKind {
    fn table(&self, pa: u64) -> u64 {
        match self {
            SlatKind::Npt(n) => n.table(pa),
            SlatKind::Ept(e) => e.table(pa),
        }
    }
    fn leaf(&self, pa: u64, write: bool) -> u64 {
        match self {
            SlatKind::Npt(n) => n.leaf(pa, write),
            SlatKind::Ept(e) => e.leaf(pa, write),
        }
    }
    fn present(&self, e: u64) -> bool {
        match self {
            SlatKind::Npt(n) => n.present(e),
            SlatKind::Ept(x) => x.present(e),
        }
    }
    fn writable(&self, e: u64) -> bool {
        match self {
            SlatKind::Npt(n) => n.writable(e),
            SlatKind::Ept(x) => x.writable(e),
        }
    }
}

pub fn slat() -> SlatKind {
    if vendor() == Vendor::Vmx { SlatKind::Ept(mmu::Ept) } else { SlatKind::Npt(mmu::Npt) }
}

/// Per-CPU scratch shared by the backends: allocated once per CPU at boot, never freed.
pub(crate) struct PerCpuPages(pub [AtomicU64; MAX_CPUS]);

impl PerCpuPages {
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; MAX_CPUS])
    }
    pub fn get(&self, cpu: usize) -> u64 {
        self.0[cpu].load(Ordering::Relaxed)
    }
    pub fn set(&self, cpu: usize, pa: u64) {
        self.0[cpu].store(pa, Ordering::Relaxed);
    }
}
