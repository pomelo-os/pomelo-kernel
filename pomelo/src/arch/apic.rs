// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Interrupt controllers: the local APIC and the I/O APIC, and the kernel's
//! interrupt vector table.
//!
//! With ACPI describing an I/O APIC the kernel leaves the legacy 8259 PICs
//! behind: device interrupts are routed through the I/O APIC to vectors of
//! our choosing and acknowledged at the local APIC.  That is the foundation
//! for message-signalled interrupts (MSI/MSI-X), more than one CPU, and the
//! IOMMU's interrupt remapping.  Without ACPI the PIC keeps working as before.
//!
//! Vector layout: 0..31 CPU exceptions; 32..47 the sixteen ISA interrupts
//! (32 + IRQ); 48..=223 allocated on demand (PCI devices, MSI);
//! 224..=239 where the masked PICs' spurious interrupts land; 255 the local
//! APIC's spurious vector.

use super::acpi::Info;
use super::cpu::{self, outb};
use crate::mm::paging;
use crate::sync::RacyCell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, Ordering};

pub const ISA_BASE: u8 = 32;
const DYNAMIC_FIRST: u8 = 48;
const DYNAMIC_LAST: u8 = 223;
/// Where the (fully masked) legacy PICs are parked.
const PIC_PARK_BASE: u8 = 224;
const SPURIOUS_VECTOR: u8 = 255;

const MSR_APIC_BASE: u32 = 0x1b;
const APIC_BASE_X2APIC: u64 = 1 << 10;
/// x2APIC register MSRs: 0x800 + (MMIO offset >> 4).
const MSR_X2APIC: u32 = 0x800;
const MSR_X2APIC_ICR: u32 = 0x830;
const APIC_BASE_ENABLE: u64 = 1 << 11;

// Local APIC registers (offsets into its MMIO page).
const LAPIC_ID: u64 = 0x20;
const LAPIC_TPR: u64 = 0x80;
const LAPIC_EOI: u64 = 0xb0;
const LAPIC_SVR: u64 = 0xf0;
const SVR_ENABLE: u32 = 1 << 8;

// I/O APIC: an index register and a data window.
const IOAPIC_INDEX: u64 = 0x00;
const IOAPIC_DATA: u64 = 0x10;
const IOAPIC_VERSION: u32 = 1;
const IOAPIC_REDIRECTION: u32 = 0x10;
const REDIR_MASKED: u64 = 1 << 16;
const REDIR_LEVEL: u64 = 1 << 15;
const REDIR_ACTIVE_LOW: u64 = 1 << 13;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static LAPIC: AtomicU64 = AtomicU64::new(0);
static IOAPIC: AtomicU64 = AtomicU64::new(0);
static IOAPIC_GSI_BASE: AtomicU64 = AtomicU64::new(0);
static IOAPIC_PINS: AtomicU64 = AtomicU64::new(0);
static LAPIC_ID_VALUE: AtomicU32 = AtomicU32::new(0);
/// The local APICs are in x2APIC mode (register access through MSRs, 32-bit APIC ids).
static X2APIC: AtomicBool = AtomicBool::new(false);
/// `x2apic=` on the kernel command line: 0 = automatic (x2APIC only if firmware left it on or an id needs it), 1 = off, 2 = force on.
static X2_POLICY: AtomicU8 = AtomicU8::new(0);

pub fn set_x2apic_policy(arg: Option<&str>) {
    X2_POLICY.store(match arg { Some("off") | Some("0") => 1, Some("on") | Some("force") | Some("1") => 2, _ => 0 }, Ordering::Relaxed);
}

/// Is the kernel driving the local APICs in x2APIC mode?
pub fn x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}
static NEXT_VECTOR: AtomicU8 = AtomicU8::new(DYNAMIC_FIRST);

/// Handlers by vector.  Written during driver initialisation (interrupts off),
/// read from interrupt context.
static HANDLERS: RacyCell<[Option<fn()>; 256]> = RacyCell::new([None; 256]);

/// Interrupts taken per vector, one 256-entry table per CPU (shown in `/proc/interrupts`).  Tables are allocated
/// for the CPUs that exist (`alloc_counts`); the boot CPU's is static.
type VecCounts = [AtomicU64; 256];
static BSP_COUNTS: VecCounts = [const { AtomicU64::new(0) }; 256];
static COUNTS: [AtomicPtr<VecCounts>; super::acpi::MAX_CPUS] = [const { AtomicPtr::new(core::ptr::null_mut()) }; super::acpi::MAX_CPUS];

fn counts_of(cpu: usize) -> Option<&'static VecCounts> {
    if cpu == 0 {
        return Some(&BSP_COUNTS);
    }
    // Safety: tables are leaked allocations that live forever.
    unsafe { COUNTS[cpu].load(Ordering::Acquire).as_ref() }
}

/// Allocate the interrupt counters of logical CPU `cpu` (before it starts).
pub fn alloc_counts(cpu: usize) {
    if cpu != 0 {
        // One frame (2 KiB used): permanent, taken from the frame allocator so the heap leak check stays exact.
        let Some(pa) = crate::mm::phys::alloc_frame() else { return };
        let p = paging::phys_to_virt(pa) as *mut VecCounts;
        // Safety: a fresh frame, all-zero bytes are valid atomics.
        unsafe { core::ptr::write_bytes(p, 0, 1) };
        COUNTS[cpu].store(p, Ordering::Release);
    }
}

/// (vector, count on `cpu`) for every vector that has fired on any CPU.
pub fn counts(cpu: usize) -> impl Iterator<Item = (usize, u64)> {
    (0..256usize)
        .filter(|&v| (0..super::smp::online()).any(|c| counts_of(c).is_some_and(|t| t[v].load(Ordering::Relaxed) > 0)))
        .map(move |v| (v, counts_of(cpu).map_or(0, |t| t[v].load(Ordering::Relaxed))))
}

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

fn lapic_write(reg: u64, value: u32) {
    if X2APIC.load(Ordering::Relaxed) {
        // Safety: x2APIC mode is on in this CPU; the register exists (callers only use architectural ones).
        unsafe { cpu::wrmsr(MSR_X2APIC + (reg >> 4) as u32, value as u64) };
        return;
    }
    // Safety: LAPIC holds the ioremap'ed local APIC page once `active`.
    unsafe { ((LAPIC.load(Ordering::Relaxed) + reg) as *mut u32).write_volatile(value) }
}

fn lapic_read(reg: u64) -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        return unsafe { cpu::rdmsr(MSR_X2APIC + (reg >> 4) as u32) as u32 };
    }
    unsafe { ((LAPIC.load(Ordering::Relaxed) + reg) as *const u32).read_volatile() }
}

fn ioapic_read(index: u32) -> u32 {
    let base = IOAPIC.load(Ordering::Relaxed);
    // Safety: IOAPIC holds the ioremap'ed register page; index/data is the documented access protocol.
    unsafe {
        ((base + IOAPIC_INDEX) as *mut u32).write_volatile(index);
        ((base + IOAPIC_DATA) as *const u32).read_volatile()
    }
}

fn ioapic_write(index: u32, value: u32) {
    let base = IOAPIC.load(Ordering::Relaxed);
    unsafe {
        ((base + IOAPIC_INDEX) as *mut u32).write_volatile(index);
        ((base + IOAPIC_DATA) as *mut u32).write_volatile(value);
    }
}

fn set_redirection(pin: u32, entry: u64) {
    // Mask first so a half-written entry can never fire.
    ioapic_write(IOAPIC_REDIRECTION + 2 * pin, REDIR_MASKED as u32);
    ioapic_write(IOAPIC_REDIRECTION + 2 * pin + 1, (entry >> 32) as u32);
    ioapic_write(IOAPIC_REDIRECTION + 2 * pin, entry as u32);
}

/// Switch from the legacy PICs to the APICs.  Returns false (leaving the PIC
/// in charge) if the machine has no usable local + I/O APIC.
///
/// # Safety
/// Call once during boot with interrupts disabled, after `pic::init`.
pub unsafe fn init(info: &Info) -> bool {
    let (_, _, _, features) = cpu::cpuid(1, 0);
    if features & (1 << 9) == 0 || info.nr_ioapics == 0 || info.lapic_address == 0 {
        return false;
    }
    let base = unsafe { cpu::rdmsr(MSR_APIC_BASE) };
    let x2_cpu = cpuid_x2apic();
    let fw_x2 = base & APIC_BASE_X2APIC != 0;
    // IDs above 254 can only be addressed in x2APIC mode.
    let need_x2 = info.apic_ids[..info.cpus.min(super::acpi::MAX_CPUS)].iter().any(|&a| a > 254);
    let policy = X2_POLICY.load(Ordering::Relaxed);
    let use_x2 = x2_cpu && (fw_x2 || need_x2 || policy == 2) && !(policy == 1 && !fw_x2 && !need_x2);
    if fw_x2 && !x2_cpu {
        return false;
    }
    if !use_x2 && info.apic_ids[..info.cpus.min(super::acpi::MAX_CPUS)].iter().any(|&a| a > 254) {
        println!("apic: processors with APIC id > 254 but no x2APIC support; using the boot CPU only");
    }
    let ioapic = info.ioapics[0];
    if !use_x2 {
        // Safety: both addresses are the interrupt controllers' register pages as reported by ACPI.
        let Some(lapic) = (unsafe { paging::ioremap(info.lapic_address, 0x1000) }) else { return false };
        LAPIC.store(lapic, Ordering::Relaxed);
    }
    let Some(io) = (unsafe { paging::ioremap(ioapic.address as u64, 0x1000) }) else { return false };
    IOAPIC.store(io, Ordering::Relaxed);
    IOAPIC_GSI_BASE.store(ioapic.gsi_base as u64, Ordering::Relaxed);

    unsafe {
        // Park the PICs: remap them out of the way and mask every line, so
        // the only thing they can still produce is a spurious interrupt on a
        // vector nobody uses.
        outb(0x20, 0x11);
        outb(0xa0, 0x11);
        outb(0x21, PIC_PARK_BASE);
        outb(0xa1, PIC_PARK_BASE + 8);
        outb(0x21, 4);
        outb(0xa1, 2);
        outb(0x21, 0x01);
        outb(0xa1, 0x01);
        outb(0x21, 0xff);
        outb(0xa1, 0xff);
        if use_x2 {
            // The architectural order: xAPIC (EN) first, then x2APIC (EN + EXTD); never straight from "disabled".
            if base & APIC_BASE_ENABLE == 0 {
                cpu::wrmsr(MSR_APIC_BASE, base | APIC_BASE_ENABLE);
            }
            cpu::wrmsr(MSR_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
            X2APIC.store(true, Ordering::Release);
        } else {
            cpu::wrmsr(MSR_APIC_BASE, base | APIC_BASE_ENABLE);
        }
    }
    lapic_write(LAPIC_TPR, 0);
    lapic_write(LAPIC_SVR, SVR_ENABLE | SPURIOUS_VECTOR as u32);
    let id = local_id();
    LAPIC_ID_VALUE.store(id, Ordering::Relaxed);
    super::gdt::set_apic_id(id);
    if id > 255 {
        // Device interrupts (I/O APIC redirection entries, MSI addresses) carry 8-bit destinations without interrupt remapping.
        println!("apic: boot CPU has APIC id {id} (> 255): cannot route device interrupts to it");
        return false;
    }
    if use_x2 {
        println!("apic: x2APIC mode ({})", if fw_x2 { "left on by the firmware" } else { "enabled by the kernel" });
    }

    let pins = ((ioapic_read(IOAPIC_VERSION) >> 16) & 0xff) + 1;
    IOAPIC_PINS.store(pins as u64, Ordering::Relaxed);
    for pin in 0..pins.min(240) {
        set_redirection(pin, REDIR_MASKED);
    }
    ACTIVE.store(true, Ordering::Relaxed);

    // The timer keeps coming from the PIT (ISA IRQ 0), now through the I/O APIC.
    route_isa(info, 0);
    true
}

/// Route ISA interrupt `irq` to vector `ISA_BASE + irq` on this CPU, honouring
/// the firmware's interrupt source overrides.
pub fn route_isa(info: &Info, irq: u8) -> bool {
    if !active() || irq >= 16 {
        return false;
    }
    // ISA defaults: edge triggered, active high, GSI == IRQ.
    let (mut gsi, mut flags) = (irq as u32, 0u16);
    for o in &info.overrides[..info.nr_overrides] {
        if o.source == irq {
            gsi = o.gsi;
            flags = o.flags;
        }
    }
    let Some(pin) = (gsi as u64).checked_sub(IOAPIC_GSI_BASE.load(Ordering::Relaxed)) else { return false };
    if pin >= IOAPIC_PINS.load(Ordering::Relaxed) {
        return false;
    }
    let mut entry = (ISA_BASE + irq) as u64 | (LAPIC_ID_VALUE.load(Ordering::Relaxed) as u64 & 0xff) << 56;
    if flags & 0x3 == 0x3 {
        entry |= REDIR_ACTIVE_LOW;
    }
    if flags & 0xc == 0xc {
        entry |= REDIR_LEVEL;
    }
    set_redirection(pin as u32, entry);
    if (irq as usize) < 16 {
        ISA_PIN[irq as usize].store(pin as u32, Ordering::Relaxed);
        ISA_ENTRY[irq as usize].store(entry, Ordering::Relaxed);
    }
    true
}

/// `i8042.stormtest` (test only): the tick raises IRQ 1 over and over (see `ps2::storm_kick`).
pub static STORM_TEST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The I/O APIC pin and redirection entry `route_isa` programmed for each ISA IRQ (pin `u32::MAX` = not routed).
static ISA_PIN: [core::sync::atomic::AtomicU32; 16] = [const { core::sync::atomic::AtomicU32::new(u32::MAX) }; 16];
static ISA_ENTRY: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// Mask the I/O APIC pin of ISA IRQ `irq` (interrupt storm: the device never deasserts the line); the driver polls instead.
/// Returns false if the IRQ was not routed through the I/O APIC.
pub fn mask_isa(irq: u8) -> bool {
    let Some(pin) = ISA_PIN.get(irq as usize).map(|p| p.load(Ordering::Relaxed)).filter(|&p| p != u32::MAX) else { return false };
    let entry = ISA_ENTRY[irq as usize].load(Ordering::Relaxed);
    set_redirection(pin, entry | REDIR_MASKED);
    true
}

/// Install `handler` for `vector`.
pub fn register(vector: u8, handler: fn()) {
    // Safety: called with interrupts disabled; a slot is written once.
    unsafe { (*HANDLERS.get())[vector as usize] = Some(handler) };
}

/// Reserve a free vector for a device interrupt (MSI or a routed PCI line).
pub fn alloc_vector(handler: fn()) -> Option<u8> {
    let vector = NEXT_VECTOR.fetch_add(1, Ordering::Relaxed);
    if vector > DYNAMIC_LAST {
        NEXT_VECTOR.store(DYNAMIC_LAST + 1, Ordering::Relaxed);
        return None;
    }
    register(vector, handler);
    Some(vector)
}

/// Address and data of the MSI message that raises `vector` on this CPU
/// (fixed delivery, edge triggered), for programming a device's MSI or MSI-X
/// capability.
pub fn msi_message(vector: u8) -> Option<(u64, u32)> {
    let id = LAPIC_ID_VALUE.load(Ordering::Relaxed);
    (active() && id < 256).then(|| (0xfee0_0000 | (id as u64) << 12, vector as u32))
}

/// Run the handler of an external interrupt and acknowledge it.
pub fn dispatch(vector: u8) {
    if let Some(t) = counts_of(super::gdt::cpu_id()) {
        t[vector as usize].fetch_add(1, Ordering::Relaxed);
    }
    // Spurious interrupts (from the local APIC or the parked PICs) are not
    // acknowledged: there is nothing in service.
    if vector == SPURIOUS_VECTOR || (PIC_PARK_BASE..PIC_PARK_BASE + 16).contains(&vector) {
        return;
    }
    // Safety: handlers are only installed during boot.
    if let Some(handler) = unsafe { (*HANDLERS.get())[vector as usize] } {
        handler();
    }
    lapic_write(LAPIC_EOI, 0);
}

// ---- Multi-processor support: IPIs, per-CPU enabling, the local APIC timer (used by `smp`) ----

const LAPIC_ICR_LOW: u64 = 0x300;
const LAPIC_ICR_HIGH: u64 = 0x310;
const LAPIC_LVT_TIMER: u64 = 0x320;
const LAPIC_TIMER_INIT: u64 = 0x380;
const LAPIC_TIMER_CUR: u64 = 0x390;
const LAPIC_TIMER_DIV: u64 = 0x3e0;
const ICR_PENDING: u32 = 1 << 12;
pub const ICR_ASSERT: u32 = 1 << 14;
pub const ICR_INIT: u32 = 0x500 | ICR_ASSERT;
pub const ICR_STARTUP: u32 = 0x600 | ICR_ASSERT;
pub const ICR_FIXED: u32 = ICR_ASSERT;

/// Acknowledge the interrupt in service on this CPU.
pub fn eoi() {
    lapic_write(LAPIC_EOI, 0);
}

/// APIC id of the calling CPU.
pub fn local_id() -> u32 {
    if x2apic() { lapic_read(LAPIC_ID) } else { lapic_read(LAPIC_ID) >> 24 }
}

fn cpuid_x2apic() -> bool {
    cpu::cpuid(1, 0).2 & (1 << 21) != 0
}

/// Send an inter-processor interrupt: `low` is the ICR command word (delivery mode | vector).
/// Waits for the local APIC to accept it.
pub fn send_ipi(apic_id: u32, low: u32) {
    // Safety of ordering: interrupts are off or the caller tolerates re-entrancy-free use of the ICR
    // (callers are the boot code and, later, code that holds the IPI lock with interrupts disabled).
    if x2apic() {
        // One 64-bit MSR (destination in bits 63:32), no delivery-status bit to wait for.  WRMSR to the ICR is not
        // ordered against earlier stores: fence so that the IPI's receiver sees what the sender published.
        unsafe {
            core::arch::asm!("mfence", options(nostack, preserves_flags));
            cpu::wrmsr(MSR_X2APIC_ICR, (apic_id as u64) << 32 | low as u64);
        }
        return;
    }
    if apic_id > 255 {
        return;
    }
    while lapic_read(LAPIC_ICR_LOW) & ICR_PENDING != 0 {
        core::hint::spin_loop();
    }
    lapic_write(LAPIC_ICR_HIGH, apic_id << 24);
    lapic_write(LAPIC_ICR_LOW, low);
    while lapic_read(LAPIC_ICR_LOW) & ICR_PENDING != 0 {
        core::hint::spin_loop();
    }
}

/// Enable this CPU's local APIC (software enable, accept all interrupt priorities).
pub fn enable_local() {
    // Safety: MSR access; the base address stays the architectural default the boot CPU also uses.  Use the same mode as
    // the boot CPU (an AP comes out of INIT in xAPIC mode, or, with some firmware, still in x2APIC mode).
    unsafe {
        let base = cpu::rdmsr(MSR_APIC_BASE);
        if x2apic() {
            if base & APIC_BASE_ENABLE == 0 {
                cpu::wrmsr(MSR_APIC_BASE, base | APIC_BASE_ENABLE);
            }
            cpu::wrmsr(MSR_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
        } else {
            cpu::wrmsr(MSR_APIC_BASE, base | APIC_BASE_ENABLE);
        }
    }
    lapic_write(LAPIC_TPR, 0);
    lapic_write(LAPIC_SVR, SVR_ENABLE | SPURIOUS_VECTOR as u32);
}

/// Measure how many local APIC timer counts (divide by 16) fit in 10 ms; boot CPU only, once.
pub fn calibrate_timer(tsc_hz: u64) -> u32 {
    lapic_write(LAPIC_TIMER_DIV, 0x3); // divide by 16
    lapic_write(LAPIC_LVT_TIMER, 1 << 16); // masked, one-shot
    lapic_write(LAPIC_TIMER_INIT, u32::MAX);
    let t0 = cpu::rdtsc();
    let span = tsc_hz / 100;
    while cpu::rdtsc().wrapping_sub(t0) < span {
        core::hint::spin_loop();
    }
    let left = lapic_read(LAPIC_TIMER_CUR);
    lapic_write(LAPIC_TIMER_INIT, 0);
    (u32::MAX - left).max(1000)
}

/// Start this CPU's local APIC timer in periodic mode, raising `vector` every `count` counts.
pub fn start_timer(vector: u8, count: u32) {
    lapic_write(LAPIC_TIMER_DIV, 0x3);
    lapic_write(LAPIC_LVT_TIMER, (1 << 17) | vector as u32);
    lapic_write(LAPIC_TIMER_INIT, count);
}

/// Does the local APIC timer have the TSC-deadline mode (CPUID.1:ECX bit 24)?
pub fn tsc_deadline_supported() -> bool {
    cpu::cpuid(1, 0).2 & (1 << 24) != 0
}

/// Make this CPU's local APIC timer fire `vector` once when the TSC reaches `tsc` (TSC-deadline mode; the timer
/// is not used for anything else on the CPU that calls this, the boot CPU).
pub fn arm_tsc_deadline(vector: u8, tsc: u64) {
    lapic_write(LAPIC_LVT_TIMER, (2 << 17) | vector as u32);
    // Safety: IA32_TSC_DEADLINE; the fence orders it after the LVT write (SDM vol. 3, "TSC-deadline mode").
    unsafe {
        core::arch::asm!("mfence", options(nostack, preserves_flags));
        cpu::wrmsr(0x6e0, tsc.max(1));
    }
}

const LAPIC_LVT_LINT0: u64 = 0x350;
const LAPIC_LVT_LINT1: u64 = 0x360;

/// Program the local interrupt pins this CPU's ACPI processor `uid` has NMIs wired to (MADT types 4 and 10).
pub fn program_nmi(info: &Info, uid: u32) {
    for n in &info.nmis[..info.nr_nmis] {
        if n.uid != uid && n.uid != u32::MAX {
            continue;
        }
        let mut v = 0x400u32; // delivery mode NMI
        if n.flags & 3 == 3 {
            v |= 1 << 13; // active low
        }
        if (n.flags >> 2) & 3 == 3 {
            v |= 1 << 15; // level triggered
        }
        lapic_write(if n.lint == 0 { LAPIC_LVT_LINT0 } else { LAPIC_LVT_LINT1 }, v);
    }
}

/// Redirection entries saved for a system sleep (the I/O APIC loses them when the chipset powers down).
static SAVED_REDIR: crate::sync::RacyCell<[u64; 240]> = crate::sync::RacyCell::new([0; 240]);

/// Save the I/O APIC routing before a system sleep.
pub fn pm_save() {
    if !active() {
        return;
    }
    let pins = (IOAPIC_PINS.load(Ordering::Relaxed) as usize).min(240);
    let t = unsafe { &mut *SAVED_REDIR.get() };
    for pin in 0..pins {
        t[pin] = ioapic_read(IOAPIC_REDIRECTION + 2 * pin as u32) as u64 | (ioapic_read(IOAPIC_REDIRECTION + 2 * pin as u32 + 1) as u64) << 32;
    }
}

/// Bring the boot CPU's local APIC and the I/O APIC routing back after a system sleep.
pub fn pm_resume(info: &Info) {
    if !active() {
        return;
    }
    enable_local();
    let pins = (IOAPIC_PINS.load(Ordering::Relaxed) as usize).min(240);
    let t = unsafe { &*SAVED_REDIR.get() };
    for pin in 0..pins {
        set_redirection(pin as u32, t[pin]);
    }
    if let Some(i) = info.apic_ids[..info.cpus.min(super::acpi::MAX_CPUS)].iter().position(|&a| a == LAPIC_ID_VALUE.load(Ordering::Relaxed)) {
        program_nmi(info, info.uids[i]);
    }
}
