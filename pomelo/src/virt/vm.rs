// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Vendor-neutral virtual machine core: VMs, vCPUs, guest-physical memory slots backed by user memory, the run
//! loop and the handling of exits (port I/O, MMIO, CPUID, MSRs, HLT, debug registers).
//!
//! Locking and the big kernel lock (docs/SMP.md, docs/virtualization.md):
//! * Every ioctl runs under the big kernel lock (BKL) like any other slow system call.
//! * `KVM_RUN` releases the BKL right before it enters the guest and takes it again after the exit, so a vCPU in
//!   guest mode holds no kernel lock at all and behaves like a thread in user mode: the timer tick and every IPI
//!   force a VM exit (host interrupts are always intercepted), are served in a short interrupts-enabled window
//!   after the exit, and the thread then offers the CPU to the scheduler and checks for signals.
//! * A vCPU is owned by one thread at a time (`Vcpu::acquire`, a sleeping ownership flag, not a spin lock: the
//!   owner keeps it across guest entries and context switches).
//! * `Vm::inner` (slots and second-level tables) is a spin lock that is never held while entering the guest,
//!   while sleeping or while taking the address-space lock.  Order: BKL > address space (`Process.mm`) > `VMS` >
//!   `Vm::zap_lock` > `Vm::vcpus` > `Vm::inner` > frame allocator / heap.
//! * Before second-level mappings are removed, the VM is paused: `Vm::pause` is set, every vCPU that is in guest
//!   mode is interrupted with an IPI and the caller waits until none is left there (a vCPU that is about to enter
//!   sees the flag and backs out).  Only then are entries cleared and page references dropped, so no CPU can use
//!   a stale translation; each vCPU flushes its guest TLB tag on the next entry (`tlb_gen`).

use super::abi::{self, CpuidEntry, MemRegion, Regs, Sregs, run as R};
use super::insn::{self, Kind, Mode};
use super::mmu::{self, Frames, Tables};
use super::{Backend, CpuMode, Event, Exit, GP_VECTOR, UD_VECTOR};
use crate::arch::gdt;
use crate::arch::xsave::{self, XArea};
use crate::errno::*;
use crate::mm::paging::phys_to_virt;
use crate::mm::phys;
use crate::sync::Spinlock;
use crate::task::{self, Process, WaitQueue, signal};
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub const MAX_SLOTS: usize = 32;
pub const MAX_VCPUS: usize = 64;
/// Second-level table frames one VM may hold before its mappings are dropped and rebuilt on demand.
const MAX_TABLE_FRAMES: usize = 16384;
const NOT_IN_GUEST: usize = usize::MAX;

struct KFrames;

impl Frames for KFrames {
    fn alloc(&mut self) -> Option<u64> {
        phys::alloc_frame()
    }
    fn free(&mut self, pa: u64) {
        phys::free_frame(pa)
    }
    fn table(&self, pa: u64) -> *mut u64 {
        phys_to_virt(pa) as *mut u64
    }
}

/// The memory behind a vCPU's mmap: `struct kvm_run` and the port-I/O data page.  Kept alive by the vCPU and by
/// every mapping of it.
pub struct RunPage {
    pa: u64,
}

impl RunPage {
    fn new() -> Option<RunPage> {
        Some(RunPage { pa: phys::alloc_contiguous(abi::RUN_PAGES)? })
    }
    pub fn phys(&self) -> u64 {
        self.pa
    }
    fn at(&self, off: usize) -> *mut u8 {
        debug_assert!(off < abi::RUN_PAGES * 4096);
        (phys_to_virt(self.pa) as usize + off) as *mut u8
    }
    // User space maps these pages: every access is a single volatile read or write, and nothing read from them
    // is trusted.
    fn r8(&self, off: usize) -> u8 {
        unsafe { self.at(off).read_volatile() }
    }
    fn w8(&self, off: usize, v: u8) {
        unsafe { self.at(off).write_volatile(v) }
    }
    fn w16(&self, off: usize, v: u16) {
        unsafe { (self.at(off) as *mut u16).write_volatile(v) }
    }
    fn w32(&self, off: usize, v: u32) {
        unsafe { (self.at(off) as *mut u32).write_volatile(v) }
    }
    fn r64(&self, off: usize) -> u64 {
        unsafe { (self.at(off) as *const u64).read_volatile() }
    }
    fn w64(&self, off: usize, v: u64) {
        unsafe { (self.at(off) as *mut u64).write_volatile(v) }
    }
    fn clear_union(&self) {
        unsafe { core::ptr::write_bytes(self.at(R::UNION), 0, R::UNION_END - R::UNION) }
    }
}

impl Drop for RunPage {
    fn drop(&mut self) {
        for i in 0..abi::RUN_PAGES as u64 {
            phys::free_frame(self.pa + i * 4096);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Slot {
    gpa: u64,
    size: u64,
    hva: u64,
    readonly: bool,
}

struct VmInner {
    slots: [Option<Slot>; MAX_SLOTS],
    tables: Tables,
    /// Page-table root of the address space the mapped pages were pinned from.
    mm_root: u64,
}

pub struct Vm {
    /// The process that created the VM (identity only; the weak reference keeps the address from being reused).
    owner: Weak<Process>,
    inner: Spinlock<VmInner>,
    vcpus: Spinlock<Vec<Arc<Vcpu>>>,
    /// Serialises `paused`.
    zap_lock: Spinlock<()>,
    /// No vCPU may enter the guest (mappings are being removed).
    pause: AtomicBool,
    /// Bumped whenever second-level mappings were removed.
    tlb_gen: AtomicU64,
    /// A vCPU could not be stopped: the VM is unusable and its memory is deliberately not released.
    broken: AtomicBool,
}

/// Every VM, for the address-space notifier.
static VMS: Spinlock<Vec<Weak<Vm>>> = Spinlock::new(Vec::new());

/// True while at least one virtual machine is alive (used by system sleep, which refuses to run under a guest).
pub fn any_vm() -> bool {
    VMS.lock().iter().any(|w| w.strong_count() > 0)
}
static NVMS: AtomicUsize = AtomicUsize::new(0);

impl Vm {
    pub fn new() -> Result<Arc<Vm>, Errno> {
        let tables = Tables::new(&mut KFrames).ok_or(ENOMEM)?;
        let vm = Arc::new(Vm {
            owner: Arc::downgrade(&task::current()),
            inner: Spinlock::new(VmInner { slots: [None; MAX_SLOTS], tables, mm_root: 0 }),
            vcpus: Spinlock::new(Vec::new()),
            zap_lock: Spinlock::new(()),
            pause: AtomicBool::new(false),
            tlb_gen: AtomicU64::new(1),
            broken: AtomicBool::new(false),
        });
        VMS.lock().push(Arc::downgrade(&vm));
        NVMS.fetch_add(1, Ordering::SeqCst);
        super::STAT_VMS.fetch_add(1, Ordering::Relaxed);
        Ok(vm)
    }

    /// Only the creating process may use the VM (a forked child inherits the descriptors but not the memory).
    pub fn check_owner(&self, p: &Process) -> Result<(), Errno> {
        if core::ptr::eq(self.owner.as_ptr(), p) { Ok(()) } else { Err(EIO) }
    }

    fn slat_root(&self) -> u64 {
        self.inner.lock().tables.root
    }

    /// Run `f` on the tables while no vCPU is in guest mode.  `None`: a vCPU could not be stopped (the VM is
    /// marked broken and nothing was changed).
    fn paused<T>(&self, f: impl FnOnce(&mut VmInner) -> T) -> Option<T> {
        let _serial = self.zap_lock.lock();
        if self.broken.load(Ordering::Relaxed) {
            return None;
        }
        self.pause.store(true, Ordering::SeqCst);
        let mut stopped = true;
        {
            let vcpus = self.vcpus.lock();
            let timeout = crate::drivers::tsc_hz().saturating_mul(2);
            for v in vcpus.iter() {
                let t0 = crate::arch::cpu::rdtsc();
                let mut kicked = 0u32;
                loop {
                    let c = v.in_guest.load(Ordering::SeqCst);
                    if c == NOT_IN_GUEST {
                        break;
                    }
                    if kicked % 0x10000 == 0 && c != gdt::cpu_id() {
                        crate::arch::smp::send_resched(c);
                    }
                    kicked = kicked.wrapping_add(1);
                    crate::mm::tlb::poll();
                    core::hint::spin_loop();
                    if crate::arch::cpu::rdtsc().wrapping_sub(t0) > timeout {
                        stopped = false;
                        break;
                    }
                }
            }
        }
        let r = if stopped {
            let r = f(&mut self.inner.lock());
            self.tlb_gen.fetch_add(1, Ordering::SeqCst);
            Some(r)
        } else {
            self.broken.store(true, Ordering::SeqCst);
            println!("kvm: a virtual CPU did not leave guest mode; the VM is disabled and its memory stays pinned");
            None
        };
        self.pause.store(false, Ordering::SeqCst);
        r
    }

    fn unpin(pa: u64) {
        phys::frame_put(pa);
        super::STAT_PINNED.fetch_sub(1, Ordering::Relaxed);
    }

    fn zap_range(&self, start: u64, end: u64) {
        super::STAT_ZAPS.fetch_add(1, Ordering::Relaxed);
        self.paused(|inner| inner.tables.zap_range(&super::slat(), &mut KFrames, start, end, &mut Self::unpin));
    }

    fn zap_all(&self) {
        super::STAT_ZAPS.fetch_add(1, Ordering::Relaxed);
        self.paused(|inner| inner.tables.zap_all(&super::slat(), &mut KFrames, &mut Self::unpin));
    }

    /// KVM_SET_USER_MEMORY_REGION.
    pub fn set_memory_region(&self, r: &MemRegion) -> Result<(), Errno> {
        let id = r.slot as usize;
        // Bits 16..31 of the slot number select an address space; only address space 0 exists.
        if id >= MAX_SLOTS {
            return Err(EINVAL);
        }
        if r.flags & !abi::KVM_MEM_READONLY != 0 {
            return Err(EINVAL); // dirty logging is not implemented
        }
        if r.guest_phys_addr & 0xfff != 0 || r.memory_size & 0xfff != 0 || r.userspace_addr & 0xfff != 0 {
            return Err(EINVAL);
        }
        let old = self.inner.lock().slots[id];
        if r.memory_size == 0 {
            // Delete.
            let Some(old) = old else { return Err(EINVAL) };
            self.zap_range(old.gpa, old.gpa + old.size);
            self.inner.lock().slots[id] = None;
            return Ok(());
        }
        let gpa_end = r.guest_phys_addr.checked_add(r.memory_size).ok_or(EINVAL)?;
        let hva_end = r.userspace_addr.checked_add(r.memory_size).ok_or(EINVAL)?;
        if gpa_end > mmu::GPA_LIMIT || r.memory_size >> 12 > 0x7fff_ffff {
            return Err(EINVAL);
        }
        if r.userspace_addr < crate::mm::vm::USER_MIN || hva_end > crate::mm::vm::USER_MAX {
            return Err(EINVAL);
        }
        let new = Slot { gpa: r.guest_phys_addr, size: r.memory_size, hva: r.userspace_addr, readonly: r.flags & abi::KVM_MEM_READONLY != 0 };
        if let Some(old) = old {
            // An existing slot may change its flags or move in guest-physical space, nothing else.
            if old.size != new.size || old.hva != new.hva {
                return Err(EINVAL);
            }
        }
        {
            let inner = self.inner.lock();
            let overlaps = inner.slots.iter().enumerate().any(|(i, s)| i != id && s.is_some_and(|s| new.gpa < s.gpa + s.size && s.gpa < gpa_end));
            if overlaps {
                return Err(EEXIST);
            }
        }
        if let Some(old) = old {
            self.zap_range(old.gpa, old.gpa + old.size);
        }
        // Nothing may be left in the new range from an earlier layout.
        self.zap_range(new.gpa, gpa_end);
        self.inner.lock().slots[id] = Some(new);
        Ok(())
    }

    fn find_slot(&self, gpa: u64) -> Option<Slot> {
        self.inner.lock().slots.iter().flatten().find(|s| gpa >= s.gpa && gpa - s.gpa < s.size).copied()
    }

    /// Copy guest-physical memory (within one page) through the owner's mapping of the slot.
    fn read_gpa(&self, p: &Process, gpa: u64, buf: &mut [u8]) -> bool {
        if buf.is_empty() || (gpa & 0xfff) as usize + buf.len() > 4096 {
            return false;
        }
        let Some(s) = self.find_slot(gpa) else { return false };
        crate::syscall::uread(p, s.hva + (gpa - s.gpa), buf).is_ok()
    }

    /// Make the page of `gpa` present in the second-level tables.
    fn map_fault(&self, p: &Process, gpa: u64, write: bool) -> FaultOutcome {
        let page = gpa & !0xfff;
        let Some(slot) = self.find_slot(page) else { return FaultOutcome::Mmio };
        if write && slot.readonly {
            return FaultOutcome::Mmio;
        }
        let hva = slot.hva + (page - slot.gpa);
        // Pin the user page (the reference is held by the table entry until it is zapped).
        let (frame, writable, root) = {
            let mut mm = p.mm.lock();
            let Some(mm) = mm.as_mut() else { return FaultOutcome::Error(EFAULT) };
            match mm.pin_user_page(hva, !slot.readonly) {
                Ok((frame, writable)) => (frame, writable, mm.root()),
                Err(e) => return FaultOutcome::Error(e),
            }
        };
        super::STAT_PINNED.fetch_add(1, Ordering::Relaxed);
        if write && !writable {
            Self::unpin(frame);
            return FaultOutcome::Error(EFAULT); // the slot is writable but the memory behind it is not
        }
        let slat = super::slat();
        // Bounded: each pass either installs the entry or removes what was in the way.
        for _ in 0..4 {
            let mut inner = self.inner.lock();
            if inner.mm_root != root {
                if inner.tables.leaves > 0 {
                    drop(inner);
                    self.zap_all();
                    continue;
                }
                inner.mm_root = root;
            }
            // The slot may have changed while no lock was held.
            if !inner.slots.iter().flatten().any(|s| *s == slot) {
                drop(inner);
                Self::unpin(frame);
                return FaultOutcome::Mapped; // let the guest fault again
            }
            match inner.tables.lookup(&slat, &mut KFrames, page) {
                Some((f, w)) if f == frame && (w || !writable) => {
                    drop(inner);
                    Self::unpin(frame); // another vCPU mapped it meanwhile
                    return FaultOutcome::Mapped;
                }
                Some(_) => {
                    drop(inner);
                    self.zap_range(page, page + 4096);
                    continue;
                }
                None => {}
            }
            if inner.tables.frames >= MAX_TABLE_FRAMES {
                drop(inner);
                self.zap_all();
                continue;
            }
            return match inner.tables.map(&slat, &mut KFrames, page, frame, writable) {
                Ok(_) => FaultOutcome::Mapped,
                Err(_) => {
                    drop(inner);
                    Self::unpin(frame);
                    FaultOutcome::Error(ENOMEM)
                }
            };
        }
        Self::unpin(frame);
        FaultOutcome::Error(if self.broken.load(Ordering::Relaxed) { EIO } else { EAGAIN })
    }

    pub fn create_vcpu(self: &Arc<Vm>, id: u64) -> Result<Arc<Vcpu>, Errno> {
        if id >= MAX_VCPUS as u64 {
            return Err(EINVAL);
        }
        let mut vcpus = self.vcpus.lock();
        if vcpus.iter().any(|v| v.id == id as u32) {
            return Err(EEXIST);
        }
        let hw = super::new_backend(self.slat_root())?;
        let v = Arc::new(Vcpu {
            id: id as u32,
            run: Arc::new(RunPage::new().ok_or(ENOMEM)?),
            busy: AtomicBool::new(false),
            wq: WaitQueue::new(),
            in_guest: AtomicUsize::new(NOT_IN_GUEST),
            inner: UnsafeCell::new(VcpuInner {
                // RDX holds the processor signature after reset.
                regs: Regs { gpr: { let mut g = [0u64; 16]; g[abi::RDX] = 0x600; g }, rip: 0xfff0, rflags: 2 },
                hw,
                guest_fpu: XArea::new_init().ok_or(ENOMEM)?,
                host_fpu: XArea::new_init().ok_or(ENOMEM)?,
                cpuid: Vec::new(),
                apic_base: 0xfee0_0000 | 1 << 11 | if id == 0 { 1 << 8 } else { 0 },
                dr: [0, 0, 0, 0, 0, 0, 0xffff_0ff0, 0x400],
                pending: Pending::None,
                pending_irq: None,
                seen_tlb_gen: 0,
            }),
        });
        vcpus.try_reserve(1).map_err(|_| ENOMEM)?;
        vcpus.push(v.clone());
        super::STAT_VCPUS.fetch_add(1, Ordering::Relaxed);
        Ok(v)
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // No descriptor refers to the VM any more, so no vCPU can be running.
        {
            let mut all = VMS.lock();
            all.retain(|w| !core::ptr::eq(w.as_ptr(), self));
            if all.is_empty() {
                *all = Vec::new(); // static containers must not hold heap memory at shutdown (leak check)
            }
        }
        NVMS.fetch_sub(1, Ordering::SeqCst);
        if self.broken.load(Ordering::Relaxed) {
            return; // see `paused`: memory a runaway vCPU might still touch is never released
        }
        self.inner.lock().tables.destroy(&super::slat(), &mut KFrames, &mut Self::unpin);
    }
}

/// The address space with page-table root `root` is about to change in `[start, end)` (unmap, protection change,
/// fork, exit): drop every guest mapping of pages pinned from that range, so that the guest takes a fresh fault
/// and sees the new state.  Called with the address-space lock held; cheap when no VM exists.
pub fn mm_notify(root: u64, start: u64, end: u64) {
    if NVMS.load(Ordering::SeqCst) == 0 {
        return;
    }
    // One VM at a time; the reference taken under the list lock is dropped after the lock is released (dropping the
    // last reference locks `VMS` itself).
    let mut i = 0;
    loop {
        let entry = {
            let all = VMS.lock();
            match all.get(i) {
                Some(w) => w.upgrade(),
                None => break,
            }
        };
        i += 1;
        let Some(vm) = entry else { continue };
        let slots = {
            let inner = vm.inner.lock();
            if inner.mm_root != root || inner.tables.leaves == 0 {
                continue;
            }
            inner.slots
        };
        // Translate the user range into guest-physical ranges, slot by slot.
        if slots.iter().flatten().all(|s| start <= s.hva && s.hva + s.size <= end) {
            vm.zap_all();
            continue;
        }
        for s in slots.iter().flatten() {
            let (lo, hi) = (start.max(s.hva), end.min(s.hva + s.size));
            if lo < hi {
                vm.zap_range(s.gpa + (lo - s.hva), s.gpa + (hi - s.hva));
            }
        }
    }
}

enum FaultOutcome {
    Mapped,
    Mmio,
    Error(Errno),
}

/// What the next KVM_RUN has to finish before the guest continues.
#[derive(Clone, Copy)]
enum Pending {
    None,
    /// Port input: the value is in the I/O data page.
    IoIn { size: u8, rip: u64, next: u64 },
    /// MMIO read: the value is in `kvm_run.mmio.data`.
    MmioRead { reg: insn::Reg, size: u8, dst_size: u8, sign: bool, rip: u64, next: u64 },
    /// Port output or MMIO write: only the instruction pointer moves on.
    Skip { rip: u64, next: u64 },
}

pub struct VcpuInner {
    regs: Regs,
    hw: Box<dyn Backend>,
    guest_fpu: XArea,
    host_fpu: XArea,
    cpuid: Vec<CpuidEntry>,
    apic_base: u64,
    /// Debug registers as the guest sees them (never loaded into the CPU: breakpoints do not fire).
    dr: [u64; 8],
    pending: Pending,
    /// External interrupt queued with KVM_INTERRUPT.
    pending_irq: Option<u8>,
    seen_tlb_gen: u64,
}

pub struct Vcpu {
    pub id: u32,
    pub run: Arc<RunPage>,
    /// A thread is using the vCPU (ioctl in progress, possibly in guest mode).
    busy: AtomicBool,
    wq: WaitQueue,
    /// The CPU on which the vCPU is in (or about to enter) guest mode.
    in_guest: AtomicUsize,
    inner: UnsafeCell<VcpuInner>,
}

// Safety: `inner` is only reached through `VcpuGuard`, which exists once at a time (`busy`).
unsafe impl Sync for Vcpu {}
unsafe impl Send for Vcpu {}

pub struct VcpuGuard<'a> {
    vcpu: &'a Vcpu,
}

impl core::ops::Deref for VcpuGuard<'_> {
    type Target = VcpuInner;
    fn deref(&self) -> &VcpuInner {
        unsafe { &*self.vcpu.inner.get() }
    }
}

impl core::ops::DerefMut for VcpuGuard<'_> {
    fn deref_mut(&mut self) -> &mut VcpuInner {
        unsafe { &mut *self.vcpu.inner.get() }
    }
}

impl Drop for VcpuGuard<'_> {
    fn drop(&mut self) {
        // The thread may sleep or move to another CPU before it uses the vCPU again.
        unsafe { (*self.vcpu.inner.get()).hw.put() };
        self.vcpu.busy.store(false, Ordering::Release);
        self.vcpu.wq.wake_all();
    }
}

const MSR_EFER: u32 = 0xc000_0080;
const EFER_SCE: u64 = 1;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
const EFER_NXE: u64 = 1 << 11;
const CR0_PE: u64 = 1;
const CR0_PG: u64 = 1 << 31;
const CR4_PSE: u64 = 1 << 4;
const CR4_PAE: u64 = 1 << 5;
const CR4_DE: u64 = 1 << 3;
const CR4_LA57: u64 = 1 << 12;

/// MSRs KVM_GET_MSRS / KVM_SET_MSRS and the guest's RDMSR / WRMSR know.
pub const MSR_LIST: [u32; 16] = [
    0x10, 0x1b, 0x8b, 0x174, 0x175, 0x176, 0x1a0, 0x277, 0xc000_0080, 0xc000_0081, 0xc000_0082, 0xc000_0083, 0xc000_0084, 0xc000_0100, 0xc000_0101,
    0xc000_0102,
];

fn canonical(v: u64) -> bool {
    ((v as i64) << 16 >> 16) as u64 == v
}

impl Vcpu {
    /// Become the thread that uses the vCPU; sleeps while another thread does (interruptible).
    pub fn acquire(&self) -> Result<VcpuGuard<'_>, Errno> {
        loop {
            if !self.busy.swap(true, Ordering::Acquire) {
                return Ok(VcpuGuard { vcpu: self });
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }
}

impl VcpuInner {
    pub fn get_regs(&self) -> Regs {
        self.regs
    }

    pub fn set_regs(&mut self, r: &Regs) {
        self.regs = *r;
        self.regs.rflags |= 2;
        self.hw.clear_events();
    }

    pub fn get_sregs(&mut self) -> Sregs {
        let mut s = Sregs::default();
        self.hw.get_sregs(&mut s);
        s.apic_base = self.apic_base;
        if let Some(v) = self.pending_irq {
            s.interrupt_bitmap[(v / 64) as usize] |= 1 << (v % 64);
        }
        s
    }

    pub fn set_sregs(&mut self, s: &Sregs) -> Result<(), Errno> {
        if s.cr0 >> 32 != 0 || s.cr4 >> 32 != 0 || (s.cr0 & CR0_PG != 0 && s.cr0 & CR0_PE == 0) {
            return Err(EINVAL);
        }
        if s.efer & EFER_LME != 0 && s.cr0 & CR0_PG != 0 {
            // Long mode active: needs PAE, and EFER.LMA must say so.
            if s.cr4 & CR4_PAE == 0 || s.efer & EFER_LMA == 0 {
                return Err(EINVAL);
            }
        } else if s.efer & EFER_LMA != 0 {
            return Err(EINVAL);
        }
        if [s.gdt.base, s.idt.base, s.fs.base, s.gs.base, s.tr.base, s.ldt.base].iter().any(|b| !canonical(*b)) {
            return Err(EINVAL);
        }
        self.hw.set_sregs(s);
        self.apic_base = s.apic_base;
        self.pending_irq = s.interrupt_bitmap.iter().enumerate().find(|(_, w)| **w != 0).map(|(i, w)| (i as u32 * 64 + w.trailing_zeros()) as u8);
        Ok(())
    }

    pub fn get_cpuid(&self) -> &[CpuidEntry] {
        &self.cpuid
    }

    pub fn set_cpuid(&mut self, entries: Vec<CpuidEntry>) {
        self.cpuid = entries;
    }

    pub fn get_fpu(&self) -> [u8; abi::FPU_SIZE] {
        abi::fpu_from_fxsave(&self.guest_fpu.bytes()[..512])
    }

    pub fn set_fpu(&mut self, b: &[u8; abi::FPU_SIZE]) {
        let img = self.guest_fpu.as_mut_bytes();
        abi::fpu_to_fxsave(b, &mut img[..512], xsave::mxcsr_mask());
        if xsave::xsave_enabled() && img.len() >= 520 {
            img[512] |= 3; // XSTATE_BV: the x87 and SSE parts of the image are valid
        }
    }

    pub fn queue_interrupt(&mut self, vector: u8) -> Result<(), Errno> {
        if self.pending_irq.is_some() {
            return Err(EEXIST);
        }
        self.pending_irq = Some(vector);
        Ok(())
    }

    /// RDMSR.  `None`: unknown register (the guest gets #GP).
    pub fn msr_read(&mut self, msr: u32) -> Option<u64> {
        if let Some(v) = self.hw.get_msr(msr) {
            return Some(v);
        }
        match msr {
            0x10 => Some(crate::arch::cpu::rdtsc()),
            0x1b => Some(self.apic_base),
            0x8b => Some(0),  // microcode revision
            0x1a0 => Some(1), // IA32_MISC_ENABLE: fast strings
            _ => None,
        }
    }

    /// WRMSR.  `false`: unknown register or invalid value (the guest gets #GP).
    pub fn msr_write(&mut self, msr: u32, value: u64) -> bool {
        match msr {
            0x10 | 0x8b | 0x1a0 => true, // accepted and ignored
            0x1b => {
                self.apic_base = value;
                true
            }
            MSR_EFER => {
                let allowed = EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE;
                let mode = self.hw.mode();
                if value & !allowed != 0 || (mode.cr0 & CR0_PG != 0 && (value ^ mode.efer) & EFER_LME != 0) {
                    return false;
                }
                self.hw.set_msr(msr, value)
            }
            0x277 => value.to_le_bytes().iter().all(|b| matches!(b, 0 | 1 | 4 | 5 | 6 | 7)) && self.hw.set_msr(msr, value),
            0xc000_0082 | 0xc000_0083 | 0xc000_0100 | 0xc000_0101 | 0xc000_0102 | 0x175 | 0x176 => canonical(value) && self.hw.set_msr(msr, value),
            _ => self.hw.set_msr(msr, value),
        }
    }

    fn decode_mode(m: &CpuMode) -> Mode {
        if m.efer & EFER_LMA != 0 && m.cs_l {
            Mode::Long64
        } else if m.cr0 & CR0_PE != 0 && m.cs_db {
            Mode::Prot32
        } else {
            Mode::Real16
        }
    }

    fn ip_mask(mode: Mode) -> u64 {
        match mode {
            Mode::Long64 => u64::MAX,
            Mode::Prot32 => 0xffff_ffff,
            Mode::Real16 => 0xffff,
        }
    }

    /// Guest-linear to guest-physical through the guest's own page tables (read access, no permission checks:
    /// only used to fetch an instruction the CPU has just decoded itself).
    fn gva_to_gpa(vm: &Vm, p: &Process, m: &CpuMode, gva: u64) -> Option<u64> {
        if m.cr0 & CR0_PG == 0 {
            return Some(gva & 0xffff_ffff);
        }
        let rd64 = |gpa: u64| {
            let mut b = [0u8; 8];
            vm.read_gpa(p, gpa, &mut b).then(|| u64::from_le_bytes(b))
        };
        let rd32 = |gpa: u64| {
            let mut b = [0u8; 4];
            vm.read_gpa(p, gpa, &mut b).then(|| u32::from_le_bytes(b) as u64)
        };
        const ADDR: u64 = 0x000f_ffff_ffff_f000;
        if m.efer & EFER_LMA != 0 {
            if m.cr4 & CR4_LA57 != 0 {
                return None;
            }
            let mut table = m.cr3 & ADDR;
            for level in (0..4).rev() {
                let e = rd64(table + ((gva >> (12 + 9 * level)) & 0x1ff) * 8)?;
                if e & 1 == 0 {
                    return None;
                }
                if level == 0 || (level < 3 && e & 0x80 != 0) {
                    let span = (1u64 << (12 + 9 * level)) - 1;
                    return Some((e & ADDR & !span) | (gva & span));
                }
                table = e & ADDR;
            }
            None
        } else if m.cr4 & CR4_PAE != 0 {
            let gva = gva & 0xffff_ffff;
            let pdpte = rd64((m.cr3 & 0xffff_ffe0) + (gva >> 30) * 8)?;
            if pdpte & 1 == 0 {
                return None;
            }
            let pde = rd64((pdpte & ADDR) + ((gva >> 21) & 0x1ff) * 8)?;
            if pde & 1 == 0 {
                return None;
            }
            if pde & 0x80 != 0 {
                return Some((pde & ADDR & !0x1f_ffff) | (gva & 0x1f_ffff));
            }
            let pte = rd64((pde & ADDR) + ((gva >> 12) & 0x1ff) * 8)?;
            (pte & 1 != 0).then_some((pte & ADDR) | (gva & 0xfff))
        } else {
            let gva = gva & 0xffff_ffff;
            let pde = rd32((m.cr3 & 0xffff_f000) + (gva >> 22) * 4)?;
            if pde & 1 == 0 {
                return None;
            }
            if pde & 0x80 != 0 && m.cr4 & CR4_PSE != 0 {
                return Some((pde & 0xffc0_0000) | (gva & 0x3f_ffff));
            }
            let pte = rd32((pde & 0xffff_f000) + ((gva >> 12) & 0x3ff) * 4)?;
            (pte & 1 != 0).then_some((pte & 0xffff_f000) | (gva & 0xfff))
        }
    }

    /// The bytes at the guest's instruction pointer (up to 15; fewer if the next page is not readable).
    fn fetch(&mut self, vm: &Vm, p: &Process) -> (Mode, [u8; 15], usize) {
        let m = self.hw.mode();
        self.hw.put(); // reading user memory may sleep (a file-backed page): no VMCS may stay loaded across that
        let mode = Self::decode_mode(&m);
        let mut linear = m.cs_base.wrapping_add(self.regs.rip & Self::ip_mask(mode));
        if mode != Mode::Long64 {
            linear &= 0xffff_ffff;
        }
        let mut bytes = [0u8; 15];
        let mut got = 0usize;
        while got < 15 {
            let va = linear.wrapping_add(got as u64);
            let n = (15 - got).min(4096 - (va & 0xfff) as usize);
            let Some(gpa) = Self::gva_to_gpa(vm, p, &m, va) else { break };
            if !vm.read_gpa(p, gpa, &mut bytes[got..got + n]) {
                break;
            }
            got += n;
        }
        (mode, bytes, got)
    }

    /// Intel only: a guest in PAE paging mode has its four page-directory pointers in the VMCS; load them from the
    /// table CR3 points at whenever the host changed CR0, CR3 or CR4 on the guest's behalf.
    pub fn sync_pdptrs(&mut self, vm: &Vm, p: &Process) {
        if super::vendor() != super::Vendor::Vmx {
            return;
        }
        let m = self.hw.mode();
        if m.cr0 & CR0_PG == 0 || m.cr4 & CR4_PAE == 0 || m.efer & EFER_LMA != 0 {
            return;
        }
        self.hw.put();
        let mut pd = [0u64; 4];
        for (i, e) in pd.iter_mut().enumerate() {
            let mut b = [0u8; 8];
            if vm.read_gpa(p, (m.cr3 & 0xffff_ffe0) + i as u64 * 8, &mut b) {
                *e = u64::from_le_bytes(b);
            }
        }
        self.hw.set_pdptrs(pd);
    }

    fn mode_now(&mut self) -> Mode {
        Self::decode_mode(&self.hw.mode())
    }

    /// The instruction at RIP, decoded.
    fn decode_current(&mut self, vm: &Vm, p: &Process) -> Option<insn::Insn> {
        let (mode, bytes, got) = self.fetch(vm, p);
        insn::decode(&bytes[..got], mode)
    }

    fn rip_after(&mut self, len: u8) -> u64 {
        let mask = Self::ip_mask(self.mode_now());
        (self.regs.rip & !mask) | (self.regs.rip.wrapping_add(len as u64) & mask)
    }

    fn advance(&mut self, next: u64) {
        self.regs.rip = next;
        self.hw.clear_interrupt_shadow();
    }

    fn inject_gp(&mut self) {
        self.hw.queue_event(Event::Exception(GP_VECTOR, Some(0)));
    }

    /// Finish what the previous exit to user space left open (see `Pending`).
    fn complete_pending(&mut self, run: &RunPage) {
        let pending = core::mem::replace(&mut self.pending, Pending::None);
        match pending {
            Pending::None => {}
            // If user space moved the instruction pointer meanwhile, the instruction is abandoned.
            Pending::IoIn { size, rip, next } if rip == self.regs.rip => {
                let v = run.r64(abi::PIO_OFFSET as usize);
                insn::write_reg(&mut self.regs.gpr, insn::Reg { index: 0, high8: false }, size, v);
                self.advance(next);
            }
            Pending::MmioRead { reg, size, dst_size, sign, rip, next } if rip == self.regs.rip => {
                let raw = run.r64(R::MMIO_DATA);
                insn::write_reg(&mut self.regs.gpr, reg, dst_size, insn::extend(raw, size, sign));
                self.advance(next);
            }
            Pending::Skip { rip, next } if rip == self.regs.rip => self.advance(next),
            _ => {}
        }
    }
}

/// Release the big kernel lock completely; returns how many levels were held.
fn bkl_release() -> u32 {
    let mut n = 0;
    while crate::sync::bkl::held() && n < 64 {
        crate::sync::bkl::unlock();
        n += 1;
    }
    n
}

fn bkl_take(levels: u32) {
    for _ in 0..levels {
        crate::sync::bkl::lock();
    }
}

fn internal_error(run: &RunPage, suberror: u32, data: &[u64]) -> u32 {
    if super::verbose() {
        println!("kvm: internal error {suberror}: {data:x?}");
    }
    run.clear_union();
    run.w32(R::INTERNAL_SUBERROR, suberror);
    let n = data.len().min(16);
    run.w32(R::INTERNAL_NDATA, n as u32);
    for (i, d) in data.iter().take(n).enumerate() {
        run.w64(R::INTERNAL_DATA + i * 8, *d);
    }
    abi::KVM_EXIT_INTERNAL_ERROR
}

fn emulation_failed(run: &RunPage, g: &VcpuInner, bytes: &[u8]) -> u32 {
    let mut w = [0u64; 3];
    w[0] = g.regs.rip;
    for (i, b) in bytes.iter().take(15).enumerate() {
        w[1 + i / 8] |= (*b as u64) << (8 * (i % 8));
    }
    internal_error(run, abi::KVM_INTERNAL_ERROR_EMULATION, &w)
}

/// One trip into the guest.  Called with the BKL held; returns with it held.
fn enter_guest(vm: &Vm, vcpu: &Vcpu, g: &mut VcpuInner) -> Exit {
    let levels = bkl_release();
    let cpu = gdt::cpu_id();
    vcpu.in_guest.store(cpu, Ordering::SeqCst);
    let exit = if vm.pause.load(Ordering::SeqCst) {
        Exit::Host // mappings are being removed: come back when that is done
    } else {
        let generation = vm.tlb_gen.load(Ordering::SeqCst);
        let flush = generation != g.seen_tlb_gen;
        g.seen_tlb_gen = generation;
        super::STAT_ENTRIES.fetch_add(1, Ordering::Relaxed);
        // The thread's own x87/SSE/AVX registers are live in the CPU (the kernel never uses them): park them,
        // run the guest on its own image, and swap back before anything else can run on this CPU.
        // Safety: both areas belong to this vCPU, which this thread owns; interrupts are off.
        unsafe {
            xsave::save(&g.host_fpu);
            xsave::restore(&g.guest_fpu);
        }
        let exit = g.hw.run(&mut g.regs, flush);
        unsafe {
            xsave::save(&g.guest_fpu);
            xsave::restore(&g.host_fpu);
        }
        exit
    };
    vcpu.in_guest.store(NOT_IN_GUEST, Ordering::SeqCst);
    // Whatever interrupted the guest (timer tick, IPI, device) is still pending: take it now, on this thread's
    // kernel stack, without the BKL (the handlers take it themselves when they need it).
    unsafe { core::arch::asm!("sti", "nop", "nop", "nop", "cli", options(nomem, nostack)) };
    bkl_take(levels);
    exit
}

/// KVM_RUN.  Returns the value for user space: 0, or a negative errno encoded as an unsigned value for EINTR
/// (which must not be restarted transparently: user space wants to see it).
pub fn run(vm: &Arc<Vm>, vcpu: &Arc<Vcpu>, p: &Process) -> Result<u64, Errno> {
    let mut guard = vcpu.acquire()?;
    let g = &mut *guard;
    let run = &*vcpu.run;
    let result = run_loop(vm, vcpu, g, p, run);
    g.hw.put();
    // Status for user space, valid at every return.
    let ready = g.pending_irq.is_none() && !g.hw.event_pending() && g.hw.interrupt_allowed(&g.regs);
    run.w8(R::READY_FOR_INTERRUPT_INJECTION, ready as u8);
    run.w8(R::IF_FLAG, (g.regs.rflags & 0x200 != 0) as u8);
    run.w16(R::FLAGS, 0);
    let mut s = Sregs::default();
    g.hw.get_sregs(&mut s);
    g.hw.put();
    run.w64(R::CR8, s.cr8);
    run.w64(R::APIC_BASE, g.apic_base);
    match result {
        Ok(reason) => {
            run.w32(R::EXIT_REASON, reason);
            if reason == abi::KVM_EXIT_INTR { Ok((-(EINTR.0 as i64)) as u64) } else { Ok(0) }
        }
        Err(e) => Err(e),
    }
}

fn run_loop(vm: &Arc<Vm>, vcpu: &Vcpu, g: &mut VcpuInner, p: &Process, run: &RunPage) -> Result<u32, Errno> {
    g.complete_pending(run);
    if run.r8(R::IMMEDIATE_EXIT) != 0 {
        return Ok(abi::KVM_EXIT_INTR);
    }
    loop {
        if signal::pending() {
            return Ok(abi::KVM_EXIT_INTR);
        }
        if vm.broken.load(Ordering::Relaxed) {
            return Err(EIO);
        }
        // External interrupt from user space (KVM_INTERRUPT): inject when the guest can take it, otherwise ask
        // for an exit as soon as it can.
        let can_take = !g.hw.event_pending() && g.hw.interrupt_allowed(&g.regs);
        if let (true, Some(vector)) = (can_take, g.pending_irq) {
            g.hw.queue_event(Event::Interrupt(vector));
            g.pending_irq = None;
        }
        let want_window = run.r8(R::REQUEST_INTERRUPT_WINDOW) != 0;
        if want_window && can_take && g.pending_irq.is_none() && !g.hw.event_pending() {
            return Ok(abi::KVM_EXIT_IRQ_WINDOW_OPEN);
        }
        g.hw.request_irq_window(g.pending_irq.is_some() || want_window);

        let exit = enter_guest(vm, vcpu, g);
        if super::verbose() && !matches!(exit, Exit::Host) {
            println!("kvm: vcpu {} exit {:x?} rip {:#x}", vcpu.id, exit, g.regs.rip);
        }
        match exit {
            Exit::Host => {
                super::STAT_EXITS_HOST_INTR.fetch_add(1, Ordering::Relaxed);
                // Like a timer tick that hit user code: let another runnable thread have the CPU.
                g.hw.put();
                task::preempt();
            }
            Exit::IrqWindow => {}
            Exit::LoadPdptrs => g.sync_pdptrs(vm, p),
            Exit::Io { port, size, is_in, string, next_rip } => {
                super::STAT_EXITS_IO.fetch_add(1, Ordering::Relaxed);
                if string || !matches!(size, 1 | 2 | 4) {
                    // INS/OUTS are not emulated.
                    let (_, bytes, got) = g.fetch(vm, p);
                    return Ok(emulation_failed(run, g, &bytes[..got]));
                }
                run.clear_union();
                run.w8(R::IO_DIRECTION, if is_in { abi::KVM_EXIT_IO_IN } else { abi::KVM_EXIT_IO_OUT });
                run.w8(R::IO_SIZE, size);
                run.w16(R::IO_PORT, port);
                run.w32(R::IO_COUNT, 1);
                run.w64(R::IO_DATA_OFFSET, abi::PIO_OFFSET);
                if is_in {
                    run.w64(abi::PIO_OFFSET as usize, 0);
                    g.pending = Pending::IoIn { size, rip: g.regs.rip, next: next_rip };
                } else {
                    run.w64(abi::PIO_OFFSET as usize, insn::read_reg(&g.regs.gpr, insn::Reg { index: 0, high8: false }, size));
                    g.pending = Pending::Skip { rip: g.regs.rip, next: next_rip };
                }
                return Ok(abi::KVM_EXIT_IO);
            }
            Exit::Fault { gpa, write, table_walk, insn: captured } => {
                super::STAT_EXITS_FAULT.fetch_add(1, Ordering::Relaxed);
                g.hw.put(); // faulting the user page in may sleep
                match vm.map_fault(p, gpa, write) {
                    FaultOutcome::Mapped => {}
                    FaultOutcome::Error(e) => return Err(e),
                    FaultOutcome::Mmio => {
                        super::STAT_EXITS_MMIO.fetch_add(1, Ordering::Relaxed);
                        // Decode the access.  Bytes the CPU captured are preferred; otherwise read them through
                        // the guest's page tables.
                        let (mode, bytes, got) = match captured {
                            Some((n, bytes)) => (g.mode_now(), bytes, n as usize),
                            None => g.fetch(vm, p),
                        };
                        let decoded = if table_walk { None } else { insn::decode(&bytes[..got], mode) };
                        let Some(i) = decoded else { return Ok(emulation_failed(run, g, &bytes[..got])) };
                        let next = g.rip_after(i.len);
                        let rip = g.regs.rip;
                        run.clear_union();
                        run.w64(R::MMIO_PHYS_ADDR, gpa);
                        match i.kind {
                            Kind::Store { reg, size } => {
                                run.w64(R::MMIO_DATA, insn::read_reg(&g.regs.gpr, reg, size));
                                run.w32(R::MMIO_LEN, size as u32);
                                run.w8(R::MMIO_IS_WRITE, 1);
                                g.pending = Pending::Skip { rip, next };
                            }
                            Kind::StoreImm { imm, size } => {
                                run.w64(R::MMIO_DATA, insn::extend(imm, size, false));
                                run.w32(R::MMIO_LEN, size as u32);
                                run.w8(R::MMIO_IS_WRITE, 1);
                                g.pending = Pending::Skip { rip, next };
                            }
                            Kind::Load { reg, size, dst_size, sign } => {
                                run.w32(R::MMIO_LEN, size as u32);
                                run.w8(R::MMIO_IS_WRITE, 0);
                                g.pending = Pending::MmioRead { reg, size, dst_size, sign, rip, next };
                            }
                            _ => return Ok(emulation_failed(run, g, &bytes[..got])),
                        }
                        return Ok(abi::KVM_EXIT_MMIO);
                    }
                }
            }
            Exit::Hlt { next_rip } => {
                let Some(next) = next_or_decode(vm, p, g, next_rip, |k| matches!(k, Kind::Hlt)) else {
                    return Ok(emulation_failed(run, g, &[]));
                };
                g.advance(next);
                run.clear_union();
                return Ok(abi::KVM_EXIT_HLT);
            }
            Exit::Cpuid { next_rip } => {
                let Some(next) = next_or_decode(vm, p, g, next_rip, |k| matches!(k, Kind::Cpuid)) else {
                    return Ok(emulation_failed(run, g, &[]));
                };
                let r = super::cpuid::lookup(&g.cpuid, g.regs.gpr[abi::RAX] as u32, g.regs.gpr[abi::RCX] as u32);
                g.regs.gpr[abi::RAX] = r[0] as u64;
                g.regs.gpr[abi::RBX] = r[1] as u64;
                g.regs.gpr[abi::RCX] = r[2] as u64;
                g.regs.gpr[abi::RDX] = r[3] as u64;
                g.advance(next);
            }
            Exit::Msr { write, next_rip } => {
                let Some(next) = next_or_decode(vm, p, g, next_rip, |k| matches!(k, Kind::Rdmsr | Kind::Wrmsr)) else {
                    return Ok(emulation_failed(run, g, &[]));
                };
                let msr = g.regs.gpr[abi::RCX] as u32;
                if write {
                    let value = (g.regs.gpr[abi::RDX] & 0xffff_ffff) << 32 | g.regs.gpr[abi::RAX] & 0xffff_ffff;
                    if g.msr_write(msr, value) { g.advance(next) } else { g.inject_gp() }
                } else if let Some(v) = g.msr_read(msr) {
                    g.regs.gpr[abi::RAX] = v & 0xffff_ffff;
                    g.regs.gpr[abi::RDX] = v >> 32;
                    g.advance(next);
                } else {
                    g.inject_gp();
                }
            }
            Exit::DrAccess { info, next_rip } => {
                // The CPU's own description is used when it gives one, the decoded instruction otherwise.
                let decoded = if info.is_none() || next_rip.is_none() { g.decode_current(vm, p) } else { None };
                let info = info.or(match decoded {
                    Some(insn::Insn { kind: Kind::MovDr { dr, gpr, write }, .. }) => Some((dr, gpr, write)),
                    _ => None,
                });
                let next = match (next_rip, decoded) {
                    (Some(n), _) => Some(n),
                    (None, Some(i)) => Some(g.rip_after(i.len)),
                    _ => None,
                };
                let (Some((dr, gpr, write)), Some(next)) = (info, next) else { return Ok(emulation_failed(run, g, &[])) };
                let cr4 = g.hw.mode().cr4;
                let n = match dr & 0xf {
                    4 | 5 if cr4 & CR4_DE != 0 => 8, // #UD
                    4 => 6,
                    5 => 7,
                    n => n as usize,
                };
                if n > 7 {
                    g.hw.queue_event(Event::Exception(UD_VECTOR, None));
                } else if write {
                    let v = g.regs.gpr[(gpr & 15) as usize];
                    if n >= 6 && v >> 32 != 0 {
                        g.inject_gp();
                    } else {
                        g.dr[n] = match n {
                            6 => v | 0xffff_0ff0,
                            7 => v | 0x400,
                            _ => v,
                        };
                        g.advance(next);
                    }
                } else {
                    g.regs.gpr[(gpr & 15) as usize] = g.dr[n];
                    g.advance(next);
                }
            }
            Exit::Nop { next_rip } => match next_rip {
                Some(next) => g.advance(next),
                None => {
                    let next = g.rip_after(2); // INVD and WBINVD are two bytes long
                    g.advance(next);
                }
            },
            Exit::Shutdown => {
                run.clear_union();
                return Ok(abi::KVM_EXIT_SHUTDOWN);
            }
            Exit::Undefined => g.hw.queue_event(Event::Exception(UD_VECTOR, None)),
            Exit::Exception { vector, error } => g.hw.queue_event(Event::Exception(vector, error)),
            Exit::Unsupported(code) => {
                return Ok(internal_error(run, abi::KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON, &[code]));
            }
            Exit::FailEntry(code) => {
                run.clear_union();
                run.w64(R::FAIL_REASON, code);
                run.w32(R::FAIL_CPU, gdt::cpu_id() as u32);
                return Ok(abi::KVM_EXIT_FAIL_ENTRY);
            }
        }
    }
}

/// Address of the instruction after the current one: reported by the CPU, or found by decoding (the decoded
/// instruction must be of the kind the exit announced).
fn next_or_decode(vm: &Vm, p: &Process, g: &mut VcpuInner, next_rip: Option<u64>, expect: impl Fn(Kind) -> bool) -> Option<u64> {
    if let Some(n) = next_rip {
        return Some(n);
    }
    let i = g.decode_current(vm, p)?;
    expect(i.kind).then(|| g.rip_after(i.len))
}
