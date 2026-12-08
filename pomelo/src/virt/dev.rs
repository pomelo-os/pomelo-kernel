// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/dev/kvm` and the VM and vCPU descriptors: the Linux KVM ioctl interface (subset, see docs/virtualization.md).
//!
//! Every argument comes from user space and is validated here or in `vm.rs`; nothing in this file trusts a size,
//! an index or an address.

use super::abi::{self, CpuidEntry, MemRegion, Regs, Sregs};
use super::vm::{self, MSR_LIST, RunPage, Vcpu, Vm};
use crate::errno::*;
use crate::fs::{File, FileObject, O_RDWR};
use crate::mm::vm::{Backing, Prot};
use crate::syscall::{uread, uwrite};
use crate::task::Process;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

type Ioctl = Option<Result<u64, Errno>>;

struct KvmDev;

pub struct VmFile {
    vm: Arc<Vm>,
}

pub struct VcpuFile {
    vm: Arc<Vm>,
    vcpu: Arc<Vcpu>,
}

/// Open `/dev/kvm`.
pub fn open(flags: u32, path: String) -> Result<Arc<File>, Errno> {
    if !super::usable() {
        return Err(ENODEV);
    }
    Ok(File::object_at(Arc::new(KvmDev), flags, path))
}

fn read_u32(p: &Process, addr: u64) -> Result<u32, Errno> {
    let mut b = [0u8; 4];
    uread(p, addr, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn install(p: &Process, obj: Arc<dyn FileObject>) -> Result<u64, Errno> {
    p.files.lock().install(File::object(obj, O_RDWR), true, 0)
}

fn check_extension(cap: u64) -> u64 {
    match cap {
        abi::KVM_CAP_HLT
        | abi::KVM_CAP_USER_MEMORY
        | abi::KVM_CAP_SET_TSS_ADDR
        | abi::KVM_CAP_EXT_CPUID
        | abi::KVM_CAP_MP_STATE
        | abi::KVM_CAP_SYNC_MMU
        | abi::KVM_CAP_DESTROY_MEMORY_REGION_WORKS
        | abi::KVM_CAP_JOIN_MEMORY_REGIONS_WORKS
        | abi::KVM_CAP_SET_IDENTITY_MAP_ADDR
        | abi::KVM_CAP_READONLY_MEM
        | abi::KVM_CAP_IMMEDIATE_EXIT => 1,
        abi::KVM_CAP_UNRESTRICTED_GUEST => super::unrestricted_guest() as u64,
        abi::KVM_CAP_NR_VCPUS | abi::KVM_CAP_MAX_VCPUS => vm::MAX_VCPUS as u64,
        abi::KVM_CAP_MAX_VCPU_ID => vm::MAX_VCPUS as u64 - 1,
        abi::KVM_CAP_NR_MEMSLOTS => vm::MAX_SLOTS as u64,
        // No in-kernel interrupt controller, timer, dirty logging, ... (KVM_CAP_IRQCHIP is 0).
        _ => 0,
    }
}

/// The `struct kvm_cpuid2` protocol: the caller gives the capacity in `nent`; too small is E2BIG.
fn write_cpuid(p: &Process, arg: u64, entries: &[CpuidEntry]) -> Result<u64, Errno> {
    let capacity = read_u32(p, arg)? as usize;
    if capacity < entries.len() {
        return Err(E2BIG);
    }
    for (i, e) in entries.iter().enumerate() {
        uwrite(p, arg + 8 + (i * abi::CPUID_ENTRY_SIZE) as u64, &e.to_bytes())?;
    }
    uwrite(p, arg, &(entries.len() as u32).to_le_bytes())?;
    Ok(0)
}

impl FileObject for KvmDev {
    fn poll(&self) -> u32 {
        0
    }
    fn mode(&self) -> u32 {
        0o020600
    }
    fn rdev(&self) -> u64 {
        (10 << 8) | 232
    }
    fn label(&self) -> &'static str {
        "/dev/kvm"
    }
    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Ioctl {
        Some(match request as u32 {
            abi::KVM_GET_API_VERSION if arg == 0 => Ok(abi::KVM_API_VERSION),
            abi::KVM_CREATE_VM if arg == 0 => Vm::new().and_then(|vm| install(p, Arc::new(VmFile { vm }))),
            abi::KVM_GET_API_VERSION | abi::KVM_CREATE_VM => Err(EINVAL),
            abi::KVM_CHECK_EXTENSION => Ok(check_extension(arg)),
            abi::KVM_GET_VCPU_MMAP_SIZE if arg == 0 => Ok((abi::RUN_PAGES * 4096) as u64),
            abi::KVM_GET_VCPU_MMAP_SIZE => Err(EINVAL),
            abi::KVM_GET_SUPPORTED_CPUID => {
                let host = |leaf: u32, sub: u32| {
                    let (a, b, c, d) = crate::arch::cpu::cpuid(leaf, sub);
                    [a, b, c, d]
                };
                write_cpuid(p, arg, &super::cpuid::supported(&host, super::vendor() == super::Vendor::Svm))
            }
            abi::KVM_GET_MSR_INDEX_LIST => (|| {
                let capacity = read_u32(p, arg)? as usize;
                uwrite(p, arg, &(MSR_LIST.len() as u32).to_le_bytes())?;
                if capacity < MSR_LIST.len() {
                    return Err(E2BIG);
                }
                for (i, m) in MSR_LIST.iter().enumerate() {
                    uwrite(p, arg + 4 + i as u64 * 4, &m.to_le_bytes())?;
                }
                Ok(0)
            })(),
            _ => Err(ENOTTY),
        })
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl FileObject for VmFile {
    fn poll(&self) -> u32 {
        0
    }
    fn label(&self) -> &'static str {
        "anon_inode:kvm-vm"
    }
    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Ioctl {
        if let Err(e) = self.vm.check_owner(p) {
            return Some(Err(e));
        }
        Some(match request as u32 {
            abi::KVM_CHECK_EXTENSION => Ok(check_extension(arg)),
            abi::KVM_CREATE_VCPU => self.vm.create_vcpu(arg).and_then(|vcpu| install(p, Arc::new(VcpuFile { vm: self.vm.clone(), vcpu }))),
            abi::KVM_SET_USER_MEMORY_REGION => (|| {
                let mut b = [0u8; 32];
                uread(p, arg, &mut b)?;
                self.vm.set_memory_region(&MemRegion::from_bytes(&b))?;
                Ok(0)
            })(),
            // The three pages a real-mode TSS emulation would use, and the identity-map page: Pomelo needs neither
            // (AMD runs real mode natively; Intel only with "unrestricted guest"), the calls are accepted.
            abi::KVM_SET_TSS_ADDR => {
                if arg > 0xffff_ffff - 3 * 4096 { Err(EINVAL) } else { Ok(0) }
            }
            abi::KVM_SET_IDENTITY_MAP_ADDR => {
                let mut b = [0u8; 8];
                uread(p, arg, &mut b).map(|_| 0)
            }
            abi::KVM_GET_TSC_KHZ => Ok(crate::drivers::tsc_hz() / 1000),
            // KVM_CREATE_IRQCHIP, KVM_CREATE_PIT2, KVM_IRQ_LINE, ...: no in-kernel device models in this round.
            _ => Err(ENOTTY),
        })
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl VcpuFile {
    fn do_ioctl(&self, p: &Process, request: u32, arg: u64) -> Result<u64, Errno> {
        self.vm.check_owner(p)?;
        if request == abi::KVM_RUN {
            if arg != 0 {
                return Err(EINVAL);
            }
            return vm::run(&self.vm, &self.vcpu, p);
        }
        let mut g = self.vcpu.acquire()?;
        match request {
            abi::KVM_GET_REGS => uwrite(p, arg, &g.get_regs().to_bytes()).map(|_| 0),
            abi::KVM_SET_REGS => {
                let mut b = [0u8; abi::REGS_SIZE];
                uread(p, arg, &mut b)?;
                g.set_regs(&Regs::from_bytes(&b));
                Ok(0)
            }
            abi::KVM_GET_SREGS => {
                let s = g.get_sregs();
                uwrite(p, arg, &s.to_bytes()).map(|_| 0)
            }
            abi::KVM_SET_SREGS => {
                let mut b = [0u8; abi::SREGS_SIZE];
                uread(p, arg, &mut b)?;
                g.set_sregs(&Sregs::from_bytes(&b))?;
                g.sync_pdptrs(&self.vm, p);
                Ok(0)
            }
            abi::KVM_GET_FPU => uwrite(p, arg, &g.get_fpu()).map(|_| 0),
            abi::KVM_SET_FPU => {
                let mut b = [0u8; abi::FPU_SIZE];
                uread(p, arg, &mut b)?;
                g.set_fpu(&b);
                Ok(0)
            }
            abi::KVM_INTERRUPT => {
                let irq = read_u32(p, arg)?;
                if irq > 255 {
                    return Err(EINVAL);
                }
                g.queue_interrupt(irq as u8).map(|_| 0)
            }
            abi::KVM_SET_CPUID2 => {
                let n = read_u32(p, arg)? as usize;
                if n > abi::KVM_MAX_CPUID_ENTRIES {
                    return Err(E2BIG);
                }
                let mut entries = Vec::new();
                entries.try_reserve_exact(n).map_err(|_| ENOMEM)?;
                for i in 0..n {
                    let mut b = [0u8; abi::CPUID_ENTRY_SIZE];
                    uread(p, arg + 8 + (i * abi::CPUID_ENTRY_SIZE) as u64, &mut b)?;
                    entries.push(CpuidEntry::from_bytes(&b));
                }
                g.set_cpuid(entries);
                Ok(0)
            }
            abi::KVM_GET_CPUID2 => write_cpuid(p, arg, g.get_cpuid()),
            abi::KVM_GET_MSRS | abi::KVM_SET_MSRS => {
                let n = read_u32(p, arg)? as usize;
                if n > 256 {
                    return Err(E2BIG);
                }
                let mut done = 0u64;
                for i in 0..n {
                    let at = arg + 8 + i as u64 * 16;
                    let mut b = [0u8; 16];
                    uread(p, at, &mut b)?;
                    let index = u32::from_le_bytes(b[0..4].try_into().unwrap());
                    if request == abi::KVM_GET_MSRS {
                        let Some(v) = g.msr_read(index) else { break };
                        uwrite(p, at + 8, &v.to_le_bytes())?;
                    } else if !g.msr_write(index, u64::from_le_bytes(b[8..16].try_into().unwrap())) {
                        break;
                    }
                    done += 1;
                }
                Ok(done)
            }
            // Without an in-kernel interrupt controller a vCPU is always runnable when KVM_RUN is called.
            abi::KVM_GET_MP_STATE => uwrite(p, arg, &abi::KVM_MP_STATE_RUNNABLE.to_le_bytes()).map(|_| 0),
            abi::KVM_SET_MP_STATE => {
                if read_u32(p, arg)? == abi::KVM_MP_STATE_RUNNABLE { Ok(0) } else { Err(EINVAL) }
            }
            abi::KVM_GET_TSC_KHZ => Ok(crate::drivers::tsc_hz() / 1000),
            _ => Err(ENOTTY),
        }
    }
}

impl FileObject for VcpuFile {
    fn poll(&self) -> u32 {
        0
    }
    fn label(&self) -> &'static str {
        "anon_inode:kvm-vcpu"
    }
    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Ioctl {
        Some(self.do_ioctl(p, request as u32, arg))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// `mmap` of a vCPU descriptor: the `kvm_run` page and the I/O data page.  `None`: not a vCPU descriptor.
pub fn mmap(f: &File, offset: u64, len: u64, prot: Prot, shared: bool) -> Option<Result<Backing, Errno>> {
    let v = f.as_object::<VcpuFile>()?;
    let total = (abi::RUN_PAGES * 4096) as u64;
    if !shared || prot.exec() || offset % 4096 != 0 || offset >= total || len > total - offset {
        return Some(Err(EINVAL));
    }
    let keep: Arc<RunPage> = v.vcpu.run.clone();
    Some(Ok(Backing::Device { base: keep.phys() + offset, len: total - offset, name: "anon_inode:kvm-vcpu".into(), keep: Some(keep), hold: None, segs: None, cache: None }))
}
