// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Device drivers.
//!
//! Everything here follows one rule imposed by the rest of the kernel: kernel
//! mode runs with interrupts disabled, so drivers **poll** their devices for
//! completion instead of waiting for an interrupt.  The same fact means
//! `pic::ticks()` stands still while a driver waits, so time-outs are measured
//! with the TSC instead (see [`Deadline`]).
//!
//! Devices and disks are untrusted input: every offset and size coming from
//! them is bounds-checked before use.

pub mod ahci;
pub mod amdvi;
pub mod amdvi_ivrs;
pub mod audio;
pub mod blkbench;
pub mod block;
pub mod devhost;
pub mod devreg;
pub mod display;
pub mod firmware;
pub mod gbe_selftest;
pub mod gpio;
pub mod drm;
pub mod e1000;
pub mod ac97;
pub mod sb16;
pub mod hda;
pub mod i2c;
pub mod ide;
pub mod igb;
pub mod igc;
pub mod input;
pub mod uinput;
pub mod iommu;
pub mod lsi53c8xx;
pub mod lvm;
pub mod mmio;
pub mod net;
pub mod netproxy;
pub mod nvme;
pub mod part;
pub mod pcnet;
pub mod pci;
pub mod r8168;
mod r8168_phy;
mod r8168_selftest;
pub mod r8169;
pub mod raid;
pub mod rtc;
pub mod rtl8139;
pub mod scsi;
pub mod tpm;
pub mod tulip;
pub mod ps2;
pub mod pvscsi;
pub mod sdhci;
pub mod spi;
pub mod usb;
pub mod vtd;
pub mod virtio;
pub mod virtio_blk;
pub mod virtio_gpu;
pub mod virtio_gpu_selftest;
pub mod virtio_input;
pub mod virtio_scsi;
pub mod virtio_net;
pub mod vmware_svga;
pub mod vmxnet3;

use crate::arch::cpu;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

/// I/O error.  Defined here (not in `errno.rs`) only to keep the driver work
/// self-contained; it is the regular Linux value.
pub use crate::errno::EIO;

/// Find and start all supported devices.  Safe to call when there are none.
/// Run one probe step; one that takes 20 ms or more leaves a line in the log, so a slow device shows up with its name.
fn timed<R>(name: &str, f: impl FnOnce() -> R) -> R {
    let t0 = crate::arch::cpu::rdtsc();
    let r = f();
    let ms = tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t0)) / 1000;
    if ms >= 20 {
        println!("drivers: {name} took {ms} ms");
    }
    r
}

pub fn init() {
    let found = timed("pci-scan", pci::scan);
    pci::log_summary();
    timed("pci", || pci::apply_aspm_policy());
    timed("iommu", || iommu::init()); // before any driver lets a device do DMA
    timed("tpm", || tpm::init());
    timed("rtc", || rtc::init());
    timed("i2c", || i2c::init());
    timed("audio", || audio::init()); // PCI is scanned and DMA is confined: the controller may start
    // A frame buffer handed over by the boot loader (UEFI GOP) is already the console.
    if display::framebuffer().is_none() {
        if let Some(fb) = display::init() {
            crate::console::attach_display(fb);
        }
    }
    // QEMU stdvga with a firmware frame buffer: keep that mode but let DRM switch modes through the dispi registers.
    if let Some(fb) = display::framebuffer() {
        if !drm::generic_forced() {
            display::adopt_bochs(&fb);
        }
    }
    // On a VMware SVGA device the UEFI frame buffer is the device's own video memory, and the native driver
    // (which needs UPDATE commands to make the host redraw) takes it over: a generic card for the same
    // memory would never show up on screen.  Register the generic one only if the native driver fails.
    let generic_deferred = display::framebuffer().filter(|_| vmware_svga::present() && !drm::generic_forced());
    if let Some(fb) = display::framebuffer() {
        if generic_deferred.is_none() {
            drm::register_display(fb);
        }
    }
    if ps2::init() && display::framebuffer().is_some() {
        println!("input: PS/2 keyboard");
    }
    let mut virtio_devices = 0;
    for dev in pci::devices().iter() {
        if let Some(kind) = virtio::device_type(dev) {
            virtio_devices += 1;
            println!(
                "pci {:02x}:{:02x}.{}: virtio {} [{:04x}:{:04x}]",
                dev.bus,
                dev.dev,
                dev.func,
                virtio::type_name(kind),
                dev.vendor,
                dev.device
            );
        }
    }
    // Every mass-storage controller (class 01: SATA, SAS, RAID, NVMe, ...) with its IDs, so a machine whose root disk
    // never shows up ("waiting for the root device") can be matched to a driver from a photo of the boot log.
    for dev in pci::devices().iter().filter(|d| d.class == 0x01) {
        println!(
            "pci {:02x}:{:02x}.{}: storage class {:02x}{:02x}{:02x} [{:04x}:{:04x}]",
            dev.bus, dev.dev, dev.func, dev.class, dev.subclass, dev.prog_if, dev.vendor, dev.device
        );
    }
    if found == 0 {
        // Not an error (e.g. a machine type without PCI), but worth one line.
        println!("pci: no devices found");
    } else {
        if virtio_devices > 0 {
            timed("virtio_blk", || virtio_blk::init());
            timed("virtio_scsi", || virtio_scsi::init());
            timed("virtio_net", || virtio_net::init());
            if !drm::nogpu() {
                timed("virtio_gpu", || virtio_gpu::init());
            }
            timed("virtio_input", || virtio_input::init());
        }
        if drm::nogpu() {
            if vmware_svga::present() {
                println!("vmware-svga: left alone (pomelo.nogpu=1), the firmware frame buffer is used");
            }
        } else {
            let cards = timed("vmware_svga", vmware_svga::init);
            if let Some(fb) = generic_deferred {
                // Native card first (card0); the generic one on the same video memory always follows as a spare: when the native
                // driver fails, or user space (desk-session safe mode) selects it with WLR_DRM_DEVICES, the firmware frame buffer
                // still works.
                if cards == 0 {
                    println!("drm: native VMware SVGA driver did not start: falling back to the firmware frame buffer (simpledrm)");
                } else {
                    println!("drm: also registering the firmware frame buffer as a spare generic card (safe mode)");
                }
                drm::register_display(fb);
            }
        }
        timed("e1000", || e1000::init());
        timed("igb", || igb::init());
        timed("igc", || igc::init());
        timed("vmxnet3", || vmxnet3::init());
        timed("r8169", || r8169::init());
        timed("r8168", || r8168::init());
        timed("rtl8139", || rtl8139::init());
        timed("tulip", || tulip::init());
        timed("pcnet", || pcnet::init());
        timed("nvme", || nvme::init());
        timed("ahci", || ahci::init());
        timed("lsi53c8xx", || lsi53c8xx::init());
        timed("pvscsi", || pvscsi::init());
        timed("ide", || ide::init());
        timed("sdhci", || sdhci::init());
        timed("usb", || usb::init()); // after PCI storage, so internal disks keep their names
        part::scan_new(false); // partitions first: RAID members and PVs may be partitions
        timed("raid", || raid::init()); // md arrays first: logical volumes may sit on them
        part::scan_new(true); // md arrays can be partitioned too
        timed("lvm", || lvm::assemble()); // logical volumes on whatever disks were found
    }
}

/// Start drivers for functions that appeared after boot (PCIe hot-plug).  Only the drivers that can
/// be started for one device at a time and torn down again are called: virtio-blk, virtio-net.
/// Others (NVMe, xHCI, e1000, AHCI ...) still bind at boot only; the function shows up in /sys.
pub fn probe_new_devices(new: &[pci::Device]) {
    pci::set_probe_filter(Some(new.iter().map(|d| (d.bus, d.dev, d.func)).collect()));
    if new.iter().any(|d| virtio::device_type(d).is_some()) {
        virtio_blk::init();
        virtio_net::init();
    }
    pci::set_probe_filter(None);
}

/// A function went away (surprise or orderly removal): drop whatever driver state refers to it.
pub fn remove_pci_device(d: &pci::Device) {
    let bdf = (d.bus, d.dev, d.func);
    virtio_blk::remove(bdf);
    virtio_net::remove(bdf);
}

/// Mount the file system on the boot disk (if there is one) over the root
/// directory, so that the disk supplies `/usr`, `/lib`, ... next to the
/// initramfs.  Never fails the boot: problems are logged and the system
/// carries on with whatever the initramfs provides.
/// A disk root file system was mounted by `mount_disk` (main.rs words the "cannot start init" panic by it).
pub static ROOT_MOUNTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn mount_disk() {
    let cl = crate::arch::pvh::boot_cmdline();
    // A command line that names a root (root=, rootfstype=, rootwait) means a disk root is expected: USB sticks enumerate
    // in the background and may show up seconds after the drivers probed, so keep looking (rootdelay=SECONDS, default 30; 120 with rootwait, the earlier initrd waited forever).
    let expect_root = cl.split_ascii_whitespace().any(|w| w.starts_with("root=") || w.starts_with("rootfstype=") || w == "rootwait");
    let wait_s: u64 = cl.split_ascii_whitespace().find_map(|w| w.strip_prefix("rootdelay=")).and_then(|v| v.parse().ok()).unwrap_or(if cl.split_ascii_whitespace().any(|w| w == "rootwait") { 120 } else { 30 });
    let mut done: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
    let mut waited_ms = 0u64;
    loop {
        let last = !expect_root || waited_ms >= wait_s * 1000 || part::TRUNCATED_MEDIUM.load(Ordering::Relaxed);
        // an internal disk's ext2 (a Linux install on the laptop SSD) must not win before the stick had time to enumerate
        let defer = expect_root && waited_ms < wait_s.min(10) * 1000;
        mount_disk_round(&mut done, last, defer);
        if ROOT_MOUNTED.load(Ordering::Relaxed) || !expect_root || part::TRUNCATED_MEDIUM.load(Ordering::Relaxed) || waited_ms >= wait_s * 1000 {
            break;
        }
        if waited_ms % 2000 == 0 {
            println!("root: waiting for the root device ({} s left): {}", (wait_s * 1000 - waited_ms) / 1000, block_summary());
        }
        // let the USB worker enumerate and publish new disks (partition scan), as the timer tick would
        usb::poll();
        if usb::work_enter() {
            usb::work();
            usb::work_leave();
        }
        let mut d = Deadline::after_ms(50);
        while !d.expired() {
            core::hint::spin_loop();
        }
        waited_ms += 50;
    }
    if expect_root && !ROOT_MOUNTED.load(Ordering::Relaxed) {
        if part::TRUNCATED_MEDIUM.load(Ordering::Relaxed) {
            println!("root: not found: the installation medium is truncated (it ends before its partition table says): re-copy it and verify the sha256");
        }
        println!("root: not found after {} s: {} (no partition with the root= PARTUUID, the label pomelo-root, or an ext2 file system)", waited_ms / 1000, block_summary());
        for (i, _) in block::devices().iter().enumerate() {
            if let Some((uuid, label)) = part::ids_of(i) {
                println!("root:   device {} PARTUUID={} label=\"{}\"", i, uuid, label);
            }
        }
    }
    // The root file system is there now: drivers that wanted firmware at probe time retry.
    for nic in net::devices() {
        nic.late_init();
    }
}

fn block_summary() -> alloc::string::String {
    use alloc::string::ToString;
    let v: alloc::vec::Vec<alloc::string::String> = block::devices().iter().map(|d| alloc::format!("{} {} MiB", d.name(), d.capacity_sectors() / 2048)).collect();
    if v.is_empty() { "no block devices".to_string() } else { v.join(", ") }
}

/// One pass over the block devices not looked at yet: the first ext2 root found is mounted.
fn mount_disk_round(done: &mut alloc::vec::Vec<usize>, last: bool, defer: bool) {
    // The first disk that carries an ext2 file system becomes part of the root.
    let mut mounted = false;
    // root=PARTUUID=<uuid> on the command line picks the partition (an extra ext2 disk found earlier must not win).
    // Without it, or when nothing matches, the first ext2 disk is used as before.
    let want_idx = {
        let cl = crate::arch::pvh::boot_cmdline();
        let mut found = None;
        if let Some(w) = cl.split_ascii_whitespace().find_map(|w| w.strip_prefix("root=PARTUUID=")) {
            for i in 0..block::devices().len() {
                if let Some((u, _)) = part::ids_of(i) {
                    if u.eq_ignore_ascii_case(w) {
                        found = Some(i);
                    }
                }
            }
        }
        // root= missing or not matching (a medium re-created by dd/Rufus, another build): the partition named pomelo-root is ours;
        // an ext2 partition of an internal disk must not win just because it was probed first.
        if found.is_none() {
            for i in 0..block::devices().len() {
                if let Some((_, label)) = part::ids_of(i) {
                    if label == "pomelo-root" {
                        println!("disk: root= not found on the command line or no match, using the partition named pomelo-root");
                        found = Some(i);
                        break;
                    }
                }
            }
        }
        found
    };
    // root=PARTUUID= named a partition that is not there (yet): do not let another disk's ext2 win before the wait is over
    if want_idx.is_none() && !last && crate::arch::pvh::boot_cmdline().split_ascii_whitespace().any(|w| w.starts_with("root=PARTUUID=")) {
        return;
    }
    if want_idx.is_none() && defer && !last {
        return; // no pomelo-root partition yet: look again after the USB worker ran
    }
    for (index, disk) in block::devices().into_iter().enumerate() {
        if done.contains(&index) {
            continue; // looked at in an earlier round of the root wait
        }
        if let Some(w) = want_idx {
            if w != index {
                done.push(index);
                println!("disk: {} {} MiB, not the root= partition", disk.name(), disk.capacity_sectors() / 2048);
                continue;
            }
        }
        // Members of a RAID array only make sense through the array.
        if crate::fs::mount::is_claimed(index) {
            continue;
        }
        if disk.name().starts_with("usb-") {
            done.push(index);
            continue; // removable media never becomes the root by itself
        }
        let (name, mib) = (disk.name(), disk.capacity_sectors() / 2048);
        if mounted {
            println!("disk: {} {} MiB, not used", name, mib);
            continue;
        }
        let start = cpu::rdtsc();
        done.push(index);
        match crate::fs::ext2::mount_with_info(&disk, "/") {
            Ok(info) => {
                mounted = true;
                ROOT_MOUNTED.store(true, Ordering::Relaxed);
                crate::fs::mount::claim_disk(block::devices().iter().position(|d| Arc::ptr_eq(d, &disk)).unwrap_or(usize::MAX));
                println!(
                    "disk: {} {} MiB, ext2 \"{}\" ({} byte blocks): {} entries mounted on / ({} skipped, {} ms, {} requests)",
                    name,
                    mib,
                    info.label(),
                    info.block_size,
                    info.entries,
                    info.skipped,
                    tsc_to_us(cpu::rdtsc().wrapping_sub(start)) / 1000,
                    disk.requests()
                )
            }
            // rootfstype=squashfs (or, without rootfstype=, the root= partition) holding a SquashFS image: merge it into / like ext2
            Err(e) if e == crate::errno::ENODEV && root_squashfs_wanted(want_idx == Some(index)) && crate::fs::probe::probe(&*disk).is_some_and(|p| p.kind == "squashfs") => {
                match crate::fs::squashfs::mount_root(&disk) {
                    Ok((entries, kib)) => {
                        mounted = true;
                        ROOT_MOUNTED.store(true, Ordering::Relaxed);
                        crate::fs::mount::claim_disk(block::devices().iter().position(|d| Arc::ptr_eq(d, &disk)).unwrap_or(usize::MAX));
                        println!("disk: {} {} MiB, squashfs ({} KiB): {} entries mounted on / ({} ms)", name, mib, kib, entries, tsc_to_us(cpu::rdtsc().wrapping_sub(start)) / 1000);
                    }
                    Err(e) => println!("disk: {} {} MiB, squashfs not mounted (errno {})", name, mib, e.0),
                }
            }
            Err(e) if e == crate::errno::ENODEV => println!("disk: {} {} MiB, no ext2 file system", name, mib),
            Err(e) => println!("disk: {} {} MiB, not mounted (errno {})", name, mib, e.0),
        }
    }
}

/// May a SquashFS image be merged into `/`?  `rootfstype=` names it (`rootfstype=squashfs`, or a list holding it), or
/// there is no `rootfstype=` and the disk is the one `root=` selected (`is_root_disk`).
fn root_squashfs_wanted(is_root_disk: bool) -> bool {
    match crate::arch::pvh::boot_cmdline().split_ascii_whitespace().find_map(|w| w.strip_prefix("rootfstype=")) {
        Some(t) => t.split(',').any(|x| x == "squashfs"),
        None => is_root_disk,
    }
}

/// Stop all devices and release every frame and heap byte the drivers hold
/// (the kernel's shutdown leak check runs right after this).  File systems
/// living on the devices must already be unmounted.
pub fn shutdown() {
    devreg::shutdown(); // first: its cached devices hold references to the drivers' objects
    devhost::shutdown();
    netproxy::shutdown();
    virtio_input::shutdown();
    ps2::shutdown();
    input::shutdown();
    i2c::shutdown();
    gpio::shutdown();
    spi::shutdown();
    drm::shutdown(); // GPU buffers and the devices themselves
    crate::net::shutdown(); // releases the NIC handle the stack holds
    net::clear();
    virtio_net::shutdown();
    raid::shutdown(); // marks arrays clean; before the members go away
    block::clear();
    part::shutdown();
    usb::shutdown();
    lvm::shutdown();
    tpm::shutdown();
    audio::shutdown();
    scsi::shutdown();
    virtio_blk::shutdown();
    nvme::shutdown();
    ahci::shutdown();
    sdhci::shutdown();
    iommu::shutdown(); // last: devices are quiet now
    pci::forget();
}

// ---------------------------------------------------------------------------
// Time for polling loops.
// ---------------------------------------------------------------------------

/// TSC frequency in Hz; 0 = not calibrated yet.
static TSC_HZ: AtomicU64 = AtomicU64::new(0);

/// Used when calibration fails; errs on the fast side so time-outs come out
/// longer, never shorter, than requested.
const FALLBACK_TSC_HZ: u64 = 4_000_000_000;

/// Read the current count of PIT channel 0 (latch, then low and high byte).
fn pit_count() -> u32 {
    // Safety: the latch command for channel 0 does not disturb the running
    // counter that `pic::init` programmed; kernel mode owns these ports.
    unsafe {
        cpu::outb(0x43, 0x00);
        let lo = cpu::inb(0x40) as u32;
        let hi = cpu::inb(0x40) as u32;
        (hi << 8) | lo
    }
}

/// TSC frequency as the CPU reports it (CPUID leaves 0x15 / 0x16), for machines
/// without a usable legacy PIT.  Not the primary source: virtual CPUs often
/// leave these leaves empty, and the PIT measures what actually runs.
fn cpuid_tsc_hz() -> Option<u64> {
    let max = cpu::cpuid(0, 0).0;
    if max >= 0x15 {
        let (den, num, crystal, _) = cpu::cpuid(0x15, 0);
        if den != 0 && num != 0 && crystal != 0 {
            return Some(crystal as u64 * num as u64 / den as u64);
        }
    }
    if max >= 0x16 {
        let base_mhz = cpu::cpuid(0x16, 0).0 & 0xffff;
        if base_mhz != 0 {
            return Some(base_mhz as u64 * 1_000_000);
        }
    }
    None
}

/// Measure the TSC against the PIT.
///
/// The timer interrupt cannot be used (interrupts are off), but the PIT's
/// counter can be read directly.  Channel 0 runs in mode 3, where the counter
/// steps down by two per input clock (1.193182 MHz) and reloads every half
/// period, so each unit of counter decrease is half an input clock.
fn calibrate_tsc() -> u64 {
    // Five short measurements, median: a hypervisor that deschedules the guest during one of them (VirtualBox on a busy host)
    // would otherwise leave the clock - and every time-out and sleep() derived from it - wrong for the whole run.
    // Two samples that agree within 0.5% are accepted at once (saves 30 ms of boot); any disagreement means something
    // disturbed one of them, and the full set of five decides as before.
    let (a, b) = (calibrate_tsc_once(), calibrate_tsc_once());
    if a.abs_diff(b) <= a.min(b) / 200 {
        return (a + b) / 2;
    }
    let mut v = [a, b, 0, 0, 0];
    for x in v[2..].iter_mut() {
        *x = calibrate_tsc_once();
    }
    v.sort_unstable();
    if v[4] > v[0] + v[0] / 20 {
        println!("time: TSC calibration samples {:?} Hz differ by more than 5%: using the median {}", v, v[2]);
    }
    v[2]
}

fn calibrate_tsc_once() -> u64 {
    const PIT_HZ: u64 = 1_193_182;
    let reload = (PIT_HZ / crate::arch::pic::HZ) as u32 & !1;
    // 20 ms worth of half-clocks.
    let target = PIT_HZ * 2 / 100; // 10 ms
    let mut prev = pit_count();
    let t0 = cpu::rdtsc();
    let mut units = 0u64;
    let mut spins = 0u32;
    while units < target {
        let cur = pit_count();
        // A larger value than last time means the counter was reloaded.
        units += if cur <= prev { prev - cur } else { prev + reload.saturating_sub(cur) } as u64;
        prev = cur;
        spins += 1;
        if spins > 20_000_000 {
            return cpuid_tsc_hz().unwrap_or(FALLBACK_TSC_HZ); // the PIT is not counting
        }
    }
    let cycles = cpu::rdtsc().wrapping_sub(t0);
    let hz = (cycles as u128 * (PIT_HZ as u128 * 2) / units as u128) as u64;
    // Anything outside this range is a measurement gone wrong.
    if (1_000_000..=100_000_000_000).contains(&hz) { hz } else { cpuid_tsc_hz().unwrap_or(FALLBACK_TSC_HZ) }
}

/// TSC ticks per second (calibrated on first use, about 20 ms).
pub fn tsc_hz() -> u64 {
    match TSC_HZ.load(Ordering::Relaxed) {
        0 => {
            let hz = calibrate_tsc();
            TSC_HZ.store(hz, Ordering::Relaxed);
            println!("time: TSC {} kHz", hz / 1000);
            hz
        }
        hz => hz,
    }
}

/// Convert a TSC interval to microseconds.
pub fn tsc_to_us(cycles: u64) -> u64 {
    (cycles as u128 * 1_000_000 / tsc_hz() as u128) as u64
}

/// A point in time to give up at, for polling loops.
///
/// Besides the TSC there is a hard cap on the number of `expired` calls, so a
/// loop still terminates on a machine whose TSC does not advance.
pub struct Deadline {
    start: u64,
    cycles: u64,
    polls_left: u64,
}

impl Deadline {
    pub fn after_ms(ms: u64) -> Deadline {
        let cycles = (tsc_hz() as u128 * ms as u128 / 1000).min(u64::MAX as u128) as u64;
        // Only a backstop for a TSC that stands still: a poll takes several
        // nanoseconds at the very least, so this never undercuts the TSC limit
        // by much and usually lies far beyond it.
        crate::sync::bkl::PROGRESS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Deadline { start: cpu::rdtsc(), cycles, polls_left: ms.saturating_mul(1_000_000) }
    }

    /// True once the time is up.  Call once per polling iteration.
    pub fn expired(&mut self) -> bool {
        if self.polls_left == 0 {
            return true;
        }
        self.polls_left -= 1;
        cpu::rdtsc().wrapping_sub(self.start) > self.cycles
    }
}
