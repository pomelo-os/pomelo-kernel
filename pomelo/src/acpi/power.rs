// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Power-off (ACPI S5) and reset.
//!
//! Everything after the S5 values are known uses only statics and port I/O: it must work from the
//! panic path and after the heap has been torn down.

use super::hw::{self, Gas};
use super::tables::{self, Fadt};
use crate::sync::RacyCell;
use core::sync::atomic::{AtomicU32, Ordering};

static FADT: RacyCell<Option<Fadt>> = RacyCell::new(None);
/// 0 = unknown, else 0x8000_0000 | SLP_TYPb << 8 | SLP_TYPa.
static S5: AtomicU32 = AtomicU32::new(0);

pub fn set_fadt(f: Fadt) {
    // Safety: written once during boot, before anything reads it.
    unsafe { *FADT.get() = Some(f) };
}

pub fn fadt() -> Option<Fadt> {
    unsafe { *FADT.get() }
}

pub fn set_s5(a: u8, b: u8) {
    S5.store(0x8000_0000 | (b as u32) << 8 | a as u32, Ordering::Relaxed);
}

pub fn s5() -> Option<(u8, u8)> {
    let v = S5.load(Ordering::Relaxed);
    (v & 0x8000_0000 != 0).then_some(((v & 0xff) as u8, ((v >> 8) & 0xff) as u8))
}

const SCI_EN: u64 = 1;
const SLP_EN: u64 = 1 << 13;
const WAK_STS: u64 = 1 << 15;

/// Make sure the chipset is in ACPI mode (SCI_EN set), asking the firmware through SMI_CMD if not.
pub fn enable_acpi_mode(f: &Fadt) -> bool {
    if f.flags & tables::FLAG_HW_REDUCED != 0 {
        return true;
    }
    let sci = |f: &Fadt| f.pm1a_cnt.read(0, 16).is_some_and(|v| v & SCI_EN != 0);
    if sci(f) {
        return true;
    }
    if f.smi_cmd == 0 || f.acpi_enable == 0 {
        return false;
    }
    hw::outb(f.smi_cmd as u16, f.acpi_enable);
    for _ in 0..30_000 {
        if sci(f) {
            return true;
        }
        hw::stall_us(100);
    }
    false
}

/// Enter S5 through the PM1 control registers (or the hardware-reduced sleep register).
fn enter_s5(f: &Fadt, a: u8, b: u8) {
    if f.flags & tables::FLAG_HW_REDUCED != 0 && f.sleep_ctl.valid() {
        // SLEEP_CONTROL_REG: SLP_TYP bits 2..4, SLP_EN bit 5.
        f.sleep_ctl.write(0, 8, ((a as u64 & 7) << 2) | (1 << 5));
        return;
    }
    // Leftover wake status would make some chipsets bounce straight back up.
    f.pm1a_evt.write(0, 16, WAK_STS);
    if f.pm1b_evt.valid() {
        f.pm1b_evt.write(0, 16, WAK_STS);
    }
    let sets = [(f.pm1a_cnt, a), (f.pm1b_cnt, b)];
    // Two writes as ACPICA does: the sleep type first, then the sleep type with SLP_EN.
    for step in 0..2 {
        for (reg, typ) in sets {
            if !reg.valid() {
                continue;
            }
            let cur = reg.read(0, 16).unwrap_or(0) & !(0x1c00 | SLP_EN);
            let v = cur | ((typ as u64 & 7) << 10) | if step == 1 { SLP_EN } else { 0 };
            reg.write(0, 16, v);
        }
    }
}

/// Stop the machine.  `ok` is the verdict for the test harness' isa-debug-exit device.
pub fn power_off(ok: bool, panicking: bool) -> ! {
    let vm = hw::hypervisor();
    if vm {
        // QEMU's isa-debug-exit: (v << 1) | 1 is the process exit status.  Nothing listens on
        // real hardware, so the port is not touched there.
        hw::outl(0xf4, if ok { 0x10 } else { 0x11 });
    }
    // A crashed kernel on real hardware stays up so the message can be read.
    if panicking && !vm {
        crate::arch::cpu::power_off(ok);
    }
    unsafe { core::arch::asm!("cli") };
    if let Some(f) = fadt() {
        let (a, b) = s5().unwrap_or((0, 0));
        println!("acpi: entering S5 (SLP_TYP {a}/{b}) through {}", if f.pm1a_cnt.space == 1 { "port" } else { "memory" });
        enter_s5(&f, a, b);
        hw::stall_us(1_000_000);
        println!("acpi: S5 did not power the machine off");
    }
    // Known virtual-machine ports as the last resort (QEMU q35/PIIX, Bochs, VirtualBox).
    hw::outw(0x604, 0x2000);
    hw::outw(0xb004, 0x2000);
    hw::outw(0x4004, 0x3400);
    crate::arch::cpu::power_off(ok)
}

fn wait_us(us: u64) {
    hw::stall_us(us);
}

/// Reset the machine: FADT reset register, then the keyboard controller, then port 0xCF9,
/// then a triple fault.
pub fn restart() -> ! {
    unsafe { core::arch::asm!("cli") };
    if let Some(f) = fadt() {
        if f.flags & tables::FLAG_RESET_REG_SUP != 0 && f.reset.valid() {
            println!("acpi: reset through the FADT register (space {}, {:#x}, value {:#x})", f.reset.space, f.reset.addr, f.reset_val);
            match f.reset.space {
                1 => hw::outb(f.reset.addr as u16, f.reset_val),
                0 => {
                    hw::mem_write(f.reset.addr, 8, f.reset_val as u64);
                }
                2 => {
                    // addr: device in bits 32..47, function 16..31, register 0..15 (bus 0).
                    let (d, func, r) = ((f.reset.addr >> 32) & 0x1f, (f.reset.addr >> 16) & 7, f.reset.addr & 0xff);
                    hw::outl(0xcf8, 0x8000_0000 | (d as u32) << 11 | (func as u32) << 8 | (r as u32 & 0xfc));
                    hw::outb(0xcfc + (r as u16 & 3), f.reset_val);
                }
                _ => {}
            }
            wait_us(200_000);
        }
    }
    hw::outb(0x64, 0xfe);
    wait_us(200_000);
    hw::outb(0xcf9, 0x02);
    hw::outb(0xcf9, 0x06);
    wait_us(100_000);
    hw::outb(0xcf9, 0x0e);
    wait_us(100_000);
    // Triple fault: an empty IDT and an exception.
    let idt = [0u8; 10];
    unsafe { core::arch::asm!("lidt [{}]", "int3", in(reg) &idt, options(noreturn)) }
}

#[allow(dead_code)]
pub fn gas_dbg(g: Gas) -> (u8, u64) {
    (g.space, g.addr)
}

/// Enter a sleeping state through the PM1 control registers (S3): same register sequence as S5, preceded by a
/// cache write-back as the specification requires.  Returns if the chipset did not go to sleep (a wake event
/// was already pending) or after wake-up on firmware that continues here instead of at the waking vector.
pub fn enter_sleep(a: u8, b: u8) -> bool {
    let Some(f) = fadt() else { return false };
    unsafe { core::arch::asm!("wbinvd") };
    enter_s5(&f, a, b);
    // The register write takes effect asynchronously: wait for WAK_STS like the specification says.
    for _ in 0..20_000 {
        if f.flags & tables::FLAG_HW_REDUCED == 0 && f.pm1a_evt.read(0, 16).is_some_and(|v| v & WAK_STS != 0) {
            return false;
        }
        hw::stall_us(100);
    }
    false
}

/// PM1 status/enable access for the sleep code: (status, enable) of the a block, 16 bits each.
pub fn pm1_status() -> u16 {
    fadt().and_then(|f| f.pm1a_evt.read(0, 16)).unwrap_or(0) as u16
}

pub fn pm1_clear_status(bits: u16) {
    if let Some(f) = fadt() {
        f.pm1a_evt.write(0, 16, bits as u64);
        if f.pm1b_evt.valid() {
            f.pm1b_evt.write(0, 16, bits as u64);
        }
    }
}

pub fn pm1_set_enable(v: u16) {
    if let Some(f) = fadt() {
        let half = (f.pm1_evt_len as u64 / 2).max(2);
        f.pm1a_evt.write(half, 16, v as u64);
        if f.pm1b_evt.valid() {
            f.pm1b_evt.write(half, 16, v as u64);
        }
    }
}

pub fn pm1_enable() -> u16 {
    fadt().and_then(|f| f.pm1a_evt.read((f.pm1_evt_len as u64 / 2).max(2), 16)).unwrap_or(0) as u16
}

/// Write the firmware waking vector (32-bit physical address of real-mode code) into the FACS.
pub fn set_waking_vector(vector: u32) -> bool {
    let Some(t) = crate::acpi::find_table(b"FACP") else { return false };
    let at = |o: usize| t.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8]))).unwrap_or(0);
    let mut facs = t.get(36..40).map(|s| u32::from_le_bytes(s.try_into().unwrap_or([0; 4])) as u64).unwrap_or(0);
    if facs == 0 {
        facs = at(132);
    }
    if facs == 0 {
        return false;
    }
    // FACS: signature at 0, 32-bit waking vector at 12, 64-bit waking vector at 24.
    if hw::mem_read(facs, 32).is_none_or(|s| s as u32 != u32::from_le_bytes(*b"FACS")) {
        return false;
    }
    hw::mem_write(facs + 12, 32, vector as u64) && hw::mem_write(facs + 24, 64, 0)
}
