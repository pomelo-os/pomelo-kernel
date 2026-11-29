// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Power State Coordination Interface (ARM DEN 0022), version 0.2 and later: power off, reset, CPU_ON.
//! The conduit (HVC or SMC) is the one the device tree's /psci node names.

use crate::platform::PsciMethod;
use crate::sync::RacyCell;

const PSCI_VERSION: u64 = 0x8400_0000;
const CPU_ON_64: u64 = 0xc400_0003;
const SYSTEM_OFF: u64 = 0x8400_0008;
const SYSTEM_RESET: u64 = 0x8400_0009;

unsafe extern "C" {
    fn psci_hvc(func: u64, a1: u64, a2: u64, a3: u64) -> i64;
    fn psci_smc(func: u64, a1: u64, a2: u64, a3: u64) -> i64;
}

static METHOD: RacyCell<Option<PsciMethod>> = RacyCell::new(None);

pub fn init(method: Option<PsciMethod>) {
    unsafe { *METHOD.get() = method };
}

pub fn method() -> Option<PsciMethod> {
    unsafe { *METHOD.get() }
}

fn call(func: u64, a1: u64, a2: u64, a3: u64) -> Option<i64> {
    Some(match method()? {
        PsciMethod::Hvc => unsafe { psci_hvc(func, a1, a2, a3) },
        PsciMethod::Smc => unsafe { psci_smc(func, a1, a2, a3) },
    })
}

/// (major, minor)
pub fn version() -> Option<(u32, u32)> {
    let v = call(PSCI_VERSION, 0, 0, 0)?;
    if v < 0 {
        return None;
    }
    Some(((v >> 16) as u32 & 0x7fff, v as u32 & 0xffff))
}

/// Start the CPU with affinity `mpidr` at physical address `entry` with `context` in x0.  0 = success.
pub fn cpu_on(mpidr: u64, entry: u64, context: u64) -> i64 {
    call(CPU_ON_64, mpidr, entry, context).unwrap_or(-1)
}

pub fn system_off() -> ! {
    call(SYSTEM_OFF, 0, 0, 0);
    crate::println!("psci: SYSTEM_OFF returned");
    crate::cpu::park()
}

pub fn system_reset() -> ! {
    call(SYSTEM_RESET, 0, 0, 0);
    crate::println!("psci: SYSTEM_RESET returned");
    crate::cpu::park()
}
