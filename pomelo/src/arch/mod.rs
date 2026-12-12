// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! x86_64 architecture support.

pub mod acpi;
pub mod apic;
pub mod boot;
pub mod cpu;
pub mod cpuinfo;
pub mod numa;
pub mod cpumask;
pub mod earlyfb;
pub mod gdt;
pub mod handoff;
pub mod pic;
pub mod pvh;
pub mod serial;
pub mod smp;
pub mod spec;
pub mod splash_draw;
pub mod smbios;
pub mod uefi;
pub mod trap;
pub mod xsave;
