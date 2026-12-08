// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Memory management of the aarch64 port.

pub mod kstack;
pub mod paging;
pub mod phys;
pub mod uvm;

/// Code shared with the x86_64 kernel (its heap), and the glue it needs.
mod shared;
pub use shared::heap;
