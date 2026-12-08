// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Pure, dependency-free credential logic of the Pomelo kernels:
//!
//! * [`caps`]: Linux-compatible capability numbers, the permitted / effective / inheritable / bounding set
//!   arithmetic (`capset` rules, the `setuid` family transitions, the `execve` transition).
//! * [`perm`]: the file permission-bit evaluation (owner / group / other class), the sticky-directory rule, the
//!   `protected_symlinks` / `protected_hardlinks` / `protected_fifos|regular` rules.
//! * [`acct`]: lock-free per-uid resource counters (processes, pipes, sockets ...) with a fixed table: O(1), no allocation.
//!
//! Nothing here touches kernel state, so everything is unit-tested on the host (`cargo test`).
#![no_std]

mod portable;
pub mod acct;
pub mod caps;
pub mod perm;
