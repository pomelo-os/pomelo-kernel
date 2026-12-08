// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// Compiles sdio.rs as a no_std library for the kernel's own target (aarch64-unknown-none-softfloat): proves it needs nothing but `core`.
#![no_std]
#[path = "../../src/errno.rs"]
mod errno;
#[path = "../src/drivers/sdio.rs"]
pub mod sdio;
