// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Test harness only (`cargo test`): the code under test is `../src/drivers/mmc.rs`, included by path.
fn main() {
    println!("run `cargo test --target <host>`: see tests in src/model.rs");
}

#[path = "../../src/drivers/mmc.rs"]
#[allow(dead_code)]
mod mmc;

#[cfg(test)]
mod model;
