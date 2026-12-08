// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Build script: derives the kernel heap module from the x86_64 kernel's `../src/mm/heap.rs` WITHOUT editing that file.
//!
//! heap.rs declares its own `#[global_allocator]`; the aarch64 kernel wants a per-CPU block cache in front of the
//! heap (src/mm/shared/mod.rs) and a crate has only one global allocator.  This script writes
//! `$OUT_DIR/heap_raw.rs` = heap.rs without that attribute and without its `//!` inner docs (they cannot be
//! `include!`d) plus `src/mm/shared/heap_hooks.inc` appended (functions inside the module that may use the private
//! `HEAP`: take the lock once for a batch, publish the region list).  Nothing else is changed; if heap.rs ever loses the
//! attribute or gets a second one the build fails instead of guessing.
use std::{env, fs, path::PathBuf};

fn main() {
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let heap = dir.join("../src/mm/heap.rs");
    let hooks = dir.join("src/mm/shared/heap_hooks.inc");
    println!("cargo:rerun-if-changed={}", heap.display());
    println!("cargo:rerun-if-changed={}", hooks.display());
    println!("cargo:rerun-if-changed=build.rs");
    let src = fs::read_to_string(&heap).expect("read ../src/mm/heap.rs");
    let mut out = String::with_capacity(src.len() + 4096);
    let mut found = 0;
    for line in src.lines() {
        let t = line.trim();
        if t == "#[global_allocator]" {
            found += 1;
            continue;
        }
        if t.starts_with("//!") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    assert!(found == 1, "heap.rs must contain exactly one #[global_allocator] line, found {found}");
    out.push_str(&fs::read_to_string(&hooks).expect("read heap_hooks.inc"));
    let dst = PathBuf::from(env::var("OUT_DIR").unwrap()).join("heap_raw.rs");
    fs::write(dst, out).unwrap();
}
