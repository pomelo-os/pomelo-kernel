// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PomeloFS engine.
//!
//! `no_std` (plus `alloc`) so the same code runs inside the Pomelo kernel and,
//! with `std` only for the test harness, on a development machine where it can
//! be unit-tested, fuzzed and crash-tested against a simulated disk.

#![cfg_attr(not(test), no_std)]
// The kernel target is soft-float; the vector code in crypto/simd.rs enables AVX2 / SHA extensions for single
// functions that only use integer vector instructions, take plain pointers and never pass vectors across a call.
#![allow(unknown_lints, x86_softfloat_sse)]

extern crate alloc;

mod portable;
pub mod alloc_map;
pub mod block;
pub mod crypto;
pub mod disk;
pub mod error;
pub mod fs;
pub mod run;
pub mod guard;
pub mod tree;
