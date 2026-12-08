// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Pure, zero-dependency building blocks for DoS resistance in a kernel network stack.  `no_std` (+ `alloc` for
//! [`bounded::Bounded`]); every structure has a hard capacity and a defined refusal / eviction policy, and the
//! per-packet operations are O(1) and allocation-free (except eviction in `Bounded`, which is O(capacity) and only
//! happens when the table is full and a new key arrives).
//!
//! * [`bucket`]  - token bucket and a fixed, direct-mapped per-source limiter
//! * [`siphash`] - SipHash-2-4 (keyed hash)
//! * [`cookie`]  - TCP SYN cookies (Linux-style layout, keyed by SipHash)
//! * [`bounded`] - capped map with oldest-first eviction
//! * [`arp`]     - neighbour-cache update policy (no poisoning of recently confirmed entries)
//! * [`keepalive`] - TCP keepalive/idle decision
//!
//! Not cryptography beyond SipHash's PRF guarantee: the strength of the cookies depends on the quality of the 128-bit
//! secret the caller supplies.
#![no_std]
extern crate alloc;

pub mod arp;
pub mod bounded;
pub mod bucket;
pub mod cookie;
pub mod keepalive;
pub mod siphash;
