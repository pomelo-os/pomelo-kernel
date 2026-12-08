// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Power-fail-safe, wear-levelled log-structured key-value store for NOR flash, and a small file layer on top.
//!
//! Own design (see docs/NOR-LOG-DESIGN.md).  In short:
//! * The area is `n` erase sectors (3..=64).  Every sector starts with a 16-byte header (magic, allocation sequence
//!   number, erase count, CRC).  Records are appended: `{kind, rem, klen, vlen, key, value, crc32}`, 4-byte aligned.
//!   A record is valid iff its CRC matches; a torn record at the tail is simply not there.
//! * Newest record for a key wins (order = sector seq, then offset).  `put`/`delete` are single records, hence atomic;
//!   [`Store::batch`] writes up to 8 records chained by `rem` and is visible only once the last one (`rem = 0`) is
//!   complete.
//! * Garbage collection copies the live records of the *oldest* sector to a fresh one, then invalidates and later
//!   erases it.  Oldest-first rotation spreads erases evenly and relocates cold data (static wear levelling); the free
//!   sector with the lowest erase count is used next.  One free sector is always kept in reserve so GC can run.
//! * RAM is `O(1)`: a 64-entry sector table (< 1 KB), a few stack buffers; no allocation anywhere (`no_std`, no
//!   `alloc`).  Lookups scan flash (no index), so reads cost O(area); keep stores small (tens of sectors) or use several.
//!
//! Recovery is stateless: [`Store::mount`] reads the sector headers and scans the newest sector; it never writes.
#![no_std]
#![forbid(unsafe_code)]

pub mod fs;
mod store;

pub use nor_core::{Error, NorFlash, Result};
pub use store::{Audit, Config, Counters, LiveCursor, Op, Stats, Store, MAX_BATCH, MAX_KEY, MAX_SECTORS};
