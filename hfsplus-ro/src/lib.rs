//! Read-only Apple volume formats for untrusted media (`no_std` + `alloc`, no dependencies, no `unsafe`):
//! UDIF disk images (`.dmg`), HFS+/HFSX and APFS.
//!
//! Everything here is written from the public format descriptions (Apple TN1150 for HFS+, the Apple File System
//! Reference, the UDIF layout as widely documented, RFC 1950/1951 for zlib, the bzip2 format description).
//! No code of other implementations was copied; see docs/DMG.md.
//!
//! # Limits (hostile input)
//! Every loop is bounded by a count taken from the volume AND by a fixed cap; every offset is checked against the
//! volume size; B-tree walks detect cycles by counting visited nodes against the tree's node count; memory per call
//! is bounded by a B-tree node (<= 64 KiB), a 64 KiB decmpfs block, one UDIF chunk (<= 16 MiB) or the caller's buffer.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod adc;
pub mod apfs;
pub mod bzip2;
pub mod decmpfs;
mod error;
pub mod hfs;
pub mod inflate;
pub mod lzfse;
pub mod lzma;
pub mod lzvn;
pub mod udif;

pub use error::{Error, Result};

/// Random access to the medium (byte offsets from the start of the volume).
pub trait ReadAt {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()>;
}

impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()> {
        (**self).read_at(off, buf)
    }
}
