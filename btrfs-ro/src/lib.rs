//! Read-only Btrfs for untrusted media (`no_std` + `alloc`, no dependencies, no `unsafe`).
//!
//! # Use
//! Implement [`ReadAt`] for the device (byte offsets from the start of the volume), then
//! [`Volume::open`]`(dev, device_len)`.  Navigate with record numbers: [`Volume::root`] is the root
//! directory of the default subvolume.  A record packs (subvolume id, object id) as
//! `subvol << 40 | objid` ([`pack`] / [`unpack`]); a directory entry that is a subvolume carries the
//! record of that subvolume's root directory, so walking into it needs no special handling.
//!
//! # Supported
//! Single-device file systems as `mkfs.btrfs` creates them: crc32c checksums (superblock and every
//! tree block are verified), profiles SINGLE/DUP (and RAID1 copies, reading the first), inline,
//! regular and preallocated extents, holes (NO_HOLES or explicit), zlib-compressed extents, symlinks,
//! special files, subvolumes and snapshots (as directories), the default-subvolume setting.
//!
//! # Not supported (distinct errors)
//! LZO / ZSTD extents (`Error::Compression`), multi-device, RAID0/10/5/6, zoned, extent-tree-v2,
//! raid-stripe-tree, other checksum types, encryption fields.  Data checksums are not verified, the
//! log tree is not replayed (`has_log_tree`), extended attributes and ACLs are not exposed.
//! Names that are not UTF-8, or contain `/` or NUL, are not listed.
//!
//! # Limits
//! Tree depth 8, 2^22 node visits per search, 2^16 chunks, 2^24 directory entries, 1 MiB per
//! compressed extent.  Nothing here panics on corrupt input.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod crc;
pub mod error;
pub mod inflate;
pub mod volume;

pub use error::{Error, Result};
pub use volume::*;

#[cfg(test)]
mod tests;
