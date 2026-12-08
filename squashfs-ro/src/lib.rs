// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Read-only SquashFS 4.0 for untrusted media (`no_std` + `alloc`, no dependencies, no `unsafe`).
//!
//! # Use
//! Implement [`ReadAt`] for the device (byte offsets from the start of the image), then
//! [`Squashfs::open`]`(dev, device_len)`.  Navigate with inode references: [`Squashfs::root`], then
//! [`Squashfs::inode`], [`Squashfs::read_dir`] / [`Squashfs::lookup`], [`Squashfs::read_file`],
//! [`Squashfs::read_link`].
//!
//! # Supported
//! All 14 inode types (basic and extended: regular files incl. > 4 GiB, directories incl. the index, symlinks,
//! block / char devices, FIFOs, sockets), the directory table, fragments, the id table, sparse blocks, stored
//! and compressed data and metadata blocks.  Compressors: gzip (zlib), zstd, lz4, xz (LZMA2 inside an xz stream,
//! no BCJ filters).  Decoded metadata blocks and data / fragment blocks sit in small bounded LRU caches.
//!
//! # Not supported (distinct errors)
//! lzma (legacy) and lzo (`Error::Compression`), xz BCJ filters and multi-block xz streams
//! (`Error::Unsupported`).  Extended attributes are not exposed, the export (NFS) table is ignored, compressor
//! option blocks are ignored, checksums inside compressed streams are not verified (SquashFS has none of its own).
//!
//! # Limits
//! 2^24 entries per directory listing, 256 byte names, 4096 byte symlinks, 1 MiB blocks, 4 MiB of cached data blocks,
//! 256 KiB of cached metadata.  Nothing here panics or loops on corrupt input; all offsets are checked against
//! the image size recorded in the superblock.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod inflate;
pub mod lz4;
pub mod volume;
pub mod xz;
pub mod zstd;

pub use error::{Error, Result};
pub use volume::*;

