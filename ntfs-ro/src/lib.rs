//! Read-only NTFS for untrusted media (`no_std` + `alloc`, no dependencies, no `unsafe`).
//!
//! # Use
//! Implement [`ReadAt`] for the device (byte offsets from the start of the volume), then
//! [`Volume::open`]`(dev, device_len)`.  Navigate with record numbers: [`Volume::root`] is 5;
//! [`Volume::lookup`] and [`Volume::read_dir`] (callback style, return false to stop) give
//! [`DirEntry`]s; [`Volume::stat`] gives a [`Stat`]; [`Volume::read_file`] reads the unnamed or
//! a named stream; [`Volume::readlink`] resolves symlinks/junctions; [`Volume::statfs`] counts
//! free clusters from `$Bitmap` (streamed, capped).  `is_clean()` is false for volumes with the
//! dirty flag, pending chkdsk or an unclean `$LogFile`; a future writer must refuse those.
//!
//! # Supported
//! NTFS 1.2 to 3.1 volumes; 512..4096 byte sectors; clusters up to 2 MiB; 1 KiB..64 KiB MFT
//! records and index blocks; update-sequence (fixup) verification of every record and index
//! block; resident and non-resident attributes; `$ATTRIBUTE_LIST` (also for `$MFT`); sparse
//! files; LZNT1-compressed files; named data streams; B+tree directories with `$UpCase`
//! collation; hard links (`nlink` from the record header); reparse points: symlink
//! (0xA000000C), junction (0xA0000003), WSL symlink (0xA000001D) as [`Kind::Symlink`].
//!
//! # Not supported (distinct errors)
//! * WOF/"compact OS" files: [`Error::WofUnsupported`].  EFS-encrypted: [`Error::Encrypted`].
//! * Other reparse points (cloud, dedup, app-exec ...): [`Kind::Opaque`], reading gives
//!   [`Error::Unsupported`].  Compression other than LZNT1 (WIMBoot, XPRESS): Unsupported.
//! * Writing, security descriptors/ACLs, extended attributes, `$ObjId`, `$Quota`.
//!
//! # Limits (hostile input)
//! Records <= 64 KiB; <= 4096 attributes per record; <= 262144 runs per stream; attribute
//! lists <= 4 MiB / 65536 items / 64 extension records; index depth <= 40, <= 2^20 index
//! blocks and <= 2^24 entries per directory walk (each block visited once: loops are
//! detected); compression unit <= 1 MiB; `$Bitmap` scans <= 512 MiB.  Memory use per call
//! is bounded by a record, an index block, a compression unit or the caller's buffer.
//! Compressed files are decompressed unit by unit on every read (no cache): read in big pieces.
//! `$INDEX_ALLOCATION` blocks are not checked against `$BITMAP` (a stale block is only trusted
//! if its fixups and VCN check out).
//!
//! # Errors and errno
//! [`Error::errno`]: Io/Corrupt EIO(5), NotNtfs EINVAL(22), NotFound ENOENT(2), NotDir
//! ENOTDIR(20), IsDir EISDIR(21), Unsupported/WofUnsupported ENOTSUP(95), Encrypted
//! EACCES(13), TooBig EFBIG(27).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod error;
pub mod lznt1;
pub mod rec;
mod volume;

pub use error::{Error, Result};
pub use volume::*;

#[cfg(test)]
mod tests;
