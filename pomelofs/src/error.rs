// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Error type shared by the whole engine.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The device failed a read or write.
    Io,
    /// On-disk structures are inconsistent (bad checksum of metadata, impossible values).
    Corrupt,
    /// A block failed authentication: wrong key, or the data was modified.
    Auth,
    NoSpace,
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    Invalid,
    ReadOnly,
    /// The subvolume is encrypted and its key has not been unlocked.
    Locked,
    NameTooLong,
    TooBig,
    Busy,
    /// The disk is older than the hardware counter allows: it was rolled back.
    Rollback,
    /// The inode is immutable or append-only and the operation would change it (EPERM).
    Immutable,
}

pub type Result<T> = core::result::Result<T, Error>;
