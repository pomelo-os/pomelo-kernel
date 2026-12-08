// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
/// Everything that can go wrong.  `errno()` gives the suggested Linux error number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The device could not be read.
    Io,
    /// Not a SquashFS image (no valid superblock).
    NotSquashfs,
    /// A bound, structure or compressed-stream check failed.
    Corrupt,
    /// Name not found.
    NotFound,
    /// A directory operation on something that is not a directory.
    NotDir,
    /// A file operation on a directory.
    IsDir,
    /// Feature not supported.
    Unsupported,
    /// Compressor id (1 gzip, 2 lzma, 3 lzo, 4 xz, 5 lz4, 6 zstd) that is not implemented.
    Compression(u16),
    /// Object larger than the parser's safety limits.
    TooBig,
    /// Allocation failed.
    NoMem,
}

impl Error {
    /// Suggested Linux errno: EIO 5, ENOENT 2, ENOMEM 12, ENOTDIR 20, EISDIR 21, EINVAL 22, EFBIG 27, EOPNOTSUPP 95.
    pub fn errno(self) -> i32 {
        match self {
            Error::Io | Error::Corrupt => 5,
            Error::NotSquashfs => 22,
            Error::NotFound => 2,
            Error::NotDir => 20,
            Error::IsDir => 21,
            Error::Unsupported | Error::Compression(_) => 95,
            Error::TooBig => 27,
            Error::NoMem => 12,
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;
