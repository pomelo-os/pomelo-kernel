/// Everything that can go wrong.  `errno()` gives the suggested Linux error number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The device could not be read.
    Io,
    /// Not a Btrfs volume (no valid superblock).
    NotBtrfs,
    /// A checksum, key order, bound or structure check failed.
    Corrupt,
    /// Name or object not found.
    NotFound,
    /// A directory operation on something that is not a directory.
    NotDir,
    /// A file operation on a directory.
    IsDir,
    /// Feature not supported (RAID5/6, zoned, multi-device, other checksum types, ...).
    Unsupported,
    /// Extent compressed with an algorithm that is not implemented (2 = LZO, 3 = ZSTD).
    Compression(u8),
    /// Object larger than the parser's safety limits.
    TooBig,
}

impl Error {
    /// Suggested Linux errno: EIO 5, ENOENT 2, ENOTDIR 20, EISDIR 21, EINVAL 22, EFBIG 27, EOPNOTSUPP 95.
    pub fn errno(self) -> i32 {
        match self {
            Error::Io | Error::Corrupt => 5,
            Error::NotBtrfs => 22,
            Error::NotFound => 2,
            Error::NotDir => 20,
            Error::IsDir => 21,
            Error::Unsupported | Error::Compression(_) => 95,
            Error::TooBig => 27,
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;
