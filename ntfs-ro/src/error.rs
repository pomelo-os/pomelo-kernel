/// Everything that can go wrong.  `errno()` gives the suggested Linux error number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The device could not be read.
    Io,
    /// Not an NTFS volume (boot sector rejected).
    NotNtfs,
    /// On-disk structure inconsistent or beyond the parser's safety limits.
    Corrupt,
    /// Name or record not found.
    NotFound,
    /// A directory operation on something that is not a directory.
    NotDir,
    /// A file operation on a directory.
    IsDir,
    /// Feature not supported (opaque reparse point, unknown compression, ...).
    Unsupported,
    /// Windows Overlay Filter ("compact OS") compressed file.
    WofUnsupported,
    /// EFS-encrypted file.
    Encrypted,
    /// Object larger than the limits (more runs, entries or bytes than allowed).
    TooBig,
}

impl Error {
    /// Suggested Linux errno: EIO 5, ENOENT 2, ENOTDIR 20, EISDIR 21, EINVAL 22, EFBIG 27, ENOTSUP 95, EACCES 13.
    pub fn errno(self) -> i32 {
        match self {
            Error::Io | Error::Corrupt => 5,
            Error::NotNtfs => 22,
            Error::NotFound => 2,
            Error::NotDir => 20,
            Error::IsDir => 21,
            Error::Unsupported | Error::WofUnsupported => 95,
            Error::Encrypted => 13,
            Error::TooBig => 27,
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;
