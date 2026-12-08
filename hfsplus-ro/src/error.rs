/// Everything that can go wrong.  `errno()` gives the suggested Linux error number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The device could not be read.
    Io,
    /// Not an HFS+/HFSX volume (signature rejected).
    NotHfs,
    /// Not an APFS container.
    NotApfs,
    /// Not a UDIF disk image.
    NotUdif,
    /// On-disk structure inconsistent or beyond the parser's safety limits.
    Corrupt,
    /// Name or object not found.
    NotFound,
    /// A directory operation on something that is not a directory.
    NotDir,
    /// A file operation on a directory.
    IsDir,
    /// Feature not supported; the text says which.
    Unsupported(&'static str),
    /// Encrypted volume (FileVault): not readable without the key.
    Encrypted,
    /// Object larger than the limits (more runs, entries or bytes than allowed).
    TooBig,
}

impl Error {
    /// Suggested Linux errno: EIO 5, ENOENT 2, ENOTDIR 20, EISDIR 21, EINVAL 22, EFBIG 27, ENOTSUP 95, EACCES 13.
    pub fn errno(self) -> i32 {
        match self {
            Error::Io | Error::Corrupt => 5,
            Error::NotHfs | Error::NotApfs | Error::NotUdif => 22,
            Error::NotFound => 2,
            Error::NotDir => 20,
            Error::IsDir => 21,
            Error::Unsupported(_) => 95,
            Error::Encrypted => 13,
            Error::TooBig => 27,
        }
    }

    /// Human readable reason (for tools; the kernel logs it).
    pub fn why(self) -> &'static str {
        match self {
            Error::Io => "I/O error reading the image",
            Error::NotHfs => "not an HFS+/HFSX volume",
            Error::NotApfs => "not an APFS container",
            Error::NotUdif => "not a UDIF disk image",
            Error::Corrupt => "the structure on disk is damaged or inconsistent",
            Error::NotFound => "not found",
            Error::NotDir => "not a directory",
            Error::IsDir => "is a directory",
            Error::Unsupported(s) => s,
            Error::Encrypted => "the volume is encrypted (FileVault); it cannot be read without the key",
            Error::TooBig => "an object exceeds the safety limits of the parser",
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;
