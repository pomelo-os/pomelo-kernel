/// Everything that can go wrong.  `errno()` gives the suggested Linux error number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The device could not be read (or the data lies beyond its end).
    Io,
    /// No ISO 9660 volume descriptor.
    NotIso,
    /// A bound, length or structure check failed.
    Corrupt(&'static str),
    /// A feature this reader does not implement (interleaved files, block sizes other than 512/1024/2048, ...).
    Unsupported(&'static str),
    /// A safety limit was exceeded (directory size, entry count, extents per file).
    TooBig(&'static str),
    /// Out of memory.
    NoMem,
}

impl Error {
    /// Suggested Linux errno: EIO 5, ENOMEM 12, EINVAL 22, EFBIG 27, EOPNOTSUPP 95.
    pub fn errno(self) -> i32 {
        match self {
            Error::Io | Error::Corrupt(_) => 5,
            Error::NoMem => 12,
            Error::NotIso => 22,
            Error::TooBig(_) => 27,
            Error::Unsupported(_) => 95,
        }
    }

    /// A short human-readable reason (for log lines).
    pub fn message(self) -> &'static str {
        match self {
            Error::Io => "read error or data beyond the end of the medium",
            Error::NotIso => "no ISO 9660 volume descriptor",
            Error::NoMem => "out of memory",
            Error::Corrupt(m) | Error::Unsupported(m) | Error::TooBig(m) => m,
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;
