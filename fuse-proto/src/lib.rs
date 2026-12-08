// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! FUSE wire protocol, kernel side (protocol 7.x; the kernel advertises 7.31, a server may answer lower).
//! Written from the public protocol description.  The server is an UNTRUSTED process: every reply goes
//! through the `parse_*` functions here, which reject anything out of range.  No I/O, no unsafe, no
//! architecture dependence: the kernels (x86_64, aarch64, riscv64) supply `/dev/fuse`, queues and waiting.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

pub const ROOT_ID: u64 = 1;
pub const KERNEL_MINOR: u32 = 31;
pub const IN_HDR: usize = 40;
pub const OUT_HDR: usize = 16;
pub const ENTRY_OUT: usize = 128;
pub const ATTR_OUT: usize = 104;
pub const OPEN_OUT: usize = 16;
pub const MAX_IO: usize = 1 << 20;
pub const MAX_MSG: usize = MAX_IO + 4096;
pub const MAX_TTL_SECS: u64 = 3600;
pub const MAX_LINK: usize = 4096;
pub const MAX_NAME: usize = 255;
pub const MAX_FILE_SIZE: u64 = 1 << 50;

pub mod op {
    pub const LOOKUP: u32 = 1;
    pub const FORGET: u32 = 2;
    pub const GETATTR: u32 = 3;
    pub const SETATTR: u32 = 4;
    pub const READLINK: u32 = 5;
    pub const SYMLINK: u32 = 6;
    pub const MKDIR: u32 = 9;
    pub const UNLINK: u32 = 10;
    pub const RMDIR: u32 = 11;
    pub const RENAME: u32 = 12;
    pub const LINK: u32 = 13;
    pub const OPEN: u32 = 14;
    pub const READ: u32 = 15;
    pub const WRITE: u32 = 16;
    pub const STATFS: u32 = 17;
    pub const RELEASE: u32 = 18;
    pub const FSYNC: u32 = 20;
    pub const FLUSH: u32 = 25;
    pub const INIT: u32 = 26;
    pub const OPENDIR: u32 = 27;
    pub const READDIR: u32 = 28;
    pub const RELEASEDIR: u32 = 29;
    pub const CREATE: u32 = 35;
    pub const INTERRUPT: u32 = 36;
    pub const DESTROY: u32 = 38;
    pub const BATCH_FORGET: u32 = 42;
}

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    /// Malformed or out-of-range reply from the server (the kernel maps this to EIO).
    Invalid,
    /// Server errno out of range.
    BadErrno,
    TooBig,
}

pub type Result<T> = core::result::Result<T, Error>;

pub fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub fn rd64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
pub fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
pub fn put64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Who is asking.
#[derive(Clone, Copy, Default)]
pub struct Cred {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

/// Build a request: the 40-byte header (`unique` is patched in later by [`set_unique`]) followed by `args`.
pub fn build_request(opcode: u32, nodeid: u64, cred: Cred, args: &[&[u8]]) -> Result<Vec<u8>> {
    let total = args.iter().try_fold(IN_HDR, |t, a| t.checked_add(a.len())).ok_or(Error::TooBig)?;
    if total > MAX_MSG {
        return Err(Error::TooBig);
    }
    let mut b = Vec::new();
    b.try_reserve_exact(total).map_err(|_| Error::TooBig)?;
    put32(&mut b, total as u32);
    put32(&mut b, opcode);
    put64(&mut b, 0);
    put64(&mut b, nodeid);
    put32(&mut b, cred.uid);
    put32(&mut b, cred.gid);
    put32(&mut b, cred.pid);
    put32(&mut b, 0);
    for a in args {
        b.extend_from_slice(a);
    }
    Ok(b)
}

pub fn set_unique(req: &mut [u8], unique: u64) {
    req[8..16].copy_from_slice(&unique.to_le_bytes());
}

/// INIT request body (`in_header` args): major 7, our minor, max_readahead, flags.
pub fn init_args() -> Vec<u8> {
    const INIT_BIG_WRITES: u32 = 1 << 5;
    const INIT_MAX_PAGES: u32 = 1 << 22;
    let mut a = Vec::new();
    put32(&mut a, 7);
    put32(&mut a, KERNEL_MINOR);
    put32(&mut a, MAX_IO as u32);
    put32(&mut a, INIT_BIG_WRITES | INIT_MAX_PAGES);
    a
}

pub struct InitReply {
    pub minor: u32,
    pub max_write: usize,
}

pub fn parse_init(b: &[u8]) -> Result<InitReply> {
    if b.len() < 8 || rd32(b, 0) != 7 || rd32(b, 4) < 12 {
        return Err(Error::Invalid);
    }
    let minor = rd32(b, 4).min(KERNEL_MINOR);
    let mw = if b.len() >= 24 && rd32(b, 4) >= 23 { rd32(b, 20) as usize } else { 4096 };
    Ok(InitReply { minor, max_write: mw.clamp(4096, MAX_IO) })
}

/// A reply header from the server, checked against the request it must answer.
pub struct ReplyHdr {
    pub unique: u64,
    /// 0 or a positive errno (the wire carries it negated).
    pub errno: i32,
    pub payload: usize,
}

/// `msg` = what the server wrote (header + payload). `max_out` = most payload the request accepts.
pub fn parse_reply(msg: &[u8], max_out: usize) -> Result<ReplyHdr> {
    if msg.len() < OUT_HDR {
        return Err(Error::Invalid);
    }
    let len = rd32(msg, 0) as usize;
    let err = rd32(msg, 4) as i32;
    if len != msg.len() {
        return Err(Error::Invalid);
    }
    let payload = len - OUT_HDR;
    if err > 0 || err < -1133 {
        return Err(Error::BadErrno);
    }
    if err != 0 && payload != 0 {
        return Err(Error::Invalid);
    }
    if payload > max_out {
        return Err(Error::TooBig);
    }
    Ok(ReplyHdr { unique: rd64(msg, 8), errno: -err, payload })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    pub size: u64,
    pub atime: (u64, u32),
    pub mtime: (u64, u32),
    pub ctime: (u64, u32),
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
}

/// `fuse_attr` (88 bytes).  Only regular files, directories and symlinks can be represented.
pub fn parse_attr(b: &[u8]) -> Result<Attr> {
    if b.len() < 88 {
        return Err(Error::Invalid);
    }
    let mode = rd32(b, 60);
    if !matches!(mode & S_IFMT, S_IFREG | S_IFDIR | S_IFLNK) {
        return Err(Error::Invalid);
    }
    let size = rd64(b, 8);
    if size > MAX_FILE_SIZE {
        return Err(Error::Invalid);
    }
    let ns = |o: usize| rd32(b, o).min(999_999_999);
    Ok(Attr {
        size,
        atime: (rd64(b, 24), ns(48)),
        mtime: (rd64(b, 32), ns(52)),
        ctime: (rd64(b, 40), ns(56)),
        mode,
        nlink: rd32(b, 64).max(1),
        uid: rd32(b, 68),
        gid: rd32(b, 72),
    })
}

/// Validity time from the server, clamped: (seconds, nanoseconds) -> (whole seconds capped, nanos capped).
pub fn clamp_ttl(sec: u64, nsec: u32) -> (u64, u32) {
    if sec >= MAX_TTL_SECS { (MAX_TTL_SECS, 0) } else { (sec, nsec.min(999_999_999)) }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub nodeid: u64,
    pub entry_ttl: (u64, u32),
    pub attr_ttl: (u64, u32),
    pub attr: Attr,
}

/// `fuse_entry_out`.  Node id 0 and the root's id are refused (a server must not alias the root).
pub fn parse_entry(b: &[u8]) -> Result<Entry> {
    if b.len() < ENTRY_OUT {
        return Err(Error::Invalid);
    }
    let nodeid = rd64(b, 0);
    if nodeid == 0 || nodeid == ROOT_ID {
        return Err(Error::Invalid);
    }
    Ok(Entry {
        nodeid,
        entry_ttl: clamp_ttl(rd64(b, 16), rd32(b, 32)),
        attr_ttl: clamp_ttl(rd64(b, 24), rd32(b, 36)),
        attr: parse_attr(&b[40..ENTRY_OUT])?,
    })
}

/// `fuse_attr_out`: attr_valid(8) attr_valid_nsec(4) dummy(4) then the attr.
pub fn parse_attr_out(b: &[u8]) -> Result<((u64, u32), Attr)> {
    if b.len() < ATTR_OUT {
        return Err(Error::Invalid);
    }
    Ok((clamp_ttl(rd64(b, 0), rd32(b, 8)), parse_attr(&b[16..ATTR_OUT])?))
}

/// `fuse_open_out`: file handle and flags.
pub fn parse_open(b: &[u8]) -> Result<u64> {
    if b.len() < OPEN_OUT {
        return Err(Error::Invalid);
    }
    Ok(rd64(b, 0))
}

pub fn valid_name(n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= MAX_NAME && !n.contains(&b'/') && !n.contains(&0)
}

/// A symlink target from READLINK: at most 4096 bytes, non-empty, valid UTF-8, no NUL.
pub fn parse_link(b: &[u8]) -> Result<&str> {
    if b.is_empty() || b.len() > MAX_LINK || b.contains(&0) {
        return Err(Error::Invalid);
    }
    core::str::from_utf8(b).map_err(|_| Error::Invalid)
}

pub struct Dirent<'a> {
    pub ino: u64,
    pub off: u64,
    pub typ: u32,
    pub name: &'a [u8],
}

/// Walk a READDIR reply (`fuse_dirent` records: ino, off, namelen, type, name padded to 8).
/// Entries with invalid names are skipped, `.` and `..` are dropped; a truncated record ends the walk with an error.
pub fn parse_dirents<'a>(mut b: &'a [u8], out: &mut Vec<Dirent<'a>>) -> Result<()> {
    while !b.is_empty() {
        if b.len() < 24 {
            return Err(Error::Invalid);
        }
        let nl = rd32(b, 16) as usize;
        // check nl before using it in arithmetic: `24 + nl + 7` overflows a 32-bit usize for nl >= 0xFFFF_FFE9
        if nl > MAX_NAME {
            return Err(Error::Invalid);
        }
        let rec = (24 + nl + 7) & !7;
        if rec > b.len() {
            return Err(Error::Invalid);
        }
        let name = &b[24..24 + nl];
        if valid_name(name) && name != b"." && name != b".." {
            out.push(Dirent { ino: rd64(b, 0), off: rd64(b, 8), typ: rd32(b, 20), name });
        }
        b = &b[rec..];
    }
    Ok(())
}

#[cfg(test)]
mod tests;
