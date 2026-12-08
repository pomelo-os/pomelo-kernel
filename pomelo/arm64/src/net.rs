// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The seam for the network stack (the next stage, not part of phase 2).  The socket system calls
//! (198..=212) call into whatever `register` installed; without one they fail the way Linux does without
//! the feature (`socket` -> EAFNOSUPPORT, the others -> ENOSYS / ENOTSOCK).
//!
//! A socket is a file: an implementation returns `Arc<File>` objects whose `FileOps` implement
//! read/write/poll (calling `fs::notify()` when readiness changes, which wakes poll/epoll) and
//! `FileOps::ioctl`; the descriptor table, `close`, `dup`, `poll`, `epoll`, `fcntl(O_NONBLOCK)` and
//! `read`/`write`/`readv`/`writev` come for free.  User memory is accessed with `crate::uaccess`.

use crate::errno::*;
use crate::fs::File;
use alloc::sync::Arc;

/// Raw system call arguments `a[0]..a[5]`, exactly as the user passed them.
pub trait NetOps: Sync {
    fn socket(&self, domain: u64, ty: u64, protocol: u64) -> Result<Arc<File>, Errno>;
    fn socketpair(&self, domain: u64, ty: u64, protocol: u64) -> Result<(Arc<File>, Arc<File>), Errno>;
    /// bind, listen, getsockname, getpeername, connect, shutdown, setsockopt, getsockopt, sendto, recvfrom,
    /// sendmsg, recvmsg (`nr` is the aarch64 system call number) on socket file `f`.
    fn call(&self, nr: u64, f: &Arc<File>, a: &[u64; 6]) -> Result<u64, Errno>;
    /// accept / accept4: returns the new connection.
    fn accept(&self, f: &Arc<File>, addr: u64, addrlen: u64, flags: u64) -> Result<Arc<File>, Errno>;
}

static NET: crate::sync::Spinlock<Option<&'static dyn NetOps>> = crate::sync::Spinlock::new(None);

pub fn register(ops: &'static dyn NetOps) {
    *NET.lock() = Some(ops);
}

pub fn get() -> Option<&'static dyn NetOps> {
    *NET.lock()
}
