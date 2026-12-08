// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! eventfd2.

use super::*;
use crate::signal;

pub const EFD_SEMAPHORE: u32 = 1;

pub struct EventFd {
    count: Spinlock<u64>,
    semaphore: bool,
    wq: WaitQueue,
}

pub fn eventfd(init: u64, flags: u32) -> Arc<File> {
    File::new(
        Box::new(EventFd { count: Spinlock::new(init), semaphore: flags & EFD_SEMAPHORE != 0, wq: WaitQueue::new() }),
        O_RDWR | (flags & O_NONBLOCK),
        "anon_inode:[eventfd]",
    )
}

impl FileOps for EventFd {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let nb = f.nonblock();
        let r = self.wq.wait_until(None, || {
            let mut c = self.count.lock();
            if *c > 0 {
                let v = if self.semaphore { 1 } else { *c };
                *c -= v;
                return Some(Ok(v));
            }
            if nb { Some(Err(EAGAIN)) } else { None }
        });
        match r {
            Ok(Ok(v)) => {
                buf[..8].copy_from_slice(&v.to_le_bytes());
                self.wq.wake_all();
                notify();
                Ok(8)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(signal::ERESTARTSYS),
        }
    }

    fn write(&self, f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let v = u64::from_le_bytes(buf[..8].try_into().unwrap());
        if v == u64::MAX {
            return Err(EINVAL);
        }
        let nb = f.nonblock();
        let r = self.wq.wait_until(None, || {
            let mut c = self.count.lock();
            if u64::MAX - 1 - *c >= v {
                *c += v;
                return Some(Ok(()));
            }
            if nb { Some(Err(EAGAIN)) } else { None }
        });
        match r {
            Ok(Ok(())) => {
                self.wq.wake_all();
                notify();
                Ok(8)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(signal::ERESTARTSYS),
        }
    }

    fn poll(&self, _f: &File) -> u32 {
        let c = *self.count.lock();
        (if c > 0 { POLLIN } else { 0 }) | if c < u64::MAX - 1 { POLLOUT } else { 0 }
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: 0o600, nlink: 1, ..Stat::default() }
    }

    fn label(&self) -> &'static str {
        "anon_inode:[eventfd]"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
