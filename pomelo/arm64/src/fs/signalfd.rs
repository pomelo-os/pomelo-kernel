// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! signalfd4: reads dequeue the signals of the mask that are pending for the reading thread / its process (the caller
//! is expected to block them).  Senders call `fs::notify()` so poll/epoll see readiness.

use super::*;
use crate::sched;
use crate::signal;

pub struct SignalFd {
    mask: AtomicU64,
}

pub fn create(mask: u64, flags: u32) -> Arc<File> {
    File::new(Box::new(SignalFd { mask: AtomicU64::new(mask) }), O_RDWR | (flags & O_NONBLOCK), "anon_inode:[signalfd]")
}

pub fn set_mask(f: &File, mask: u64) -> Result<(), Errno> {
    f.ops.as_any().downcast_ref::<SignalFd>().ok_or(EINVAL)?.mask.store(mask, Ordering::Relaxed);
    Ok(())
}

impl FileOps for SignalFd {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        if buf.len() < 128 {
            return Err(EINVAL);
        }
        let nb = f.nonblock();
        let me = sched::cur();
        let mut n = 0;
        while buf.len() - n >= 128 {
            let m = self.mask.load(Ordering::Relaxed);
            let r = POLL_WQ.wait_until(None, || {
                if let Some(x) = signal::take_pending(me, m) {
                    return Some(Ok(x));
                }
                if nb || n > 0 { Some(Err(EAGAIN)) } else { None }
            });
            match r {
                Ok(Ok((sig, info))) => {
                    let b = &mut buf[n..n + 128];
                    b.fill(0);
                    b[0..4].copy_from_slice(&sig.to_le_bytes());
                    b[8..12].copy_from_slice(&info.code.to_le_bytes());
                    b[12..16].copy_from_slice(&info.pid.to_le_bytes());
                    b[16..20].copy_from_slice(&info.uid.to_le_bytes());
                    b[40..44].copy_from_slice(&info.status.to_le_bytes());
                    n += 128;
                }
                Ok(Err(e)) => return if n > 0 { Ok(n) } else { Err(e) },
                Err(_) => return if n > 0 { Ok(n) } else { Err(signal::ERESTARTSYS) },
            }
        }
        Ok(n)
    }

    fn poll(&self, _f: &File) -> u32 {
        let t = sched::cur();
        if signal::pending_set(t) & self.mask.load(Ordering::Relaxed) != 0 { POLLIN } else { 0 }
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: 0o600, nlink: 1, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "anon_inode:[signalfd]"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
