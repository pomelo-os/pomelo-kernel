// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! timerfd_create / timerfd_settime / timerfd_gettime (needed by libwayland's event loop timers).  The expiry state is
//! computed lazily from the counter; a `sched::arm_notify` timer wakes the pollers (epoll/poll) at the expiry time, so a
//! sleeping `epoll_wait` notices it.  Blocking reads sleep on the shared poll queue with the expiry as deadline.

use super::*;
use crate::sched;
use crate::signal;

pub struct TimerFd {
    clock: u64,
    /// (next expiry as counter value, 0 = disarmed; interval in counter ticks, 0 = one shot)
    st: Spinlock<(u64, u64)>,
}

pub fn create(clock: u64, flags: u32) -> Arc<File> {
    File::new(Box::new(TimerFd { clock, st: Spinlock::new((0, 0)) }), O_RDWR | (flags & O_NONBLOCK), "anon_inode:[timerfd]")
}

fn clock_ns(id: u64) -> u64 {
    match id {
        0 | 8 => crate::time::realtime_ns(),
        _ => sched::now_ns(),
    }
}

fn cnt_to_ns(c: u64) -> u64 {
    (c as u128 * 1_000_000_000 / crate::timer::frequency().max(1) as u128) as u64
}

impl TimerFd {
    /// Expirations pending now (without consuming).
    fn pending(st: &(u64, u64), now: u64) -> u64 {
        if st.0 == 0 || now < st.0 {
            return 0;
        }
        if st.1 == 0 { 1 } else { 1 + (now - st.0) / st.1 }
    }

    fn set(&self, flags: u64, value_ns: u64, interval_ns: u64) -> (u64, u64) {
        let now = crate::timer::now();
        let mut st = self.st.lock();
        let old = *st;
        let next = if value_ns == 0 {
            0
        } else if flags & 1 != 0 {
            let cur = clock_ns(self.clock);
            now + sched::ns_to_cnt(value_ns.saturating_sub(cur)).max(1) - if value_ns <= cur { 1 } else { 0 }
        } else {
            now + sched::ns_to_cnt(value_ns).max(1)
        };
        *st = (next, sched::ns_to_cnt(interval_ns));
        drop(st);
        if next != 0 {
            sched::arm_notify(next);
        }
        notify();
        old
    }

    fn get(&self) -> (u64, u64) {
        let now = crate::timer::now();
        let st = *self.st.lock();
        if st.0 == 0 {
            return (0, 0);
        }
        let left = if now >= st.0 {
            if st.1 == 0 { 0 } else { st.1 - (now - st.0) % st.1 }
        } else {
            st.0 - now
        };
        (cnt_to_ns(left), cnt_to_ns(st.1))
    }
}

impl FileOps for TimerFd {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let nb = f.nonblock();
        loop {
            let deadline = {
                let st = self.st.lock();
                if st.0 != 0 { Some(st.0) } else { None }
            };
            let r = POLL_WQ.wait_until(deadline, || {
                let mut st = self.st.lock();
                let n = Self::pending(&st, crate::timer::now());
                if n > 0 {
                    if st.1 == 0 {
                        st.0 = 0;
                    } else {
                        st.0 += n * st.1;
                    }
                    return Some(Ok(n));
                }
                if nb { Some(Err(EAGAIN)) } else { None }
            });
            match r {
                Ok(Ok(n)) => {
                    buf[..8].copy_from_slice(&n.to_le_bytes());
                    if let Some(d) = self.st.lock().0.checked_add(0).filter(|d| *d != 0) {
                        sched::arm_notify(d);
                    }
                    return Ok(8);
                }
                Ok(Err(e)) => return Err(e),
                Err(e) if e == ETIMEDOUT => continue,
                Err(_) => return Err(signal::ERESTARTSYS),
            }
        }
    }

    fn poll(&self, _f: &File) -> u32 {
        let st = *self.st.lock();
        if Self::pending(&st, crate::timer::now()) > 0 {
            POLLIN
        } else {
            if st.0 != 0 {
                sched::arm_notify(st.0);
            }
            0
        }
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: 0o600, nlink: 1, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "anon_inode:[timerfd]"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn timespec_ns(p: u64) -> Result<u64, Errno> {
    let s = crate::uaccess::get_u64(p)?;
    let n = crate::uaccess::get_u64(p.wrapping_add(8))?;
    if n >= 1_000_000_000 {
        return Err(EINVAL);
    }
    Ok(s.saturating_mul(1_000_000_000).saturating_add(n))
}

fn put_its(p: u64, v: (u64, u64)) -> Result<(), Errno> {
    use crate::uaccess::put_u64;
    put_u64(p, v.1 / 1_000_000_000)?;
    put_u64(p.wrapping_add(8), v.1 % 1_000_000_000)?;
    put_u64(p.wrapping_add(16), v.0 / 1_000_000_000)?;
    put_u64(p.wrapping_add(24), v.0 % 1_000_000_000)
}

pub fn settime(f: &File, flags: u64, new: u64, old: u64) -> Result<(), Errno> {
    let t = f.ops.as_any().downcast_ref::<TimerFd>().ok_or(EINVAL)?;
    let interval = timespec_ns(new)?;
    let value = timespec_ns(new + 16)?;
    let prev = t.get();
    t.set(flags, value, interval);
    if old != 0 {
        put_its(old, (prev.0, prev.1))?;
    }
    Ok(())
}

pub fn gettime(f: &File, cur: u64) -> Result<(), Errno> {
    let t = f.ops.as_any().downcast_ref::<TimerFd>().ok_or(EINVAL)?;
    put_its(cur, t.get())
}
