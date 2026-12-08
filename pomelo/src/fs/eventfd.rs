// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Event descriptors: `eventfd`, `timerfd` and `signalfd`.
//!
//! Small kernel objects whose whole purpose is to be waited on with
//! poll/epoll, so that event loops can treat counters, timers and signals
//! like any other file.

use super::{FileObject, POLL_WQ, POLLIN, POLLOUT, notify};
use crate::arch::pic;
use crate::errno::*;
use crate::sync::Spinlock;
use crate::task::signal;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// eventfd
// ---------------------------------------------------------------------------

pub struct EventFd {
    count: Spinlock<u64>,
    semaphore: bool,
}

impl EventFd {
    pub fn new(initial: u64, semaphore: bool) -> EventFd {
        EventFd { count: Spinlock::new(initial), semaphore }
    }
}

/// Block on the global poll queue until something changes, a signal arrives,
/// or `deadline`.  Returns `EINTR` for a signal.
fn wait_for_change(deadline: Option<u64>) -> Result<(), Errno> {
    if signal::pending() {
        return Err(EINTR);
    }
    POLL_WQ.sleep_until(deadline);
    Ok(())
}

impl FileObject for EventFd {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.len() < 8 {
            return Err(EINVAL);
        }
        loop {
            {
                let mut count = self.count.lock();
                if *count > 0 {
                    let value = if self.semaphore { 1 } else { *count };
                    *count -= value;
                    drop(count);
                    out[..8].copy_from_slice(&value.to_le_bytes());
                    notify(); // writers may proceed
                    return Ok(8);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            wait_for_change(None)?;
        }
    }

    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let add = u64::from_le_bytes(buf[..8].try_into().unwrap());
        if add == u64::MAX {
            return Err(EINVAL);
        }
        loop {
            {
                let mut count = self.count.lock();
                // The counter saturates at u64::MAX - 1; a write that would exceed it waits.
                if let Some(sum) = count.checked_add(add).filter(|&s| s < u64::MAX) {
                    *count = sum;
                    drop(count);
                    notify();
                    return Ok(8);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            wait_for_change(None)?;
        }
    }

    fn poll(&self) -> u32 {
        let count = *self.count.lock();
        (if count > 0 { POLLIN } else { 0 }) | (if count < u64::MAX - 1 { POLLOUT } else { 0 })
    }

    fn label(&self) -> &'static str {
        "anon_inode:[eventfd]"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// timerfd
// ---------------------------------------------------------------------------

/// Earliest tick at which some armed timerfd that a poller looked at expires.
/// The tick handler wakes pollers when it is reached.
static NEXT_EXPIRY: AtomicU64 = AtomicU64::new(u64::MAX);

/// Timer tick hook.
pub fn on_tick(now: u64) {
    if now >= NEXT_EXPIRY.load(Ordering::Relaxed) {
        NEXT_EXPIRY.store(u64::MAX, Ordering::Relaxed);
        notify();
    }
}

struct Timer {
    /// Tick of the next expiration (0 = disarmed).
    next: u64,
    /// Period in ticks (0 = one-shot).
    interval: u64,
    /// Expirations not yet read.
    fired: u64,
}

pub struct TimerFd {
    timer: Spinlock<Timer>,
    /// Created on a wall clock (CLOCK_REALTIME): absolute times are epoch-based.
    pub realtime: bool,
}

impl TimerFd {
    pub fn new(realtime: bool) -> TimerFd {
        TimerFd { timer: Spinlock::new(Timer { next: 0, interval: 0, fired: 0 }), realtime }
    }

    /// Account for expirations up to now.
    fn advance(t: &mut Timer) {
        let now = pic::ticks();
        if t.next != 0 && now >= t.next {
            if t.interval > 0 {
                let periods = (now - t.next) / t.interval + 1;
                t.fired += periods;
                t.next += periods * t.interval;
            } else {
                t.fired += 1;
                t.next = 0;
            }
        }
    }

    /// Arm (or with `first == 0`, disarm) the timer.  Returns the previous
    /// (ticks until expiry, interval).
    pub fn set(&self, first: u64, interval: u64, absolute: bool) -> (u64, u64) {
        let now = pic::ticks();
        let mut t = self.timer.lock();
        Self::advance(&mut t);
        let old = (if t.next == 0 { 0 } else { t.next - now }, t.interval);
        t.fired = 0;
        t.interval = interval;
        t.next = match (first, absolute) {
            (0, _) => 0,
            (at, true) => at.max(1),
            // +1: the current tick is already partly over, never fire early.
            (delta, false) => now + delta + 1,
        };
        if t.next != 0 {
            NEXT_EXPIRY.fetch_min(t.next, Ordering::Relaxed);
        }
        old
    }

    /// (ticks until the next expiry, interval)
    pub fn get(&self) -> (u64, u64) {
        let mut t = self.timer.lock();
        Self::advance(&mut t);
        // The extra tick added when arming (so a timer never fires early) is not
        // part of what the caller asked for.
        (if t.next == 0 { 0 } else { t.next.saturating_sub(pic::ticks() + 1).max(1) }, t.interval)
    }
}

impl FileObject for TimerFd {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.len() < 8 {
            return Err(EINVAL);
        }
        loop {
            let next = {
                let mut t = self.timer.lock();
                Self::advance(&mut t);
                if t.fired > 0 {
                    out[..8].copy_from_slice(&t.fired.to_le_bytes());
                    t.fired = 0;
                    return Ok(8);
                }
                t.next
            };
            if nonblock {
                return Err(EAGAIN);
            }
            wait_for_change(if next == 0 { None } else { Some(next) })?;
        }
    }

    fn poll(&self) -> u32 {
        let mut t = self.timer.lock();
        Self::advance(&mut t);
        if t.fired > 0 {
            return POLLIN;
        }
        if t.next != 0 {
            // Make sure whoever is about to sleep on this gets woken in time.
            NEXT_EXPIRY.fetch_min(t.next, Ordering::Relaxed);
        }
        0
    }

    fn label(&self) -> &'static str {
        "anon_inode:[timerfd]"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// signalfd
// ---------------------------------------------------------------------------

pub struct SignalFd {
    mask: Spinlock<u64>,
}

impl SignalFd {
    pub fn new(mask: u64) -> SignalFd {
        SignalFd { mask: Spinlock::new(mask) }
    }

    pub fn set_mask(&self, mask: u64) {
        *self.mask.lock() = mask;
    }
}

/// Size of `struct signalfd_siginfo`.
const SIGINFO_SIZE: usize = 128;

impl FileObject for SignalFd {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.len() < SIGINFO_SIZE {
            return Err(EINVAL);
        }
        let mask = *self.mask.lock();
        loop {
            let mut written = 0;
            while written + SIGINFO_SIZE <= out.len() {
                let Some(sig) = signal::dequeue(mask) else { break };
                let record = &mut out[written..written + SIGINFO_SIZE];
                record.fill(0);
                record[..4].copy_from_slice(&(sig as u32).to_le_bytes()); // ssi_signo
                written += SIGINFO_SIZE;
            }
            if written > 0 {
                return Ok(written);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            // Signals in our mask are normally blocked, so `signal::pending()`
            // does not see them; any *other* deliverable signal interrupts us.
            wait_for_change(None)?;
        }
    }

    fn poll(&self) -> u32 {
        if signal::pending_in(*self.mask.lock()) { POLLIN } else { 0 }
    }

    fn label(&self) -> &'static str {
        "anon_inode:[signalfd]"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
