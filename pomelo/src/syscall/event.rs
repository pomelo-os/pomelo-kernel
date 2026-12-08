// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Readiness system calls: poll, select, epoll; and the descriptors made for
//! them: eventfd, timerfd, signalfd, inotify.

use super::*;
use crate::fs::epoll::Epoll;
use crate::fs::eventfd::{EventFd, SignalFd, TimerFd};
use crate::fs::inotify::{self, Inotify};
use crate::fs::{POLL_WQ, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI, ramfs};

const NS_PER_TICK: u64 = 1_000_000_000 / pic::HZ;

/// Convert (seconds, nanoseconds) to ticks, rounding up.
fn to_ticks(secs: u64, nanos: u64) -> u64 {
    secs.saturating_mul(pic::HZ).saturating_add(nanos.div_ceil(NS_PER_TICK))
}

/// Read a `timespec` and return it as a duration in ticks.
pub fn read_timespec(p: &Process, addr: u64) -> Result<u64, Errno> {
    let mut raw = [0u8; 16];
    uread(p, addr, &mut raw)?;
    let secs = u64::from_le_bytes(raw[..8].try_into().unwrap());
    let nanos = u64::from_le_bytes(raw[8..].try_into().unwrap());
    if secs > i64::MAX as u64 || nanos >= 1_000_000_000 {
        return Err(EINVAL);
    }
    Ok(to_ticks(secs, nanos))
}

/// A deadline `ns` from now (exact if the one-shot timer exists, else in ticks, never short).
/// A zero timeout must not block at all.
fn deadline_after_ns(ns: u64) -> u64 {
    if ns == 0 { pic::ticks() } else { pic::deadline_in_ns(ns) }
}

/// Read a `timespec` and return it as a duration in nanoseconds.
fn read_timespec_ns(p: &Process, addr: u64) -> Result<u64, Errno> {
    let mut raw = [0u8; 16];
    uread(p, addr, &mut raw)?;
    let secs = u64::from_le_bytes(raw[..8].try_into().unwrap());
    let nanos = u64::from_le_bytes(raw[8..].try_into().unwrap());
    if secs > i64::MAX as u64 || nanos >= 1_000_000_000 {
        return Err(EINVAL);
    }
    Ok(secs.saturating_mul(1_000_000_000).saturating_add(nanos))
}

/// Run `check` until it reports something, `deadline` passes, or a signal arrives.
/// Sleeps on the global poll queue in between, so any readiness change re-runs it.
fn wait_until<T>(deadline: Option<u64>, mut check: impl FnMut() -> Option<T>) -> Result<Option<T>, Errno> {
    loop {
        if let Some(found) = check() {
            return Ok(Some(found));
        }
        if deadline.is_some_and(pic::deadline_passed) {
            return Ok(None);
        }
        if signal::pending() {
            return Err(EINTR);
        }
        POLL_WQ.sleep_until(deadline);
    }
}

/// Temporarily replace the signal mask for the duration of a wait (ppoll, pselect, epoll_pwait).
fn with_sigmask<T>(p: &Process, sigmask: u64, f: impl FnOnce() -> Result<T, Errno>) -> Result<T, Errno> {
    if sigmask == 0 {
        return f();
    }
    let mask = uread_u64(p, sigmask)?;
    // `suspend_with` restores the old mask after the next signal delivery (or at
    // once if none is delivered), which is exactly the atomicity these calls promise.
    task::current_thread().mask.lock().suspend_with(mask);
    f()
}

// ---------------------------------------------------------------------------
// poll / select
// ---------------------------------------------------------------------------

pub fn sys_poll(p: &Process, fds: u64, nfds: u64, timeout_ms: i32) -> SysResult {
    let deadline = (timeout_ms >= 0).then(|| deadline_after_ns(timeout_ms as u64 * 1_000_000));
    poll_common(p, fds, nfds, deadline)
}

pub fn sys_ppoll(p: &Process, fds: u64, nfds: u64, timeout: u64, sigmask: u64) -> SysResult {
    let deadline = if timeout == 0 { None } else { Some(deadline_after_ns(read_timespec_ns(p, timeout)?)) };
    with_sigmask(p, sigmask, || poll_common(p, fds, nfds, deadline))
}

fn poll_common(p: &Process, fds: u64, nfds: u64, deadline: Option<u64>) -> SysResult {
    if nfds > 1024 {
        return Err(EINVAL);
    }
    let mut raw = kernel_buffer(nfds as usize * 8)?;
    uread(p, fds, &mut raw)?;
    let ready = wait_until(deadline, || {
        let mut ready = 0u64;
        for entry in raw.chunks_exact_mut(8) {
            let fd = i32::from_le_bytes(entry[..4].try_into().unwrap());
            let events = u16::from_le_bytes(entry[4..6].try_into().unwrap()) as u32;
            let revents = if fd < 0 {
                0
            } else {
                match file(p, fd as u64) {
                    Ok(f) => f.poll() & (events | POLLERR | POLLHUP | POLLNVAL),
                    Err(_) => POLLNVAL,
                }
            };
            entry[6..8].copy_from_slice(&(revents as u16).to_le_bytes());
            ready += (revents != 0) as u64;
        }
        (ready > 0).then_some(ready)
    })?;
    uwrite(p, fds, &raw)?;
    Ok(ready.unwrap_or(0))
}

/// `select` / `pselect6`.  `deadline` is already computed by the caller.
pub fn sys_select(p: &Process, nfds: u64, sets: [u64; 3], deadline: Option<u64>, sigmask: u64) -> SysResult {
    if nfds > 1024 {
        return Err(EINVAL);
    }
    let bytes = (nfds as usize).div_ceil(64) * 8;
    let mut input = [[0u8; 128]; 3];
    for (set, addr) in input.iter_mut().zip(sets) {
        if addr != 0 {
            uread(p, addr, &mut set[..bytes])?;
        }
    }
    // read: readable or hung up; write: writable or error; except: priority data.
    let wanted = [POLLIN | POLLHUP | POLLERR, POLLOUT | POLLERR, POLLPRI];
    let mut output = [[0u8; 128]; 3];
    let count = with_sigmask(p, sigmask, || {
        wait_until(deadline, || {
            let mut count = 0u64;
            let mut bad = false;
            output = [[0u8; 128]; 3];
            for fd in 0..nfds as usize {
                let (byte, bit) = (fd / 8, 1u8 << (fd % 8));
                if input.iter().all(|set| set[byte] & bit == 0) {
                    continue;
                }
                let Ok(f) = file(p, fd as u64) else {
                    bad = true;
                    continue;
                };
                let revents = f.poll();
                for i in 0..3 {
                    if input[i][byte] & bit != 0 && revents & wanted[i] != 0 {
                        output[i][byte] |= bit;
                        count += 1;
                    }
                }
            }
            if bad { Some(Err(EBADF)) } else { (count > 0).then_some(Ok(count)) }
        })
    })?;
    let count = match count {
        Some(Err(e)) => return Err(e),
        Some(Ok(n)) => n,
        None => {
            output = [[0u8; 128]; 3];
            0
        }
    };
    for (set, addr) in output.iter().zip(sets) {
        if addr != 0 {
            uwrite(p, addr, &set[..bytes])?;
        }
    }
    Ok(count)
}

/// Deadline for `select` from a `timeval` pointer (0 = wait forever).
pub fn timeval_deadline(p: &Process, addr: u64) -> Result<Option<u64>, Errno> {
    if addr == 0 {
        return Ok(None);
    }
    let mut raw = [0u8; 16];
    uread(p, addr, &mut raw)?;
    let secs = u64::from_le_bytes(raw[..8].try_into().unwrap());
    let micros = u64::from_le_bytes(raw[8..].try_into().unwrap());
    if secs > i64::MAX as u64 || micros >= 1_000_000 {
        return Err(EINVAL);
    }
    Ok(Some(deadline_after_ns(secs.saturating_mul(1_000_000_000).saturating_add(micros * 1000))))
}

pub fn timespec_deadline(p: &Process, addr: u64) -> Result<Option<u64>, Errno> {
    if addr == 0 { Ok(None) } else { Ok(Some(deadline_after_ns(read_timespec_ns(p, addr)?))) }
}

// ---------------------------------------------------------------------------
// epoll
// ---------------------------------------------------------------------------

pub fn sys_epoll_create(p: &Process, flags: u64) -> SysResult {
    if flags & !(O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    p.files.lock().install(File::object(Arc::new(Epoll::new()), 0), flags & O_CLOEXEC as u64 != 0, 0)
}

pub fn sys_epoll_ctl(p: &Process, epfd: u64, op: u64, fd: u64, event: u64) -> SysResult {
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLL_CTL_DEL: u64 = 2;
    const EPOLL_CTL_MOD: u64 = 3;
    let ep_file = file(p, epfd)?;
    let ep = ep_file.as_object::<Epoll>().ok_or(EINVAL)?;
    let target = file(p, fd)?;
    if Arc::ptr_eq(&ep_file, &target) {
        return Err(EINVAL); // an epoll set cannot contain itself
    }
    let read_event = || -> Result<(u32, u64), Errno> {
        // struct epoll_event is packed on x86_64: u32 events, u64 data.
        let mut raw = [0u8; 12];
        uread(p, event, &mut raw)?;
        Ok((u32::from_le_bytes(raw[..4].try_into().unwrap()), u64::from_le_bytes(raw[4..].try_into().unwrap())))
    };
    match op {
        EPOLL_CTL_ADD => {
            let (events, data) = read_event()?;
            ep.add(fd, &target, events, data)?;
        }
        EPOLL_CTL_MOD => {
            let (events, data) = read_event()?;
            ep.modify(fd, events, data)?;
        }
        EPOLL_CTL_DEL => ep.remove(fd)?,
        _ => return Err(EINVAL),
    }
    crate::fs::notify(); // waiters must re-evaluate the changed interest list
    Ok(0)
}

pub fn sys_epoll_wait(p: &Process, epfd: u64, events: u64, max: u64, timeout_ms: i32, sigmask: u64) -> SysResult {
    if max == 0 || max > 4096 {
        return Err(EINVAL);
    }
    let ep_file = file(p, epfd)?;
    let ep = ep_file.as_object::<Epoll>().ok_or(EINVAL)?;
    let deadline = (timeout_ms >= 0).then(|| deadline_after_ns(timeout_ms as u64 * 1_000_000));
    let ready = with_sigmask(p, sigmask, || {
        wait_until(deadline, || {
            let ready = ep.collect(max as usize);
            (!ready.is_empty()).then_some(ready)
        })
    })?
    .unwrap_or_default();
    let mut out = Vec::with_capacity(ready.len() * 12);
    for (revents, data) in &ready {
        out.extend_from_slice(&revents.to_le_bytes());
        out.extend_from_slice(&data.to_le_bytes());
    }
    uwrite(p, events, &out)?;
    Ok(ready.len() as u64)
}

// ---------------------------------------------------------------------------
// eventfd, timerfd, signalfd
// ---------------------------------------------------------------------------

pub fn sys_eventfd(p: &Process, initial: u64, flags: u64) -> SysResult {
    const EFD_SEMAPHORE: u64 = 1;
    if flags & !(EFD_SEMAPHORE | O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    let obj = Arc::new(EventFd::new(initial & 0xffff_ffff, flags & EFD_SEMAPHORE != 0));
    p.files.lock().install(File::object(obj, flags as u32), flags & O_CLOEXEC as u64 != 0, 0)
}

pub fn sys_timerfd_create(p: &Process, clock: u64, flags: u64) -> SysResult {
    // CLOCK_REALTIME(0), CLOCK_MONOTONIC(1), CLOCK_BOOTTIME(7) and the ALARM variants all tick alike here.
    if !matches!(clock, 0 | 1 | 7 | 8 | 9) || flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    let timer = TimerFd::new(matches!(clock, 0 | 8));
    p.files.lock().install(File::object(Arc::new(timer), flags as u32), flags & O_CLOEXEC as u64 != 0, 0)
}

/// `struct itimerspec` from (ticks until expiry, interval ticks).
fn itimerspec(value: u64, interval: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (slot, ticks) in [(0usize, interval), (16, value)] {
        out[slot..slot + 8].copy_from_slice(&(ticks / pic::HZ).to_le_bytes());
        out[slot + 8..slot + 16].copy_from_slice(&((ticks % pic::HZ) * NS_PER_TICK).to_le_bytes());
    }
    out
}

pub fn sys_timerfd_settime(p: &Process, fd: u64, flags: u64, new: u64, old: u64) -> SysResult {
    const TFD_TIMER_ABSTIME: u64 = 1;
    let f = file(p, fd)?;
    let timer = f.as_object::<TimerFd>().ok_or(EINVAL)?;
    if flags & !(TFD_TIMER_ABSTIME | 2) != 0 {
        return Err(EINVAL);
    }
    let interval = read_timespec(p, new)?;
    let value = read_timespec(p, new + 16)?;
    let absolute = flags & TFD_TIMER_ABSTIME != 0;
    // An absolute time on a wall clock counts from the epoch, not from boot.
    let value = if absolute && timer.realtime && value != 0 {
        value.saturating_sub(pic::boot_epoch() * pic::HZ).max(1)
    } else {
        value
    };
    let (old_value, old_interval) = timer.set(value, interval, absolute);
    if old != 0 {
        uwrite(p, old, &itimerspec(old_value, old_interval))?;
    }
    crate::fs::notify();
    Ok(0)
}

pub fn sys_timerfd_gettime(p: &Process, fd: u64, out: u64) -> SysResult {
    let f = file(p, fd)?;
    let (value, interval) = f.as_object::<TimerFd>().ok_or(EINVAL)?.get();
    uwrite(p, out, &itimerspec(value, interval)).map(|_| 0)
}

pub fn sys_signalfd(p: &Process, fd: u64, mask: u64, mask_size: u64, flags: u64) -> SysResult {
    if mask_size != 8 || flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    let mask = uread_u64(p, mask)?;
    if fd as i32 != -1 {
        // Update the mask of an existing signalfd.
        let f = file(p, fd)?;
        f.as_object::<SignalFd>().ok_or(EINVAL)?.set_mask(mask);
        return Ok(fd);
    }
    p.files.lock().install(File::object(Arc::new(SignalFd::new(mask)), flags as u32), flags & O_CLOEXEC as u64 != 0, 0)
}

// ---------------------------------------------------------------------------
// inotify
// ---------------------------------------------------------------------------

pub fn sys_inotify_init(p: &Process, flags: u64) -> SysResult {
    if flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(EINVAL);
    }
    p.files.lock().install(File::object(Inotify::new(), flags as u32), flags & O_CLOEXEC as u64 != 0, 0)
}

pub fn sys_inotify_add_watch(p: &Process, fd: u64, path: u64, mask: u64) -> SysResult {
    let f = file(p, fd)?;
    let instance = f.as_object::<Inotify>().ok_or(EINVAL)?;
    let path = uread_path(p, path)?;
    let mask = mask as u32;
    let cwd = p.cwd.lock().clone();
    let target = ramfs::lookup(&cwd, &path, mask & inotify::IN_DONT_FOLLOW == 0)?;
    if mask & inotify::IN_ONLYDIR != 0 && !target.inode.is_dir() {
        return Err(ENOTDIR);
    }
    instance.add_watch(target.inode, mask).map(|wd| wd as u64)
}

pub fn sys_inotify_rm_watch(p: &Process, fd: u64, wd: u64) -> SysResult {
    let f = file(p, fd)?;
    f.as_object::<Inotify>().ok_or(EINVAL)?.rm_watch(wd as i32).map(|_| 0)
}
