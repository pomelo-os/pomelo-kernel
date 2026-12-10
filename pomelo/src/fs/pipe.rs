// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Anonymous pipes: a bounded byte queue with blocking readers and writers.

use crate::errno::*;
use crate::sync::Spinlock;
use crate::task::{self, WaitQueue, signal};
use alloc::collections::VecDeque;
use alloc::sync::Arc;

const CAPACITY: usize = 64 * 1024;
/// A drained buffer up to this size is kept (bigger ones go back to the heap).
const KEEP: usize = 4096;

struct Inner {
    buf: VecDeque<u8>,
    readers: u32,
    writers: u32,
}

pub struct Pipe {
    inner: Spinlock<Inner>,
    /// Woken on every state change (data, space, or an end closing).
    wq: WaitQueue,
}

impl Pipe {
    /// A new pipe with one reader and one writer reference.
    pub fn new() -> Result<Arc<Pipe>, Errno> {
        // The buffer is allocated when data arrives and released when it drains: an idle pipe costs nothing, so
        // thousands of them do not exhaust the kernel heap (a 64 KiB buffer each, up front, did).
        let pipe = Pipe { inner: Spinlock::new(Inner { buf: VecDeque::new(), readers: 1, writers: 1 }), wq: WaitQueue::new() };
        Ok(Arc::new(pipe))
    }

    pub fn close_reader(&self) {
        self.inner.lock().readers -= 1;
        self.wq.wake_all();
    }

    pub fn close_writer(&self) {
        self.inner.lock().writers -= 1;
        self.wq.wake_all();
    }

    fn changed(&self) {
        self.wq.wake_all();
        super::notify();
    }

    /// Bytes buffered.
    pub fn len(&self) -> usize {
        self.inner.lock().buf.len()
    }

    /// `poll` state of the read end: (data or EOF available, all writers gone).
    pub fn poll_read(&self) -> (bool, bool) {
        let p = self.inner.lock();
        (!p.buf.is_empty(), p.writers == 0)
    }

    /// `poll` state of the write end: (room available, all readers gone).
    pub fn poll_write(&self) -> (bool, bool) {
        let p = self.inner.lock();
        (p.buf.len() < CAPACITY, p.readers == 0)
    }

    /// Lock-free-path read (no big kernel lock): take what is buffered if there is anything, never block, never
    /// report EOF or errors (those go through [`read`](Self::read)).  Wakes writers.
    pub fn try_read(&self, out: &mut [u8]) -> Option<usize> {
        let n = {
            let mut p = self.inner.lock();
            if p.buf.is_empty() {
                return None;
            }
            let n = out.len().min(p.buf.len());
            let (a, b) = p.buf.as_slices();
            let k = n.min(a.len());
            out[..k].copy_from_slice(&a[..k]);
            out[k..n].copy_from_slice(&b[..n - k]);
            p.buf.drain(..n);
            if p.buf.is_empty() && p.buf.capacity() > KEEP {
                p.buf = VecDeque::new(); // a small buffer stays: the next write needs no allocation (one global heap lock)
            }
            n
        };
        self.changed();
        Some(n)
    }

    /// Lock-free-path write: only if the whole buffer fits and a reader exists.
    pub fn try_write(&self, data: &[u8]) -> bool {
        {
            let mut p = self.inner.lock();
            if p.readers == 0 || CAPACITY - p.buf.len() < data.len() {
                return false;
            }
            if p.buf.try_reserve(data.len()).is_err() {
                return false; // the slow path reports ENOMEM
            }
            p.buf.extend(data);
        }
        self.changed();
        true
    }

    /// Nothing buffered and no writer left: a read returns 0.
    pub fn is_eof(&self) -> bool {
        let p = self.inner.lock();
        p.buf.is_empty() && p.writers == 0
    }

    /// Sleep without the big lock until data, end of file or a signal (`lfsleep=1`).  False = a signal is pending: the
    /// caller leaves the read to the normal path, which reports it.  Wake-ups can be spurious: the caller looks again.
    pub fn wait_readable_lf(&self) -> bool {
        if signal::pending() {
            return false;
        }
        self.wq.sleep_lf_unless(|| {
            let p = self.inner.lock();
            !p.buf.is_empty() || p.writers == 0 || signal::pending()
        });
        !signal::pending()
    }

    pub fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            {
                let mut p = self.inner.lock();
                if !p.buf.is_empty() {
                    let n = out.len().min(p.buf.len());
                    for (dst, src) in out.iter_mut().zip(p.buf.drain(..n)) {
                        *dst = src;
                    }
                    if p.buf.is_empty() && p.buf.capacity() > KEEP {
                        p.buf = VecDeque::new(); // give the memory back
                    }
                    drop(p);
                    self.changed(); // writers may have room now
                    return Ok(n);
                }
                if p.writers == 0 {
                    return Ok(0); // end of file
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }

    pub fn write(&self, data: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let mut done = 0;
        while done < data.len() {
            {
                let mut p = self.inner.lock();
                if p.readers == 0 {
                    drop(p);
                    signal::send(&task::current(), signal::SIGPIPE);
                    return if done > 0 { Ok(done) } else { Err(EPIPE) };
                }
                let room = CAPACITY - p.buf.len();
                if room > 0 {
                    let n = room.min(data.len() - done);
                    if p.buf.try_reserve(n).is_err() {
                        drop(p);
                        return if done > 0 { Ok(done) } else { Err(ENOMEM) };
                    }
                    p.buf.extend(&data[done..done + n]);
                    done += n;
                    drop(p);
                    self.changed();
                    continue;
                }
            }
            if nonblock {
                return if done > 0 { Ok(done) } else { Err(EAGAIN) };
            }
            if signal::pending() {
                return if done > 0 { Ok(done) } else { Err(EINTR) };
            }
            self.wq.sleep();
        }
        Ok(done)
    }
}
