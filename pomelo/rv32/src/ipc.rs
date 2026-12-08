// SPDX-License-Identifier: GPL-2.0-only
//! Pipes (byte streams, anonymous or named /pipe/NAME) and message queues between tasks.  Static tables: no allocation.
use crate::errno::*;
use crate::sched::WaitQueue;
use core::cell::UnsafeCell;

pub const NPIPE: usize = 4;
pub const PIPE_BUF: usize = 128;
pub const NMQ: usize = 4;
pub const MQ_DEPTH: usize = 4;
pub const MQ_MSG: usize = 32;

pub struct Pipe {
    pub used: bool,
    pub name: [u8; 16],
    pub buf: [u8; PIPE_BUF],
    pub head: usize,
    pub len: usize,
    pub readers: u8,
    pub writers: u8,
    /// A reader has opened this pipe at least once: only then does "no reader" mean EPIPE (otherwise a writer that came first waits).
    pub had_reader: bool,
}
const PIPE0: Pipe = Pipe { used: false, name: [0; 16], buf: [0; PIPE_BUF], head: 0, len: 0, readers: 0, writers: 0, had_reader: false };
struct Tab<T>(UnsafeCell<T>);
// SAFETY: touched only with interrupts masked (all callers are syscall paths or hold irq_save).
unsafe impl<T> Sync for Tab<T> {}
static PIPES: Tab<[Pipe; NPIPE]> = Tab(UnsafeCell::new([PIPE0; NPIPE]));
static PIPE_WQ: [WaitQueue; NPIPE] = [const { WaitQueue::new() }; NPIPE];

/// # Safety
/// Interrupts masked, no reference kept across a blocking call.
unsafe fn pipes() -> &'static mut [Pipe; NPIPE] {
    // SAFETY: caller contract.
    unsafe { &mut *PIPES.0.get() }
}

/// Open a pipe end.  `name` None = anonymous (a fresh pipe with both ends opened by the caller via `open_end` twice).
pub fn pipe_open(name: Option<&[u8]>, write: bool) -> Result<u8, Errno> {
    let g = crate::csr::irq_save();
    // SAFETY: masked.
    let p = unsafe { pipes() };
    let r = (|| {
        let idx = match name {
            Some(n) => match p.iter().position(|x| x.used && x.name[..n.len()] == *n && x.name[n.len()..].iter().all(|&c| c == 0)) {
                Some(i) => i,
                None => {
                    let i = p.iter().position(|x| !x.used).ok_or(ENFILE)?;
                    p[i] = PIPE0;
                    p[i].used = true;
                    p[i].name[..n.len().min(16)].copy_from_slice(&n[..n.len().min(16)]);
                    i
                }
            },
            None => {
                let i = p.iter().position(|x| !x.used).ok_or(ENFILE)?;
                p[i] = PIPE0;
                p[i].used = true;
                i
            }
        };
        if write { p[idx].writers += 1 } else { p[idx].readers += 1; p[idx].had_reader = true }
        Ok(idx as u8)
    })();
    crate::csr::irq_restore(g);
    r
}
const ENFILE: Errno = Errno(23);

pub fn pipe_close(i: u8, write: bool) {
    let g = crate::csr::irq_save();
    // SAFETY: masked.
    let p = unsafe { pipes() };
    let q = &mut p[i as usize];
    if write { q.writers = q.writers.saturating_sub(1) } else { q.readers = q.readers.saturating_sub(1) }
    if q.readers == 0 && q.writers == 0 {
        q.used = false;
    }
    PIPE_WQ[i as usize].wake_all();
    crate::csr::irq_restore(g);
}

/// Read up to `out.len()` bytes; blocks while empty and a writer exists; 0 = EOF.
pub fn pipe_read(i: u8, out: &mut [u8]) -> Result<usize, Errno> {
    PIPE_WQ[i as usize].wait_until(None, || {
        // SAFETY: wait_until runs the closure with interrupts masked.
        let q = &mut unsafe { pipes() }[i as usize];
        if q.len == 0 {
            return if q.writers == 0 { Some(0) } else { None };
        }
        let n = out.len().min(q.len);
        for (k, o) in out.iter_mut().enumerate().take(n) {
            *o = q.buf[(q.head + k) % PIPE_BUF];
        }
        q.head = (q.head + n) % PIPE_BUF;
        q.len -= n;
        PIPE_WQ[i as usize].wake_all();
        Some(n)
    })
}

/// Write all of `data` (blocking while full); EPIPE if no reader remains.
pub fn pipe_write(i: u8, data: &[u8]) -> Result<usize, Errno> {
    let mut done = 0;
    while done < data.len() {
        let n = PIPE_WQ[i as usize].wait_until(None, || {
            // SAFETY: masked by wait_until.
            let q = &mut unsafe { pipes() }[i as usize];
            if q.readers == 0 && q.had_reader {
                return Some(Err(EPIPE));
            }
            let room = PIPE_BUF - q.len;
            if room == 0 {
                return None;
            }
            let n = room.min(data.len() - done);
            for k in 0..n {
                q.buf[(q.head + q.len + k) % PIPE_BUF] = data[done + k];
            }
            q.len += n;
            PIPE_WQ[i as usize].wake_all();
            Some(Ok(n))
        })??;
        done += n;
    }
    Ok(done)
}

// ---------------- message queues ----------------
struct Mq {
    msgs: [[u8; MQ_MSG]; MQ_DEPTH],
    lens: [u8; MQ_DEPTH],
    head: usize,
    n: usize,
}
const MQ0: Mq = Mq { msgs: [[0; MQ_MSG]; MQ_DEPTH], lens: [0; MQ_DEPTH], head: 0, n: 0 };
static MQS: Tab<[Mq; NMQ]> = Tab(UnsafeCell::new([MQ0; NMQ]));
static MQ_WQ: [WaitQueue; NMQ] = [const { WaitQueue::new() }; NMQ];

pub fn mq_send(q: usize, data: &[u8]) -> Result<(), Errno> {
    if q >= NMQ || data.len() > MQ_MSG {
        return Err(EINVAL);
    }
    MQ_WQ[q].wait_until(None, || {
        // SAFETY: masked by wait_until.
        let m = &mut unsafe { &mut *MQS.0.get() }[q];
        if m.n == MQ_DEPTH {
            return None;
        }
        let slot = (m.head + m.n) % MQ_DEPTH;
        m.msgs[slot][..data.len()].copy_from_slice(data);
        m.lens[slot] = data.len() as u8;
        m.n += 1;
        MQ_WQ[q].wake_all();
        Some(())
    })
}

pub fn mq_recv(q: usize, out: &mut [u8; MQ_MSG]) -> Result<usize, Errno> {
    if q >= NMQ {
        return Err(EINVAL);
    }
    MQ_WQ[q].wait_until(None, || {
        // SAFETY: masked by wait_until.
        let m = &mut unsafe { &mut *MQS.0.get() }[q];
        if m.n == 0 {
            return None;
        }
        let l = m.lens[m.head] as usize;
        out[..l].copy_from_slice(&m.msgs[m.head][..l]);
        m.head = (m.head + 1) % MQ_DEPTH;
        m.n -= 1;
        MQ_WQ[q].wake_all();
        Some(l)
    })
}

/// Add another end to an existing slot (used by the anonymous `pipe()` call).
pub fn pipe_attach(i: u8, write: bool) -> u8 {
    let g = crate::csr::irq_save();
    // SAFETY: masked.
    let q = &mut unsafe { pipes() }[i as usize];
    if write { q.writers += 1 } else { q.readers += 1; q.had_reader = true }
    crate::csr::irq_restore(g);
    i
}
