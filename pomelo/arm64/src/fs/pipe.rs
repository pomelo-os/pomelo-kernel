// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Anonymous pipes (pipe2) with blocking, non-blocking, poll and SIGPIPE behaviour.

use super::*;
use crate::sched;
use crate::signal;

const CAPACITY: usize = 65536;

pub struct Pipe {
    buf: Spinlock<VecDeque<u8>>,
    readers: AtomicU32,
    writers: AtomicU32,
    /// FIFO opens so far (readers, writers): an opener waiting for its peer also wakes when the peer opened and has already closed again
    r_opens: AtomicU32,
    w_opens: AtomicU32,
    wq: WaitQueue,
}

pub fn new_pair(flags: u32) -> (Arc<File>, Arc<File>) {
    let p = Arc::new(Pipe { buf: Spinlock::new(VecDeque::new()), readers: AtomicU32::new(1), writers: AtomicU32::new(1), r_opens: AtomicU32::new(0), w_opens: AtomicU32::new(0), wq: WaitQueue::new() });
    let nb = flags & O_NONBLOCK;
    (
        File::new(Box::new(PipeEnd { p: p.clone(), write: false }), O_RDONLY | nb, "pipe:[r]"),
        File::new(Box::new(PipeEnd { p, write: true }), O_WRONLY | nb, "pipe:[w]"),
    )
}

/// A named pipe (mkfifo / mknod S_IFIFO): the shared buffer of an inode, with no end open yet.
pub fn new_fifo() -> Arc<Pipe> {
    Arc::new(Pipe { buf: Spinlock::new(VecDeque::new()), readers: AtomicU32::new(0), writers: AtomicU32::new(0), r_opens: AtomicU32::new(0), w_opens: AtomicU32::new(0), wq: WaitQueue::new() })
}

/// open(2) of a FIFO: O_RDONLY waits for a writer, O_WRONLY for a reader (O_NONBLOCK: read-only succeeds at once, write-only fails with ENXIO
/// when nobody reads), O_RDWR never waits.  The end counts are raised before waiting so that the peer sees this opener.
pub fn open_fifo(p: &Arc<Pipe>, flags: u32) -> Result<Box<dyn FileOps>, Errno> {
    let acc = flags & O_ACCMODE;
    let nb = flags & O_NONBLOCK != 0;
    if acc == O_WRONLY && nb && p.readers.load(Ordering::Acquire) == 0 {
        return Err(ENXIO);
    }
    let (rd, wr) = (acc != O_WRONLY, acc != O_RDONLY);
    // the peer's open counter as it is now: a peer that opens and closes again before this task runs still counts (as in Linux)
    let seen = if rd { p.w_opens.load(Ordering::Acquire) } else { p.r_opens.load(Ordering::Acquire) };
    if rd {
        p.readers.fetch_add(1, Ordering::AcqRel);
        p.r_opens.fetch_add(1, Ordering::AcqRel);
    }
    if wr {
        p.writers.fetch_add(1, Ordering::AcqRel);
        p.w_opens.fetch_add(1, Ordering::AcqRel);
    }
    p.wq.wake_all();
    notify();
    if !nb && acc != O_RDWR {
        let r = p.wq.wait_until(None, || {
            let (now, opens) = if rd { (p.writers.load(Ordering::Acquire), p.w_opens.load(Ordering::Acquire)) } else { (p.readers.load(Ordering::Acquire), p.r_opens.load(Ordering::Acquire)) };
            if now > 0 || opens != seen { Some(()) } else { None }
        });
        if r.is_err() {
            if rd {
                p.readers.fetch_sub(1, Ordering::AcqRel);
            }
            if wr {
                p.writers.fetch_sub(1, Ordering::AcqRel);
            }
            p.wq.wake_all();
            return Err(signal::ERESTARTSYS);
        }
    }
    // a read-write opener is one PipeEnd that counts on both sides: its Drop must undo both
    Ok(Box::new(FifoEnd { p: p.clone(), rd, wr }))
}

/// One open file of a FIFO.  Reads and writes go through the pipe code; Drop releases the end counts that open_fifo raised.
pub struct FifoEnd {
    p: Arc<Pipe>,
    rd: bool,
    wr: bool,
}

impl Drop for FifoEnd {
    fn drop(&mut self) {
        if self.rd {
            self.p.readers.fetch_sub(1, Ordering::AcqRel);
        }
        if self.wr {
            self.p.writers.fetch_sub(1, Ordering::AcqRel);
        }
        self.p.wq.wake_all();
        notify();
    }
}

impl FileOps for FifoEnd {
    fn read(&self, f: &File, out: &mut [u8], _off: u64) -> Result<usize, Errno> {
        pipe_read(&self.p, f, out)
    }
    fn write(&self, f: &File, data: &[u8], _off: u64) -> Result<usize, Errno> {
        pipe_write(&self.p, f, data)
    }
    fn poll(&self, _f: &File) -> u32 {
        let p = &self.p;
        let mut ev = 0;
        if self.rd {
            if !p.buf.lock().is_empty() {
                ev |= POLLIN;
            }
            if p.writers.load(Ordering::Acquire) == 0 && !self.wr {
                ev |= POLLHUP;
            }
        }
        if self.wr {
            if p.readers.load(Ordering::Acquire) == 0 && !self.rd {
                ev |= POLLERR;
            }
            if CAPACITY - p.buf.lock().len() >= 4096 {
                ev |= POLLOUT;
            }
        }
        ev
    }
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        if req == 0x541b {
            let n = self.p.buf.lock().len() as u32;
            sched::cur().proc.mm().write(arg, &n.to_le_bytes())?;
            return Ok(0);
        }
        Err(ENOTTY)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: S_IFIFO | 0o600, nlink: 1, blksize: 4096, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "fifo"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub struct PipeEnd {
    p: Arc<Pipe>,
    write: bool,
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        if self.write {
            self.p.writers.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.p.readers.fetch_sub(1, Ordering::AcqRel);
        }
        self.p.wq.wake_all();
        notify();
    }
}

fn pipe_read(p: &Arc<Pipe>, f: &File, out: &mut [u8]) -> Result<usize, Errno> {
    if out.is_empty() {
        return Ok(0);
    }
    let nb = f.nonblock();
    let r = p.wq.wait_until(None, || {
        let mut b = p.buf.lock();
        if !b.is_empty() {
            let n = out.len().min(b.len());
            for (i, c) in b.drain(..n).enumerate() {
                out[i] = c;
            }
            return Some(Ok(n));
        }
        if p.writers.load(Ordering::Acquire) == 0 {
            return Some(Ok(0));
        }
        if nb {
            return Some(Err(EAGAIN));
        }
        None
    });
    match r {
        Ok(Ok(n)) => {
            p.wq.wake_all();
            notify();
            Ok(n)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(signal::ERESTARTSYS),
    }
}

fn pipe_write(p: &Arc<Pipe>, f: &File, data: &[u8]) -> Result<usize, Errno> {
    let nb = f.nonblock();
    let mut done = 0;
    while done < data.len() {
        let want = if data.len() - done <= 4096 { data.len() - done } else { 1 };
        let r = p.wq.wait_until(None, || {
            if p.readers.load(Ordering::Acquire) == 0 {
                return Some(Err(EPIPE));
            }
            let mut b = p.buf.lock();
            let space = CAPACITY - b.len();
            if space >= want {
                let n = space.min(data.len() - done);
                b.extend(&data[done..done + n]);
                return Some(Ok(n));
            }
            if nb {
                return Some(Err(EAGAIN));
            }
            None
        });
        match r {
            Ok(Ok(n)) => {
                done += n;
                p.wq.wake_all();
                notify();
            }
            Ok(Err(e)) => {
                if e == EPIPE {
                    let me = sched::current();
                    signal::send_task(&me, signal::SIGPIPE, signal::SigInfo::tkill(me.proc.pid, 0));
                }
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            Err(_) => return if done > 0 { Ok(done) } else { Err(signal::ERESTARTSYS) },
        }
    }
    Ok(done)
}

impl FileOps for PipeEnd {
    fn read(&self, f: &File, out: &mut [u8], _off: u64) -> Result<usize, Errno> {
        pipe_read(&self.p, f, out)
    }

    fn write(&self, f: &File, data: &[u8], _off: u64) -> Result<usize, Errno> {
        pipe_write(&self.p, f, data)
    }

    fn poll(&self, _f: &File) -> u32 {
        let p = &self.p;
        let mut ev = 0;
        if self.write {
            if p.readers.load(Ordering::Acquire) == 0 {
                ev |= POLLERR;
            }
            if CAPACITY - p.buf.lock().len() >= 4096 {
                ev |= POLLOUT;
            }
        } else {
            if !p.buf.lock().is_empty() {
                ev |= POLLIN;
            }
            if p.writers.load(Ordering::Acquire) == 0 {
                ev |= POLLHUP;
            }
        }
        ev
    }

    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        if req == 0x541b {
            let n = self.p.buf.lock().len() as u32;
            sched::cur().proc.mm().write(arg, &n.to_le_bytes())?;
            return Ok(0);
        }
        Err(ENOTTY)
    }

    fn stat(&self, _f: &File) -> Stat {
        Stat { mode: S_IFIFO | 0o600, nlink: 1, blksize: 4096, ..Stat::default() }
    }

    fn label(&self) -> &'static str {
        "pipe"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
