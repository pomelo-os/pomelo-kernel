// SPDX-License-Identifier: GPL-2.0-only
//! Mock register file with an optional behavioural model.  A model is the author's *understanding* of the hardware, so a
//! test passing against it proves consistency with that understanding and nothing more.
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::mmio::Mmio;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read(usize, u32),
    Write(usize, u32),
}

pub type Regs = BTreeMap<usize, u32>;

/// Behaviour hooks.  `read` may return a value instead of the stored one (FIFO pops, self-clearing flags); `write` returns
/// `true` if it handled the write (the plain store is then skipped).
pub trait Model {
    fn read(&mut self, _regs: &mut Regs, _addr: usize) -> Option<u32> {
        None
    }
    fn write(&mut self, _regs: &mut Regs, _addr: usize, _val: u32) -> bool {
        false
    }
}

struct Inner {
    regs: Regs,
    log: Vec<Access>,
    model: Option<Box<dyn Model>>,
    log_reads: bool,
}

pub struct MockMmio {
    inner: RefCell<Inner>,
}

impl Default for MockMmio {
    fn default() -> Self {
        Self::new()
    }
}

impl MockMmio {
    pub fn new() -> Self {
        MockMmio { inner: RefCell::new(Inner { regs: Regs::new(), log: Vec::new(), model: None, log_reads: false }) }
    }
    pub fn with_model(m: impl Model + 'static) -> Self {
        let s = Self::new();
        s.inner.borrow_mut().model = Some(Box::new(m));
        s
    }
    pub fn log_reads(&self, on: bool) {
        self.inner.borrow_mut().log_reads = on;
    }
    /// Set a register directly (bypasses model and log).
    pub fn poke(&self, addr: usize, v: u32) {
        self.inner.borrow_mut().regs.insert(addr, v);
    }
    pub fn peek(&self, addr: usize) -> u32 {
        self.inner.borrow().regs.get(&addr).copied().unwrap_or(0)
    }
    pub fn log(&self) -> Vec<Access> {
        self.inner.borrow().log.clone()
    }
    pub fn clear_log(&self) {
        self.inner.borrow_mut().log.clear();
    }
    pub fn writes_to(&self, addr: usize) -> Vec<u32> {
        self.inner
            .borrow()
            .log
            .iter()
            .filter_map(|a| match *a {
                Access::Write(x, v) if x == addr => Some(v),
                _ => None,
            })
            .collect()
    }
}

impl Mmio for MockMmio {
    fn read32(&self, addr: usize) -> u32 {
        let mut g = self.inner.borrow_mut();
        let i = &mut *g;
        let v = match i.model.as_mut().and_then(|m| m.read(&mut i.regs, addr)) {
            Some(v) => v,
            None => i.regs.get(&addr).copied().unwrap_or(0),
        };
        if i.log_reads {
            i.log.push(Access::Read(addr, v));
        }
        v
    }
    fn write32(&self, addr: usize, val: u32) {
        let mut g = self.inner.borrow_mut();
        let i = &mut *g;
        i.log.push(Access::Write(addr, val));
        let handled = match i.model.as_mut() {
            Some(m) => m.write(&mut i.regs, addr, val),
            None => false,
        };
        if !handled {
            i.regs.insert(addr, val);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct Fifo(alloc::collections::VecDeque<u32>);
    impl Model for Fifo {
        fn read(&mut self, _r: &mut Regs, a: usize) -> Option<u32> {
            if a == 0x10 { self.0.pop_front() } else { None }
        }
        fn write(&mut self, regs: &mut Regs, a: usize, v: u32) -> bool {
            if a == 0x20 {
                regs.insert(0x24, v + 1); // side effect register
                return true;
            }
            false
        }
    }

    #[test]
    fn plain_registers_and_log() {
        let m = MockMmio::new();
        assert_eq!(m.read32(8), 0);
        m.write32(8, 5);
        m.modify(8, 0xF0, 0xA0);
        assert_eq!(m.peek(8), 0xA5);
        assert_eq!(m.writes_to(8), vec![5, 0xA5]);
        m.log_reads(true);
        m.read32(8);
        assert_eq!(*m.log().last().unwrap(), Access::Read(8, 0xA5));
        m.clear_log();
        assert!(m.log().is_empty());
    }

    #[test]
    fn model_hooks_override_storage() {
        let m = MockMmio::with_model(Fifo([7, 8].into_iter().collect()));
        assert_eq!((m.read32(0x10), m.read32(0x10), m.read32(0x10)), (7, 8, 0));
        m.write32(0x20, 41);
        assert_eq!(m.peek(0x24), 42);
        assert_eq!(m.peek(0x20), 0, "handled write is not stored");
    }
}
