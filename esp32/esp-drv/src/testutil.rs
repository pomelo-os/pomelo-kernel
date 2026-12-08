// SPDX-License-Identifier: GPL-2.0-only
//! Behavioural register models used by the unit tests.  They encode the author's reading of the hardware.
use esp_regs::mock::{Model, Regs};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::vec::Vec;

// ---------------------------------------------------------------- UART
pub struct UartState {
    pub base: usize,
    pub depth: usize,
    pub rx: VecDeque<u8>,
    pub tx_fifo: VecDeque<u8>,
    pub tx_out: Vec<u8>,
    pub err_raw: u32,
}
pub type UartHandle = Rc<RefCell<UartState>>;
pub struct UartModel(UartHandle);

impl UartModel {
    pub fn new(base: usize, depth: usize) -> (UartModel, UartHandle) {
        let h = Rc::new(RefCell::new(UartState { base, depth, rx: VecDeque::new(), tx_fifo: VecDeque::new(), tx_out: Vec::new(), err_raw: 0 }));
        (UartModel(h.clone()), h)
    }
}
impl UartState {
    pub fn rx_in(&mut self, d: &[u8]) {
        for &b in d {
            if self.rx.len() < self.depth {
                self.rx.push_back(b);
            } else {
                self.err_raw |= 1 << 4;
            }
        }
    }
    pub fn shift_out(&mut self) {
        while let Some(b) = self.tx_fifo.pop_front() {
            self.tx_out.push(b);
        }
    }
    fn raw(&self, regs: &Regs) -> u32 {
        let c1 = regs.get(&(self.base + 0x24)).copied().unwrap_or(0);
        let rxthr = (c1 & 0x1FF) as usize;
        let txthr = ((c1 >> 9) & 0x1FF) as usize;
        let mut r = self.err_raw;
        if self.rx.len() >= rxthr && rxthr > 0 {
            r |= 1;
        }
        if !self.rx.is_empty() {
            r |= 1 << 8; // timeout: model fires whenever data is idle in the FIFO
        }
        if self.tx_fifo.len() <= txthr {
            r |= 2;
        }
        r
    }
}
impl Model for UartModel {
    fn read(&mut self, regs: &mut Regs, addr: usize) -> Option<u32> {
        let mut s = self.0.borrow_mut();
        match addr.wrapping_sub(s.base) {
            0x00 => Some(s.rx.pop_front().unwrap_or(0) as u32),
            0x1C => Some(s.rx.len() as u32 | ((s.tx_fifo.len() as u32) << 16)),
            0x04 => Some(s.raw(regs)),
            0x08 => {
                let ena = regs.get(&(s.base + 0x0C)).copied().unwrap_or(0);
                Some(s.raw(regs) & ena)
            }
            _ => None,
        }
    }
    fn write(&mut self, _regs: &mut Regs, addr: usize, val: u32) -> bool {
        let mut s = self.0.borrow_mut();
        match addr.wrapping_sub(s.base) {
            0x00 => {
                if s.tx_fifo.len() < s.depth {
                    s.tx_fifo.push_back(val as u8);
                }
                true
            }
            0x10 => {
                s.err_raw &= !val;
                true
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------- GPIO
pub struct GpioState {
    pub base: usize,
    pub ext_in: u32,
    pub status: u32,
}
pub type GpioHandle = Rc<RefCell<GpioState>>;
pub struct GpioModel(GpioHandle);
impl GpioModel {
    pub fn new(base: usize) -> (GpioModel, GpioHandle) {
        let h = Rc::new(RefCell::new(GpioState { base, ext_in: 0, status: 0 }));
        (GpioModel(h.clone()), h)
    }
}
impl Model for GpioModel {
    fn read(&mut self, regs: &mut Regs, addr: usize) -> Option<u32> {
        let s = self.0.borrow();
        let g = |o: usize| regs.get(&(s.base + o)).copied().unwrap_or(0);
        match addr.wrapping_sub(s.base) {
            0x3C => Some((g(0x04) & g(0x20)) | (s.ext_in & !g(0x20))),
            0x44 => Some(s.status),
            _ => None,
        }
    }
    fn write(&mut self, regs: &mut Regs, addr: usize, val: u32) -> bool {
        let mut s = self.0.borrow_mut();
        let b = s.base;
        let mut upd = |o: usize, f: &dyn Fn(u32) -> u32| {
            let e = regs.entry(b + o).or_insert(0);
            *e = f(*e);
        };
        match addr.wrapping_sub(b) {
            0x08 => upd(0x04, &|v| v | val),
            0x0C => upd(0x04, &|v| v & !val),
            0x24 => upd(0x20, &|v| v | val),
            0x28 => upd(0x20, &|v| v & !val),
            0x4C => {
                s.status &= !val;
            }
            _ => return false,
        }
        true
    }
}

// ---------------------------------------------------------------- SYSTIMER
pub struct SysState {
    pub base: usize,
    pub counter: u64,
    pub never_valid: bool,
    latched: u64,
    valid: bool,
    // comparators: (target, loaded)
    tgt: [(u64, bool); 3],
}
pub type SysHandle = Rc<RefCell<SysState>>;
pub struct SysModel(SysHandle);
impl SysModel {
    pub fn new(base: usize) -> (SysModel, SysHandle) {
        let h = Rc::new(RefCell::new(SysState { base, counter: 0, never_valid: false, latched: 0, valid: false, tgt: [(0, false); 3] }));
        (SysModel(h.clone()), h)
    }
}
impl SysState {
    fn raw(&self, regs: &Regs) -> u32 {
        let conf = regs.get(&(self.base)).copied().unwrap_or(0);
        let works = [1 << 24, 1 << 23, 1 << 22];
        let mut r = 0;
        for i in 0..3 {
            if conf & works[i] != 0 && self.tgt[i].1 && (self.counter & ((1 << 52) - 1)) >= self.tgt[i].0 {
                r |= 1 << i;
            }
        }
        r
    }
}
impl Model for SysModel {
    fn read(&mut self, regs: &mut Regs, addr: usize) -> Option<u32> {
        let s = self.0.borrow();
        let g = |o: usize| regs.get(&(s.base + o)).copied().unwrap_or(0);
        match addr.wrapping_sub(s.base) {
            0x04 => Some(if s.valid && !s.never_valid { 1 << 29 } else { 0 }),
            0x40 => Some(((s.latched >> 32) & 0xFFFFF) as u32),
            0x44 => Some(s.latched as u32),
            0x68 => Some(s.raw(regs) & !clr_mask(&s, regs)),
            0x70 => Some(s.raw(regs) & g(0x64) & !clr_mask(&s, regs)),
            _ => None,
        }
    }
    fn write(&mut self, regs: &mut Regs, addr: usize, val: u32) -> bool {
        let mut s = self.0.borrow_mut();
        match addr.wrapping_sub(s.base) {
            0x04 => {
                if val & (1 << 30) != 0 {
                    s.latched = s.counter & ((1 << 52) - 1);
                    s.valid = true;
                }
                true
            }
            o @ (0x50 | 0x54 | 0x58) => {
                let i = (o - 0x50) / 4;
                let b = s.base;
                let hi = regs.get(&(b + 0x1C + 8 * i)).copied().unwrap_or(0) as u64 & 0xFFFFF;
                let lo = regs.get(&(b + 0x20 + 8 * i)).copied().unwrap_or(0) as u64;
                s.tgt[i] = ((hi << 32) | lo, true);
                // a new load re-arms: forget earlier acks for this comparator
                let k = b + 0x6C + 0x1000;
                let cur = regs.get(&k).copied().unwrap_or(0);
                regs.insert(k, cur & !(1 << i));
                true
            }
            0x6C => {
                // INT_CLR: remember acked bits until the comparator is re-armed
                let k = s.base + 0x6C + 0x1000;
                let e = regs.entry(k).or_insert(0);
                *e |= val;
                true
            }
            _ => false,
        }
    }
}
fn clr_mask(s: &SysState, regs: &Regs) -> u32 {
    regs.get(&(s.base + 0x6C + 0x1000)).copied().unwrap_or(0)
}

// ---------------------------------------------------------------- watchdog (write-protected config registers)
pub struct WdtState {
    /// (config, wprotect, feed, key)
    pub dogs: Vec<(usize, usize, usize, u32)>,
    /// (swd_conf, swd_wprotect, key)
    pub swd: Vec<(usize, usize, u32)>,
    pub blocked_writes: u32,
    pub feeds: u32,
    pub stuck_enabled: Vec<usize>,
}
pub type WdtHandle = Rc<RefCell<WdtState>>;
pub struct WdtModel(WdtHandle);
impl WdtModel {
    pub fn new(dogs: Vec<(usize, usize, usize, u32)>, swd: Vec<(usize, usize, u32)>) -> (WdtModel, WdtHandle) {
        let h = Rc::new(RefCell::new(WdtState { dogs, swd, blocked_writes: 0, feeds: 0, stuck_enabled: Vec::new() }));
        (WdtModel(h.clone()), h)
    }
}
impl Model for WdtModel {
    fn write(&mut self, regs: &mut Regs, addr: usize, val: u32) -> bool {
        let mut s = self.0.borrow_mut();
        let unlocked = |wp: usize, key: u32, regs: &Regs| regs.get(&wp).copied().unwrap_or(0) == key;
        let dogs = s.dogs.clone();
        for (cfg, wp, feed, key) in dogs {
            if addr == cfg {
                if !unlocked(wp, key, regs) {
                    s.blocked_writes += 1;
                    return true;
                }
                if s.stuck_enabled.contains(&cfg) {
                    regs.insert(cfg, val | (1 << 31));
                    return true;
                }
                return false;
            }
            if addr == feed {
                if !unlocked(wp, key, regs) {
                    s.blocked_writes += 1;
                } else {
                    s.feeds += 1;
                }
                return true;
            }
        }
        let swd = s.swd.clone();
        for (cfg, wp, key) in swd {
            if addr == cfg && !unlocked(wp, key, regs) {
                s.blocked_writes += 1;
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------- I2C controller + slaves
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ev {
    Start,
    Addr(u8, bool),
    Wr(u8),
    /// byte, acked by master
    Rd(u8, bool),
    Stop,
}
pub struct Slave {
    pub addr: u8,
    pub mem: Vec<u8>,
    pub ptr: usize,
    pub nack_write_byte: Option<usize>,
    wr_idx: usize,
}
impl Slave {
    pub fn new(addr: u8, size: usize) -> Slave {
        Slave { addr, mem: vec![0; size], ptr: 0, nack_write_byte: None, wr_idx: 0 }
    }
}
pub struct I2cState {
    pub base: usize,
    pub slaves: Vec<Slave>,
    pub events: Vec<Ev>,
    pub hang: bool,
    pub arb_lost: bool,
    pub fsm_resets: u32,
    tx: VecDeque<u8>,
    rx: VecDeque<u8>,
    cur: Option<usize>,
    read_dir: bool,
    addr_next: bool,
}
pub type I2cHandle = Rc<RefCell<I2cState>>;
pub struct I2cModel(I2cHandle);
impl I2cModel {
    pub fn new(base: usize, slaves: Vec<Slave>) -> (I2cModel, I2cHandle) {
        let h = Rc::new(RefCell::new(I2cState { base, slaves, events: Vec::new(), hang: false, arb_lost: false, fsm_resets: 0, tx: VecDeque::new(), rx: VecDeque::new(), cur: None, read_dir: false, addr_next: false }));
        (I2cModel(h.clone()), h)
    }
}
impl I2cState {
    fn raise(&self, regs: &mut Regs, bits: u32) {
        *regs.entry(self.base + 0x20).or_insert(0) |= bits;
    }
    /// Execute the command list; returns when it ends, stops, NACKs.
    fn exec(&mut self, regs: &mut Regs) {
        if self.hang {
            return;
        }
        if self.arb_lost {
            self.raise(regs, 1 << 5);
            return;
        }
        for i in 0..8usize {
            let c = regs.get(&(self.base + 0x58 + 4 * i)).copied().unwrap_or(0);
            let op = (c >> 11) & 7;
            let n = (c & 0xFF) as usize;
            match op {
                6 => {
                    self.events.push(Ev::Start);
                    self.cur = None;
                    self.addr_next = true;
                }
                1 => {
                    for _ in 0..n {
                        let Some(b) = self.tx.pop_front() else {
                            self.raise(regs, 1 << 6); // TX FIFO underflow
                            return;
                        };
                        if self.addr_next {
                            self.addr_next = false;
                            self.read_dir = b & 1 != 0;
                            self.events.push(Ev::Addr(b >> 1, self.read_dir));
                            match self.slaves.iter().position(|s| s.addr == b >> 1) {
                                Some(k) => {
                                    self.cur = Some(k);
                                    self.slaves[k].wr_idx = 0;
                                }
                                None => {
                                    self.raise(regs, 1 << 10);
                                    return;
                                }
                            }
                        } else {
                            let k = self.cur.unwrap();
                            let s = &mut self.slaves[k];
                            let idx = s.wr_idx;
                            s.wr_idx += 1;
                            if s.nack_write_byte == Some(idx) {
                                self.raise(regs, 1 << 10);
                                return;
                            }
                            self.events.push(Ev::Wr(b));
                            if idx == 0 {
                                s.ptr = b as usize;
                            } else {
                                let p = s.ptr;
                                if p < s.mem.len() {
                                    s.mem[p] = b;
                                }
                                s.ptr += 1;
                            }
                        }
                    }
                }
                3 => {
                    let ack = c & (1 << 10) == 0;
                    let Some(k) = self.cur.filter(|_| self.read_dir) else {
                        self.raise(regs, 1 << 10);
                        return;
                    };
                    for _ in 0..n {
                        let s = &mut self.slaves[k];
                        let v = s.mem.get(s.ptr).copied().unwrap_or(0xFF);
                        s.ptr += 1;
                        self.rx.push_back(v);
                        self.events.push(Ev::Rd(v, ack));
                    }
                }
                2 => {
                    self.events.push(Ev::Stop);
                    self.cur = None;
                    self.raise(regs, 1 << 7);
                    return;
                }
                4 => {
                    self.raise(regs, 1 << 3);
                    return;
                }
                _ => return,
            }
        }
    }
}
impl Model for I2cModel {
    fn read(&mut self, _regs: &mut Regs, addr: usize) -> Option<u32> {
        let mut s = self.0.borrow_mut();
        match addr.wrapping_sub(s.base) {
            0x1C => Some(s.rx.pop_front().unwrap_or(0) as u32),
            0x08 => Some(((s.rx.len() as u32) << 8) | ((s.tx.len() as u32) << 18)),
            _ => None,
        }
    }
    fn write(&mut self, regs: &mut Regs, addr: usize, val: u32) -> bool {
        let mut s = self.0.borrow_mut();
        let b = s.base;
        match addr.wrapping_sub(b) {
            0x1C => {
                if s.tx.len() < 32 {
                    s.tx.push_back(val as u8);
                }
                true
            }
            0x18 => {
                if val & (1 << 12) != 0 {
                    s.rx.clear();
                }
                if val & (1 << 13) != 0 {
                    s.tx.clear();
                }
                regs.insert(addr, val & !((1 << 12) | (1 << 13)));
                true
            }
            0x24 => {
                if let Some(r) = regs.get_mut(&(b + 0x20)) {
                    *r &= !val;
                }
                true
            }
            0x04 => {
                if val & (1 << 10) != 0 {
                    s.fsm_resets += 1;
                    s.cur = None;
                    s.addr_next = false;
                }
                regs.insert(addr, val & !((1 << 5) | (1 << 11)));
                if val & (1 << 5) != 0 {
                    s.exec(regs);
                }
                true
            }
            _ => false,
        }
    }
}

/// `I2cBus` requires `Send`; the mock uses `RefCell`/`Rc` and is used from one thread only in these tests.
pub struct SendMmio<'a>(pub &'a esp_regs::mock::MockMmio);
// SAFETY: every test creates the mock, the model handle and the driver on the same thread and never moves any of them to
// another one, so the non-thread-safe interior mutability is never actually shared across threads.
unsafe impl Send for SendMmio<'_> {}
impl esp_regs::Mmio for SendMmio<'_> {
    fn read32(&self, a: usize) -> u32 {
        self.0.read32(a)
    }
    fn write32(&self, a: usize, v: u32) {
        self.0.write32(a, v)
    }
}

// ---------------------------------------------------------------- SPI2 (loopback) and SPI1 flash command model
pub struct SpiState {
    pub base: usize,
    pub _loopback: bool,
    pub stuck: bool,
    pub last_bits: u32,
}
pub type SpiHandle = Rc<RefCell<SpiState>>;
pub struct SpiModel(SpiHandle);
impl SpiModel {
    pub fn new(base: usize, loopback: bool) -> (SpiModel, SpiHandle) {
        let h = Rc::new(RefCell::new(SpiState { base, _loopback: loopback, stuck: false, last_bits: 0 }));
        (SpiModel(h.clone()), h)
    }
}
impl Model for SpiModel {
    fn write(&mut self, regs: &mut Regs, addr: usize, val: u32) -> bool {
        let mut s = self.0.borrow_mut();
        if addr == s.base {
            // CMD: UPDATE (bit 23) completes at once; USR (bit 24) runs the transaction
            if val & (1 << 23) != 0 {
                regs.insert(addr, 0);
                return true;
            }
            if val & (1 << 24) != 0 {
                let dlen = regs.get(&(s.base + 0x1C)).copied().unwrap_or(0);
                s.last_bits = dlen;
                if s.stuck {
                    regs.insert(addr, val);
                } else {
                    // MISO = MOSI (loopback) -> W registers already hold the data
                    regs.insert(addr, 0);
                }
                return true;
            }
        }
        false
    }
}

pub struct FlashState {
    pub base: usize,
    pub cmds: Vec<u8>,
}
pub type FlashHandle = Rc<RefCell<FlashState>>;
pub struct FlashModel(FlashHandle);
impl FlashModel {
    pub fn new(base: usize) -> (FlashModel, FlashHandle) {
        let h = Rc::new(RefCell::new(FlashState { base, cmds: Vec::new() }));
        (FlashModel(h.clone()), h)
    }
}
impl Model for FlashModel {
    fn write(&mut self, regs: &mut Regs, addr: usize, val: u32) -> bool {
        let mut s = self.0.borrow_mut();
        let b = s.base;
        if addr == b && val & (1 << 18) != 0 {
            let cmd = (regs.get(&(b + 0x20)).copied().unwrap_or(0) & 0xFF) as u8;
            s.cmds.push(cmd);
            match cmd {
                0x9F => {
                    regs.insert(b + 0x58, 0x0016_40EF);
                }
                0x05 => {
                    regs.insert(b + 0x58, 0x02);
                }
                _ => {}
            }
            regs.insert(addr, 0);
            return true;
        }
        false
    }
}
