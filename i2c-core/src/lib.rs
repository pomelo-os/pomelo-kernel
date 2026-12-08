// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! I2C master core, independent of the kernel: the [`I2cBus`] trait with combined (repeated-start) multi-message transfers,
//! message validation, error classification (with Linux errno mapping), SMBus emulation on top of plain I2C transfers,
//! the 9-clock bus recovery procedure, and two controller state machines ([`bsc`] BCM2835/BCM2711, [`dw`] Synopsys
//! DesignWare) written against the abstract [`Regs`] / [`Env`] traits so that they run against a mock register file on the host.
//! Every wait is bounded by a timeout taken from [`Env::now_us`].
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod bsc;
pub mod dw;
pub mod smbus;

/// Most messages in one combined transfer (the Linux `I2C_RDWR_IOCTL_MAX_MSGS`).
pub const MAX_MSGS: usize = 42;
/// Largest data length of one message (Linux: u16).
pub const MAX_MSG_LEN: usize = 65535;

/// Adapter functionality bits (`I2C_FUNC_*`).
pub mod func {
    pub const I2C: u32 = 0x1;
    pub const TEN_BIT_ADDR: u32 = 0x2;
    pub const PROTOCOL_MANGLING: u32 = 0x4;
    pub const SMBUS_QUICK: u32 = 0x0001_0000;
    pub const SMBUS_READ_BYTE: u32 = 0x0002_0000;
    pub const SMBUS_WRITE_BYTE: u32 = 0x0004_0000;
    pub const SMBUS_READ_BYTE_DATA: u32 = 0x0008_0000;
    pub const SMBUS_WRITE_BYTE_DATA: u32 = 0x0010_0000;
    pub const SMBUS_READ_WORD_DATA: u32 = 0x0020_0000;
    pub const SMBUS_WRITE_WORD_DATA: u32 = 0x0040_0000;
    pub const SMBUS_PROC_CALL: u32 = 0x0080_0000;
    pub const SMBUS_READ_BLOCK_DATA: u32 = 0x0100_0000;
    pub const SMBUS_WRITE_BLOCK_DATA: u32 = 0x0200_0000;
    pub const SMBUS_READ_I2C_BLOCK: u32 = 0x0400_0000;
    pub const SMBUS_WRITE_I2C_BLOCK: u32 = 0x0800_0000;
    /// Everything [`crate::smbus::smbus_xfer`] emulates.
    pub const SMBUS_EMUL: u32 = SMBUS_QUICK | SMBUS_READ_BYTE | SMBUS_WRITE_BYTE | SMBUS_READ_BYTE_DATA | SMBUS_WRITE_BYTE_DATA
        | SMBUS_READ_WORD_DATA | SMBUS_WRITE_WORD_DATA | SMBUS_PROC_CALL | SMBUS_READ_BLOCK_DATA | SMBUS_WRITE_BLOCK_DATA
        | SMBUS_READ_I2C_BLOCK | SMBUS_WRITE_I2C_BLOCK;
}

/// Transfer failure, classified the way a client driver needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum I2cError {
    /// Nobody acknowledged the address (no device there).
    AddrNack,
    /// The device acknowledged its address but refused a data byte.
    DataNack,
    /// Another master won the bus.
    ArbLost,
    /// The controller or the clock-stretching slave did not finish in time.
    Timeout,
    /// Bus stuck / controller reported a fault.
    Bus,
    /// The request cannot be expressed (bad address, too many messages, unsupported on this controller).
    Invalid,
}

impl I2cError {
    /// Positive Linux errno for the user-space ABI (ENXIO / EREMOTEIO / EAGAIN / ETIMEDOUT / EIO / EINVAL).
    pub fn errno(self) -> i32 {
        match self {
            I2cError::AddrNack => 6,
            I2cError::DataNack => 121,
            I2cError::ArbLost => 11,
            I2cError::Timeout => 110,
            I2cError::Bus => 5,
            I2cError::Invalid => 22,
        }
    }
    /// Worth a retry (arbitration loss and timeouts may be transient; a NACK is an answer).
    pub fn transient(self) -> bool {
        matches!(self, I2cError::ArbLost | I2cError::Timeout | I2cError::Bus)
    }
}

/// Data of one message.
pub enum Op<'a> {
    Write(&'a [u8]),
    Read(&'a mut [u8]),
}

/// One message of a combined transfer.  Consecutive messages are joined with a repeated start; there is a stop only after the last.
pub struct Msg<'a> {
    pub addr: u16,
    /// 10-bit address (`I2C_M_TEN`).
    pub ten: bool,
    pub op: Op<'a>,
}

impl<'a> Msg<'a> {
    pub fn write(addr: u16, data: &'a [u8]) -> Self {
        Msg { addr, ten: false, op: Op::Write(data) }
    }
    pub fn read(addr: u16, buf: &'a mut [u8]) -> Self {
        Msg { addr, ten: false, op: Op::Read(buf) }
    }
    pub fn len(&self) -> usize {
        match &self.op {
            Op::Write(d) => d.len(),
            Op::Read(b) => b.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn is_read(&self) -> bool {
        matches!(self.op, Op::Read(_))
    }
}

/// Check a message list before it reaches a controller: 1..=42 messages, addresses in range, lengths <= 65535.
/// A zero-length read is refused; a zero-length write (SMBus quick / probe) is legal if the controller can do it.
pub fn validate(msgs: &[Msg]) -> Result<(), I2cError> {
    if msgs.is_empty() || msgs.len() > MAX_MSGS {
        return Err(I2cError::Invalid);
    }
    for m in msgs {
        let max = if m.ten { 0x3ff } else { 0x7f };
        if m.addr > max || m.len() > MAX_MSG_LEN || (m.is_read() && m.is_empty()) {
            return Err(I2cError::Invalid);
        }
    }
    Ok(())
}

/// Snap a `clock-frequency` value to a usable bus speed: 0 -> 100 kHz, otherwise limited to 1 kHz..1 MHz.
pub fn bus_speed(hz: u32) -> u32 {
    if hz == 0 { 100_000 } else { hz.clamp(1_000, 1_000_000) }
}

/// An I2C master.
pub trait I2cBus: Send {
    /// Run the messages as one transaction (repeated start between them, stop at the end).  Reads fill their buffers.
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError>;
    /// Clock out up to 9 pulses to free a slave that holds SDA low, if the controller can.
    fn recover(&mut self) -> Result<(), I2cError> {
        Err(I2cError::Invalid)
    }
    fn speed_hz(&self) -> u32;
    fn functionality(&self) -> u32 {
        func::I2C | func::SMBUS_EMUL
    }
    fn name(&self) -> &str;

    /// Write `w`, then (repeated start) read `r`.  Either may be empty (not both).
    fn write_read(&mut self, addr: u16, w: &[u8], r: &mut [u8]) -> Result<(), I2cError> {
        match (w.is_empty(), r.is_empty()) {
            (true, true) => Err(I2cError::Invalid),
            (false, true) => self.transfer(&mut [Msg::write(addr, w)]),
            (true, false) => self.transfer(&mut [Msg::read(addr, r)]),
            (false, false) => self.transfer(&mut [Msg::write(addr, w), Msg::read(addr, r)]),
        }
    }
}

/// Register access of a memory-mapped controller (offsets in bytes).
pub trait Regs {
    fn rd(&mut self, off: u32) -> u32;
    fn wr(&mut self, off: u32, val: u32);
}

/// Time and waiting, supplied by the kernel (or by a mock whose clock moves only when something waits).
pub trait Env {
    /// Monotonic microseconds.
    fn now_us(&mut self) -> u64;
    /// Called when the controller made no progress: sleep until the controller interrupt or at most `max_us` (a polling
    /// environment just yields or spins).  `irq_enable` is true while the caller wants interrupts armed.
    fn wait(&mut self, max_us: u32);
}

/// The two lines of a bus as GPIOs, for [`recover_bus`].
pub trait Pins {
    fn set_scl(&mut self, high: bool);
    fn set_sda(&mut self, high: bool);
    fn sda(&mut self) -> bool;
    fn delay_us(&mut self, us: u32);
}

/// Bus recovery: up to 9 SCL pulses until SDA is released, then a STOP condition.  `Err(Bus)` if SDA stays low.
pub fn recover_bus<P: Pins>(p: &mut P, half_period_us: u32) -> Result<(), I2cError> {
    p.set_sda(true);
    p.set_scl(true);
    p.delay_us(half_period_us);
    let mut n = 0;
    while !p.sda() && n < 9 {
        p.set_scl(false);
        p.delay_us(half_period_us);
        p.set_scl(true);
        p.delay_us(half_period_us);
        n += 1;
    }
    if !p.sda() {
        return Err(I2cError::Bus);
    }
    // STOP: SDA low -> high while SCL high
    p.set_scl(false);
    p.delay_us(half_period_us);
    p.set_sda(false);
    p.delay_us(half_period_us);
    p.set_scl(true);
    p.delay_us(half_period_us);
    p.set_sda(true);
    p.delay_us(half_period_us);
    Ok(())
}

/// Poll `f` until it returns Some or `timeout_us` passes (waiting through `env` between tries).
pub fn wait_for<E: Env, T>(env: &mut E, timeout_us: u32, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let end = env.now_us().saturating_add(timeout_us as u64);
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if env.now_us() >= end {
            return None;
        }
        env.wait(50);
    }
}

#[cfg(test)]
mod tests;
