// SPDX-License-Identifier: GPL-2.0-only
//! The SPI bus abstraction.  One [`Op`] is one chip-select assertion: opcode, optional address, dummy clocks, then data.
//! The shape matches what the ESP32 SPI master (GP-SPI "user command" mode), the Raspberry Pi SPI/QSPI blocks and
//! bit-banged GPIO can all do.

use nor_core::Result;

/// Address phase.  `bytes` is 3 or 4, most significant byte first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addr {
    pub value: u32,
    pub bytes: u8,
}

pub enum Data<'a> {
    None,
    /// Chip -> host.
    In(&'a mut [u8]),
    /// Host -> chip.
    Out(&'a [u8]),
}

/// One transaction.  `addr_lines` / `data_lines` are the number of I/O lines (1, 2 or 4) of the address and data
/// phases; the opcode always goes out on one line.  `dummy_clocks` counts clock cycles (mode bits included) between
/// the address and the data phase.
pub struct Op<'a> {
    pub opcode: u8,
    pub addr: Option<Addr>,
    pub dummy_clocks: u8,
    pub addr_lines: u8,
    pub data_lines: u8,
    pub data: Data<'a>,
}

impl<'a> Op<'a> {
    pub fn cmd(opcode: u8) -> Self {
        Op { opcode, addr: None, dummy_clocks: 0, addr_lines: 1, data_lines: 1, data: Data::None }
    }
}

/// What the driver needs from the platform.  `exec` must keep CS asserted for the whole [`Op`] and release it at the
/// end.  `delay_us` is the only notion of time the driver has: all timeouts are sums of requested delays, so a bus
/// without a clock still gets bounded polling.
pub trait SpiBus {
    fn exec(&mut self, op: Op<'_>) -> Result<()>;
    fn delay_us(&mut self, us: u32);
}

impl<T: SpiBus + ?Sized> SpiBus for &mut T {
    fn exec(&mut self, op: Op<'_>) -> Result<()> {
        (**self).exec(op)
    }
    fn delay_us(&mut self, us: u32) {
        (**self).delay_us(us)
    }
}
