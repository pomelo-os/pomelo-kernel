// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Byte transports under the HCI core: a PL011 UART (Raspberry Pi 3B+/4: the CYW43455 sits on UART0 with RTS/CTS) and a
//! virtio-console port (QEMU `virt` has only one PL011, which is the console, so the QEMU tests put the controller on a
//! `-device virtio-serial-device -device virtconsole` port instead).  Both are polled; there is no interrupt.

use crate::drivers::virtio::{self, Transport, VQueue};
use crate::errno::*;
use crate::mm::{paging, phys};

pub trait HciTransport: Send {
    fn name(&self) -> &'static str;
    /// Send all of `data` (blocks, bounded).
    fn write(&mut self, data: &[u8]) -> Result<(), Errno>;
    /// Hand every byte received so far to `f` (never blocks).
    fn poll_rx(&mut self, f: &mut dyn FnMut(&[u8]));
    /// Switch the line speed (after the controller did).  No-op on transports without a line.
    fn set_baud(&mut self, baud: u32) -> Result<(), Errno>;
    /// Receive errors seen so far (overrun, break, parity, framing).
    fn rx_errors(&self) -> u64 {
        0
    }
}

// ---- PL011 ----

const DR: u64 = 0x00;
const FR: u64 = 0x18;
const IBRD: u64 = 0x24;
const FBRD: u64 = 0x28;
const LCRH: u64 = 0x2c;
const CR: u64 = 0x30;
const IMSC: u64 = 0x38;
const ICR: u64 = 0x44;
const FR_BUSY: u32 = 1 << 3;
const FR_RXFE: u32 = 1 << 4;
const FR_TXFF: u32 = 1 << 5;

pub struct Pl011 {
    base: u64,
    clk: u32,
    flow: bool,
    errors: u64,
}

impl Pl011 {
    fn rd(&self, r: u64) -> u32 {
        // SAFETY: `base` is an `ioremap`ped PL011 register block (4 KiB) and `r` one of its register offsets.
        unsafe { core::ptr::read_volatile((self.base + r) as *const u32) }
    }
    fn wr(&self, r: u64, v: u32) {
        // SAFETY: as in `rd`.
        unsafe { core::ptr::write_volatile((self.base + r) as *mut u32, v) }
    }

    /// Map and program the UART at `phys`: 8N1, FIFOs on, `baud` from the `clk` Hz UART clock, hardware flow control
    /// (RTS/CTS) when `flow`.
    pub fn new(phys: u64, clk: u32, baud: u32, flow: bool) -> Result<Pl011, Errno> {
        let base = paging::ioremap(phys, 0x1000).map_err(|_| ENOMEM)?;
        let mut u = Pl011 { base, clk, flow, errors: 0 };
        u.program(baud, flow)?;
        Ok(u)
    }

    fn program(&mut self, baud: u32, flow: bool) -> Result<(), Errno> {
        let (ibrd, fbrd) = bt_hci::uart::pl011_divisors(self.clk, baud).ok_or(EINVAL)?;
        self.drain_tx();
        self.wr(CR, 0);
        self.wr(IBRD, ibrd);
        self.wr(FBRD, fbrd);
        self.wr(LCRH, (3 << 5) | (1 << 4)); // 8 bits, FIFOs, no parity, one stop bit (the write latches the divisors)
        self.wr(IMSC, 0);
        self.wr(ICR, 0x7ff);
        // UARTEN | TXE | RXE, and RTSEN | CTSEN
        self.wr(CR, 1 | (1 << 8) | (1 << 9) | if flow { (1 << 14) | (1 << 15) } else { 0 });
        Ok(())
    }

    fn drain_tx(&self) {
        let end = crate::timer::now() + crate::timer::frequency() / 10;
        while self.rd(FR) & FR_BUSY != 0 && crate::timer::now() < end {
            core::hint::spin_loop();
        }
    }
}

impl HciTransport for Pl011 {
    fn name(&self) -> &'static str {
        "pl011"
    }

    fn write(&mut self, data: &[u8]) -> Result<(), Errno> {
        for &b in data {
            // With CTS flow control the controller may hold the line: wait up to a second for FIFO room.
            let end = crate::timer::now() + crate::timer::frequency();
            while self.rd(FR) & FR_TXFF != 0 {
                if crate::timer::now() > end {
                    return Err(EIO);
                }
                core::hint::spin_loop();
            }
            self.wr(DR, b as u32);
        }
        Ok(())
    }

    fn poll_rx(&mut self, f: &mut dyn FnMut(&[u8])) {
        let mut buf = [0u8; 64];
        loop {
            let mut n = 0;
            while n < buf.len() && self.rd(FR) & FR_RXFE == 0 {
                let d = self.rd(DR);
                if d & 0xf00 != 0 {
                    self.errors += 1; // framing / parity / break / overrun: the byte is still passed on, HCI resyncs
                }
                buf[n] = d as u8;
                n += 1;
            }
            if n == 0 {
                break;
            }
            f(&buf[..n]);
        }
    }

    fn set_baud(&mut self, baud: u32) -> Result<(), Errno> {
        self.program(baud, self.flow)
    }

    fn rx_errors(&self) -> u64 {
        self.errors
    }
}

// ---- virtio-console (device id 3), one port, no multiport feature ----

const VC_DEV: u32 = 3;
const NBUF: usize = 8;
const BUFSZ: usize = 512;

pub struct VirtioConsole {
    t: Transport,
    rx: VQueue,
    tx: VQueue,
    rx_pa: u64,
    tx_pa: u64,
}

impl VirtioConsole {
    pub fn probe() -> Option<VirtioConsole> {
        for t in virtio::probe_mmio() {
            if t.device_id != VC_DEV {
                continue;
            }
            match Self::new(t) {
                Ok(v) => return Some(v),
                Err(e) => crate::println!("bluetooth: virtio-console init failed: errno {}", e.0),
            }
        }
        None
    }

    fn new(t: Transport) -> Result<VirtioConsole, Errno> {
        virtio::init_device(&t, 0)?; // no features: port 0 on queues 0 (receive) and 1 (transmit)
        let mut rx = VQueue::new(&t, 0, NBUF)?;
        let tx = VQueue::new(&t, 1, 2)?;
        let rx_pa = phys::alloc_frame().ok_or(ENOMEM)?;
        let tx_pa = phys::alloc_frame().ok_or(ENOMEM)?;
        for i in 0..NBUF {
            rx.set_desc(i as u16, rx_pa + (i * BUFSZ) as u64, BUFSZ as u32, true, None);
            rx.submit(&t, i as u16);
        }
        virtio::driver_ok(&t);
        Ok(VirtioConsole { t, rx, tx, rx_pa, tx_pa })
    }
}

impl HciTransport for VirtioConsole {
    fn name(&self) -> &'static str {
        "virtio-console"
    }

    fn write(&mut self, data: &[u8]) -> Result<(), Errno> {
        for chunk in data.chunks(4096) {
            // SAFETY: `tx_pa` is a frame owned by this driver, mapped in the direct map, 4096 bytes; chunk <= 4096.
            unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), paging::phys_to_virt(self.tx_pa) as *mut u8, chunk.len()) };
            self.tx.set_desc(0, self.tx_pa, chunk.len() as u32, false, None);
            self.tx.submit_wait(&self.t, 0)?;
        }
        Ok(())
    }

    fn poll_rx(&mut self, f: &mut dyn FnMut(&[u8])) {
        while let Some((id, len)) = self.rx.pop_used() {
            let id = id as usize;
            if id >= NBUF {
                continue; // the device made up a descriptor: ignore it
            }
            let len = (len as usize).min(BUFSZ);
            let mut tmp = [0u8; BUFSZ];
            // SAFETY: buffer `id` lies inside the rx frame owned by this driver; len <= BUFSZ.
            unsafe { core::ptr::copy_nonoverlapping(paging::phys_to_virt(self.rx_pa + (id * BUFSZ) as u64) as *const u8, tmp.as_mut_ptr(), len) };
            self.rx.submit(&self.t, id as u16);
            f(&tmp[..len]);
        }
    }

    fn set_baud(&mut self, _baud: u32) -> Result<(), Errno> {
        Ok(())
    }
}
