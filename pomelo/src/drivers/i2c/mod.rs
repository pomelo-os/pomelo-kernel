// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! I2C and SMBus core: adapters, clients, transfers and the SMBus protocols emulated on top of
//! plain I2C messages (what Linux's i2c-core and i2c-core-smbus do).
//!
//! Adapters are drivers for bus controllers (`i801`, `dw`); everything above talks to
//! `Bus::transfer` and `Bus::smbus`.  `dev.rs` makes `/dev/i2c-N` out of that, `hid.rs` drives
//! HID-over-I2C devices.  Controllers are polled and the devices on the wire are untrusted: every
//! length is bounded and a NAK is an error, never a hang.
//!
//! References: include/uapi/linux/i2c.h, drivers/i2c/i2c-core-base.c, i2c-core-smbus.c.

pub mod acpi;
pub mod dev;
pub mod dw;
pub mod hid;
pub mod hidparse;
pub mod i801;
pub mod piix4;
pub mod selftest;

use crate::drivers::devreg::{self, DeviceInfo};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const I2C_M_RD: u16 = 0x0001;
pub const I2C_M_TEN: u16 = 0x0010;
pub const I2C_M_RECV_LEN: u16 = 0x0400;
pub const I2C_M_NO_RD_ACK: u16 = 0x0800;
pub const I2C_M_IGNORE_NAK: u16 = 0x1000;
pub const I2C_M_REV_DIR_ADDR: u16 = 0x2000;
pub const I2C_M_NOSTART: u16 = 0x4000;
pub const I2C_M_STOP: u16 = 0x8000;
/// `I2C_CLIENT_PEC`: packet error checking on SMBus transfers.
pub const I2C_CLIENT_PEC: u16 = 0x04;

pub const FUNC_I2C: u32 = 0x0000_0001;
pub const FUNC_10BIT_ADDR: u32 = 0x0000_0002;
pub const FUNC_PROTOCOL_MANGLING: u32 = 0x0000_0004;
pub const FUNC_SMBUS_PEC: u32 = 0x0000_0008;
pub const FUNC_NOSTART: u32 = 0x0000_0010;
pub const FUNC_SMBUS_BLOCK_PROC_CALL: u32 = 0x0000_8000;
pub const FUNC_SMBUS_QUICK: u32 = 0x0001_0000;
pub const FUNC_SMBUS_READ_BYTE: u32 = 0x0002_0000;
pub const FUNC_SMBUS_WRITE_BYTE: u32 = 0x0004_0000;
pub const FUNC_SMBUS_READ_BYTE_DATA: u32 = 0x0008_0000;
pub const FUNC_SMBUS_WRITE_BYTE_DATA: u32 = 0x0010_0000;
pub const FUNC_SMBUS_READ_WORD_DATA: u32 = 0x0020_0000;
pub const FUNC_SMBUS_WRITE_WORD_DATA: u32 = 0x0040_0000;
pub const FUNC_SMBUS_PROC_CALL: u32 = 0x0080_0000;
pub const FUNC_SMBUS_READ_BLOCK_DATA: u32 = 0x0100_0000;
pub const FUNC_SMBUS_WRITE_BLOCK_DATA: u32 = 0x0200_0000;
pub const FUNC_SMBUS_READ_I2C_BLOCK: u32 = 0x0400_0000;
pub const FUNC_SMBUS_WRITE_I2C_BLOCK: u32 = 0x0800_0000;
pub const FUNC_SMBUS_BYTE: u32 = FUNC_SMBUS_READ_BYTE | FUNC_SMBUS_WRITE_BYTE;
pub const FUNC_SMBUS_BYTE_DATA: u32 = FUNC_SMBUS_READ_BYTE_DATA | FUNC_SMBUS_WRITE_BYTE_DATA;
pub const FUNC_SMBUS_WORD_DATA: u32 = FUNC_SMBUS_READ_WORD_DATA | FUNC_SMBUS_WRITE_WORD_DATA;
pub const FUNC_SMBUS_BLOCK_DATA: u32 = FUNC_SMBUS_READ_BLOCK_DATA | FUNC_SMBUS_WRITE_BLOCK_DATA;
pub const FUNC_SMBUS_I2C_BLOCK: u32 = FUNC_SMBUS_READ_I2C_BLOCK | FUNC_SMBUS_WRITE_I2C_BLOCK;

pub const SMBUS_QUICK: u32 = 0;
pub const SMBUS_BYTE: u32 = 1;
pub const SMBUS_BYTE_DATA: u32 = 2;
pub const SMBUS_WORD_DATA: u32 = 3;
pub const SMBUS_PROC_CALL: u32 = 4;
pub const SMBUS_BLOCK_DATA: u32 = 5;
pub const SMBUS_I2C_BLOCK_BROKEN: u32 = 6;
pub const SMBUS_BLOCK_PROC_CALL: u32 = 7;
pub const SMBUS_I2C_BLOCK_DATA: u32 = 8;
pub const SMBUS_BLOCK_MAX: usize = 32;

/// `EREMOTEIO`: the device did not answer the way the transfer needed.
pub const EREMOTEIO: Errno = Errno(121);
pub const EBADMSG: Errno = Errno(74);

/// One I2C message.  For a read (`I2C_M_RD`) `buf.len()` is how much to read and the adapter fills
/// it in (with `I2C_M_RECV_LEN` the first byte received is the length and the buffer is resized).
#[derive(Clone, Debug, Default)]
pub struct Msg {
    pub addr: u16,
    pub flags: u16,
    pub buf: Vec<u8>,
}

impl Msg {
    pub fn write(addr: u16, data: &[u8]) -> Msg {
        Msg { addr, flags: 0, buf: data.to_vec() }
    }
    pub fn read(addr: u16, len: usize) -> Msg {
        Msg { addr, flags: I2C_M_RD, buf: alloc::vec![0; len] }
    }
    pub fn is_read(&self) -> bool {
        self.flags & I2C_M_RD != 0
    }
}

/// The data of an SMBus transaction: a byte, a word or a block (`block[0]` is the length).
#[derive(Clone, Copy)]
pub struct SmbusData {
    pub block: [u8; SMBUS_BLOCK_MAX + 2],
}

impl SmbusData {
    pub const fn new() -> SmbusData {
        SmbusData { block: [0; SMBUS_BLOCK_MAX + 2] }
    }
    pub fn byte(&self) -> u8 {
        self.block[0]
    }
    pub fn word(&self) -> u16 {
        self.block[0] as u16 | (self.block[1] as u16) << 8
    }
    pub fn set_word(&mut self, w: u16) {
        self.block[0] = w as u8;
        self.block[1] = (w >> 8) as u8;
    }
}

/// A bus controller driver.
pub trait Adapter: Send + Sync {
    fn name(&self) -> String;
    /// `I2C_FUNC_*` bits.
    fn funcs(&self) -> u32;
    /// Where the controller lives in `/sys/devices` (the adapter directory goes below it).
    fn parent_path(&self) -> String {
        String::from("/devices/platform")
    }
    /// Run the messages as one transaction (repeated starts between them, a stop at the end).
    /// Returns the number of messages done; a missing device is `ENXIO`.
    fn master_xfer(&self, _msgs: &mut [Msg]) -> Result<usize, Errno> {
        Err(EOPNOTSUPP)
    }
    /// Does the controller run SMBus protocols itself?  If not they are emulated.
    fn has_smbus(&self) -> bool {
        false
    }
    /// A host controller of a memory-module bus: writes to DIMM SPD addresses are refused.
    fn protect_spd(&self) -> bool {
        false
    }
    fn smbus_xfer(&self, _addr: u16, _flags: u16, _write: bool, _cmd: u8, _size: u32, _data: &mut SmbusData) -> Result<(), Errno> {
        Err(EOPNOTSUPP)
    }
}

/// A registered bus.
pub struct Bus {
    pub nr: u32,
    pub adap: Arc<dyn Adapter>,
    /// One transaction at a time; also serialises the polled HID reads against user transfers.
    xfer: Spinlock<()>,
    clients: Spinlock<Vec<Client>>,
}

#[derive(Clone)]
pub struct Client {
    pub addr: u16,
    pub name: String,
    /// A kernel driver owns the device: `/dev/i2c-N` needs `I2C_SLAVE_FORCE` to talk to it.
    pub bound: bool,
}

static BUSES: Spinlock<Vec<Arc<Bus>>> = Spinlock::new(Vec::new());
static NEXT_NR: AtomicU32 = AtomicU32::new(0);

pub fn buses() -> Vec<Arc<Bus>> {
    BUSES.lock().clone()
}

pub fn bus(nr: u32) -> Option<Arc<Bus>> {
    BUSES.lock().iter().find(|b| b.nr == nr).cloned()
}

/// Add a controller: numbers it, publishes `/dev/i2c-N` and the sysfs entries, and lets pending
/// HID-over-I2C descriptions look for their bus.
pub fn add_adapter(adap: Arc<dyn Adapter>) -> Arc<Bus> {
    let nr = NEXT_NR.fetch_add(1, Ordering::Relaxed);
    let bus = Arc::new(Bus { nr, adap, xfer: Spinlock::new(()), clients: Spinlock::new(Vec::new()) });
    BUSES.lock().push(bus.clone());
    let path = alloc::format!("{}/i2c-{}", bus.adap.parent_path(), nr);
    println!("i2c: adapter i2c-{}: {} (functionality {:#010x})", nr, bus.adap.name(), bus.adap.funcs());
    let b2 = bus.clone();
    devreg::register(
        DeviceInfo::new(&path, "i2c").attr("name", bus.adap.name()).attr("type", "i2c-adapter").env("DEVTYPE", "i2c_adapter"),
    );
    devreg::register(
        DeviceInfo::new(&alloc::format!("{}/i2c-dev/i2c-{}", path, nr), "i2c-dev").node(&alloc::format!("i2c-{}", nr), 89, nr, false, 0o600, 0).dynattr("name", move || b2.adap.name()),
    );
    if let Err(e) = crate::fs::ramfs::add_i2c_node(nr) {
        println!("i2c: cannot create /dev/i2c-{} (errno {})", nr, e.0);
    }
    hid::adapter_added(&bus);
    bus
}

pub fn shutdown() {
    hid::shutdown();
    acpi::shutdown();
    *BUSES.lock() = Vec::new();
}

/// `i2c.allow_spd_writes=1`: let root write to 0x50-0x57 on SMBus host controllers.
pub static ALLOW_SPD_WRITES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn is_spd(addr: u16) -> bool {
    (0x50..=0x57).contains(&addr)
}

impl Bus {
    fn spd_refused(&self, addr: u16) -> Errno {
        println!("i2c: refused a write to {:#04x} (DIMM SPD range) on i2c-{}; i2c.allow_spd_writes=1 overrides", addr, self.nr);
        EPERM
    }

    pub fn path(&self) -> String {
        alloc::format!("{}/i2c-{}", self.adap.parent_path(), self.nr)
    }

    /// Record a device on this bus (shown in `/sys/bus/i2c/devices` as `N-00AA`).
    pub fn add_client(&self, addr: u16, name: &str, bound: bool) {
        self.clients.lock().push(Client { addr, name: name.into(), bound });
        let path = alloc::format!("{}/{}-{:04x}", self.path(), self.nr, addr);
        devreg::register(DeviceInfo::new(&path, "i2c").attr("name", name).env("MODALIAS", alloc::format!("i2c:{}", name)));
    }

    pub fn remove_client(&self, addr: u16) {
        self.clients.lock().retain(|c| c.addr != addr);
        devreg::unregister(&alloc::format!("{}/{}-{:04x}", self.path(), self.nr, addr));
    }

    /// Is a kernel driver bound to this address?
    pub fn is_bound(&self, addr: u16) -> bool {
        self.clients.lock().iter().any(|c| c.addr == addr && c.bound)
    }

    /// `i2c_transfer`.  Validates the messages, retries on lost arbitration.
    pub fn transfer(&self, msgs: &mut [Msg], retries: u32) -> Result<usize, Errno> {
        if msgs.is_empty() {
            return Err(EINVAL);
        }
        let funcs = self.adap.funcs();
        for m in msgs.iter() {
            if m.flags & I2C_M_TEN != 0 {
                if funcs & FUNC_10BIT_ADDR == 0 || m.addr > 0x3ff {
                    return Err(EOPNOTSUPP);
                }
            } else if m.addr > 0x7f {
                return Err(EINVAL);
            }
            if m.flags & !(I2C_M_RD | I2C_M_TEN) != 0 && funcs & FUNC_PROTOCOL_MANGLING == 0 {
                return Err(EOPNOTSUPP);
            }
            if m.buf.len() > 8192 {
                return Err(EINVAL);
            }
        }
        if funcs & FUNC_I2C == 0 {
            return Err(EOPNOTSUPP);
        }
        if self.adap.protect_spd() && !ALLOW_SPD_WRITES.load(Ordering::Relaxed) {
            for (i, m) in msgs.iter().enumerate() {
                // A one-byte write followed by a read is only the address pointer of an EEPROM read.
                let pointer_set = m.buf.len() == 1 && msgs.get(i + 1).is_some_and(|n| n.is_read() && n.addr == m.addr);
                if !m.is_read() && is_spd(m.addr) && !pointer_set {
                    return Err(self.spd_refused(m.addr));
                }
            }
        }
        let mut tries = 0;
        loop {
            let g = self.xfer.lock();
            let r = self.adap.master_xfer(msgs);
            drop(g);
            match r {
                Err(e) if e == EAGAIN && tries < retries => tries += 1,
                other => return other,
            }
        }
    }

    /// `i2c_smbus_xfer`: native if the controller does SMBus, else emulated with plain messages.
    pub fn smbus(&self, addr: u16, flags: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData, retries: u32) -> Result<(), Errno> {
        if addr > 0x7f {
            return Err(EINVAL);
        }
        if flags & I2C_CLIENT_PEC != 0 && self.adap.funcs() & FUNC_SMBUS_PEC == 0 && self.adap.has_smbus() {
            return Err(EOPNOTSUPP);
        }
        if write && size != SMBUS_QUICK && is_spd(addr) && self.adap.protect_spd() && !ALLOW_SPD_WRITES.load(Ordering::Relaxed) {
            return Err(self.spd_refused(addr));
        }
        let mut tries = 0;
        loop {
            let r = if self.adap.has_smbus() {
                let g = self.xfer.lock();
                let r = self.adap.smbus_xfer(addr, flags, write, cmd, size, data);
                drop(g);
                r
            } else {
                self.smbus_emulated(addr, flags, write, cmd, size, data)
            };
            match r {
                Err(e) if e == EAGAIN && tries < retries => tries += 1,
                other => return other,
            }
        }
    }

    fn smbus_emulated(&self, addr: u16, flags: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData) -> Result<(), Errno> {
        let funcs = self.adap.funcs();
        let pec = flags & I2C_CLIENT_PEC != 0 && size != SMBUS_QUICK && size != SMBUS_I2C_BLOCK_DATA;
        let mut m0 = Msg { addr, flags: flags & !I2C_CLIENT_PEC, buf: alloc::vec![cmd] };
        let mut m1 = Msg { addr, flags: (flags & !I2C_CLIENT_PEC) | I2C_M_RD, buf: Vec::new() };
        let mut num = 1;
        let mut read_len = 0usize; // length requested from m1 (without PEC)
        match size {
            SMBUS_QUICK => {
                m0.buf.clear();
                if !write {
                    m0.flags |= I2C_M_RD;
                }
            }
            SMBUS_BYTE => {
                if !write {
                    m0.flags |= I2C_M_RD;
                    m0.buf = alloc::vec![0];
                }
            }
            SMBUS_BYTE_DATA => {
                if write {
                    m0.buf.push(data.byte());
                } else {
                    read_len = 1;
                    num = 2;
                }
            }
            SMBUS_WORD_DATA => {
                if write {
                    m0.buf.extend_from_slice(&[data.block[0], data.block[1]]);
                } else {
                    read_len = 2;
                    num = 2;
                }
            }
            SMBUS_PROC_CALL => {
                m0.buf.extend_from_slice(&[data.block[0], data.block[1]]);
                read_len = 2;
                num = 2;
            }
            SMBUS_I2C_BLOCK_DATA => {
                let n = data.block[0] as usize;
                if n > SMBUS_BLOCK_MAX {
                    return Err(EINVAL);
                }
                if write {
                    m0.buf.extend_from_slice(&data.block[1..1 + n]);
                } else {
                    read_len = n;
                    num = 2;
                }
            }
            SMBUS_BLOCK_DATA => {
                let n = data.block[0] as usize;
                if write {
                    if n == 0 || n > SMBUS_BLOCK_MAX {
                        return Err(EINVAL);
                    }
                    m0.buf.extend_from_slice(&data.block[..n + 1]);
                } else {
                    // The device sends the length first: needs controller support for it.
                    if funcs & FUNC_PROTOCOL_MANGLING == 0 {
                        return Err(EOPNOTSUPP);
                    }
                    m1.flags |= I2C_M_RECV_LEN;
                    read_len = 1;
                    num = 2;
                }
            }
            _ => return Err(EOPNOTSUPP),
        }
        if read_len > 0 {
            m1.buf = alloc::vec![0; read_len + pec as usize];
        }
        if pec {
            if write {
                // PEC covers address and write direction, then every byte sent.
                let crc = pec_over(&[(addr as u8) << 1], 0);
                let crc = pec_over(&m0.buf, crc);
                m0.buf.push(crc);
            } else if num == 1 {
                m0.buf.push(0);
            }
        }
        let mut msgs = if num == 2 { alloc::vec![m0, m1] } else { alloc::vec![m0] };
        let r = {
            let g = self.xfer.lock();
            let r = self.adap.master_xfer(&mut msgs);
            drop(g);
            r?
        };
        if r != msgs.len() {
            return Err(EREMOTEIO);
        }
        if write && size != SMBUS_PROC_CALL {
            return Ok(());
        }
        let last = msgs.last().unwrap();
        let mut rx: &[u8] = &last.buf;
        if pec {
            // CRC over: addr/W, command part, addr/R, data.
            let mut crc = pec_over(&[(addr as u8) << 1], 0);
            if num == 2 {
                crc = pec_over(&msgs[0].buf, crc);
                crc = pec_over(&[((addr as u8) << 1) | 1], crc);
            } else {
                crc = pec_over(&[((addr as u8) << 1) | 1], 0);
            }
            if rx.is_empty() {
                return Err(EREMOTEIO);
            }
            let (body, tail) = rx.split_at(rx.len() - 1);
            crc = pec_over(body, crc);
            if crc != tail[0] {
                return Err(EBADMSG);
            }
            rx = body;
        }
        match size {
            SMBUS_BYTE | SMBUS_BYTE_DATA => data.block[0] = *rx.first().ok_or(EREMOTEIO)?,
            SMBUS_WORD_DATA | SMBUS_PROC_CALL => {
                if rx.len() < 2 {
                    return Err(EREMOTEIO);
                }
                data.block[0] = rx[0];
                data.block[1] = rx[1];
            }
            SMBUS_I2C_BLOCK_DATA => {
                let n = rx.len().min(SMBUS_BLOCK_MAX);
                data.block[1..1 + n].copy_from_slice(&rx[..n]);
            }
            SMBUS_BLOCK_DATA => {
                let n = *rx.first().ok_or(EREMOTEIO)? as usize;
                if n == 0 || n > SMBUS_BLOCK_MAX || rx.len() < n + 1 {
                    return Err(EREMOTEIO);
                }
                data.block[..n + 1].copy_from_slice(&rx[..n + 1]);
            }
            _ => {}
        }
        Ok(())
    }
}

/// SMBus CRC-8 (polynomial x^8 + x^2 + x + 1) over `p`, continuing from `crc`.
pub fn pec_over(p: &[u8], mut crc: u8) -> u8 {
    for &b in p {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 { (crc << 1) ^ 0x07 } else { crc << 1 };
        }
    }
    crc
}

/// Boot arguments: `i2c.selftest=1`, `i2c_hid=<adapter>,<addr>,<hidreg>`.
pub fn boot_args(cmdline: &str) {
    for word in cmdline.split_ascii_whitespace() {
        if let Some(v) = word.strip_prefix("i2c_hid=") {
            hid::add_override(v);
        }
        if let Some(v) = word.strip_prefix("acpi.eval=") {
            acpi::add_eval_hooks(v);
        }
        if word == "i2c.allow_spd_writes=1" {
            ALLOW_SPD_WRITES.store(true, Ordering::Relaxed);
        }
        if word == "acpi.noi2c=1" || word == "acpi.noi2c" {
            acpi::NO_ACPI.store(true, Ordering::Relaxed);
        }
    }
}

/// `i2c.selftest=1`: after the drivers have started (adapter numbers are then stable).
pub fn selftest_args(cmdline: &str) {
    for word in cmdline.split_ascii_whitespace() {
        if let Some(v) = word.strip_prefix("i2c.selftest=") {
            selftest::run(v);
        }
    }
}

/// Start the controllers that exist (PCI scan done).
pub fn init() {
    i801::init();
    piix4::init();
    dw::init();
}

/// Timer tick: poll HID-over-I2C devices.
pub fn on_tick() {
    hid::on_tick();
}
