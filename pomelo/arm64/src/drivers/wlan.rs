// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `wlan0`: WiFi of the Raspberry Pi 3B+/4 (Cypress/Broadcom CYW43455, brcmfmac-style FullMAC over SDIO function 1/2).  The protocol
//! lives in the `wifi-fullmac` crate; this file is the kernel side: SDIO adapter, firmware loading from the initramfs, the `wlan0` object the
//! netstack uses (`nic.rs`), and the control file `/proc/net/wifi`.
//!
//! STATUS, stated plainly:
//!  * Tested: the protocol logic (host unit tests) and this plumbing (QEMU group m23) against a SCRIPTED SOFTWARE MODEL of the chip
//!    (`wifi.mock=1` on the kernel command line; off by default).  No CYW43455 was ever driven; the register/frame formats are from memory of the
//!    Linux brcmfmac driver and may need adjusting on real hardware.
//!  * Real hardware path: [`attach`] takes an `sdio::Sdio` of a card the SD host driver found (vendor 0x02d0).  Nothing calls it yet: the SDHCI driver
//!    (`sdhci.rs`, another developer's file) has to hand over a Broadcom SDIO card.  Without the Broadcom firmware files (not shipped: licence)
//!    in `/lib/firmware/brcm/` the driver reports "firmware not found" and does nothing else.
//!  * The card interrupt is not used: the network thread polls (1..50 ms).  Frames are copied, no DMA.

use super::sdio::{self, Transport};
use crate::errno::*;
use crate::platform::Platform;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use wifi_fullmac::chip::Sdio as WSdio;
use wifi_fullmac::driver::{Command, Wifi, parse_command};
use wifi_fullmac::mock::MockChip;
use wifi_fullmac::Error as WErr;

pub const FW_BIN: &str = "/lib/firmware/brcm/brcmfmac43455-sdio.bin";
pub const FW_NVRAM: &str = "/lib/firmware/brcm/brcmfmac43455-sdio.txt";
pub const FW_CLM: &str = "/lib/firmware/brcm/brcmfmac43455-sdio.clm_blob";
const MAX_FW: usize = 1 << 20;

/// What the netstack and /proc/net/wifi need from the device (type-erased over the SDIO backend).
pub trait WlanOps: Send + Sync {
    fn mac(&self) -> [u8; 6];
    /// Service the chip (frames, events, timeouts).
    fn poll(&self);
    fn send(&self, eth: &[u8]) -> Result<(), Errno>;
    fn recv(&self) -> Option<Vec<u8>>;
    fn report(&self) -> String;
    fn command(&self, c: &Command) -> Result<(), Errno>;
    fn mode(&self) -> &'static str;
}

struct Dev<S: WSdio + Send> {
    w: Spinlock<Wifi<S>>,
    mode: &'static str,
    mac: [u8; 6],
    err_logged: AtomicBool,
}

fn errno(e: WErr) -> Errno {
    match e {
        WErr::Io | WErr::Protocol | WErr::Firmware(_) => EIO,
        WErr::Timeout => ETIMEDOUT,
        WErr::UnsupportedChip(_) => ENODEV,
        WErr::Invalid | WErr::BadFirmware => EINVAL,
        WErr::NoCredit => ENOBUFS,
        WErr::State => ENETDOWN,
    }
}

impl<S: WSdio + Send> WlanOps for Dev<S> {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn poll(&self) {
        if let Err(e) = self.w.lock().poll() {
            if !self.err_logged.swap(true, Ordering::Relaxed) {
                crate::println!("wlan0: bus error while polling: {:?} (further errors not logged)", e);
            }
        }
    }
    fn send(&self, eth: &[u8]) -> Result<(), Errno> {
        self.w.lock().send_eth(eth).map_err(errno)
    }
    fn recv(&self) -> Option<Vec<u8>> {
        self.w.lock().recv_eth()
    }
    fn report(&self) -> String {
        self.w.lock().report()
    }
    fn command(&self, c: &Command) -> Result<(), Errno> {
        // `Command`'s Debug redacts the passphrase; nothing else of it is ever printed
        let r = self.w.lock().run(c).map_err(errno);
        crate::println!("wlan0: command {:?}: {}", c, if r.is_ok() { "ok" } else { "failed" });
        r
    }
    fn mode(&self) -> &'static str {
        self.mode
    }
}

static WLAN: Spinlock<Option<Arc<dyn WlanOps>>> = Spinlock::new(None);
/// Why there is no wlan0 (shown by /proc/net/wifi).
static REASON: Spinlock<String> = Spinlock::new(String::new());

pub fn get() -> Option<Arc<dyn WlanOps>> {
    WLAN.lock().clone()
}

fn set_reason(s: String) {
    crate::println!("wlan0: {}", s);
    *REASON.lock() = s;
}

// ---- firmware ---------------------------------------------------------------------------------------------------------

/// Read a file of the initramfs without a calling process (the drivers are probed before the first task exists).
fn read_file(path: &str) -> Result<Vec<u8>, Errno> {
    let mut node = crate::fs::root();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        let next = node.child(part)?.ok_or(ENOENT)?;
        node = next;
    }
    let size = node.size() as usize;
    if size == 0 || size > MAX_FW {
        return Err(EINVAL);
    }
    let mut v = alloc::vec![0u8; size];
    let mut done = 0;
    while done < size {
        let n = node.read_at(done as u64, &mut v[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    v.truncate(done);
    Ok(v)
}

struct Blobs {
    fw: Vec<u8>,
    nvram: Vec<u8>,
    clm: Option<Vec<u8>>,
}

fn load_blobs() -> Result<Blobs, String> {
    let fw = read_file(FW_BIN).map_err(|e| alloc::format!("firmware not found: {} (errno {}); install the Broadcom files (not shipped: licence)", FW_BIN, e.0))?;
    let nvram = read_file(FW_NVRAM).map_err(|e| alloc::format!("firmware not found: {} (errno {})", FW_NVRAM, e.0))?;
    let clm = read_file(FW_CLM).ok(); // optional: the chip has a built-in table
    Ok(Blobs { fw, nvram, clm })
}

/// Stand-in blobs for the mock chip: NOT Broadcom firmware, just bytes with the shape the mock checks.
fn mock_blobs() -> Blobs {
    let mut fw = alloc::vec![0u8; 24 * 1024];
    for (i, b) in fw.iter_mut().enumerate() {
        *b = (i * 13 + 5) as u8;
    }
    fw[..4].copy_from_slice(&0xea00_0006u32.to_le_bytes());
    Blobs { fw, nvram: b"# MOCK nvram\nmanfid=0x2d0\nboardtype=0x6e4\nsromrev=11\n".to_vec(), clm: Some(alloc::vec![0x5a; 3000]) }
}

fn country(p: &Platform) -> String {
    p.bootargs().split_ascii_whitespace().find_map(|w| w.strip_prefix("wifi.country=")).map(String::from).unwrap_or_else(|| String::from("00"))
}

fn register<S: WSdio + Send + 'static>(s: S, b: &Blobs, cc: &str, mode: &'static str) {
    let mut w = Wifi::new(s);
    match w.bring_up(&b.fw, &b.nvram, b.clm.as_deref(), cc) {
        Ok(()) => {
            let m = w.mac;
            crate::println!("wlan0: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} chip up, country {}, mode {}", m[0], m[1], m[2], m[3], m[4], m[5], cc, mode);
            let dev: Arc<dyn WlanOps> = Arc::new(Dev { w: Spinlock::new(w), mode, mac: m, err_logged: AtomicBool::new(false) });
            *WLAN.lock() = Some(dev);
        }
        Err(e) => set_reason(alloc::format!("bring-up failed: {:?}", e)),
    }
}

// ---- the mock backend (wifi.mock=1) -----------------------------------------------------------------------------------

/// The scripted chip with the kernel's clock (its own virtual clock would never run out a timeout).
struct KMock(MockChip);

impl WSdio for KMock {
    fn read8(&mut self, f: u8, a: u32) -> Result<u8, WErr> {
        self.0.read8(f, a)
    }
    fn write8(&mut self, f: u8, a: u32, v: u8) -> Result<(), WErr> {
        self.0.write8(f, a, v)
    }
    fn read(&mut self, f: u8, a: u32, i: bool, b: &mut [u8]) -> Result<(), WErr> {
        self.0.read(f, a, i, b)
    }
    fn write(&mut self, f: u8, a: u32, i: bool, b: &[u8]) -> Result<(), WErr> {
        self.0.write(f, a, i, b)
    }
    fn delay_ms(&mut self, _ms: u32) {}
    fn enable_func(&mut self, f: u8) -> Result<(), WErr> {
        self.0.enable_func(f)
    }
    fn now_ms(&self) -> u64 {
        crate::sched::now_ns() / 1_000_000
    }
}

// ---- real hardware ----------------------------------------------------------------------------------------------------

/// `drivers/sdio.rs` as the chip layer's bus.
struct Adapter<T: Transport>(sdio::Sdio<T>);

fn e(r: Errno) -> WErr {
    if r == ETIMEDOUT { WErr::Timeout } else { WErr::Io }
}

impl<T: Transport> WSdio for Adapter<T> {
    fn read8(&mut self, f: u8, a: u32) -> Result<u8, WErr> {
        self.0.readb(f as u32, a).map_err(e)
    }
    fn write8(&mut self, f: u8, a: u32, v: u8) -> Result<(), WErr> {
        self.0.writeb(f as u32, a, v).map_err(e)
    }
    fn read(&mut self, f: u8, a: u32, i: bool, b: &mut [u8]) -> Result<(), WErr> {
        self.0.rw_extended(false, f as u32, a, i, b).map_err(e)
    }
    fn write(&mut self, f: u8, a: u32, i: bool, b: &[u8]) -> Result<(), WErr> {
        let mut tmp = b.to_vec();
        self.0.rw_extended(true, f as u32, a, i, &mut tmp).map_err(e)
    }
    fn delay_ms(&mut self, ms: u32) {
        // busy wait: the chip layer runs under a spinlock
        let end = crate::sched::now_ns() + ms as u64 * 1_000_000;
        while crate::sched::now_ns() < end {
            core::hint::spin_loop();
        }
    }
    fn enable_func(&mut self, f: u8) -> Result<(), WErr> {
        self.0.enable_func(f as u32).map_err(e)?;
        self.0.set_block_size(f as u32, 64).map_err(e)
    }
    fn now_ms(&self) -> u64 {
        crate::sched::now_ns() / 1_000_000
    }
}

/// Entry point for the SD host driver once it has found an SDIO card with a Broadcom CYW43455 (vendor 0x02d0).  NOT CALLED by anything yet.
#[allow(dead_code)]
pub fn attach<T: Transport + Send + 'static>(s: sdio::Sdio<T>, p: &Platform) {
    match load_blobs() {
        Ok(b) => register(Adapter(s), &b, &country(p), "hardware (untested)"),
        Err(m) => set_reason(m),
    }
}

// ---- probe, /proc/net/wifi --------------------------------------------------------------------------------------------

/// Called from `drivers::probe`.  Does nothing unless the command line asks for the mock backend: `wifi.mock=1` (synthetic firmware blobs) or
/// `wifi.mock=nofw` (the mock chip, but the firmware is read from /lib/firmware/brcm like on hardware: reports "firmware not found" when absent).
pub fn probe(p: &Platform) {
    let Some(mode) = p.bootargs().split_ascii_whitespace().find_map(|w| w.strip_prefix("wifi.mock=")) else { return };
    let blobs = match mode {
        "1" => {
            crate::println!("wlan0: *** MOCK WiFi backend (wifi.mock=1): a software model, no real hardware, synthetic firmware ***");
            Ok(mock_blobs())
        }
        "nofw" => {
            crate::println!("wlan0: *** MOCK WiFi backend (wifi.mock=nofw), firmware from the initramfs ***");
            load_blobs()
        }
        other => {
            crate::println!("wlan0: wifi.mock={}: unknown value (use 1 or nofw)", other);
            return;
        }
    };
    match blobs {
        Ok(b) => register(KMock(MockChip::new()), &b, &country(p), "MOCK (no real hardware)"),
        Err(m) => set_reason(m),
    }
}

/// `/proc/net/wifi` read side.
pub fn proc_read() -> String {
    match get() {
        Some(d) => alloc::format!("driver: wifi-fullmac (brcmfmac-style SDPCM/BCDC), interface wlan0\nmode: {}\n{}", d.mode(), d.report()),
        None => {
            let r = REASON.lock().clone();
            alloc::format!("driver: wifi-fullmac\nstate: unavailable\nreason: {}\n", if r.is_empty() { "no WiFi device" } else { r.as_str() })
        }
    }
}

/// `/proc/net/wifi` write side: `scan`, `connect <ssid> <passphrase|-> [country]`, `disconnect`, `band 2g|5g|auto`, `country <cc>`.
pub fn proc_write(line: &str) -> Result<(), Errno> {
    crate::cred::require_for(crate::cred::Cap::NetAdmin, "wifi-ctl")?;
    let d = get().ok_or(ENODEV)?;
    let mut c = parse_command(line).map_err(errno)?;
    let r = d.command(&c);
    c.wipe(); // the passphrase must not stay in the heap
    r
}
