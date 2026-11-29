// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TPM 2.0 support: finding the TPM (ACPI `TPM2` table, or the fixed TIS address), two bus
//! interfaces (TIS FIFO, CRB), and the kernel's own uses of it.
//!
//! The kernel talks to the TPM for three things: entropy (seeding the random number generator),
//! measuring what it booted with (the command line goes into PCR 9), and the two services
//! PomeloFS uses: a non-volatile counter that detects a disk restored to an older state, and
//! sealing a volume key to the PCR values so that it is only released to the software it was
//! sealed for.  The protocol logic is the `tpm2` crate; `tis.rs` and `crb.rs` move bytes.
//! `dev.rs` is the user-space face (`/dev/tpm0`, `/sys/class/tpm/tpm0`).
//!
//! Boot option `tpm=off|auto|tis|crb`: `off` never touches the TPM, `tis` ignores the ACPI table
//! and probes the fixed TIS address, `crb` insists on the CRB interface.

mod crb;
pub mod dev;
mod table;
mod tis;

use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use pomelofs::error::Error as FsError;
use pomelofs::guard::{KeyStore, RollbackGuard};
use table::Plan;
use tpm2::wire::R;
use tpm2::{Error, Tpm, Transport};

/// PCR that holds the measurement of the kernel command line.
pub const PCR_BOOT: u32 = 9;

/// No response longer than this is accepted from any interface.
pub const MAX_RESPONSE: usize = 16384;

/// A bus interface to the TPM: moves one command out and one response in.
pub trait Interface: Send {
    fn name(&self) -> &'static str;
    /// (vendor id, device id) as the interface reports them (0 when it does not).
    fn ids(&self) -> (u16, u16);
    /// Largest command the interface can take.
    fn max_command(&self) -> usize;
    /// Ask the TPM to abandon the command in progress.
    fn cancel(&mut self);
    /// Locality, ready/idle handshakes, start, wait (at most `timeout_ms` for the TPM to work), read.
    fn transmit(&mut self, command: &[u8], timeout_ms: u64) -> Result<Vec<u8>, Error>;
}

/// How long the TPM may work on a command (TPM spec: short 750 ms, medium 2 s, long 30 s; real
/// firmware TPMs are slower, key creation especially).
fn timeout_ms(command: &[u8]) -> u64 {
    let cc = command.get(6..10).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
    match cc {
        // CreatePrimary, Create, CreateLoaded, SelfTest, Clear, Change{EPS,PPS}, Import, EvictControl,
        // NV_DefineSpace / UndefineSpace (these write flash)
        0x131 | 0x153 | 0x191 | 0x143 | 0x126 | 0x124 | 0x125 | 0x156 | 0x120 | 0x12a | 0x122 => 60_000,
        _ => 5_000,
    }
}

/// The interface behind the `tpm2` crate's `Transport`.
pub struct Iface(Box<dyn Interface>);

impl Transport for Iface {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, Error> {
        if command.len() > self.0.max_command() {
            return Err(Error::Invalid);
        }
        self.0.transmit(command, timeout_ms(command))
    }
}

/// What the boot log and sysfs say about the TPM.
pub struct Info {
    pub interface: &'static str,
    pub vendor: u16,
    pub device: u16,
    pub manufacturer: String,
    pub firmware: u32,
    pub banks: Vec<u16>,
    pub max_command: usize,
}

static TPM: Spinlock<Option<Tpm<Iface>>> = Spinlock::new(None);
static INFO: Spinlock<Option<Info>> = Spinlock::new(None);
/// The TPM needs the AML interpreter to start (ACPI start); `late_init` finishes the job.
static DEFERRED: AtomicBool = AtomicBool::new(false);
static TABLE_LOGGED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Off,
    Tis,
    Crb,
}

struct Options {
    mode: Mode,
    /// Test hook: replace the start method of the ACPI table.
    start_method: Option<u32>,
    selftest: bool,
}

fn options() -> Options {
    let full = crate::arch::pvh::boot_cmdline();
    let mut o = Options { mode: Mode::Auto, start_method: None, selftest: false };
    // Words after " -- " are for init.
    for w in full.split(" -- ").next().unwrap_or("").split_ascii_whitespace() {
        match w {
            "tpm=off" => o.mode = Mode::Off,
            "tpm=tis" => o.mode = Mode::Tis,
            "tpm=crb" => o.mode = Mode::Crb,
            "tpm=auto" => o.mode = Mode::Auto,
            "tpm.selftest=1" => o.selftest = true,
            _ => {
                if let Some(v) = w.strip_prefix("tpm.startmethod=") {
                    o.start_method = v.parse().ok();
                } else if w.starts_with("tpm=") {
                    println!("tpm: unknown option {w} (use tpm=off|auto|tis|crb)");
                }
            }
        }
    }
    o
}

/// Look for a TPM.  Silent when there is none.
pub fn init() {
    let o = options();
    if o.selftest {
        table::selftest();
    }
    probe(&o, false);
}

/// Second chance once the AML interpreter runs: TPMs with an ACPI start method.
pub fn late_init() {
    if DEFERRED.swap(false, Ordering::Relaxed) && TPM.lock().is_none() {
        probe(&options(), true);
    }
}

/// The ACPI device node of the TPM (`MSFT0101`), if the namespace has been enumerated.
fn acpi_node() -> Option<u32> {
    crate::acpi::find_hid("MSFT0101").first().map(|d| d.node)
}

fn probe(o: &Options, late: bool) {
    if o.mode == Mode::Off {
        println!("tpm: disabled by tpm=off");
        return;
    }
    let table = if o.mode == Mode::Tis { None } else { crate::acpi::find_table(b"TPM2").and_then(|d| table::parse(&d)) };
    let found: Option<(Box<dyn Interface>, String)> = match table {
        Some(t) => {
            if !TABLE_LOGGED.swap(true, Ordering::Relaxed) {
                println!("tpm: {}", t.describe());
            }
            let sm = o.start_method.unwrap_or(t.start_method);
            if sm != t.start_method && !late {
                println!("tpm: start method overridden to {} ({}) by tpm.startmethod=", sm, table::start_method_name(sm));
            }
            let plan = match (table::plan(sm), o.mode) {
                (Plan::Tis, Mode::Crb) => Plan::Crb { acpi_start: false, idle: true, head: true },
                (p, _) => p,
            };
            match plan {
                Plan::Tis => open_tis("ACPI TPM2 table, start method memory-mapped"),
                Plan::Crb { acpi_start, .. } => {
                    let ctl = if t.control_address != 0 { t.control_address } else { tis::TIS_BASE + 0x40 };
                    if acpi_start && !late {
                        DEFERRED.store(true, Ordering::Relaxed);
                        println!("tpm: start method {sm} runs the TPM device's _DSM: waiting for the AML interpreter");
                        None
                    } else {
                        let node = if acpi_start { acpi_node() } else { None };
                        open_crb(ctl, plan, node, "ACPI TPM2 table")
                    }
                }
                Plan::Unsupported(why) => {
                    println!("tpm: refusing start method {sm} ({}): {why}", table::start_method_name(sm));
                    None
                }
            }
        }
        None => {
            if o.mode != Mode::Tis {
                println!("tpm: no ACPI TPM2 table, probing the fixed address {:#x}", tis::TIS_BASE);
            }
            match tis::interface_id(tis::TIS_BASE) {
                Some(id) if id & 0xf == 1 && o.mode != Mode::Tis => open_crb(tis::TIS_BASE + 0x40, Plan::Crb { acpi_start: false, idle: true, head: true }, None, "fixed address, interface id says CRB"),
                _ if o.mode == Mode::Crb => {
                    println!("tpm: tpm=crb but no CRB device answers at {:#x}", tis::TIS_BASE);
                    None
                }
                _ => open_tis("fixed address"),
            }
        }
    };
    let Some((iface, origin)) = found else { return };
    start(iface, &origin);
}

fn open_tis(origin: &str) -> Option<(Box<dyn Interface>, String)> {
    match tis::Tis::probe(tis::TIS_BASE) {
        Some(t) => Some((Box::new(t), String::from(origin))),
        None => {
            if origin != "fixed address" {
                println!("tpm: the firmware describes a TIS TPM but nothing answers at {:#x}", tis::TIS_BASE);
            }
            None
        }
    }
}

fn open_crb(ctl: u64, plan: Plan, node: Option<u32>, origin: &str) -> Option<(Box<dyn Interface>, String)> {
    match crb::Crb::open(ctl, plan, node) {
        Ok(c) => {
            println!("tpm: CRB control area {:#x}: {}", ctl, c.description);
            Some((Box::new(c), String::from(origin)))
        }
        Err(e) => {
            println!("tpm: CRB at control area {:#x} is not usable: {}", ctl, e);
            None
        }
    }
}

fn rc_text(rc: u32) -> &'static str {
    match rc {
        0x101 => "failure mode (TPM_RC_FAILURE)",
        0x921 => "locked out (TPM_RC_LOCKOUT)",
        0x923 => "defence lockout in effect (TPM_RC_LOCKOUT/DA)",
        _ => "error",
    }
}

fn start(iface: Box<dyn Interface>, origin: &str) {
    let (vendor, device) = iface.ids();
    let name = iface.name();
    let max_command = iface.max_command();
    let mut tpm = Tpm::new(Iface(iface));
    if let Err(e) = tpm.startup() {
        match e {
            Error::Tpm(rc) => println!("tpm: found ({name}, vendor {vendor:04x}, device {device:04x}) but not usable: {} (rc {rc:#x})", rc_text(rc)),
            e => println!("tpm: found ({name}, vendor {vendor:04x}, device {device:04x}) but not usable: {:?}", e),
        }
        return;
    }
    let mut seed = [0u8; 32];
    let random = tpm.random(&mut seed).is_ok();
    if random {
        crate::rng::mix(&seed);
    }
    // Measure what this boot was given.
    // Only the kernel's own parameters: words after " -- " are arguments for init, as on Linux.
    let full = crate::arch::pvh::boot_cmdline();
    let cmdline = full.split(" -- ").next().unwrap_or("");
    let measured = tpm.pcr_extend(PCR_BOOT, cmdline.as_bytes()).is_ok();
    let manufacturer = property(&mut tpm, 0x105).map(|v| v.to_be_bytes().iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { ' ' }).collect::<String>().trim().into()).unwrap_or_default();
    let firmware = property(&mut tpm, 0x10b).unwrap_or(0);
    let banks = pcr_banks(&mut tpm);
    let bank_names: Vec<&str> = banks.iter().map(|&a| alg_name(a)).collect();
    println!(
        "tpm: TPM 2.0 over {name} ({origin}; vendor {vendor:04x}, device {device:04x}), manufacturer \"{manufacturer}\", firmware {:#x}, PCR banks [{}], max command {max_command} bytes, entropy {}, boot command line {}",
        firmware,
        bank_names.join(","),
        if random { "mixed in" } else { "unavailable" },
        if measured { "measured into PCR 9" } else { "not measured" }
    );
    *INFO.lock() = Some(Info { interface: name, vendor, device, manufacturer, firmware, banks, max_command });
    *TPM.lock() = Some(tpm);
    dev::register();
}

fn alg_name(a: u16) -> &'static str {
    match a {
        0x4 => "sha1",
        0xb => "sha256",
        0xc => "sha384",
        0xd => "sha512",
        0x12 => "sm3_256",
        _ => "other",
    }
}

/// Build a `TPM2_GetCapability` command.
fn get_capability(cap: u32, property: u32, count: u32) -> Vec<u8> {
    let mut c = Vec::with_capacity(22);
    c.extend_from_slice(&0x8001u16.to_be_bytes());
    c.extend_from_slice(&22u32.to_be_bytes());
    c.extend_from_slice(&0x17au32.to_be_bytes());
    for v in [cap, property, count] {
        c.extend_from_slice(&v.to_be_bytes());
    }
    c
}

/// Body of a successful response (after the header), or `None`.
fn ok_body(resp: &[u8]) -> Option<&[u8]> {
    let mut r = R::new(resp);
    let (_tag, size, rc) = (r.u16().ok()?, r.u32().ok()?, r.u32().ok()?);
    (rc == 0 && size as usize == resp.len()).then(|| &resp[10..])
}

/// One fixed TPM property (TPM_PT_*).
fn property(t: &mut Tpm<Iface>, prop: u32) -> Option<u32> {
    let resp = t.t.transmit(&get_capability(6, prop, 1)).ok()?;
    let mut r = R::new(ok_body(&resp)?);
    let (_more, cap, n) = (r.u8().ok()?, r.u32().ok()?, r.u32().ok()?);
    if cap != 6 || n == 0 {
        return None;
    }
    let (p, v) = (r.u32().ok()?, r.u32().ok()?);
    (p == prop).then_some(v)
}

/// Hash algorithms with an allocated PCR bank.
fn pcr_banks(t: &mut Tpm<Iface>) -> Vec<u16> {
    let mut out = Vec::new();
    let Ok(resp) = t.t.transmit(&get_capability(5, 0, 1)) else { return out };
    let Some(body) = ok_body(&resp) else { return out };
    let mut r = R::new(body);
    let (Ok(_more), Ok(cap), Ok(n)) = (r.u8(), r.u32(), r.u32()) else { return out };
    if cap != 5 {
        return out;
    }
    for _ in 0..n.min(16) {
        let (Ok(alg), Ok(size)) = (r.u16(), r.u8()) else { break };
        if r.take(size as usize).is_err() {
            break;
        }
        out.push(alg);
    }
    out
}

pub fn available() -> bool {
    TPM.lock().is_some()
}

pub fn shutdown() {
    dev::shutdown();
    *TPM.lock() = None;
    *INFO.lock() = None;
}

/// Run `f` with the TPM; every user (kernel services and `/dev/tpm0`) goes through this one lock.
/// Syscalls run under the big kernel lock, so two users never wait on each other for a long command.
fn with<R>(f: impl FnOnce(&mut Tpm<Iface>) -> Result<R, Error>) -> Result<R, Error> {
    match TPM.lock().as_mut() {
        Some(t) => f(t),
        None => Err(Error::Transport),
    }
}

/// A raw command for user space; the response is bounded by the interface.
pub fn raw_command(command: &[u8]) -> Result<Vec<u8>, Error> {
    with(|t| t.t.transmit(command))
}

pub fn info_text<R>(f: impl FnOnce(&Info) -> R) -> Option<R> {
    INFO.lock().as_ref().map(f)
}

pub fn pcr_read(index: u32) -> Option<[u8; 32]> {
    if index >= 24 {
        return None;
    }
    with(|t| t.pcr_read(1 << index)).ok()?.first().copied()
}

fn fs_error(e: Error) -> FsError {
    match e {
        // A policy failure (PCRs changed) or bad auth means "not the software it was sealed to".
        Error::Tpm(rc) if rc & 0x7f == 0x1d || rc & 0x7f == 0x0e || rc == 0x99d || rc & 0xff == 0x9d => FsError::Auth,
        _ => FsError::Io,
    }
}

/// The TPM's NV counter as PomeloFS's rollback guard.
pub struct TpmCounter;

impl TpmCounter {
    pub fn open() -> Result<TpmCounter, FsError> {
        with(|t| t.nv_counter_ensure(tpm2::NV_INDEX_ROLLBACK)).map_err(|e| {
            println!("tpm: cannot use the rollback counter: {:?}", e);
            fs_error(e)
        })?;
        Ok(TpmCounter)
    }
}

impl RollbackGuard for TpmCounter {
    fn read(&mut self) -> Result<u64, FsError> {
        with(|t| t.nv_counter_read(tpm2::NV_INDEX_ROLLBACK)).map_err(|e| {
            println!("tpm: cannot read the rollback counter: {:?}", e);
            fs_error(e)
        })
    }
    fn increment(&mut self) -> Result<u64, FsError> {
        with(|t| {
            t.nv_counter_increment(tpm2::NV_INDEX_ROLLBACK)?;
            t.nv_counter_read(tpm2::NV_INDEX_ROLLBACK)
        })
        .map_err(fs_error)
    }
}

/// Keys sealed to the boot measurement in PCR 9.
pub struct TpmStore;

impl KeyStore for TpmStore {
    fn seal(&mut self, secret: &[u8; 32]) -> Result<Vec<u8>, FsError> {
        with(|t| t.seal(secret, 1 << PCR_BOOT)).map_err(fs_error)
    }
    fn unseal(&mut self, blob: &[u8]) -> Result<[u8; 32], FsError> {
        let v = with(|t| t.unseal(blob)).map_err(fs_error)?;
        v.try_into().map_err(|_| FsError::Corrupt)
    }
}
