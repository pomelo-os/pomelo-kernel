// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ACPI: table access, power control (S5, reset), an AML interpreter and the drivers built on it.
//!
//! Layers:
//!  * `tables`, `power`, `hw`: static tables and register-level power control.  They need no
//!    allocation after boot, so power-off works from any context including the panic path.
//!  * `aml`: the interpreter (host-testable, see tools/acpi-host).
//!  * the rest: drivers that use the namespace (events, EC, buttons, battery, thermal ...).
//!
//! Boot options: `acpi.noaml` (do not run AML: fixed-feature power button and power-off through
//! the FADT only), `acpi.debug=1|2` (log every method call / region access), `acpi.osi=a,b,!c`
//! (answers of `_OSI`, `_` stands for a space), `acpi.nopoll` (do not poll the event registers
//! from the timer tick).

pub mod aml;
mod button;
mod devices;
mod ec;
pub(crate) mod events;
mod hw;
pub mod power;
mod supply;
mod thermal;
pub mod tables;

use crate::arch::pvh::{BootInfo, E820_LOADER, E820_RAM};
use crate::sync::{RacyCell, Spinlock};
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

pub use devices::{devices, find_hid, resources, AcpiDevice};
pub use power::{power_off, restart};

/// Interpreter plus the state that must live and die with it.
pub struct Core {
    pub interp: aml::Interp,
}

static CORE: RacyCell<Option<Box<Core>>> = RacyCell::new(None);
/// Held while somebody uses the interpreter (it is single-threaded by design).
static BUSY: AtomicBool = AtomicBool::new(false);
static STACK_BASE: AtomicU64 = AtomicU64::new(0);
const STACK_SIZE: usize = 1 << 20;
static DEBUG: AtomicU8 = AtomicU8::new(0);

/// Usable RAM ranges: operation regions may never touch them.
static RAM: Spinlock<Vec<(u64, u64)>> = Spinlock::new(Vec::new());
static TABLES: Spinlock<Vec<(String, Arc<Vec<u8>>)>> = Spinlock::new(Vec::new());

/// One line for the hardware report (`bootlog`): table names with length, OEM id and the FADT flags that matter.
pub fn table_summary() -> String {
    let mut s = String::new();
    for (name, data) in TABLES.lock().iter() {
        let oem = data.get(10..16).map(|o| String::from_utf8_lossy(o).trim().to_string()).unwrap_or_default();
        s.push_str(&alloc::format!("{name}({}b,{oem}) ", data.len()));
        if name == "FACP" {
            let f = tables::parse_fadt(data);
            s.push_str(&alloc::format!("[FADT rev {} flags {:#x}{}{}] ", f.revision, f.flags, if f.flags & tables::FLAG_HW_REDUCED != 0 { " HW_REDUCED" } else { "" }, if f.flags & tables::FLAG_RESET_REG_SUP != 0 { " RESET_REG" } else { "" }));
        }
    }
    s
}
static TEST_HOOK: Spinlock<String> = Spinlock::new(String::new());
static RSDP: AtomicU64 = AtomicU64::new(0);

pub fn debug() -> u8 {
    DEBUG.load(Ordering::Relaxed)
}

/// Record where the tables are, before the heap exists.
pub fn early(rsdp: u64, direct_limit: u64) {
    RSDP.store(rsdp, Ordering::Relaxed);
    tables::DIRECT_LIMIT.store(direct_limit, Ordering::Relaxed);
}

fn flag(boot: &BootInfo, key: &str) -> bool {
    boot.cmdline().split_ascii_whitespace().any(|w| w == key || w.strip_prefix(key).is_some_and(|r| r.starts_with('=') && !r.ends_with("=0")))
}

/// What `_OSI` says yes to unless `acpi.osi=` changes it: the list Linux itself answers with.
const DEFAULT_OSI: &[&str] = &[
    "Module Device",
    "Processor Device",
    "3.0 _SCP Extensions",
    "Processor Aggregator Device",
    "Extended Address Space Descriptor",
    "Windows 2000",
    "Windows 2001",
    "Windows 2001 SP1",
    "Windows 2001 SP2",
    "Windows 2001.1",
    "Windows 2001.1 SP1",
    "Windows 2006",
    "Windows 2006 SP1",
    "Windows 2006 SP2",
    "Windows 2006.1",
    "Windows 2009",
    "Windows 2012",
    "Windows 2013",
    "Windows 2015",
    "Windows 2016",
    "Windows 2017",
    "Windows 2017.2",
    "Windows 2018",
    "Windows 2018.2",
    "Windows 2019",
    "Windows 2020",
    "Windows 2021",
    "Windows 2022",
];

fn osi_list(spec: Option<&str>) -> Vec<String> {
    let mut v: Vec<String> = DEFAULT_OSI.iter().map(|s| s.to_string()).collect();
    for item in spec.unwrap_or("").split(',').filter(|s| !s.is_empty()) {
        let item = item.replace('_', " ");
        if let Some(rm) = item.strip_prefix('!') {
            if rm == "*" {
                v.clear();
            } else {
                v.retain(|x| x != rm);
            }
        } else if !v.contains(&item) {
            v.push(item);
        }
    }
    v
}

// ---- the big stack the interpreter runs on ----

unsafe extern "C" fn tramp(p: *mut u8) {
    // Safety: `p` is the address of the `&mut dyn FnMut()` that `on_big_stack` keeps alive.
    let f = unsafe { &mut *(p as *mut &mut dyn FnMut()) };
    f();
}

/// Run `f` on the dedicated interpreter stack.  The AML evaluator recurses deeply and its frames are
/// large: kernel stacks are 32 KiB.
fn on_big_stack(f: &mut dyn FnMut()) {
    let base = STACK_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return f();
    }
    let top = (base + STACK_SIZE as u64) & !15;
    let mut fp: &mut dyn FnMut() = f;
    let arg = &mut fp as *mut &mut dyn FnMut() as *mut u8;
    // Safety: `top` is the end of a heap block of STACK_SIZE bytes reserved for this purpose and
    // used by one caller at a time (BUSY).  r12 is callee-saved and keeps the old stack pointer.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "mov rsp, {top}",
            "call {func}",
            "mov rsp, r12",
            top = in(reg) top,
            func = in(reg) tramp as usize,
            in("rdi") arg,
            out("r12") _,
            clobber_abi("C"),
        );
    }
}

fn paint_stack(base: u64) {
    // Safety: the block is ours.
    unsafe { core::ptr::write_bytes(base as *mut u8, 0xa5, STACK_SIZE) };
}

fn stack_high_water(base: u64) -> usize {
    // Safety: the block is ours; read only.
    let s = unsafe { core::slice::from_raw_parts(base as *const u8, STACK_SIZE) };
    let untouched = s.iter().take_while(|&&b| b == 0xa5).count();
    STACK_SIZE - untouched
}

/// Run `f` with exclusive use of the interpreter.  Waits up to ~1 s for another user; returns
/// `None` if there is no interpreter or it stays busy.
pub fn with<R>(f: impl FnOnce(&mut aml::Interp) -> R) -> Option<R> {
    let start = crate::arch::cpu::rdtsc();
    let limit = crate::drivers::tsc_hz();
    while BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        if crate::arch::cpu::rdtsc().wrapping_sub(start) > limit {
            return None;
        }
        core::hint::spin_loop();
    }
    let r = run_locked(f);
    BUSY.store(false, Ordering::Release);
    r
}

/// `try_with` with tight budgets, for the timer tick: a slow method must not stall the machine.
pub fn try_with_tick<R>(f: impl FnOnce(&mut aml::Interp) -> R) -> Option<R> {
    try_with(|i| {
        let saved = i.limits;
        i.limits.time_ns = 100_000_000;
        i.limits.sleep_ms = 50;
        let r = f(i);
        i.limits = saved;
        r
    })
}

/// Like `with` but gives up at once if the interpreter is in use (timer tick).
pub fn try_with<R>(f: impl FnOnce(&mut aml::Interp) -> R) -> Option<R> {
    if BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return None;
    }
    let r = run_locked(f);
    BUSY.store(false, Ordering::Release);
    r
}

fn run_locked<R>(f: impl FnOnce(&mut aml::Interp) -> R) -> Option<R> {
    // Safety: BUSY gives exclusive access to the Core.
    let core = unsafe { (*CORE.get()).as_mut()? };
    let mut out = None;
    let mut f = Some(f);
    let interp = &mut core.interp;
    on_big_stack(&mut || {
        if let Some(f) = f.take() {
            out = Some(f(interp));
        }
    });
    out
}

pub fn have_interpreter() -> bool {
    unsafe { (*CORE.get()).is_some() }
}

// ---- the host the interpreter runs against ----

struct KHost;

impl KHost {
    fn io_allowed(port: u64, bits: u8) -> bool {
        let n = (bits / 8) as u64;
        let overlaps = |lo: u64, hi: u64| port <= hi && port + n > lo;
        // Interrupt controllers, PIT, PCI configuration mechanism #1 and the machine's own debug
        // exit belong to the kernel; AML reaches PCI configuration space through its own regions.
        port < 0x10000
            && !(overlaps(0x20, 0x21) || overlaps(0xa0, 0xa1) || overlaps(0x40, 0x43) || overlaps(0xcf8, 0xcff) || overlaps(0xf4, 0xf7))
    }

    fn mem_allowed(addr: u64, bits: u8) -> bool {
        let end = addr.saturating_add(bits as u64 / 8);
        !RAM.lock().iter().any(|&(s, e)| addr < e && end > s)
    }
}

impl aml::Host for KHost {
    fn log(&mut self, msg: &str) {
        println!("{msg}");
    }
    fn now_ns(&mut self) -> u64 {
        crate::arch::pic::now_ns()
    }
    fn stall_us(&mut self, us: u64) {
        hw::stall_us(us);
    }
    fn sleep_ms(&mut self, ms: u64) {
        // Busy-wait: AML runs from the timer tick as well as from system calls.
        AML_SLEPT_MS.fetch_add(ms, Ordering::Relaxed);
        AML_SLEEPS.fetch_add(1, Ordering::Relaxed);
        if ms >= 100 {
            println!("acpi: AML Sleep({ms} ms) (busy wait)");
        }
        hw::stall_us(ms * 1000);
    }
    fn region_read(&mut self, space: u8, addr: u64, bits: u8) -> Option<u64> {
        if !matches!(bits, 8 | 16 | 32 | 64) {
            return None;
        }
        match space {
            aml::space::MEMORY if Self::mem_allowed(addr, bits) => hw::mem_read(addr, bits),
            aml::space::IO if Self::io_allowed(addr, bits) => Some(hw::io_read(addr as u16, bits)),
            aml::space::EC if bits == 8 && addr < 256 => ec::read(addr as u8).map(|v| v as u64),
            aml::space::CMOS => {
                hw::outb(0x70, (addr & 0x7f) as u8);
                Some(hw::inb(0x71) as u64)
            }
            _ => {
                if debug() > 0 {
                    println!("acpi: refused read of space {space} at {addr:#x}");
                }
                None
            }
        }
    }
    fn region_write(&mut self, space: u8, addr: u64, bits: u8, val: u64) -> bool {
        if !matches!(bits, 8 | 16 | 32 | 64) {
            return false;
        }
        match space {
            aml::space::MEMORY if Self::mem_allowed(addr, bits) => hw::mem_write(addr, bits, val),
            aml::space::IO if Self::io_allowed(addr, bits) => {
                hw::io_write(addr as u16, bits, val);
                true
            }
            aml::space::EC if bits == 8 && addr < 256 => ec::write(addr as u8, val as u8),
            aml::space::CMOS => {
                hw::outb(0x70, (addr & 0x7f) as u8);
                hw::outb(0x71, val as u8);
                true
            }
            _ => {
                if debug() > 0 {
                    println!("acpi: refused write of space {space} at {addr:#x}");
                }
                false
            }
        }
    }
    fn pci_read(&mut self, seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8) -> Option<u64> {
        if seg != 0 {
            return None;
        }
        crate::drivers::pci::config_read(bus, dev, func, off, bits)
    }
    fn pci_write(&mut self, seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8, val: u64) -> bool {
        seg == 0 && crate::drivers::pci::config_write(bus, dev, func, off, bits, val)
    }
    fn gpio_access(&mut self, source: &str, pins: &[u16], interrupt: bool, write: Option<u64>) -> Option<u64> {
        crate::drivers::gpio::acpi::region_access(source, pins, interrupt, write)
    }
    fn serial_xfer(&mut self, req: &aml::SerialReq, buf: &mut [u8]) -> Option<()> {
        crate::drivers::i2c::acpi::aml_serial(req, buf)
    }
    fn notify(&mut self, node: aml::NodeId, value: u32) {
        let mut q = NOTIFIES.lock();
        if q.len() < 64 {
            q.push((node, value));
        }
    }
}

pub static NOTIFIES: Spinlock<Vec<(aml::NodeId, u32)>> = Spinlock::new(Vec::new());

/// A copy of the first ACPI table with this signature, usable before `start` (drivers that probe at boot).
/// `None` when ACPI is absent or the table is missing.
pub fn find_table(sig: &[u8; 4]) -> Option<Arc<Vec<u8>>> {
    let rsdp = RSDP.load(Ordering::Relaxed);
    if rsdp == 0 {
        return None;
    }
    tables::collect(rsdp).into_iter().find(|t| &t.sig == sig).map(|t| t.data)
}

/// Names for /sys/firmware/acpi/tables: signature, with a running number for repeats (SSDT1 ...).
pub fn table_files() -> Vec<(String, Arc<Vec<u8>>)> {
    TABLES.lock().clone()
}

/// Bring ACPI up.  Called once after the heap, PCI and the input layer are ready.
/// Time the firmware's AML spent in `Sleep()` (a busy wait here) and `Stall()`: shown at the end of `start`, so a
/// machine whose ACPI start-up takes seconds says where they went.
static AML_SLEPT_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static AML_SLEEPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn start(boot: &BootInfo) {
    let t_start = crate::arch::cpu::rdtsc();
    let lap = |name: &str, t0: &mut u64| {
        let now = crate::arch::cpu::rdtsc();
        let ms = crate::drivers::tsc_to_us(now.wrapping_sub(*t0)) / 1000;
        if ms >= 20 {
            println!("acpi: step {name}: {ms} ms");
        }
        *t0 = now;
    };
    let mut t_lap = t_start;
    let _ = &lap;
    DEBUG.store(boot.arg("acpi.debug").and_then(|v| v.parse().ok()).unwrap_or(0), Ordering::Relaxed);
    let rsdp = RSDP.load(Ordering::Relaxed);
    if rsdp == 0 {
        println!("acpi: no root pointer, ACPI power management unavailable");
        return;
    }
    {
        let mut ram = RAM.lock();
        for r in boot.regions() {
            if r.kind == E820_RAM || r.kind == E820_LOADER {
                ram.push((r.start, r.start.saturating_add(r.len)));
            }
        }
    }
    let recs = tables::collect(rsdp);
    if recs.is_empty() {
        println!("acpi: no readable tables");
        return;
    }
    let mut files: Vec<(String, Arc<Vec<u8>>)> = Vec::new();
    let mut counts: Vec<([u8; 4], usize)> = Vec::new();
    let mut summary = String::new();
    for t in &recs {
        let n = match counts.iter_mut().find(|c| c.0 == t.sig) {
            Some(c) => {
                c.1 += 1;
                c.1
            }
            None => {
                counts.push((t.sig, 0));
                0
            }
        };
        let sig = String::from_utf8_lossy(&t.sig).into_owned();
        let name = if n == 0 { sig.clone() } else { alloc::format!("{sig}{n}") };
        summary.push_str(&alloc::format!(" {sig}{}", if t.checksum_ok { "" } else { "(bad checksum)" }));
        files.push((name, t.data.clone()));
    }
    println!("acpi: tables:{summary}");
    *TABLES.lock() = files;

    let fadt = recs.iter().find(|t| &t.sig == b"FACP").map(|t| tables::parse_fadt(&t.data));
    let dsdt = recs.iter().find(|t| &t.sig == b"DSDT");
    let Some(fadt) = fadt else {
        println!("acpi: no FADT, power management unavailable");
        return;
    };
    power::set_fadt(fadt);
    if let Some((a, b)) = dsdt.and_then(|d| tables::scan_s5(&d.data)) {
        power::set_s5(a, b);
    }
    let mode = power::enable_acpi_mode(&fadt);
    println!(
        "acpi: FADT rev {}, SCI IRQ {}, PM1a control {:#x}, reset {}, ACPI mode {}{}",
        fadt.revision,
        fadt.sci_int,
        fadt.pm1a_cnt.addr,
        if fadt.flags & tables::FLAG_RESET_REG_SUP != 0 { "register" } else { "none" },
        if mode { "enabled" } else { "NOT enabled" },
        match power::s5() {
            Some((a, b)) => alloc::format!(", S5 sleep type {a}/{b} (table scan)"),
            None => String::from(", no S5 found"),
        }
    );

    if let Some(h) = boot.arg("acpi.testhook") {
        *TEST_HOOK.lock() = h.replace('/', "\\");
    }
    NO_POLL.store(flag(boot, "acpi.nopoll"), Ordering::Relaxed);
    thermal::NOCRT.store(flag(boot, "thermal.nocrt"), Ordering::Relaxed);
    button::EVDEV.store(!hw::hypervisor() || flag(boot, "acpi.buttons"), Ordering::Relaxed);
    button::init();
    button::SIGNAL_INIT.store(boot.arg("acpi.powerbtn") != Some("none"), Ordering::Relaxed);
    route_sci(&fadt);
    if flag(boot, "acpi.noaml") {
        println!("acpi: AML interpreter disabled by acpi.noaml");
        events::init(&fadt);
        return;
    }
    // The interpreter's stack: uninitialised heap memory, painted so the high-water mark can be reported.
    let stack = alloc::vec::Vec::<u8>::with_capacity(STACK_SIZE);
    let base = stack.as_ptr() as u64;
    core::mem::forget(stack);
    paint_stack(base);
    STACK_BASE.store(base, Ordering::Relaxed);

    let mut interp = aml::Interp::new(Box::new(KHost));
    interp.debug = DEBUG.load(Ordering::Relaxed);
    interp.osi = osi_list(boot.arg("acpi.osi"));
    // Safety: nothing else can run the interpreter yet.
    unsafe { *CORE.get() = Some(Box::new(Core { interp })) };
    let t0 = crate::arch::cpu::rdtsc();
    let loaded = with(|i| {
        let mut n = 0;
        // The DSDT first, then the SSDTs in table order.
        for t in recs.iter().filter(|t| &t.sig == b"DSDT").chain(recs.iter().filter(|t| &t.sig == b"SSDT" || &t.sig == b"PSDT")) {
            match i.load_table(&t.data) {
                Ok(k) => {
                    n += k;
                    if debug() > 0 {
                        println!("acpi: {} loaded, {} objects", String::from_utf8_lossy(&t.sig), k);
                    }
                }
                Err(e) => println!("acpi: cannot load {}: {e}", String::from_utf8_lossy(&t.sig)),
            }
        }
        n
    });
    let us = crate::drivers::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t0));
    println!("acpi: AML namespace: {} objects in {} ms", loaded.unwrap_or(0), us / 1000);
    ec::set_sim(flag(boot, "acpi.ecsim"));
    with(|i| {
        i.connect_space(aml::space::MEMORY, None);
        i.connect_space(aml::space::IO, None);
        i.connect_space(aml::space::PCI_CONFIG, None);
        events::init(&fadt);
        lap("tables+events", &mut t_lap);
        ec::setup(i, &recs);
        lap("ec-setup", &mut t_lap);
        i.initialize();
        lap("aml-initialize (_INI/_STA of every device)", &mut t_lap);
        register_gpes(i);
        lap("register-gpes", &mut t_lap);
        devices::scan(i);
        lap("device-scan", &mut t_lap);
        supply::scan(i);
        thermal::scan(i);
        lid_init(i);
        lap("supply+thermal+lid", &mut t_lap);
        match i.eval_child(aml::ROOT, "_S5_", &[]) {
            Some(Ok(aml::Val::Pkg(p))) => {
                let p = p.borrow();
                let v = |k: usize| p.get(k).and_then(|x| x.as_int()).unwrap_or(0) as u8;
                if p.len() >= 2 {
                    power::set_s5(v(0), v(1));
                    println!("acpi: \\_S5 = {{{}, {}}} from AML", v(0), v(1));
                }
            }
            Some(Err(e)) => println!("acpi: \\_S5 failed: {e}"),
            _ => {}
        }
        let s = i.stats;
        println!("acpi: AML: {} calls, {} errors ({} unsupported)", s.calls, s.errors, s.unsupported);
        println!("acpi: AML Sleep() busy waits: {} ms in {} calls", AML_SLEPT_MS.load(Ordering::Relaxed), AML_SLEEPS.load(Ordering::Relaxed));
    });
    lap("aml-rest", &mut t_lap);
    // ACPI-described buses and their clients (needs the device list from the scan above).
    // GPIO controllers first: the I2C clients below take their interrupt lines from them.
    crate::drivers::gpio::acpi::enumerate(boot.cmdline());
    lap("gpio-acpi", &mut t_lap);
    crate::drivers::i2c::acpi::enumerate();
    lap("i2c-acpi (DesignWare probe, i2c-hid reset waits)", &mut t_lap);
    crate::drivers::spi::acpi::enumerate();
    lap("spi-acpi", &mut t_lap);
    if boot.arg("acpi.ecsim") == Some("selftest") {
        ec::selftest();
    }
}

/// Orderly end of ACPI: before power-off the firmware gets its `_TTS/_PTS/_GTS` calls; then every
/// byte is released for the leak check.
pub fn shutdown(poweroff: bool) {
    events::shutdown();
    supply::shutdown();
    thermal::shutdown();
    devices::shutdown();
    ec::shutdown();
    button::shutdown();
    if have_interpreter() {
        with(|i| {
            if poweroff {
                for m in ["_TTS", "_PTS"] {
                    if let Some(Err(e)) = i.eval_child(aml::ROOT, m, &[aml::Val::Int(5)]) {
                        println!("acpi: {m}(5) failed: {e}");
                    }
                }
                if let Some(Ok(aml::Val::Pkg(p))) = i.eval_child(aml::ROOT, "_S5_", &[]) {
                    let p = p.borrow();
                    if p.len() >= 2 {
                        power::set_s5(p[0].as_int().unwrap_or(0) as u8, p[1].as_int().unwrap_or(0) as u8);
                    }
                }
                if let Some(Err(e)) = i.eval_child(aml::ROOT, "_GTS", &[aml::Val::Int(5)]) {
                    println!("acpi: _GTS(5) failed: {e}");
                }
            }
        });
        while BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {}
        // Safety: BUSY held.
        unsafe { *CORE.get() = None };
        BUSY.store(false, Ordering::Release);
    }
    let base = STACK_BASE.swap(0, Ordering::Relaxed);
    if base != 0 {
        if debug() > 0 {
            println!("acpi: interpreter stack high-water mark {} bytes", stack_high_water(base));
        }
        // Safety: this is the block `start` obtained from a Vec and forgot.
        drop(unsafe { Vec::<u8>::from_raw_parts(base as *mut u8, 0, STACK_SIZE) });
    }
    hw::forget();
    *TABLES.lock() = Vec::new();
    *RAM.lock() = Vec::new();
    *NOTIFIES.lock() = Vec::new();
    *TEST_HOOK.lock() = String::new();
}

static TICKS: AtomicU64 = AtomicU64::new(0);
static NO_POLL: AtomicBool = AtomicBool::new(false);
static IN_TICK: AtomicBool = AtomicBool::new(false);

/// Timer tick (via `devreg::on_tick`): event processing and polling.
pub fn on_tick() {
    if power::fadt().is_none() || IN_TICK.swap(true, Ordering::Acquire) {
        return;
    }
    let n = TICKS.fetch_add(1, Ordering::Relaxed);
    events::process(!NO_POLL.load(Ordering::Relaxed));
    button::check_forced_shutdown();
    if have_interpreter() {
        let notes: Vec<(aml::NodeId, u32)> = core::mem::take(&mut *NOTIFIES.lock());
        for (node, v) in notes {
            if debug() > 0 {
                println!("acpi: Notify(node {node}, {v:#x})");
            }
            dispatch_notify(node, v);
        }
        if n % 5 == 0 {
            ec::poll();
        }
        if n % (crate::arch::pic::HZ * 10) == crate::arch::pic::HZ {
            thermal::poll();
            supply::poll_critical();
        }
    }
    IN_TICK.store(false, Ordering::Release);
}

/// Test hook (`acpi.testhook=\\_SB.FAKE.PBTN`): a method run after every power-button press, so QEMU
/// tests can make a synthetic table send `Notify` calls on demand.
pub fn run_test_hook() {
    let path = TEST_HOOK.lock().clone();
    if path.is_empty() {
        return;
    }
    try_with_tick(|i| match i.find(aml::ROOT, &path) {
        Some(m) => {
            if let Err(e) = i.eval(m, &[]) {
                println!("acpi: test hook {path} failed: {e}");
            }
        }
        None => println!("acpi: test hook {path} not found"),
    });
}

fn sci_irq() {
    events::sci_irq();
}

/// Enable every GPE that has a handler method under `\_GPE`.
fn register_gpes(i: &mut aml::Interp) {
    let Some(g) = i.find(aml::ROOT, "\\_GPE") else { return };
    let mut n = 0;
    for k in i.children(g) {
        let name = i.name_of(k);
        let nm = core::str::from_utf8(&name).unwrap_or("");
        if !i.has_method(k) || nm.len() != 4 || !(nm.starts_with("_L") || nm.starts_with("_E")) {
            continue;
        }
        if let Ok(num) = u16::from_str_radix(&nm[2..], 16) {
            if events::enable_gpe(num, nm.starts_with("_L"), false) {
                n += 1;
            }
        }
    }
    println!("acpi: {n} GPE handler(s) enabled");
}

/// Deliver the SCI through the I/O APIC when it is an ISA-range interrupt; otherwise the tick polls.
fn route_sci(f: &tables::Fadt) {
    let irq = f.sci_int;
    if irq == 0 || irq >= 16 || !crate::arch::apic::active() {
        println!("acpi: SCI {irq} not routed, events are polled from the timer tick");
        return;
    }
    if let Some(info) = crate::arch::acpi::info() {
        crate::arch::apic::register(crate::arch::apic::ISA_BASE + irq as u8, sci_irq);
        if crate::arch::apic::route_isa(&info, irq as u8) {
            println!("acpi: SCI on IRQ {irq}");
        }
    }
}

fn lid_init(i: &mut aml::Interp) {
    for d in devices::find_hid("PNP0C0D") {
        let open = i.eval_int(d.node, "_LID").unwrap_or(1) != 0;
        button::init_lid(open);
        println!("acpi: lid switch {}", if open { "open" } else { "closed" });
        break;
    }
}

/// What a `Notify` means for the device it names.
fn dispatch_notify(node: aml::NodeId, value: u32) {
    let Some(d) = devices().iter().find(|d| d.node == node).cloned() else {
        // Thermal zones are not in the device list.
        if value == 0x80 || value == 0x81 || value == 0x82 {
            thermal::changed();
        }
        return;
    };
    match (d.hid.as_str(), value) {
        ("PNP0C0A", 0x80..=0x82) => supply::changed(Some(node)),
        ("ACPI0003", 0x80) => supply::changed(None),
        ("PNP0C0D", 0x80) => {
            let open = try_with_tick(|i| i.eval_int(node, "_LID")).flatten().unwrap_or(1) != 0;
            button::lid_changed(open);
        }
        ("PNP0C0C", 0x80) => button::power_pressed("button device"),
        ("PNP0C0E", 0x80) => button::sleep_pressed(),
        _ => {
            if debug() > 0 {
                println!("acpi: Notify({}, {value:#x}) ignored", d.path);
            }
        }
    }
}

/// First processor object of the namespace (`Processor()` under `\_PR`/`\_SB`, or an `ACPI0007` device) that
/// answers `method` (`_CST`, `_CSD`, `_PSS` ...), converted to plain data for src/pm.
pub fn processor_object(method: &str) -> Option<crate::pm::cstate::Item> {
    if !have_interpreter() {
        return None;
    }
    with(|i| {
        let mut stack: Vec<(aml::NodeId, u8)> = alloc::vec![(aml::ROOT, 0)];
        let mut seen = 0;
        while let Some((n, depth)) = stack.pop() {
            seen += 1;
            if seen > 4096 {
                break;
            }
            let is_cpu = matches!(i.kind(n), Some(aml::Kind::Obj(aml::DevKind::Processor)))
                || devices().iter().any(|d| d.node == n && d.hid == "ACPI0007");
            if is_cpu {
                if let Some(Ok(v)) = i.eval_child(n, method, &[]) {
                    return Some(crate::pm::cstate::item_of(&v, 0));
                }
                continue;
            }
            if depth < 3 {
                for c in i.children(n) {
                    stack.push((c, depth + 1));
                }
            }
        }
        None
    })
    .flatten()
}

/// The first DSDT/SSDT image bytes (for the raw `Processor()` scan).
pub fn aml_tables() -> Vec<Arc<Vec<u8>>> {
    TABLES.lock().iter().filter(|(n, _)| n.starts_with("DSDT") || n.starts_with("SSDT")).map(|(_, d)| d.clone()).collect()
}

/// `\_S<n>` sleep type values (SLP_TYPa, SLP_TYPb) from the namespace, or from a raw scan of the DSDT.
pub fn sleep_type(state: u8) -> Option<(u8, u8)> {
    let name = alloc::format!("_S{state}_");
    if have_interpreter() {
        let r = with(|i| match i.eval_child(aml::ROOT, &name, &[]) {
            Some(Ok(aml::Val::Pkg(p))) => {
                let p = p.borrow();
                (p.len() >= 2).then(|| (p[0].as_int().unwrap_or(0) as u8, p[1].as_int().unwrap_or(0) as u8))
            }
            _ => None,
        })
        .flatten();
        if r.is_some() {
            return r;
        }
    }
    let t = find_table(b"DSDT")?;
    let mut pat = *b"_S0_";
    pat[2] = b'0' + state;
    scan_sx(&t, &pat)
}

/// `Name(_Sx_, Package(){a, b, ...})` in raw AML (as `tables::scan_s5`, for any `_Sx_`).
fn scan_sx(dsdt: &[u8], pat: &[u8; 4]) -> Option<(u8, u8)> {
    let mut i = 36;
    while i + 12 < dsdt.len() {
        if &dsdt[i..i + 4] == pat && (dsdt[i - 1] == 0x08 || dsdt[i - 1] == b'\\') && dsdt[i + 4] == 0x12 {
            let mut p = i + 5;
            let lead = *dsdt.get(p)?;
            p += 1 + (lead >> 6) as usize + 1;
            let mut vals = [0u8; 2];
            for v in vals.iter_mut() {
                match *dsdt.get(p)? {
                    0x0a => {
                        *v = *dsdt.get(p + 1)?;
                        p += 2;
                    }
                    0x00 => p += 1,
                    0x01 => {
                        *v = 1;
                        p += 1;
                    }
                    _ => return None,
                }
            }
            return Some((vals[0], vals[1]));
        }
        i += 1;
    }
    None
}

/// Run a sleep-related global method (`_TTS`, `_PTS`, `_GTS`, `_WAK`, `_SST`, `_BFS`) with the state number.
/// Errors are logged, not fatal.
pub fn sleep_method(name: &str, arg: u64) {
    if !have_interpreter() {
        return;
    }
    with(|i| {
        if let Some(Err(e)) = i.eval_child(aml::ROOT, name, &[aml::Val::Int(arg)]) {
            println!("acpi: {name}({arg}) failed: {e}");
        }
    });
}

/// GPE numbers named by `_PRW` of the devices in the namespace (wake sources), at most 32.
pub fn wake_gpes() -> Vec<u16> {
    let mut out = Vec::new();
    if !have_interpreter() {
        return out;
    }
    let nodes: Vec<aml::NodeId> = devices().iter().map(|d| d.node).collect();
    with(|i| {
        for n in nodes {
            if out.len() >= 32 {
                break;
            }
            if let Some(Ok(v)) = i.eval_child(n, "_PRW", &[]) {
                if let crate::pm::cstate::Item::Pkg(p) = crate::pm::cstate::item_of(&v, 0) {
                    let gpe = match p.first() {
                        Some(crate::pm::cstate::Item::Int(g)) => Some(*g),
                        Some(crate::pm::cstate::Item::Pkg(q)) => q.get(1).and_then(|x| x.int()),
                        _ => None,
                    };
                    let deepest = p.get(1).and_then(|x| x.int()).unwrap_or(0);
                    if let Some(g) = gpe.filter(|&g| g < 256 && deepest >= 3) {
                        if !out.contains(&(g as u16)) {
                            out.push(g as u16);
                        }
                    }
                }
            }
        }
    });
    out
}
