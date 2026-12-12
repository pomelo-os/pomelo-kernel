// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! What the kernel needs to know about the machine, read from the device tree in one pass: RAM, reserved
//! ranges, /chosen (bootargs, stdout-path), the PL011 console, the GIC, the generic timer, PSCI and the CPUs.
//!
//! Like `fdt`, this file depends on nothing else (no allocation, fixed-size tables) and is fuzzed on the host.
//! Everything read here is untrusted: counts are capped, ranges are checked for overflow and overlap.
//!
//! Limits (docs/arm64.md): devices are looked for directly under the root node (QEMU `virt`) and one level
//! below a bus node whose `ranges` is translated (Raspberry Pi: /soc, /emmc2bus; docs/arm64-pi.md); deeper
//! levels (the PCIe tree of the Pi 5, RP1) are not walked.  `interrupts` is decoded as the three-cell GIC form
//! without following `interrupt-parent` (the two-cell form of the BCM2836 local interrupt controller is
//! recognised by the timer node's compatible string).

use crate::fdt::{self, Error, Fdt, Token};

pub const MAX_MEM: usize = 8;
pub const MAX_RESERVED: usize = 16;
pub const MAX_CPUS: usize = 8;
pub const MAX_REDIST: usize = 4;
pub const BOOTARGS_MAX: usize = 256;

/// The kernel command line as /proc/cmdline shows it (set once at boot).
pub static CMDLINE: crate::sync::Spinlock<alloc::string::String> = crate::sync::Spinlock::new(alloc::string::String::new());
/// Depth to which node properties are tracked (deeper nodes are walked over).
const TRACK_DEPTH: usize = 4;
const MAX_UARTS: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub len: u64,
}

impl Region {
    pub fn end(&self) -> u64 {
        self.start + self.len // checked when the region was accepted
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gic {
    /// BCM2836/2837 ("Raspberry Pi 3") local interrupt controller: no GIC; per-CPU timer and mailbox interrupts only.
    Local { base: Region },
    /// Distributor, CPU interface.
    V2 { dist: Region, cpu: Region },
    /// Distributor, redistributor regions.
    V3 { dist: Region, redist: [Region; MAX_REDIST], nredist: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciMethod {
    Hvc,
    Smc,
}

/// The SoC family, from the root `compatible`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Soc {
    Generic,
    /// BCM2835/2836/2837 (Pi 1 to 3).
    Bcm283x,
    /// BCM2711 (Pi 4).
    Bcm2711,
    /// BCM2712 (Pi 5).
    Bcm2712,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UartKind {
    Pl011,
    /// BCM2835 auxiliary "mini" UART (16550-like).
    Aux,
}

pub const MAX_SDHCI: usize = 4;

#[derive(Clone, Copy, Debug)]
pub struct Platform {
    pub mem: [Region; MAX_MEM],
    pub nmem: usize,
    /// Memory regions the tree had beyond `MAX_MEM` (ignored).
    pub mem_dropped: usize,
    pub reserved: [Region; MAX_RESERVED],
    pub nreserved: usize,
    pub uart: Region,
    /// The console is the node /chosen/stdout-path names (otherwise: the first enabled PL011).
    pub uart_is_stdout: bool,
    pub uart_kind: UartKind,
    /// The node has `skip-init` (the firmware set the UART up; keep its baud rate).
    pub uart_skip_init: bool,
    /// GIC interrupt ID of the console UART (0 = the node has no SPI `interrupts`).
    pub uart_irq: u32,
    /// The first PL011 that is not the console (register block, GIC interrupt ID or 0): the GPS UART (drivers/gps.rs).
    pub gps_uart: Option<(Region, u32)>,
    pub soc: Soc,
    pub gic: Gic,
    /// Interrupt IDs of the virtual and the non-secure physical EL1 timer.
    pub timer_virt_irq: u32,
    pub timer_phys_irq: u32,
    pub psci: Option<PsciMethod>,
    /// MPIDR affinity of each CPU, in device tree order.
    pub cpus: [u64; MAX_CPUS],
    pub ncpus: usize,
    pub cpus_dropped: usize,
    /// Spin-table `cpu-release-addr` of each CPU (0 = the CPU is started with PSCI).
    pub cpu_release: [u64; MAX_CPUS],
    /// `clock-frequency` of the timer node (0 = none): used when CNTFRQ_EL0 was not programmed by the firmware.
    pub timer_freq: u32,
    /// BCM2835 power management / watchdog block (reset and power off without PSCI).
    pub pm: Option<Region>,
    /// BCM2835 VideoCore mailbox (property channel: frame buffer, board information): drivers/vcfb.rs.
    pub mbox: Option<Region>,
    /// The DesignWare USB 2.0 OTG host (`brcm,bcm2708-usb`, Raspberry Pi 1-3): drivers/usb.rs.
    pub usb: Option<Region>,
    /// SDHCI controllers of the tree (Arasan / BCM2711 EMMC2 / BCM2712 SDIO / generic): see `SdhciDesc`.
    pub sdhci: [SdhciDesc; MAX_SDHCI],
    pub nsdhci: usize,
    /// BCM2835 SDHOST controller (the SD card slot of the Pi 1-3; not SDHCI-compatible).
    pub sdhost: Option<Region>,
    /// The first GPIO controller (PL061 / BCM2835) of the tree, and the pin + active-low flag of a `gpio-ir-receiver` node (drivers/ir.rs).
    pub gpio: Option<crate::drivers::ir_gpio::GpioDesc>,
    pub ir_gpio_pin: Option<(u32, bool)>,
    /// The tree has virtio-mmio transports (QEMU `virt`).
    pub virtio_mmio: bool,
    /// I2C controllers (`brcm,bcm2835-i2c`, `snps,designware-i2c`) and their client nodes (i2c.rs).
    pub i2c: [I2cCtl; MAX_I2C],
    pub ni2c: usize,
    pub i2c_clients: [I2cClient; MAX_I2C_CLIENTS],
    pub ni2c_clients: usize,
    pub bootargs: [u8; BOOTARGS_MAX],
    pub bootargs_len: usize,
    /// /chosen/linux,initrd-start and -end (QEMU `-initrd`): the cpio archive the boot loader placed in RAM.
    pub initrd: Option<Region>,
    /// /chosen/kaslr-seed (8 bytes, 0 = none) and /chosen/rng-seed (up to 32 bytes) the boot loader / QEMU provides: entropy
    /// for `rng` and the address-space randomisation (see hardening.rs).
    pub kaslr_seed: u64,
    pub rng_seed: [u8; 32],
    pub rng_seed_len: usize,
}

pub const MAX_I2C: usize = 8;
pub const MAX_I2C_CLIENTS: usize = 8;

/// One I2C controller node: registers, `clock-frequency` (bus speed, 0 = default), GIC interrupt id (0 = none), DesignWare (else BSC).
#[derive(Clone, Copy, Debug, Default)]
pub struct I2cCtl {
    pub region: Region,
    pub clock_hz: u32,
    pub irq: u32,
    pub designware: bool,
}

/// A child node of an I2C controller: controller index, 7-bit address, kind (1 Goodix, 2 FocalTech FT5x06).
#[derive(Clone, Copy, Debug, Default)]
pub struct I2cClient {
    pub ctl: u8,
    pub addr: u16,
    pub kind: u8,
}

/// One SDHCI controller node with the properties of the Linux mmc bindings that the driver honours.
#[derive(Clone, Copy, Debug)]
pub struct SdhciDesc {
    pub region: Region,
    pub kind: SdhciKind,
    /// `bus-width` (1, 4 or 8); 0 = not given (the controller's capability register decides).
    pub bus_width: u8,
    /// `max-frequency` in Hz, 0 = not given.
    pub max_freq: u32,
    /// `non-removable` (an eMMC soldered to the board, or the SDIO WiFi chip of the Pi).
    pub non_removable: bool,
    /// `mmc-hs200-1_8v`
    pub hs200: bool,
    /// `no-1-8-v`
    pub no_1_8v: bool,
    /// `sd-uhs-sdr50` (1), `sd-uhs-sdr104` (2), `sd-uhs-ddr50` (4): the board can run SD cards in that UHS-I mode (1.8 V I/O wired).
    pub sd_uhs: u8,
    /// `no-sd` / `no-mmc`: do not probe for that kind of card.
    pub no_sd: bool,
    pub no_mmc: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdhciKind {
    /// BCM2835 "mmc" (Pi 1-3 Arasan wrapper): 32-bit register access, no usable capability clock.
    Bcm2835,
    /// BCM2711 EMMC2 (Pi 4).
    Bcm2711,
    /// BCM2712 / Broadcom STB SDHCI (Pi 5).
    Brcmstb,
    /// Any other node with a standard SDHCI register set (`arasan,sdhci-*`, `snps,dwcmshc-sdhci`, `generic-sdhci`, ...):
    /// clocks, pads, PHY and regulators are expected to have been set up by the boot firmware.
    Generic,
}

impl Platform {
    pub fn memory(&self) -> &[Region] {
        &self.mem[..self.nmem]
    }

    pub fn reserved(&self) -> &[Region] {
        &self.reserved[..self.nreserved]
    }

    pub fn cpus(&self) -> &[u64] {
        &self.cpus[..self.ncpus]
    }

    pub fn bootargs(&self) -> &str {
        core::str::from_utf8(&self.bootargs[..self.bootargs_len]).unwrap_or("")
    }

    /// Append `arg` to the boot arguments (when it fits).
    pub fn add_arg(&mut self, arg: &[u8]) {
        let sep = (self.bootargs_len != 0) as usize;
        if self.bootargs_len + sep + arg.len() > BOOTARGS_MAX {
            return;
        }
        if sep == 1 {
            self.bootargs[self.bootargs_len] = b' ';
        }
        self.bootargs[self.bootargs_len + sep..self.bootargs_len + sep + arg.len()].copy_from_slice(arg);
        self.bootargs_len += sep + arg.len();
    }

    /// GRUB's arm64 `linux` does not hand its command line to a kernel without an EFI stub, so a menu entry can instead
    /// append a tiny cpio to the initrd list holding files named `arm64-bootarg/<option>`: scan the tail of the initramfs
    /// for such names (cpio newc names are NUL terminated) and treat them as boot arguments.
    pub fn args_from_initrd(&mut self) {
        const TAG: &[u8] = b"arm64-bootarg/";
        let Some(r) = self.initrd else { return };
        let n = r.len.min(16384) as usize;
        let tail = unsafe { core::slice::from_raw_parts(crate::mm::paging::phys_to_virt(r.start + r.len - n as u64) as *const u8, n) };
        let mut i = 0;
        while i + TAG.len() < n {
            if &tail[i..i + TAG.len()] == TAG {
                let st = i + TAG.len();
                let mut e = st;
                while e < n && (0x21..0x7f).contains(&tail[e]) {
                    e += 1;
                }
                if e > st && e < n && tail[e] == 0 {
                    let mut a = [0u8; 64];
                    let l = (e - st).min(64);
                    a[..l].copy_from_slice(&tail[st..st + l]);
                    if !self.has_arg(core::str::from_utf8(&a[..l]).unwrap_or("")) {
                        self.add_arg(&a[..l]);
                    }
                }
                i = e;
            } else {
                i += 1;
            }
        }
    }

    /// Is the word `opt` on the kernel command line?
    pub fn has_arg(&self, opt: &str) -> bool {
        self.bootargs().split_ascii_whitespace().any(|w| w == opt)
    }
}

/// Properties of one open node that the classification needs.
#[derive(Clone, Copy)]
struct Node<'a> {
    name: &'a [u8],
    /// `#address-cells` / `#size-cells` this node gives its children (specification defaults: 2 and 1).
    addr_cells: u32,
    size_cells: u32,
    compatible: &'a [u8],
    device_type: &'a [u8],
    status: &'a [u8],
    reg: &'a [u8],
    interrupts: &'a [u8],
    gpios: &'a [u8],
    method: &'a [u8],
    redist_regions: u32,
    ranges: &'a [u8],
    has_ranges: bool,
    enable_method: &'a [u8],
    release: &'a [u8],
    clock_freq: u32,
    skip_init: bool,
    bus_width: u32,
    max_freq: u32,
    /// mmc binding flags: 1 non-removable, 2 mmc-hs200-1_8v, 4 no-1-8-v, 8 no-sd, 16 no-mmc
    mmc_flags: u8,
    /// sd-uhs-sdr50 = 1, sd-uhs-sdr104 = 2, sd-uhs-ddr50 = 4
    sd_uhs: u8,
    done: bool,
}

impl<'a> Node<'a> {
    fn new(name: &'a [u8]) -> Self {
        Node {
            name,
            addr_cells: 2,
            size_cells: 1,
            compatible: &[],
            device_type: &[],
            status: &[],
            reg: &[],
            interrupts: &[],
            gpios: &[],
            method: &[],
            redist_regions: 1,
            ranges: &[],
            has_ranges: false,
            enable_method: &[],
            release: &[],
            clock_freq: 0,
            skip_init: false,
            bus_width: 0,
            max_freq: 0,
            mmc_flags: 0,
            sd_uhs: 0,
            done: false,
        }
    }

    fn enabled(&self) -> bool {
        let s = fdt::cstr(self.status);
        self.status.is_empty() || s == b"okay" || s == b"ok"
    }

    /// The node name without its unit address.
    fn base_name(&self) -> &'a [u8] {
        let n = self.name.iter().position(|&b| b == b'@').unwrap_or(self.name.len());
        &self.name[..n]
    }
}

fn region(start: u64, len: u64) -> Option<Region> {
    if len == 0 {
        return None;
    }
    start.checked_add(len)?;
    Some(Region { start, len })
}

struct Probe<'a> {
    p: Platform,
    have_uart: bool,
    have_gic: bool,
    have_timer: bool,
    local: Option<Region>,
    /// (parent node name, node name, registers, kind, skip-init)
    uarts: [(&'a [u8], &'a [u8], Region, UartKind, bool); MAX_UARTS],
    nuarts: usize,
    /// GIC interrupt ID of each UART (0 = none), parallel to `uarts`.
    uart_irqs: [u32; MAX_UARTS],
    stdout: &'a [u8],
    root_compat: &'a [u8],
}

/// Translate `addr` (of the child bus of `bus`) to the address space of `bus`'s parent through `bus`' `ranges`.
/// No `ranges` property: unchanged (the bus is not a translating one); an empty one: identity.
fn translate(bus: &Node, parent_cells: u32, addr: u64, size: u64) -> Option<u64> {
    if !bus.has_ranges || bus.ranges.is_empty() {
        return Some(addr);
    }
    let (cc, sc) = (bus.addr_cells, bus.size_cells);
    if !(1..=2).contains(&cc) || !(1..=2).contains(&parent_cells) || sc > 2 {
        return None;
    }
    let per = (cc + parent_cells + sc) as usize;
    let mut i = 0;
    while (i + 1) * per * 4 <= bus.ranges.len() {
        let child = fdt::cells(bus.ranges, i * per, cc)?;
        let parent = fdt::cells(bus.ranges, i * per + cc as usize, parent_cells)?;
        let len = fdt::cells(bus.ranges, i * per + (cc + parent_cells) as usize, sc)?;
        if addr >= child && addr.checked_add(size)? <= child.checked_add(len)? {
            return parent.checked_add(addr - child);
        }
        i += 1;
    }
    None
}

impl<'a> Probe<'a> {
    /// A child of an I2C controller node that a touch driver knows (Goodix GT911, FocalTech FT5x06 / edt-ft5406).
    fn i2c_client(&mut self, parent: &Node<'a>, n: &Node<'a>) {
        let ctl_ok = fdt::has_string(parent.compatible, b"brcm,bcm2835-i2c") || fdt::has_string(parent.compatible, b"snps,designware-i2c");
        let kind = if fdt::has_string(n.compatible, b"goodix,gt911") || fdt::has_string(n.compatible, b"goodix,gt9271") || fdt::has_string(n.compatible, b"goodix,gt928") {
            1
        } else if fdt::has_string(n.compatible, b"edt,edt-ft5406") || fdt::has_string(n.compatible, b"focaltech,ft5426") || fdt::has_string(n.compatible, b"edt,edt-ft5306") {
            2
        } else {
            0
        };
        // the controller is the last I2C node classified: its children follow it directly
        let (Some(addr), true, true) = (fdt::cells(n.reg, 0, 1), ctl_ok && kind != 0, self.p.ni2c > 0) else { return };
        if addr > 0x7f || self.p.ni2c_clients >= MAX_I2C_CLIENTS {
            return;
        }
        self.p.i2c_clients[self.p.ni2c_clients] = I2cClient { ctl: (self.p.ni2c - 1) as u8, addr: addr as u16, kind };
        self.p.ni2c_clients += 1;
    }

    /// All properties of `stack[depth]` have been seen (its first child starts, or it ends).
    fn classify(&mut self, stack: &[Node<'a>], depth: usize) -> Result<(), Error> {
        let n = &stack[depth];
        if depth == 0 || !n.enabled() {
            return Ok(());
        }
        let parent = &stack[depth - 1];
        if depth == 2 {
            if parent.name == b"cpus" && fdt::cstr(n.device_type) == b"cpu" {
                if !(1..=2).contains(&parent.addr_cells) {
                    return Err(Error::Invalid("/cpus #address-cells"));
                }
                let id = fdt::cells(n.reg, 0, parent.addr_cells).ok_or(Error::Invalid("cpu reg"))?;
                if self.p.cpus[..self.p.ncpus].contains(&id) {
                    return Err(Error::Invalid("duplicate cpu"));
                }
                if self.p.ncpus < MAX_CPUS {
                    // spin-table: cpu-release-addr is a 64-bit value (two cells; a single cell is accepted too)
                    if fdt::cstr(n.enable_method) == b"spin-table" {
                        let rel = match n.release.len() {
                            4 => fdt::be32(n.release, 0).map(u64::from),
                            8 => fdt::be64(n.release, 0),
                            _ => None,
                        };
                        self.p.cpu_release[self.p.ncpus] = rel.ok_or(Error::Invalid("cpu-release-addr"))?;
                    }
                    self.p.cpus[self.p.ncpus] = id;
                    self.p.ncpus += 1;
                } else {
                    self.p.cpus_dropped += 1;
                }
                return Ok(());
            } else if parent.name == b"reserved-memory" {
                if !n.reg.is_empty() {
                    let reg = |i: usize| {
                        fdt::reg(n.reg, parent.addr_cells, parent.size_cells, i).and_then(|(a, s)| region(a, s))
                    };
                    let mut i = 0;
                    while let Some(r) = reg(i) {
                        self.reserve(r);
                        i += 1;
                    }
                }
                return Ok(());
            }
        }
        if depth == 3 {
            self.i2c_client(parent, n);
            return Ok(());
        }
        if depth != 1 && depth != 2 {
            return Ok(());
        }
        // Depth 2 devices sit on a bus node (/soc): translate through its `ranges`.  The bus' parent is the root.
        let bus_ok = depth == 1 || (parent.has_ranges && !parent.name.starts_with(b"memory"));
        if !bus_ok {
            return Ok(());
        }
        let root_cells = stack[0].addr_cells;
        let reg = |i: usize| {
            fdt::reg(n.reg, parent.addr_cells, parent.size_cells, i).and_then(|(a, s)| {
                let a = if depth == 2 { translate(parent, root_cells, a, s)? } else { a };
                region(a, s)
            })
        };
        let pname: &[u8] = if depth == 2 { parent.name } else { &[] };
        if depth == 1 && fdt::cstr(n.device_type) == b"memory" && n.base_name() == b"memory" {
            let mut i = 0;
            while let Some(r) = reg(i) {
                if self.p.mem[..self.p.nmem].iter().any(|m| r.start < m.end() && m.start < r.end()) {
                    return Err(Error::Invalid("overlapping memory regions"));
                }
                if self.p.nmem < MAX_MEM {
                    self.p.mem[self.p.nmem] = r;
                    self.p.nmem += 1;
                } else {
                    self.p.mem_dropped += 1;
                }
                i += 1;
            }
        } else if fdt::has_string(n.compatible, b"arm,pl011") || fdt::has_string(n.compatible, b"brcm,bcm2835-aux-uart") {
            let r = reg(0).ok_or(Error::Invalid("uart reg"))?;
            if self.nuarts < MAX_UARTS {
                let kind = if fdt::has_string(n.compatible, b"arm,pl011") { UartKind::Pl011 } else { UartKind::Aux };
                self.uarts[self.nuarts] = (pname, n.name, r, kind, n.skip_init);
                // `interrupts` = <type number flags>; type 0 is an SPI (GIC interrupt ID = 32 + number)
                self.uart_irqs[self.nuarts] = match (fdt::be32(n.interrupts, 0), fdt::be32(n.interrupts, 4)) {
                    (Some(0), Some(num)) => num.saturating_add(32),
                    _ => 0,
                };
                self.nuarts += 1;
            }
        } else if depth == 2 && (fdt::has_string(n.compatible, b"brcm,bcm2835-i2c") || fdt::has_string(n.compatible, b"snps,designware-i2c")) {
            if let (Some(r), true) = (reg(0), self.p.ni2c < MAX_I2C) {
                let irq = if fdt::be32(n.interrupts, 0) == Some(0) { fdt::be32(n.interrupts, 4).map_or(0, |v| v.saturating_add(32)) } else { 0 };
                self.p.i2c[self.p.ni2c] = I2cCtl { region: r, clock_hz: n.clock_freq, irq, designware: fdt::has_string(n.compatible, b"snps,designware-i2c") };
                self.p.ni2c += 1;
            }
        } else if fdt::has_string(n.compatible, b"virtio,mmio") {
            self.p.virtio_mmio = true;
        } else if fdt::has_string(n.compatible, b"brcm,bcm2835-pm") || fdt::has_string(n.compatible, b"brcm,bcm2835-pm-wdt") {
            if self.p.pm.is_none() {
                self.p.pm = reg(0);
            }
        } else if fdt::has_string(n.compatible, b"brcm,bcm2708-usb") || fdt::has_string(n.compatible, b"brcm,bcm2835-usb") {
            if self.p.usb.is_none() {
                self.p.usb = reg(0);
            }
        } else if fdt::has_string(n.compatible, b"brcm,bcm2835-mbox") {
            if self.p.mbox.is_none() {
                self.p.mbox = reg(0);
            }
        } else if fdt::has_string(n.compatible, b"brcm,bcm2835-sdhost") {
            if self.p.sdhost.is_none() {
                self.p.sdhost = reg(0);
            }
        } else if let Some(kind) = crate::drivers::ir_gpio::kind_of(n.compatible) {
            if self.p.gpio.is_none() {
                self.p.gpio = reg(0).map(|region| crate::drivers::ir_gpio::GpioDesc { region, kind, irqs: crate::drivers::ir_gpio::parse_irqs(n.interrupts) });
            }
        } else if fdt::has_string(n.compatible, b"gpio-ir-receiver") {
            // gpios = <&controller pin flags>: bit 0 of flags = GPIO_ACTIVE_LOW
            if let (Some(pin), Some(flags)) = (fdt::be32(n.gpios, 4), fdt::be32(n.gpios, 8)) {
                self.p.ir_gpio_pin = Some((pin, flags & 1 != 0));
            }
        } else if let Some(kind) = sdhci_kind(n.compatible) {
            // (the Pi 3 tree has the same controller twice, "mmc" and "mmcnr", of which at most one is enabled)
            if let Some(r) = reg(0).filter(|r| !self.p.sdhci[..self.p.nsdhci].iter().any(|o| o.region.start == r.start)) {
                if self.p.nsdhci < MAX_SDHCI {
                    self.p.sdhci[self.p.nsdhci] = SdhciDesc {
                        region: r,
                        kind,
                        bus_width: if matches!(n.bus_width, 1 | 4 | 8) { n.bus_width as u8 } else { 0 },
                        max_freq: n.max_freq,
                        non_removable: n.mmc_flags & 1 != 0,
                        hs200: n.mmc_flags & 2 != 0,
                        no_1_8v: n.mmc_flags & 4 != 0,
                        sd_uhs: n.sd_uhs,
                        no_sd: n.mmc_flags & 8 != 0,
                        no_mmc: n.mmc_flags & 16 != 0,
                    };
                    self.p.nsdhci += 1;
                }
            }
        } else if fdt::has_string(n.compatible, b"brcm,bcm2836-l1-intc") {
            // Present on the Pi 4 tree too, next to the real GIC-400: only used when no GIC node exists (Pi 3).
            let base = reg(0).ok_or(Error::Invalid("bcm2836-l1-intc reg"))?;
            if base.len < 0x100 {
                return Err(Error::Invalid("bcm2836-l1-intc reg"));
            }
            self.local = Some(base);
        } else if fdt::has_string(n.compatible, b"arm,gic-v3") {
            if !self.have_gic {
                let dist = reg(0).ok_or(Error::Invalid("gic-v3 reg"))?;
                let mut redist = [Region::default(); MAX_REDIST];
                let nredist = (n.redist_regions as usize).clamp(1, MAX_REDIST);
                for (i, r) in redist.iter_mut().enumerate().take(nredist) {
                    *r = reg(1 + i).ok_or(Error::Invalid("gic-v3 redistributor reg"))?;
                }
                self.p.gic = Gic::V3 { dist, redist, nredist };
                self.have_gic = true;
            }
        } else if fdt::has_string(n.compatible, b"arm,cortex-a15-gic")
            || fdt::has_string(n.compatible, b"arm,gic-400")
            || fdt::has_string(n.compatible, b"arm,cortex-a9-gic")
        {
            if !self.have_gic {
                let dist = reg(0).ok_or(Error::Invalid("gic-v2 reg"))?;
                let cpu = reg(1).ok_or(Error::Invalid("gic-v2 cpu interface reg"))?;
                self.p.gic = Gic::V2 { dist, cpu };
                self.have_gic = true;
            }
        } else if fdt::has_string(n.compatible, b"arm,armv7-timer") && fdt::be32(n.interrupts, 0).is_some_and(|_| n.interrupts.len() == 32) {
            // Two interrupt cells (BCM2836 local interrupt controller): lines 0..3 = secure physical, non-secure
            // physical, virtual, hypervisor timer.  Reported as "irq numbers" of that controller.
            let line = |i: usize| fdt::be32(n.interrupts, i * 8).ok_or(Error::Invalid("timer interrupts"));
            self.p.timer_phys_irq = line(1)?;
            self.p.timer_virt_irq = line(2)?;
            if self.p.timer_virt_irq > 3 {
                return Err(Error::Invalid("timer interrupt"));
            }
            self.p.timer_freq = n.clock_freq;
            self.have_timer = true;
        } else if fdt::has_string(n.compatible, b"arm,armv8-timer") {
            // Four interrupts of three cells (type, number, flags): secure physical, non-secure physical,
            // virtual, hypervisor.  Type 1 = PPI: interrupt ID 16 + number.
            let ppi = |i: usize| -> Result<u32, Error> {
                let kind = fdt::be32(n.interrupts, i * 12).ok_or(Error::Invalid("timer interrupts"))?;
                let num = fdt::be32(n.interrupts, i * 12 + 4).ok_or(Error::Invalid("timer interrupts"))?;
                if kind != 1 || num >= 16 {
                    return Err(Error::Invalid("timer interrupt is not a PPI"));
                }
                Ok(16 + num)
            };
            self.p.timer_phys_irq = ppi(1)?;
            self.p.timer_virt_irq = ppi(2)?;
            self.p.timer_freq = n.clock_freq;
            self.have_timer = true;
        } else if fdt::has_string(n.compatible, b"arm,psci-1.0") || fdt::has_string(n.compatible, b"arm,psci-0.2") {
            self.p.psci = match fdt::cstr(n.method) {
                b"hvc" => Some(PsciMethod::Hvc),
                b"smc" => Some(PsciMethod::Smc),
                _ => return Err(Error::Invalid("psci method")),
            };
        }
        Ok(())
    }

    fn reserve(&mut self, r: Region) {
        // A full table drops the entry: reservations are advisory for phase 1 (nothing on QEMU virt).
        if self.p.nreserved < MAX_RESERVED {
            self.p.reserved[self.p.nreserved] = r;
            self.p.nreserved += 1;
        }
    }
}

/// A one- or two-cell address property of /chosen.
fn initrd_cell(value: &[u8]) -> Option<u64> {
    match value.len() {
        4 => fdt::be32(value, 0).map(u64::from),
        8 => Some(u64::from(fdt::be32(value, 0)?) << 32 | u64::from(fdt::be32(value, 4)?)),
        _ => None,
    }
}

/// Which SDHCI flavour a node's `compatible` list names (Linux `sdhci-*` driver match tables), if any.
fn sdhci_kind(compat: &[u8]) -> Option<SdhciKind> {
    let any = |list: &[&str]| list.iter().any(|c| fdt::has_string(compat, c.as_bytes()));
    if any(&["brcm,bcm2711-emmc2"]) {
        Some(SdhciKind::Bcm2711)
    } else if any(&["brcm,bcm2712-sdhci", "brcm,sdhci-brcmstb", "brcm,bcm7216-sdhci", "brcm,bcm74165b0-sdhci"]) {
        Some(SdhciKind::Brcmstb)
    } else if any(&["brcm,bcm2835-sdhci", "brcm,bcm2835-mmc"]) {
        Some(SdhciKind::Bcm2835)
    } else if any(&[
        "arasan,sdhci-8.9a",
        "arasan,sdhci-4.9a",
        "arasan,sdhci-5.1",
        "xlnx,zynqmp-8.9a",
        "rockchip,rk3399-sdhci-5.1",
        "rockchip,rk3568-dwcmshc",
        "snps,dwcmshc-sdhci",
        "generic-sdhci",
        "sdhci",
    ]) {
        Some(SdhciKind::Generic)
    } else {
        None
    }
}

fn u32_prop(value: &[u8]) -> Option<u32> {
    if value.len() == 4 { fdt::be32(value, 0) } else { None }
}

/// The value of /aliases/<name>, if any.
fn alias<'a>(fdt: &Fdt<'a>, name: &[u8]) -> Result<Option<&'a [u8]>, Error> {
    let (mut depth, mut inside) = (0usize, false);
    for t in fdt.tokens() {
        match t? {
            Token::Begin(n) => {
                depth += 1;
                inside = depth == 2 && n == b"aliases";
            }
            Token::End => {
                depth -= 1; // the iterator guarantees balance
                inside = false;
            }
            Token::Prop(k, v) if inside && depth == 2 && k == name => return Ok(Some(fdt::cstr(v))),
            Token::Prop(..) => {}
        }
    }
    Ok(None)
}

pub fn probe(fdt: &Fdt) -> Result<Platform, Error> {
    let mut pr = Probe {
        p: Platform {
            mem: [Region::default(); MAX_MEM],
            nmem: 0,
            mem_dropped: 0,
            reserved: [Region::default(); MAX_RESERVED],
            nreserved: 0,
            uart: Region::default(),
            uart_is_stdout: false,
            uart_kind: UartKind::Pl011,
            uart_skip_init: false,
            uart_irq: 0,
            gps_uart: None,
            soc: Soc::Generic,
            gic: Gic::V2 { dist: Region::default(), cpu: Region::default() },
            timer_virt_irq: 0,
            timer_phys_irq: 0,
            psci: None,
            cpus: [0; MAX_CPUS],
            ncpus: 0,
            cpus_dropped: 0,
            cpu_release: [0; MAX_CPUS],
            timer_freq: 0,
            pm: None,
            mbox: None,
            usb: None,
            sdhci: [SdhciDesc {
                region: Region { start: 0, len: 0 },
                kind: SdhciKind::Bcm2835,
                bus_width: 0,
                max_freq: 0,
                non_removable: false,
                hs200: false,
                no_1_8v: false,
                sd_uhs: 0,
                no_sd: false,
                no_mmc: false,
            }; MAX_SDHCI],
            nsdhci: 0,
            sdhost: None,
            gpio: None,
            ir_gpio_pin: None,
            virtio_mmio: false,
            i2c: [I2cCtl { region: Region { start: 0, len: 0 }, clock_hz: 0, irq: 0, designware: false }; MAX_I2C],
            ni2c: 0,
            i2c_clients: [I2cClient { ctl: 0, addr: 0, kind: 0 }; MAX_I2C_CLIENTS],
            ni2c_clients: 0,
            bootargs: [0; BOOTARGS_MAX],
            bootargs_len: 0,
            initrd: None,
            kaslr_seed: 0,
            rng_seed: [0; 32],
            rng_seed_len: 0,
        },
        have_uart: false,
        have_gic: false,
        have_timer: false,
        local: None,
        uarts: [(&[], &[], Region::default(), UartKind::Pl011, false); MAX_UARTS],
        nuarts: 0,
        uart_irqs: [0; MAX_UARTS],
        stdout: &[],
        root_compat: &[],
    };
    for (a, s) in fdt.reservations().take(MAX_RESERVED) {
        if let Some(r) = region(a, s) {
            pr.reserve(r);
        }
    }

    let (mut initrd_start, mut initrd_end) = (None, None);
    let mut stack = [Node::new(&[]); TRACK_DEPTH];
    // Number of open nodes; nodes at index >= TRACK_DEPTH are not tracked.
    let mut depth = 0usize;
    for t in fdt.tokens() {
        match t? {
            Token::Begin(name) => {
                // The parent's properties are complete (properties precede child nodes).
                if depth >= 1 && depth <= TRACK_DEPTH && !stack[depth - 1].done {
                    stack[depth - 1].done = true;
                    pr.classify(&stack, depth - 1)?;
                }
                if depth < TRACK_DEPTH {
                    stack[depth] = Node::new(name);
                }
                depth += 1;
            }
            Token::End => {
                depth -= 1; // the iterator guarantees balance
                if depth < TRACK_DEPTH && !stack[depth].done {
                    stack[depth].done = true;
                    pr.classify(&stack, depth)?;
                }
            }
            Token::Prop(key, value) => {
                if depth == 0 || depth > TRACK_DEPTH {
                    continue;
                }
                let n = &mut stack[depth - 1];
                if n.done {
                    // A property after a child node: not allowed by the format.
                    return Err(Error::BadStruct);
                }
                match key {
                    b"#address-cells" => n.addr_cells = u32_prop(value).ok_or(Error::Invalid("#address-cells"))?,
                    b"#size-cells" => n.size_cells = u32_prop(value).ok_or(Error::Invalid("#size-cells"))?,
                    b"compatible" => {
                        n.compatible = value;
                        if depth == 1 {
                            pr.root_compat = value;
                        }
                    }
                    b"device_type" => n.device_type = value,
                    b"status" => n.status = value,
                    b"reg" => n.reg = value,
                    b"interrupts" => n.interrupts = value,
                    b"gpios" => n.gpios = value,
                    b"method" => n.method = value,
                    b"ranges" => {
                        n.ranges = value;
                        n.has_ranges = true;
                    }
                    b"enable-method" => n.enable_method = value,
                    b"cpu-release-addr" => n.release = value,
                    b"clock-frequency" => n.clock_freq = u32_prop(value).unwrap_or(0),
                    b"skip-init" => n.skip_init = true,
                    b"bus-width" => n.bus_width = u32_prop(value).unwrap_or(0),
                    b"max-frequency" => n.max_freq = u32_prop(value).unwrap_or(0),
                    b"non-removable" => n.mmc_flags |= 1,
                    b"mmc-hs200-1_8v" => n.mmc_flags |= 2,
                    b"no-1-8-v" => n.mmc_flags |= 4,
                    b"no-sd" => n.mmc_flags |= 8,
                    b"no-mmc" => n.mmc_flags |= 16,
                    b"sd-uhs-sdr50" => n.sd_uhs |= 1,
                    b"sd-uhs-sdr104" => n.sd_uhs |= 2,
                    b"sd-uhs-ddr50" => n.sd_uhs |= 4,
                    b"#redistributor-regions" => {
                        n.redist_regions = u32_prop(value).ok_or(Error::Invalid("#redistributor-regions"))?
                    }
                    b"bootargs" if depth == 2 && n.name == b"chosen" => {
                        let s = fdt::cstr(value);
                        let len = s.len().min(BOOTARGS_MAX);
                        pr.p.bootargs[..len].copy_from_slice(&s[..len]);
                        // Only printable ASCII reaches the console and the option parser.
                        for b in &mut pr.p.bootargs[..len] {
                            if !(0x20..0x7f).contains(b) {
                                *b = b'?';
                            }
                        }
                        pr.p.bootargs_len = len;
                    }
                    b"stdout-path" if depth == 2 && n.name == b"chosen" => pr.stdout = fdt::cstr(value),
                    b"kaslr-seed" if depth == 2 && n.name == b"chosen" => {
                        pr.p.kaslr_seed = value.iter().take(8).fold(0u64, |a, &b| a << 8 | b as u64);
                    }
                    b"rng-seed" if depth == 2 && n.name == b"chosen" => {
                        let l = value.len().min(32);
                        pr.p.rng_seed[..l].copy_from_slice(&value[..l]);
                        pr.p.rng_seed_len = l;
                    }
                    b"linux,initrd-start" if depth == 2 && n.name == b"chosen" => initrd_start = initrd_cell(value),
                    b"linux,initrd-end" if depth == 2 && n.name == b"chosen" => initrd_end = initrd_cell(value),
                    _ => {}
                }
            }
        }
    }

    if let (Some(s), Some(e)) = (initrd_start, initrd_end) {
        if e > s {
            pr.p.initrd = region(s, e - s);
        }
    }

    // The console: /chosen/stdout-path ("path[:options]" or "alias[:options]"), else the first PL011.
    let mut path = pr.stdout;
    if let Some(colon) = path.iter().position(|&b| b == b':') {
        path = &path[..colon];
    }
    if !path.is_empty() && path[0] != b'/' {
        path = alias(fdt, path)?.unwrap_or(&[]);
    }
    for (ui, &(pname, name, r, kind, skip)) in pr.uarts[..pr.nuarts].iter().enumerate() {
        let flat = pname.is_empty() && path.len() == name.len() + 1 && path.first() == Some(&b'/') && &path[1..] == name;
        let nested = !pname.is_empty()
            && path.len() == pname.len() + name.len() + 2
            && path.first() == Some(&b'/')
            && &path[1..1 + pname.len()] == pname
            && path[1 + pname.len()] == b'/'
            && &path[2 + pname.len()..] == name;
        if flat || nested {
            pr.p.uart = r;
            pr.p.uart_kind = kind;
            pr.p.uart_skip_init = skip;
            pr.p.uart_irq = pr.uart_irqs[ui];
            pr.p.uart_is_stdout = true;
            pr.have_uart = true;
        }
    }
    if !pr.have_uart && pr.nuarts > 0 {
        pr.p.uart = pr.uarts[0].2;
        pr.p.uart_kind = pr.uarts[0].3;
        pr.p.uart_skip_init = pr.uarts[0].4;
        pr.p.uart_irq = pr.uart_irqs[0];
        pr.have_uart = true;
    }
    // The GPS UART: the first PL011 that is not the console.
    for (ui, u) in pr.uarts[..pr.nuarts].iter().enumerate() {
        if u.3 == UartKind::Pl011 && u.2.start != pr.p.uart.start {
            pr.p.gps_uart = Some((u.2, pr.uart_irqs[ui]));
            break;
        }
    }
    pr.p.soc = if fdt::has_string(pr.root_compat, b"brcm,bcm2712") {
        Soc::Bcm2712
    } else if fdt::has_string(pr.root_compat, b"brcm,bcm2711") {
        Soc::Bcm2711
    } else if ["brcm,bcm2835", "brcm,bcm2836", "brcm,bcm2837"].iter().any(|c| fdt::has_string(pr.root_compat, c.as_bytes())) {
        Soc::Bcm283x
    } else {
        Soc::Generic
    };

    if !pr.have_uart {
        return Err(Error::Missing("PL011 uart"));
    }
    if pr.p.nmem == 0 {
        return Err(Error::Missing("memory"));
    }
    if !pr.have_gic {
        if let Some(base) = pr.local {
            pr.p.gic = Gic::Local { base };
            pr.have_gic = true;
        }
    }
    if !pr.have_gic {
        return Err(Error::Missing("GIC"));
    }
    if !pr.have_timer {
        return Err(Error::Missing("arm,armv8-timer"));
    }
    // The timer interrupt numbers mean something different on the two kinds of controller: lines 0..3 of the BCM2836
    // local controller, or PPI interrupt IDs 16..31 of a GIC.  A tree that mixes them is not usable.
    let local = matches!(pr.p.gic, Gic::Local { .. });
    let ok = |irq: u32| if local { irq <= 3 } else { (16..32).contains(&irq) };
    if !ok(pr.p.timer_virt_irq) || !ok(pr.p.timer_phys_irq) {
        return Err(Error::Invalid("timer interrupt does not match the interrupt controller"));
    }
    if pr.p.ncpus == 0 {
        return Err(Error::Missing("cpus"));
    }
    Ok(pr.p)
}
