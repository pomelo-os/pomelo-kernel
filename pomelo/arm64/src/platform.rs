// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! What the kernel needs to know about the machine, read from the device tree in one pass: RAM, reserved
//! ranges, /chosen (bootargs, stdout-path), the PL011 console, the GIC, the generic timer, PSCI and the CPUs.
//!
//! Like `fdt`, this file depends on nothing else (no allocation, fixed-size tables) and is fuzzed on the host.
//! Everything read here is untrusted: counts are capped, ranges are checked for overflow and overlap.
//!
//! Limits of phase 1 (docs/arm64.md): devices are only looked for directly under the root node (true on QEMU
//! `virt`; boards that put them under /soc with a `ranges` translation are not handled), `interrupts` is
//! decoded as the three-cell GIC form without following `interrupt-parent`.

use crate::fdt::{self, Error, Fdt, Token};

pub const MAX_MEM: usize = 8;
pub const MAX_RESERVED: usize = 16;
pub const MAX_CPUS: usize = 8;
pub const MAX_REDIST: usize = 4;
pub const BOOTARGS_MAX: usize = 256;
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
    pub gic: Gic,
    /// Interrupt IDs of the virtual and the non-secure physical EL1 timer.
    pub timer_virt_irq: u32,
    pub timer_phys_irq: u32,
    pub psci: Option<PsciMethod>,
    /// MPIDR affinity of each CPU, in device tree order.
    pub cpus: [u64; MAX_CPUS],
    pub ncpus: usize,
    pub cpus_dropped: usize,
    pub bootargs: [u8; BOOTARGS_MAX],
    pub bootargs_len: usize,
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
    method: &'a [u8],
    redist_regions: u32,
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
            method: &[],
            redist_regions: 1,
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
    uarts: [(&'a [u8], Region); MAX_UARTS],
    nuarts: usize,
    stdout: &'a [u8],
}

impl<'a> Probe<'a> {
    /// All properties of `stack[depth]` have been seen (its first child starts, or it ends).
    fn classify(&mut self, stack: &[Node<'a>], depth: usize) -> Result<(), Error> {
        let n = &stack[depth];
        if depth == 0 || !n.enabled() {
            return Ok(());
        }
        let parent = &stack[depth - 1];
        let reg = |i: usize| {
            fdt::reg(n.reg, parent.addr_cells, parent.size_cells, i).and_then(|(a, s)| region(a, s))
        };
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
                    self.p.cpus[self.p.ncpus] = id;
                    self.p.ncpus += 1;
                } else {
                    self.p.cpus_dropped += 1;
                }
            } else if parent.name == b"reserved-memory" && !n.reg.is_empty() {
                let mut i = 0;
                while let Some(r) = reg(i) {
                    self.reserve(r);
                    i += 1;
                }
            }
            return Ok(());
        }
        if depth != 1 {
            return Ok(());
        }
        if fdt::cstr(n.device_type) == b"memory" && n.base_name() == b"memory" {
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
        } else if fdt::has_string(n.compatible, b"arm,pl011") {
            let r = reg(0).ok_or(Error::Invalid("pl011 reg"))?;
            if self.nuarts < MAX_UARTS {
                self.uarts[self.nuarts] = (n.name, r);
                self.nuarts += 1;
            }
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
            gic: Gic::V2 { dist: Region::default(), cpu: Region::default() },
            timer_virt_irq: 0,
            timer_phys_irq: 0,
            psci: None,
            cpus: [0; MAX_CPUS],
            ncpus: 0,
            cpus_dropped: 0,
            bootargs: [0; BOOTARGS_MAX],
            bootargs_len: 0,
        },
        have_uart: false,
        have_gic: false,
        have_timer: false,
        uarts: [(&[], Region::default()); MAX_UARTS],
        nuarts: 0,
        stdout: &[],
    };
    for (a, s) in fdt.reservations().take(MAX_RESERVED) {
        if let Some(r) = region(a, s) {
            pr.reserve(r);
        }
    }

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
                    b"compatible" => n.compatible = value,
                    b"device_type" => n.device_type = value,
                    b"status" => n.status = value,
                    b"reg" => n.reg = value,
                    b"interrupts" => n.interrupts = value,
                    b"method" => n.method = value,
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
                    _ => {}
                }
            }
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
    for &(name, r) in &pr.uarts[..pr.nuarts] {
        if path.len() == name.len() + 1 && path[0] == b'/' && &path[1..] == name {
            pr.p.uart = r;
            pr.p.uart_is_stdout = true;
            pr.have_uart = true;
        }
    }
    if !pr.have_uart && pr.nuarts > 0 {
        pr.p.uart = pr.uarts[0].1;
        pr.have_uart = true;
    }

    if !pr.have_uart {
        return Err(Error::Missing("PL011 uart"));
    }
    if pr.p.nmem == 0 {
        return Err(Error::Missing("memory"));
    }
    if !pr.have_gic {
        return Err(Error::Missing("GIC"));
    }
    if !pr.have_timer {
        return Err(Error::Missing("arm,armv8-timer"));
    }
    if pr.p.ncpus == 0 {
        return Err(Error::Missing("cpus"));
    }
    Ok(pr.p)
}
