// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A small AML interpreter: namespace loader plus control-method executor.
//!
//! Written from the ACPI specification (chapter 20) with the structure of ACPICA in mind
//! (two kinds of work: loading definition blocks into a namespace, and executing methods
//! against it).  Nothing here depends on the kernel: hardware is reached through the [`Host`]
//! trait, so the interpreter also builds on the host with `std` and is unit-tested and fuzzed
//! there (tools/acpi-host).
//!
//! AML comes from firmware and is hostile input.  Every read is bounds checked, every loop and
//! recursion is counted (steps, depth, memory, time), and any error aborts only the method that
//! caused it: the method is then disabled and ONE line is logged.  Nothing panics.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;

pub mod conv;
mod exec;
mod field;
pub mod resource;

pub type NodeId = u32;
pub type Res<T> = Result<T, Error>;

/// Operation region address spaces (ACPI 6.x table 5-?; the numbering is the AML encoding).
pub mod space {
    pub const MEMORY: u8 = 0;
    pub const IO: u8 = 1;
    pub const PCI_CONFIG: u8 = 2;
    pub const EC: u8 = 3;
    pub const SMBUS: u8 = 4;
    pub const CMOS: u8 = 5;
    pub const PCI_BAR: u8 = 6;
    pub const GPIO: u8 = 8;
    pub const SERIAL: u8 = 9;
    pub const PCC: u8 = 10;
}

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// An opcode, region type or feature this interpreter does not implement.
    Unsupported(String),
    Malformed(&'static str),
    NotFound(String),
    Type(&'static str),
    /// Step, memory or time budget exhausted.
    Budget(&'static str),
    Depth,
    /// The host refused or failed an access.
    Host(String),
    Fatal(u32, u32, u64),
    /// The method was disabled by an earlier error.
    Disabled,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
            Error::Malformed(s) => write!(f, "malformed AML: {s}"),
            Error::NotFound(s) => write!(f, "name not found: {s}"),
            Error::Type(s) => write!(f, "type error: {s}"),
            Error::Budget(s) => write!(f, "budget exceeded: {s}"),
            Error::Depth => write!(f, "nesting too deep"),
            Error::Host(s) => write!(f, "host access failed: {s}"),
            Error::Fatal(a, b, c) => write!(f, "Fatal({a:#x},{b:#x},{c:#x})"),
            Error::Disabled => write!(f, "object disabled"),
        }
    }
}

/// What the interpreter needs from the machine it runs on.
pub trait Host {
    fn log(&mut self, msg: &str);
    fn now_ns(&mut self) -> u64;
    fn stall_us(&mut self, us: u64);
    fn sleep_ms(&mut self, ms: u64);
    /// Read `bits` (8..=64) from a region of space `space` (not PciConfig) at absolute address `addr`.
    fn region_read(&mut self, space: u8, addr: u64, bits: u8) -> Option<u64>;
    fn region_write(&mut self, space: u8, addr: u64, bits: u8, val: u64) -> bool;
    fn pci_read(&mut self, seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8) -> Option<u64>;
    fn pci_write(&mut self, seg: u16, bus: u8, dev: u8, func: u8, off: u16, bits: u8, val: u64) -> bool;
    /// `Notify (object, value)`; `node` identifies the notified object.
    fn notify(&mut self, node: NodeId, value: u32);
    /// A transaction on an SMBus/GenericSerialBus region.  `buf` is the ACPI transfer buffer
    /// (status, length, data...); the host fills the status byte and any data.  `None`: no such bus.
    fn serial_xfer(&mut self, _req: &SerialReq, _buf: &mut [u8]) -> Option<()> {
        None
    }
    /// Access to GPIO pins of the controller at ACPI path `source` (pins in connection order):
    /// a read returns the values as a bit mask (bit i = pin i), a write sets them.
    fn gpio_access(&mut self, _source: &str, _pins: &[u16], _interrupt: bool, _write: Option<u64>) -> Option<u64> {
        None
    }
}

/// What a serial-bus field access asks for.
pub struct SerialReq {
    /// `space::SMBUS` or `space::SERIAL`.
    pub space: u8,
    pub write: bool,
    /// `AttribQuick` .. `AttribRawProcessBytes` (0x02..=0x0f).
    pub attrib: u8,
    /// `AttribBytes(n)` length.
    pub acc_len: u8,
    /// Field offset inside the region (SMBus: slave address << 8 | command; serial bus: command).
    pub command: u64,
    /// Canonical ACPI path of the controller device.
    pub controller: String,
    /// Slave address from the `Connection` (serial bus only).
    pub addr: u16,
    pub ten_bit: bool,
}

/// Limits per top-level evaluation.
#[derive(Clone, Copy)]
pub struct Limits {
    pub steps: u64,
    pub time_ns: u64,
    pub mem: usize,
    pub depth: u32,
    pub sleep_ms: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { steps: 3_000_000, time_ns: 2_000_000_000, mem: 8 << 20, depth: 24, sleep_ms: 1000 }
    }
}

/// A byte range of a table.
#[derive(Clone)]
pub struct Code {
    pub data: Rc<[u8]>,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone)]
pub enum Val {
    Un,
    Int(u64),
    Str(Rc<Vec<u8>>),
    Buf(Rc<RefCell<Vec<u8>>>),
    Pkg(Rc<RefCell<Vec<Val>>>),
    Ref(Rc<Target>),
}

#[derive(Clone)]
pub enum Target {
    Null,
    Debug,
    Node(NodeId),
    Local(u8),
    Arg(u8),
    /// Element `n` of a package, byte `n` of a buffer or string.
    Index(Val, usize),
    /// A snapshot cell (RefOf of a local or argument).
    Cell(Rc<RefCell<Val>>),
}

impl Val {
    pub fn str(s: &str) -> Val {
        Val::Str(Rc::new(s.as_bytes().to_vec()))
    }
    pub fn buf(b: Vec<u8>) -> Val {
        Val::Buf(Rc::new(RefCell::new(b)))
    }
    pub fn pkg(v: Vec<Val>) -> Val {
        Val::Pkg(Rc::new(RefCell::new(v)))
    }
    pub fn node(n: NodeId) -> Val {
        Val::Ref(Rc::new(Target::Node(n)))
    }
    pub fn as_int(&self) -> Option<u64> {
        match self {
            Val::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_node(&self) -> Option<NodeId> {
        match self {
            Val::Ref(t) => match **t {
                Target::Node(n) => Some(n),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn as_string(&self) -> Option<String> {
        match self {
            Val::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        }
    }
    pub fn type_name(&self) -> &'static str {
        match self {
            Val::Un => "uninit",
            Val::Int(_) => "integer",
            Val::Str(_) => "string",
            Val::Buf(_) => "buffer",
            Val::Pkg(_) => "package",
            Val::Ref(_) => "reference",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DevKind {
    Scope,
    Device,
    Processor,
    Thermal,
    Power,
}

#[derive(Clone)]
pub struct FieldInfo {
    pub bit_off: u64,
    pub bit_len: u32,
    /// Access type (bits 0-3), lock (4), update rule (5-6) of the field list.
    pub flags: u8,
    /// `AccessAs` attribute (SMBus/serial protocol) and its length (`AttribBytes(n)`).
    pub attrib: u8,
    pub acc_len: u8,
    /// Resource descriptor of the `Connection()` in force (serial bus, GPIO).
    pub conn: Option<Rc<Vec<u8>>>,
    /// Bit offset where that connection started: GPIO pin index = `bit_off - conn_base`.
    pub conn_base: u64,
}

pub enum Kind {
    Free,
    Obj(DevKind),
    Data(Val),
    /// A `Name` whose initialiser is evaluated on first use (forward references are common).
    Lazy(Code, NodeId),
    Method { flags: u8, code: Code },
    /// Built into the interpreter (`_OSI`).
    Native(u8),
    Region { space: u8, base: u64, len: u64, pci: Option<(u16, u8, u8, u8)> },
    Field { region: NodeId, f: FieldInfo },
    IndexField { index: NodeId, data: NodeId, f: FieldInfo },
    BankField { region: NodeId, bank: NodeId, bank_val: u64, f: FieldInfo },
    BufField { buf: Rc<RefCell<Vec<u8>>>, bit_off: u64, bit_len: u32 },
    Mutex,
    Event(u32),
    Alias(NodeId),
}

pub struct Node {
    pub name: [u8; 4],
    pub parent: NodeId,
    pub kids: BTreeMap<[u8; 4], NodeId>,
    pub kind: Kind,
}

pub struct Interp {
    pub(crate) host: Box<dyn Host>,
    pub(crate) nodes: Vec<Node>,
    free: Vec<NodeId>,
    pub(crate) int32: bool,
    pub osi: Vec<String>,
    /// `acpi.debug`: 0 off, 1 log every method call, 2 also every region access.
    pub debug: u8,
    pub limits: Limits,
    pub(crate) steps: u64,
    pub(crate) deadline: u64,
    pub(crate) mem: usize,
    pub(crate) slept: u64,
    pub(crate) depth: u32,
    pub(crate) nest: u32,
    /// Methods that failed once: they are not run again.
    pub(crate) disabled: BTreeSet<NodeId>,
    pub(crate) in_eval: bool,
    pub stats: Stats,
    /// Methods currently running (for the "called from" trace of the one error line).
    pub(crate) call_stack: Vec<NodeId>,
    pub(crate) events: BTreeMap<NodeId, u32>,
    pub rev_os: String,
    pub(crate) reported: bool,
    pub(crate) err_counts: BTreeMap<NodeId, u32>,
}

#[derive(Default, Clone, Copy)]
pub struct Stats {
    pub tables: u32,
    pub nodes: u32,
    pub calls: u64,
    pub errors: u32,
    pub steps: u64,
    pub unsupported: u32,
}

pub const ROOT: NodeId = 0;

impl Interp {
    pub fn new(host: Box<dyn Host>) -> Interp {
        let mut i = Interp {
            host,
            nodes: Vec::new(),
            free: Vec::new(),
            int32: false,
            osi: Vec::new(),
            debug: 0,
            limits: Limits::default(),
            steps: 0,
            deadline: 0,
            mem: 0,
            slept: 0,
            depth: 0,
            nest: 0,
            disabled: BTreeSet::new(),
            in_eval: false,
            stats: Stats::default(),
            call_stack: Vec::new(),
            events: BTreeMap::new(),
            rev_os: String::from("Microsoft Windows NT"),
            reported: false,
            err_counts: BTreeMap::new(),
        };
        i.nodes.push(Node { name: *b"\\___", parent: ROOT, kids: BTreeMap::new(), kind: Kind::Obj(DevKind::Scope) });
        for n in [b"_GPE", b"_PR_", b"_SB_", b"_SI_", b"_TZ_"] {
            i.add_node(ROOT, *n, Kind::Obj(DevKind::Scope));
        }
        i.add_node(ROOT, *b"_GL_", Kind::Mutex);
        i.add_node(ROOT, *b"_OSI", Kind::Native(1));
        i.add_node(ROOT, *b"_REV", Kind::Data(Val::Int(2)));
        i.add_node(ROOT, *b"_OS_", Kind::Data(Val::str("Microsoft Windows NT")));
        i.add_node(ROOT, *b"_DLM", Kind::Data(Val::Int(0)));
        i
    }

    pub fn log(&mut self, s: &str) {
        self.host.log(s);
    }

    pub(crate) fn add_node(&mut self, parent: NodeId, name: [u8; 4], kind: Kind) -> NodeId {
        if let Some(&old) = self.nodes.get(parent as usize).and_then(|p| p.kids.get(&name)) {
            // Duplicate definitions exist in the wild: the later one wins unless it would
            // replace a scope (whose children must survive).
            let keep = matches!(self.nodes[old as usize].kind, Kind::Obj(_)) && matches!(kind, Kind::Obj(_));
            if !keep {
                self.nodes[old as usize].kind = kind;
            }
            return old;
        }
        let node = Node { name, parent, kids: BTreeMap::new(), kind };
        let id = if let Some(id) = self.free.pop() {
            self.nodes[id as usize] = node;
            id
        } else {
            if self.nodes.len() >= 200_000 {
                return parent;
            }
            self.nodes.push(node);
            (self.nodes.len() - 1) as NodeId
        };
        if let Some(p) = self.nodes.get_mut(parent as usize) {
            p.kids.insert(name, id);
        }
        self.stats.nodes += 1;
        id
    }

    /// Remove a (method-local) node and its children.
    pub(crate) fn remove_node(&mut self, id: NodeId) {
        if id == ROOT || id as usize >= self.nodes.len() {
            return;
        }
        let (parent, name) = (self.nodes[id as usize].parent, self.nodes[id as usize].name);
        if let Some(p) = self.nodes.get_mut(parent as usize) {
            if p.kids.get(&name) == Some(&id) {
                p.kids.remove(&name);
            }
        }
        let kids: Vec<NodeId> = self.nodes[id as usize].kids.values().copied().collect();
        for k in kids {
            self.remove_node(k);
        }
        self.nodes[id as usize].kind = Kind::Free;
        self.nodes[id as usize].kids = BTreeMap::new();
        self.free.push(id);
        self.stats.nodes = self.stats.nodes.saturating_sub(1);
    }

    pub fn nodes_len(&self) -> NodeId {
        self.nodes.len() as NodeId
    }

    pub fn kind(&self, id: NodeId) -> Option<&Kind> {
        self.nodes.get(id as usize).map(|n| &n.kind).filter(|k| !matches!(k, Kind::Free))
    }

    pub fn name_of(&self, id: NodeId) -> [u8; 4] {
        self.nodes.get(id as usize).map(|n| n.name).unwrap_or(*b"????")
    }

    pub fn parent_of(&self, id: NodeId) -> NodeId {
        self.nodes.get(id as usize).map(|n| n.parent).unwrap_or(ROOT)
    }

    /// Absolute path such as `\_SB_.PCI0.LPCB`.
    pub fn path_of(&self, id: NodeId) -> String {
        let mut segs: Vec<String> = Vec::new();
        let mut cur = id;
        let mut guard = 0;
        while cur != ROOT && guard < 64 {
            segs.push(String::from_utf8_lossy(&self.name_of(cur)).into_owned());
            cur = self.parent_of(cur);
            guard += 1;
        }
        segs.reverse();
        format!("\\{}", segs.join("."))
    }

    pub fn children(&self, id: NodeId) -> Vec<NodeId> {
        self.nodes.get(id as usize).map(|n| n.kids.values().copied().collect()).unwrap_or_default()
    }

    pub fn child(&self, id: NodeId, name: &str) -> Option<NodeId> {
        let n = seg_of(name.as_bytes())?;
        self.nodes.get(id as usize)?.kids.get(&n).copied()
    }

    pub fn is_device(&self, id: NodeId) -> bool {
        matches!(self.kind(id), Some(Kind::Obj(DevKind::Device)))
    }

    pub fn has_method(&self, id: NodeId) -> bool {
        matches!(self.kind(id), Some(Kind::Method { .. }))
    }

    /// Find a node by an absolute (`\_SB.PCI0`) path, or a path relative to `from` (searching `from` only).
    pub fn find(&self, from: NodeId, path: &str) -> Option<NodeId> {
        let mut cur = from;
        let mut p = path;
        if let Some(r) = p.strip_prefix('\\') {
            cur = ROOT;
            p = r;
        }
        while let Some(r) = p.strip_prefix('^') {
            cur = self.parent_of(cur);
            p = r;
        }
        if p.is_empty() {
            return Some(cur);
        }
        for s in p.split('.') {
            cur = self.nodes.get(cur as usize)?.kids.get(&seg_of(s.as_bytes())?).copied()?;
        }
        Some(cur)
    }

    /// Every device-like node, depth first.
    pub fn devices(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = alloc::vec![ROOT];
        while let Some(n) = stack.pop() {
            if matches!(self.kind(n), Some(Kind::Obj(DevKind::Device | DevKind::Processor))) {
                out.push(n);
            }
            if let Some(node) = self.nodes.get(n as usize) {
                for k in node.kids.values().rev() {
                    stack.push(*k);
                }
            }
        }
        out
    }

    pub fn kind_name(&self, id: NodeId) -> &'static str {
        match self.kind(id) {
            Some(Kind::Obj(DevKind::Scope)) => "scope",
            Some(Kind::Obj(DevKind::Device)) => "device",
            Some(Kind::Obj(DevKind::Processor)) => "processor",
            Some(Kind::Obj(DevKind::Thermal)) => "thermal",
            Some(Kind::Obj(DevKind::Power)) => "power",
            Some(Kind::Data(_) | Kind::Lazy(..)) => "name",
            Some(Kind::Method { .. } | Kind::Native(_)) => "method",
            Some(Kind::Region { .. }) => "region",
            Some(Kind::Field { .. } | Kind::IndexField { .. } | Kind::BankField { .. } | Kind::BufField { .. }) => "field",
            Some(Kind::Mutex) => "mutex",
            Some(Kind::Event(_)) => "event",
            Some(Kind::Alias(_)) => "alias",
            _ => "?",
        }
    }

    pub fn reset_budget(&mut self) {
        self.steps = 0;
        self.mem = 0;
        self.slept = 0;
        self.nest = 0;
        self.depth = 0;
        self.reported = false;
        self.call_stack.clear();
        let now = self.host.now_ns();
        self.deadline = now.saturating_add(self.limits.time_ns);
    }

    /// Load a definition block (DSDT or SSDT, header included).  Returns the number of new objects.
    pub fn load_table(&mut self, table: &[u8]) -> Res<u32> {
        if table.len() < 36 {
            return Err(Error::Malformed("table shorter than its header"));
        }
        let len = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
        let end = len.min(table.len());
        if end < 36 {
            return Err(Error::Malformed("bad table length"));
        }
        if &table[..4] == b"DSDT" {
            self.int32 = table[8] < 2;
        }
        let data: Rc<[u8]> = Rc::from(&table[..end]);
        let before = self.stats.nodes;
        self.reset_budget();
        self.in_eval = true;
        let mut f = exec::Frame::new(data, 36, end, ROOT, ROOT);
        f.loading = true;
        let r = self.run_terms(&mut f, end);
        self.in_eval = false;
        self.stats.tables += 1;
        r?;
        Ok(self.stats.nodes.saturating_sub(before))
    }

    /// Evaluate `id`: run a method, read a name or field.  Budgets apply per call.
    pub fn eval(&mut self, id: NodeId, args: &[Val]) -> Res<Val> {
        if self.in_eval {
            // A re-entrant call (from a host callback) shares the running budget.
            return self.eval_inner(id, args);
        }
        self.reset_budget();
        self.in_eval = true;
        let r = self.eval_inner(id, args);
        self.in_eval = false;
        self.stats.steps += self.steps;
        r
    }

    fn eval_inner(&mut self, id: NodeId, args: &[Val]) -> Res<Val> {
        match self.kind(id) {
            Some(Kind::Method { .. } | Kind::Native(_)) => self.call_method(id, args.to_vec()),
            Some(_) => {
                let v = self.read_node(id)?;
                self.resolve(v)
            }
            None => Err(Error::NotFound(format!("node {id}"))),
        }
    }

    /// Evaluate the child `name` of `dev`, if it exists.
    pub fn eval_child(&mut self, dev: NodeId, name: &str, args: &[Val]) -> Option<Res<Val>> {
        let c = self.child(dev, name)?;
        if matches!(self.kind(c), Some(Kind::Obj(_))) {
            return None;
        }
        Some(self.eval(c, args))
    }

    pub fn eval_int(&mut self, dev: NodeId, name: &str) -> Option<u64> {
        self.eval_child(dev, name, &[])?.ok()?.as_int()
    }

    /// `_HID` or `_CID` style identifier of a device as a string ("PNP0C0A"): integers are EISA ids.
    pub fn id_string(&mut self, dev: NodeId, name: &str) -> Option<String> {
        let v = self.eval_child(dev, name, &[])?.ok()?;
        id_from_val(&v)
    }

    /// `_STA` of a device, defaulting to "present, enabled, functioning" if it has none.
    pub fn sta(&mut self, dev: NodeId) -> u32 {
        match self.eval_child(dev, "_STA", &[]) {
            None => 0xf,
            Some(Ok(Val::Int(i))) => i as u32,
            Some(_) => 0,
        }
    }

    /// Run `_INI` throughout the namespace in spec order, and `_REG` for the default spaces.
    pub fn initialize(&mut self) {
        if let Some(sb) = self.find(ROOT, "\\_SB_") {
            if let Some(Err(e)) = self.eval_child(sb, "_INI", &[]) {
                self.note_error(sb, "_INI", &e);
            }
        }
        for dev in self.devices() {
            if self.child(dev, "_INI").is_none() {
                continue;
            }
            let sta = self.sta(dev);
            if sta & 1 == 0 {
                continue;
            }
            if let Some(Err(e)) = self.eval_child(dev, "_INI", &[]) {
                self.note_error(dev, "_INI", &e);
            }
        }
    }

    /// Call `_REG(space, 1)` of every scope that declares one and has a region of that space.
    pub fn connect_space(&mut self, space: u8, only_under: Option<NodeId>) {
        let scopes: Vec<NodeId> = (0..self.nodes.len() as NodeId)
            .filter(|&n| {
                self.child(n, "_REG").is_some_and(|r| self.has_method(r))
                    && only_under.is_none_or(|o| o == n)
                    && self.nodes[n as usize]
                        .kids
                        .values()
                        .any(|&k| matches!(self.kind(k), Some(Kind::Region { space: s, .. }) if *s == space))
            })
            .collect();
        for s in scopes {
            if let Some(Err(e)) = self.eval_child(s, "_REG", &[Val::Int(space as u64), Val::Int(1)]) {
                self.note_error(s, "_REG", &e);
            }
        }
    }

    pub(crate) fn note_error(&mut self, node: NodeId, what: &str, e: &Error) {
        self.stats.errors += 1;
        if matches!(e, Error::Unsupported(_)) {
            self.stats.unsupported += 1;
        }
        let p = self.path_of(node);
        let msg = format!("acpi: AML error in {p}.{what}: {e}");
        self.host.log(&msg);
    }
}

pub fn seg_of(b: &[u8]) -> Option<[u8; 4]> {
    if b.is_empty() || b.len() > 4 {
        return None;
    }
    let mut s = [b'_'; 4];
    s[..b.len()].copy_from_slice(b);
    Some(s)
}

/// EISA id (compressed integer) or string to the usual "PNP0C0A" form.
pub fn id_from_val(v: &Val) -> Option<String> {
    match v {
        Val::Int(i) => {
            let v = *i as u32;
            let b = v.swap_bytes();
            let c = |x: u32| char::from(((x & 0x1f) as u8) + 0x40);
            if b >> 31 != 0 {
                return None;
            }
            let hex = |x: u32| char::from_digit(x & 0xf, 16).unwrap_or('0').to_ascii_uppercase();
            Some(format!(
                "{}{}{}{}{}{}{}",
                c(b >> 26),
                c(b >> 21),
                c(b >> 16),
                hex(b >> 12),
                hex(b >> 8),
                hex(b >> 4),
                hex(b)
            ))
        }
        Val::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
        _ => None,
    }
}

impl core::fmt::Display for Val {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Val::Un => write!(f, "Uninit"),
            Val::Int(i) => write!(f, "{i:#x}"),
            Val::Str(s) => write!(f, "\"{}\"", String::from_utf8_lossy(s)),
            Val::Buf(b) => write!(f, "Buffer({})", b.borrow().len()),
            Val::Pkg(p) => write!(f, "Package({})", p.borrow().len()),
            Val::Ref(t) => match &**t {
                Target::Node(n) => write!(f, "Ref(node {n})"),
                _ => write!(f, "Ref"),
            },
        }
    }
}

impl core::fmt::Debug for Val {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

#[allow(dead_code)]
fn _unused(_: &str) -> String {
    String::new().to_string()
}
